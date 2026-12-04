//! Package acquisition, validation, installation, registration and management HTTP.

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use dhttp_home::identity::IdentityProfile;

use crate::{Error, Result, sandbox::Sandbox};

mod access_migrations;
mod communication_migration;
mod files;
mod format;
mod manifest;
mod renames;
mod signing;
mod store;

pub(crate) use files::{
    app_file, app_mount, app_name, disk_version_bytes, has_signing_evidence, installed_apps,
    installed_package_versions, installed_packages, installed_version, lib_root,
    recover_version_publication, registered_wasm, registration_snapshot, remove_package,
    remove_package_version, runtime_libs, valid_id,
};
#[cfg(test)]
pub(crate) use files::{
    disk_bytes, install_app, install_lib, install_package, installed_libs, remove_app, remove_lib,
};
#[cfg(test)]
pub(crate) use format::read_package;
pub(crate) use format::{PackageFiles, package_metadata, package_openapi, release_version};
pub(crate) use manifest::{api_path_matches, api_paths_overlap};
pub use manifest::{validate_lib, validate_openapi};
pub(crate) use store::install_store_package;
#[cfg(test)]
pub(crate) use store::{STORE_NAME, STORE_OWNER};

pub(crate) fn require_owner(
    endpoint: &dhttp::Endpoint,
    request: &http::Request<axum::body::Body>,
) -> Result<()> {
    // Server's authorization layer creates Visitor from the verified TLS peer.
    let visitor = request
        .extensions()
        .get::<access_control::Visitor>()
        .ok_or(Error::Denied)?;
    let local = endpoint.local_authority()?;
    let ski = dhttp_home::certificate::extract_dhttp_subject_key_identifier(local.certificates())
        .map_err(|_| Error::Denied)?;
    let subject = access_control::SubjectId::new(ski.owner_hash().as_str().as_bytes())
        .map_err(|_| Error::Denied)?;
    if visitor.name() != endpoint.name() || visitor.subject_id() != &subject {
        return Err(Error::Denied);
    }
    Ok(())
}

pub(crate) fn package_name(id: &str) -> &str {
    id.split_once('/')
        .filter(|(author, _)| dhttp_home::normalize_name(author).as_deref() == Some(*author))
        .map_or(id, |(_, name)| name)
}

pub(crate) fn is_standard_author(author: &str) -> bool {
    matches!(author, "std.dhttp.net" | "dev.genmeta.tech.dhttp.net")
}

fn lib_metadata(package: &PackageFiles, id: Option<&str>) -> serde_json::Value {
    // Installed packages are trusted after installation. Catalog reads parse
    // display metadata without repeating package or OpenAPI policy validation.
    let mut value = match package_metadata(package) {
        Ok(value) => value,
        Err(error) => return serde_json::json!({"id":id,"error":error.to_string()}),
    };
    let mut endpoints = Vec::new();
    if format::waz_backend(package).is_some() {
        let identity = id.unwrap_or_else(|| value["id"].as_str().unwrap());
        let prefix = if crate::package::is_standard_author(identity.split('/').next().unwrap_or(""))
        {
            "/std".to_owned()
        } else {
            format!(
                "/{}",
                identity.split_once('/').map_or(identity, |(_, name)| name)
            )
        };
        let openapi: oas3::OpenApiV3Spec = match package_openapi(package).and_then(|bytes| {
            serde_json::from_slice(bytes)
                .map_err(|error| Error::InvalidComponent(error.to_string()))
        }) {
            Ok(openapi) => openapi,
            Err(error) => return serde_json::json!({"id":id,"error":error.to_string()}),
        };
        if let Some(paths) = &openapi.paths {
            for (path, item) in paths {
                for (method, operation) in item.methods() {
                    let path = format!("{prefix}{path}");
                    endpoints.push(serde_json::json!({"method":method.as_str(),"path":path,
                        "description":operation.summary.as_deref().or(operation.description.as_deref())}));
                }
            }
        }
        value["openapi"] = serde_json::to_value(&openapi).unwrap();
    }
    endpoints.sort_by(|a, b| {
        a["path"]
            .as_str()
            .cmp(&b["path"].as_str())
            .then_with(|| a["method"].as_str().cmp(&b["method"].as_str()))
    });
    value["endpoints"] = endpoints.into();
    if let Some(id) = id {
        value["id"] = id.into();
    }
    value
}

// Installation metadata belongs to config.db. Neither payload availability nor
// the loaded version affects the installed catalog.
fn installed_catalog(profile: &IdentityProfile, name: Option<&str>) -> Result<serde_json::Value> {
    installed_catalog_version(profile, name, None)
}

fn installed_catalog_version(
    profile: &IdentityProfile,
    name: Option<&str>,
    version: Option<&str>,
) -> Result<serde_json::Value> {
    use rusqlite::OptionalExtension;
    let mut value = if let Some(name) = name {
        let conn = crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let id: String = conn.query_row("SELECT CASE WHEN author IS NULL THEN name ELSE author||'/'||name END FROM package_current WHERE name=?1",[name],|r|r.get(0)).optional()?.ok_or(Error::RouteNotFound)?;
        if let Some(version) = version {
            installed_version(profile, &id, version)?
        } else {
            installed_packages(profile, Some(&id))?
        }
    } else {
        installed_packages(profile, None)?
    };
    let convert = |value: &mut serde_json::Value| {
        if let Some(deps) = value["dependencies"].as_array_mut() {
            for dep in deps {
                if let Some(author) = dep.as_object_mut().and_then(|d| d.remove("publisher")) {
                    dep["author"] = author;
                }
            }
        }
    };
    if let Some(values) = value.as_array_mut() {
        for value in values {
            convert(value);
        }
    } else {
        convert(&mut value);
    }
    Ok(value)
}

pub(crate) fn pkg_management_router(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    sandbox: Arc<RwLock<Sandbox>>,
) -> axum::Router {
    use axum::{response::IntoResponse, routing::any};
    let handler = move |request: http::Request<axum::body::Body>| {
        let (profile, endpoint, sandbox) = (profile.clone(), endpoint.clone(), sandbox.clone());
        async move {
            let mut response = pkg_management_request(profile, endpoint, sandbox, request)
                .await
                .unwrap_or_else(|error| {
                    if let Error::PackageInUse(dependents) = &error {
                        let dependents = dependents.iter().map(|(name, version)| serde_json::json!({"name":name,"version":version})).collect::<Vec<_>>();
                        return (http::StatusCode::CONFLICT, axum::Json(serde_json::json!({"error":{"code":"package_in_use","dependents":dependents}}))).into_response();
                    }
                    if let Error::PackagePolicy { code, status } = &error {
                        return (*status, axum::Json(serde_json::json!({"error":{"code":code,"retryable":false}}))).into_response();
                    }
                    if matches!(error, Error::SigningStatusUnavailable) {
                        return (http::StatusCode::SERVICE_UNAVAILABLE, [(http::header::RETRY_AFTER,"30")], axum::Json(serde_json::json!({"error":{"code":"signing_status_unavailable","retryable":true}}))).into_response();
                    }
                    let status = match &error {
                        Error::InvalidComponent(_) => http::StatusCode::BAD_REQUEST,
                        Error::Io(io) if io.kind() == std::io::ErrorKind::InvalidInput => {
                            http::StatusCode::CONFLICT
                        }
                        _ => error.status(),
                    };
                    if status.is_server_error() {
                        tracing::error!(%error, "Lib management failed");
                        (status, "Lib storage or compilation failed; query the resource to confirm the saved result").into_response()
                    } else {
                        (status, error.to_string()).into_response()
                    }
                });
            response
                .headers_mut()
                .insert(http::header::CACHE_CONTROL, "no-store".parse().unwrap());
            response
                .headers_mut()
                .insert("supported-versions", "v1".parse().unwrap());
            response
                .headers_mut()
                .insert("pishoo-version", env!("CARGO_PKG_VERSION").parse().unwrap());
            response
        }
    };
    axum::Router::new()
        .route("/std/sys/packages", any(handler.clone()))
        .route("/std/sys/packages/{*name}", any(handler.clone()))
        .route("/std/sys/pkg", any(handler.clone()))
        .route("/std/sys/pkg/list", any(handler.clone()))
        .route("/std/sys/pkg/install", any(handler))
}

async fn pkg_management_request(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    sandbox: Arc<RwLock<Sandbox>>,
    request: http::Request<axum::body::Body>,
) -> Result<axum::response::Response> {
    use axum::response::IntoResponse;
    use http::{Method, StatusCode, header};
    if request.headers().contains_key("accept-versions") {
        let mut supported = false;
        for value in request.headers().get_all("accept-versions") {
            supported |= value
                .to_str()
                .map_err(|_| Error::BadRequest("invalid Accept-Versions".into()))?
                .split(',')
                .any(|v| v.trim() == "v1");
        }
        if !supported {
            return Ok(StatusCode::HTTP_VERSION_NOT_SUPPORTED.into_response());
        }
    }
    let path = request.uri().path();
    let method = request.method().clone();
    let collection = path == "/std/sys/packages";
    let item = path.strip_prefix("/std/sys/packages/");
    let installing = path == "/std/sys/pkg/install" || (collection && method == Method::POST);
    let listing = path == "/std/sys/pkg/list" || (collection && !installing);
    if (collection || item.is_some()) && request.uri().query().is_some() {
        return Err(Error::BadRequest("unexpected package query".into()));
    }
    let allow = if installing {
        "POST"
    } else if listing {
        "GET"
    } else {
        "GET, DELETE"
    };
    if !(installing && method == Method::POST
        || !installing && listing && method == Method::GET
        || !installing && !listing && matches!(method, Method::GET | Method::DELETE))
    {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, allow)]).into_response());
    }
    if installing && request.uri().query().is_some() {
        return Err(Error::BadRequest(
            "install does not accept query parameters".into(),
        ));
    }
    let mut id = None;
    let mut version = None;
    if let Some(item) = item {
        if let Some((package, exact)) = item.rsplit_once('/').filter(|(_, v)| release_version(v)) {
            id = Some(package.to_owned());
            version = Some(exact.to_owned());
        } else {
            id = Some(item.to_owned());
        }
    }
    if let Some(query) = request.uri().query() {
        for item in query.split('&') {
            let (key, value) = item
                .split_once('=')
                .ok_or_else(|| Error::BadRequest("expected query parameter".into()))?;
            let value = percent_encoding::percent_decode_str(value)
                .decode_utf8()
                .map_err(|_| Error::BadRequest("invalid query encoding".into()))?
                .into_owned();
            match key {
                "name" if id.is_none() && !listing => id = Some(value),
                "version" if version.is_none() && !listing => {
                    let check = http::Request::builder()
                        .header("pishoo-package-version", &value)
                        .body(axum::body::Body::empty())
                        .map_err(|_| Error::BadRequest("invalid package version".into()))?;
                    crate::sandbox::requested_version(&check)?;
                    version = Some(value);
                }
                _ => return Err(Error::BadRequest("unsupported query parameters".into())),
            }
        }
    }
    if let Some(id) = &id {
        valid_id(id)?;
        if id
            .split('/')
            .next()
            .is_some_and(|author| dhttp_home::normalize_name(author).as_deref() == Some(author))
        {
            return Err(Error::BadRequest(
                "name must be a local package short name".into(),
            ));
        }
    }
    if !installing && !listing && id.is_none() {
        return Err(Error::BadRequest("missing name query parameter".into()));
    }
    let expected_id = request.headers().get("expected-package-id").cloned();
    if expected_id.is_some() && (method != Method::DELETE || id.is_none()) {
        return Err(Error::BadRequest(
            "Expected-Package-Id is supported only for package removal".into(),
        ));
    }
    if installing
        && !request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        return Ok(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response());
    }
    if request.headers().contains_key(header::TRAILER) {
        return Err(Error::BadRequest(
            "Lib management trailers are unsupported".into(),
        ));
    }
    let bytes = match tokio::time::timeout(
        Duration::from_secs(if installing { 15 } else { 120 }),
        axum::body::to_bytes(request.into_body(), if installing { 64 * 1024 } else { 0 }),
    )
    .await
    .map_err(|_| Error::Deadline)?
    {
        Ok(bytes) => bytes,
        Err(error) => {
            use std::error::Error as _;
            if error
                .source()
                .is_some_and(|source| source.is::<http_body_util::LengthLimitError>())
            {
                return Ok(if installing {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                }
                .into_response());
            }
            return Err(Error::BadRequest(
                "failed to read management request body".into(),
            ));
        }
    };
    if installing {
        let input: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| Error::BadRequest("invalid store installation JSON".into()))?;
        if input
            .as_object()
            .is_some_and(|v| v.len() == 1 && v.contains_key("packages"))
        {
            let items = input["packages"]
                .as_array()
                .filter(|items| !items.is_empty() && items.len() <= 100)
                .ok_or_else(|| Error::BadRequest("packages requires 1 to 100 releases".into()))?;
            let mut roots = Vec::new();
            for item in items {
                if item.as_object().is_none_or(|v| {
                    v.len() != 2 + usize::from(v.contains_key("author"))
                        || v.keys()
                            .any(|k| !matches!(k.as_str(), "author" | "name" | "version"))
                }) {
                    return Err(Error::BadRequest("invalid installation root".into()));
                }
                let name = item["name"]
                    .as_str()
                    .ok_or_else(|| Error::BadRequest("missing name".into()))?;
                valid_id(name)?;
                if name
                    .split('/')
                    .next()
                    .is_some_and(|part| dhttp_home::normalize_name(part).as_deref() == Some(part))
                {
                    return Err(Error::BadRequest("name must be a package name".into()));
                }
                let author = match item.get("author") {
                    None => "",
                    Some(v) => v
                        .as_str()
                        .filter(|v| dhttp_home::normalize_name(v).as_deref() == Some(*v))
                        .ok_or_else(|| Error::BadRequest("invalid author".into()))?,
                };
                let version = item["version"]
                    .as_str()
                    .ok_or_else(|| Error::BadRequest("missing version".into()))?;
                roots.push((author.to_owned(), name.to_owned(), version.to_owned()));
            }
            let mut values =
                store::install_store_packages(&profile, &endpoint, &roots, &sandbox).await?;
            for value in values.as_array_mut().unwrap() {
                if let Some(author) = value.as_object_mut().and_then(|v| v.remove("publisher")) {
                    value["author"] = author;
                }
                if let Some(deps) = value["dependencies"].as_array_mut() {
                    for dep in deps {
                        if let Some(author) =
                            dep.as_object_mut().and_then(|d| d.remove("publisher"))
                        {
                            dep["author"] = author;
                        }
                    }
                }
            }
            return Ok(axum::Json(serde_json::json!({"packages":values})).into_response());
        }
        if input.as_object().is_none_or(|value| {
            value.len() != 2 + usize::from(value.contains_key("author"))
                || value
                    .keys()
                    .any(|key| !matches!(key.as_str(), "author" | "name" | "version"))
        }) {
            return Err(Error::BadRequest(
                "installation requires name and version, with optional author".into(),
            ));
        }
        let text = |key: &str| {
            input
                .get(key)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Error::BadRequest(format!("missing {key}")))
        };
        let name = text("name")?;
        valid_id(name)?;
        if name
            .split('/')
            .next()
            .is_some_and(|part| dhttp_home::normalize_name(part).as_deref() == Some(part))
        {
            return Err(Error::BadRequest(
                "name must be a package short name".into(),
            ));
        }
        let mut value = install_store_package(
            &profile,
            &endpoint,
            if input.get("author").is_some() {
                text("author")?
            } else {
                ""
            },
            name,
            text("version")?,
            &sandbox,
        )
        .await?;
        if let Some(author) = value
            .as_object_mut()
            .and_then(|value| value.remove("publisher"))
        {
            value["author"] = author;
        }
        if let Some(dependencies) = value["dependencies"].as_array_mut() {
            for dependency in dependencies {
                if let Some(author) = dependency
                    .as_object_mut()
                    .and_then(|value| value.remove("publisher"))
                {
                    dependency["author"] = author;
                }
            }
        }
        return Ok(axum::Json(value).into_response());
    }
    if method == Method::GET {
        let detail = id.is_some();
        let requested_version = version.clone();
        let mut value = tokio::task::spawn_blocking(move || match version.as_deref() {
            Some(version) => installed_catalog_version(&profile, id.as_deref(), Some(version)),
            None => installed_catalog(&profile, id.as_deref()),
        })
        .await??;
        if detail {
            let loaded = {
                let sandbox = sandbox.read().unwrap();
                let id = value["id"].as_str().unwrap();
                sandbox
                    .dev_libs
                    .get(id)
                    .map(|(_, lib)| lib)
                    .filter(|lib| {
                        requested_version
                            .as_deref()
                            .is_none_or(|version| version == lib.openapi.info.version)
                    })
                    .or_else(|| match requested_version.as_deref() {
                        Some(version) => sandbox.versions.get(&(id.to_owned(), version.to_owned())),
                        None => sandbox.libs.get(id),
                    })
                    .cloned()
            };
            // Installation facts and the current runtime are distinct. Local
            // preview code can differ from the registered release; its APIs
            // must still be discoverable under this exact installed identity.
            // Keep version/signing facts unchanged, and expose the runtime's
            // own version in its existing OpenAPI document.
            if let Some(lib) = loaded {
                let id = value["id"].as_str().unwrap();
                let prefix =
                    if crate::package::is_standard_author(id.split('/').next().unwrap_or("")) {
                        "/std".to_owned()
                    } else {
                        format!("/{}", id.split_once('/').map_or(id, |(_, name)| name))
                    };
                let mut endpoints = Vec::new();
                if let Some(paths) = &lib.openapi.paths {
                    for (path, item) in paths {
                        for (method, operation) in item.methods() {
                            endpoints.push(serde_json::json!({
                                "method": method.as_str(), "path": format!("{prefix}{path}"),
                                "description": operation.summary.as_deref().or(operation.description.as_deref()),
                            }));
                        }
                    }
                }
                endpoints.sort_by(|a, b| {
                    a["path"]
                        .as_str()
                        .cmp(&b["path"].as_str())
                        .then_with(|| a["method"].as_str().cmp(&b["method"].as_str()))
                });
                value["openapi"] = serde_json::to_value(&lib.openapi)
                    .map_err(|error| Error::InvalidComponent(error.to_string()))?;
                value["endpoints"] = endpoints.into();
            }
        }
        let package_id = value
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(http::HeaderValue::from_str)
            .transpose()
            .map_err(|_| Error::InvalidConfig("invalid installed package ID".into()))?;
        let mut response = axum::Json(value).into_response();
        if let Some(id) = package_id {
            response.headers_mut().insert("package-id", id);
        }
        return Ok(response);
    }
    tokio::task::spawn_blocking(move || -> Result<()> {
        use rusqlite::OptionalExtension;
        let name = id.as_deref().unwrap();
        let path = profile.join(".volume/sys/setting/database");
        if !path.symlink_metadata()?.file_type().is_file() {
            return Err(Error::InvalidConfig(
                "config.db must be a regular file".into(),
            ));
        }
        let conn = crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        let registered: Option<String> = conn.query_row("SELECT CASE WHEN author IS NULL THEN name ELSE author||'/'||name END FROM package_current WHERE name=?1",[name],|r|r.get(0)).optional()?;
        if let Some(expected) = &expected_id
            && registered.as_deref().map(str::as_bytes) != Some(expected.as_bytes())
        {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "installed package identity changed; query the catalog before removing",
            )));
        }
        let mut sandbox = sandbox.write().unwrap();
        if sandbox.tasks.is_closed() {
            return Err(Error::Denied);
        }
        let Some(registered) = registered else {
            return Ok(());
        };
        valid_id(&registered)?;
        if registered.split_once('/').map(|(_, name)| name).or(Some(&registered[..])) != Some(name) {
            return Err(Error::InvalidConfig(
                "invalid installed package name".into(),
            ));
        }
        if let Some(version) = version.as_deref() {
            remove_package_version(&profile, &registered, Some(version))?;
        } else { remove_package(&profile, &registered)?; }
        sandbox.versions.retain(|(id, candidate_version), lib| {
            let keep = id != &registered || version.as_deref().is_some_and(|version| version != candidate_version);
            if !keep { lib.stream_retired.cancel(); }
            keep
        });
        if version.is_none() {
            sandbox.apps.remove(&registered);
            if let Some(old) = sandbox.libs.remove(&registered) { old.stream_retired.cancel(); }
        }
        Ok(())
    })
    .await??;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
#[path = "../tests/unit/package/tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "../tests/common/package.rs"]
mod test_support;
#[cfg(test)]
pub(crate) use test_support::check_lib;
