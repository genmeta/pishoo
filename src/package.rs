//! Package acquisition, validation, installation, registration and management HTTP.

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use crate::{Error, Result, identity::IdentityProfile, sandbox::Sandbox};

mod files;
mod format;
pub(crate) mod install;
mod manifest;
mod registry;
mod signing;
mod store;

pub(crate) use files::{
    FileFingerprint, app_file, app_mount, app_name, identity_lock, installed_app_directory,
    lib_data_path, move_identity_resource, read_runtime_wasm, registered_app_inode,
    registered_wasm_file, registered_wasm_fingerprint, resource_directory, valid_id,
};
#[cfg(test)]
pub(crate) use format::read_package;
pub(crate) use format::{PackageFiles, package_metadata, package_openapi, release_version};
pub(crate) use manifest::{api_path_matches, api_paths_overlap};
pub use manifest::{validate_lib, validate_openapi};
pub(crate) use registry::installed_packages;
pub(crate) use store::install_store_package;
#[cfg(test)]
pub(crate) use store::{STORE_NAME, STORE_OWNER};
#[cfg(test)]
#[path = "../tests/common/package_files.rs"]
mod fixture_files;
#[cfg(test)]
pub(crate) use fixture_files::{
    disk_bytes, install_app, install_lib, install_package, installed_libs, lib_root, remove_app,
    remove_lib,
};
#[cfg(test)]
pub(crate) use install::remove_package;

pub(crate) fn package_name(id: &str) -> &str {
    id.split_once('/')
        .filter(|(author, _)| crate::identity::normalize_name(author).as_deref() == Some(*author))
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

pub(crate) fn runtime_dependencies(
    document: &serde_json::Value,
) -> std::collections::HashMap<String, (String, String)> {
    document["dependencies"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|dependency| {
            let name = dependency["name"].as_str().unwrap();
            let id = dependency["author"]
                .as_str()
                .map_or_else(|| name.to_owned(), |author| format!("{author}/{name}"));
            (
                name.to_owned(),
                (id, dependency["version"].as_str().unwrap().to_owned()),
            )
        })
        .collect()
}

fn installed_catalog(profile: &IdentityProfile, name: Option<&str>) -> Result<serde_json::Value> {
    if let Some(name) = name {
        let conn = crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        registry::package_document(&conn, name)
    } else {
        installed_packages(profile, None)
    }
}

pub(crate) fn pkg_management_router(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    sandbox: Arc<RwLock<Sandbox>>,
) -> axum::Router {
    use axum::routing::{get, post};
    let handler = move |request: http::Request<axum::body::Body>| {
        let (profile, endpoint, sandbox) = (profile.clone(), endpoint.clone(), sandbox.clone());
        async move {
            let mut response = pkg_management_request(profile, endpoint, sandbox, request)
                .await
                .unwrap_or_else(|error| {
                    let status = match &error {
                        Error::InvalidComponent(_) => http::StatusCode::BAD_REQUEST,
                        Error::Io(io) if io.kind() == std::io::ErrorKind::InvalidInput => {
                            http::StatusCode::CONFLICT
                        }
                        _ => error.status(),
                    };
                    let retry = matches!(error, Error::SigningStatusUnavailable);
                    let mut response = crate::error::respond_status(status, error);
                    if retry {
                        response.headers_mut().insert(
                            http::header::RETRY_AFTER,
                            http::HeaderValue::from_static("30"),
                        );
                    }
                    response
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
        .route("/std/sys/package/list", get(handler.clone()))
        .route(
            "/std/sys/package",
            post(handler.clone()).delete(handler.clone()),
        )
        .route(
            "/std/sys/package/{*name}",
            get(handler.clone()).put(handler.clone()).delete(handler),
        )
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
    let id = path
        .strip_prefix("/std/sys/package/")
        .filter(|name| *name != "list")
        .map(str::to_owned);
    let installing = matches!(method, Method::POST | Method::PUT);
    let batch_remove = method == Method::DELETE && id.is_none();
    let reads_json = installing || batch_remove;
    if request.uri().query().is_some() {
        return Err(Error::BadRequest("unexpected package query".into()));
    }
    if let Some(id) = &id {
        valid_id(id)?;
        if package_name(id) != id {
            return Err(Error::BadRequest(
                "name must be a local package name".into(),
            ));
        }
    }
    if installing && sandbox.read().unwrap().tasks.is_closed() {
        return Err(Error::Denied);
    }
    let expected_id = request.headers().get("expected-package-id").cloned();
    if expected_id.is_some() && (method != Method::DELETE || id.is_none()) {
        return Err(Error::BadRequest(
            "Expected-Package-Id is supported only for single-package removal".into(),
        ));
    }
    if batch_remove {
        if request
            .extensions()
            .get::<Arc<crate::sandbox::Lib>>()
            .is_some()
        {
            return Err(Error::Denied);
        }
        crate::routes::require_owner(&endpoint, request.extensions().get())?;
    }
    if reads_json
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
        Duration::from_secs(if reads_json { 15 } else { 120 }),
        axum::body::to_bytes(request.into_body(), if reads_json { 64 * 1024 } else { 0 }),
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
                return Ok(if reads_json {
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
    if batch_remove {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RemovePackages {
            packages: Vec<String>,
        }
        let input: RemovePackages = serde_json::from_slice(&bytes)
            .map_err(|_| Error::BadRequest("invalid package removal JSON".into()))?;
        if !(1..=100).contains(&input.packages.len()) {
            return Err(Error::BadRequest("packages requires 1 to 100 IDs".into()));
        }
        tokio::task::spawn_blocking(move || {
            let mut sandbox = sandbox.write().unwrap();
            if sandbox.tasks.is_closed() {
                return Err(Error::Denied);
            }
            let ids = input
                .packages
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            install::remove_packages(&profile, &ids)?;
            for id in ids {
                retire_package(&mut sandbox, id);
            }
            Ok::<_, Error>(())
        })
        .await??;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if installing {
        let input: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| Error::BadRequest("invalid store installation JSON".into()))?;
        if method == Method::POST
            && input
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
                if name.split('/').next().is_some_and(|part| {
                    crate::identity::normalize_name(part).as_deref() == Some(part)
                }) {
                    return Err(Error::BadRequest("name must be a package name".into()));
                }
                let author = match item.get("author") {
                    None => "",
                    Some(v) => v
                        .as_str()
                        .filter(|v| crate::identity::normalize_name(v).as_deref() == Some(*v))
                        .ok_or_else(|| Error::BadRequest("invalid author".into()))?,
                };
                let version = item["version"]
                    .as_str()
                    .ok_or_else(|| Error::BadRequest("missing version".into()))?;
                roots.push((author.to_owned(), name.to_owned(), version.to_owned()));
            }
            let values =
                store::install_store_packages(&profile, &endpoint, &roots, &sandbox).await?;
            return Ok(axum::Json(serde_json::json!({"packages":values})).into_response());
        }
        if input.as_object().is_none_or(|fields| {
            fields
                .keys()
                .any(|key| !matches!(key.as_str(), "author" | "name" | "version"))
        }) {
            return Err(Error::BadRequest("invalid package release fields".into()));
        }
        let text = |key: &str| {
            input
                .get(key)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Error::BadRequest(format!("missing or invalid {key}")))
        };
        let name = match (id.as_deref(), input.get("name")) {
            (Some(name), None) => name,
            (Some(name), Some(value)) if value == name => name,
            (None, Some(_)) => text("name")?,
            _ => {
                return Err(Error::BadRequest(
                    "package name must match the resource".into(),
                ));
            }
        };
        valid_id(name)?;
        if name
            .split('/')
            .next()
            .is_some_and(|part| crate::identity::normalize_name(part).as_deref() == Some(part))
        {
            return Err(Error::BadRequest(
                "name must be a package short name".into(),
            ));
        }
        let value = install_store_package(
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
        return Ok(axum::Json(value).into_response());
    }
    if method == Method::GET {
        let detail = id.is_some();
        let (mut value, loaded) = tokio::task::spawn_blocking(move || -> Result<_> {
            let sandbox = sandbox.read().unwrap();
            let mut value = installed_catalog(&profile, id.as_deref())?;
            let loaded = if detail {
                sandbox.failures.describe(&mut value);
                sandbox.libs.get(value["id"].as_str().unwrap()).cloned()
            } else {
                for item in value.as_array_mut().unwrap() {
                    sandbox.failures.describe(item);
                }
                None
            };
            Ok((value, loaded))
        })
        .await??;
        if let Some(lib) = loaded {
            let id = value["id"].as_str().unwrap();
            let prefix = if crate::package::is_standard_author(id.split('/').next().unwrap_or("")) {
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
        let package_id = value
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(http::HeaderValue::from_str)
            .transpose()
            .map_err(|_| Error::InvalidConfig("invalid installed package ID".into()))?;
        let mut response = axum::Json(if detail {
            value
        } else {
            serde_json::json!({"items":value})
        })
        .into_response();
        if let Some(id) = package_id {
            response.headers_mut().insert("package-id", id);
        }
        return Ok(response);
    }
    tokio::task::spawn_blocking(move || -> Result<()> {
        use rusqlite::OptionalExtension;
        let name = id.as_deref().unwrap();
        let conn = crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let registered: Option<String> = conn
            .query_row(
                "SELECT coalesce(author||'/'||name,name) FROM package WHERE name=?1",
                [name],
                |r| r.get(0),
            )
            .optional()?;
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
        if registered
            .split_once('/')
            .map(|(_, name)| name)
            .or(Some(&registered[..]))
            != Some(name)
        {
            return Err(Error::InvalidConfig(
                "invalid installed package name".into(),
            ));
        }
        install::remove_package(&profile, &registered)?;
        retire_package(&mut sandbox, &registered);
        Ok(())
    })
    .await??;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn retire_package(sandbox: &mut Sandbox, id: &str) {
    sandbox.failures.remove(id);
    sandbox.apps.remove(id);
    if let Some(old) = sandbox.libs.remove(id) {
        old.stream_retired.cancel();
    }
}

#[cfg(test)]
#[path = "../tests/unit/package/tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "../tests/common/package.rs"]
mod test_support;
#[cfg(test)]
pub(crate) use test_support::check_lib;
