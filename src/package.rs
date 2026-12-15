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
mod permissions;
mod plan;
mod registry;
mod releases;
mod signing;
mod store;
mod version;

pub(crate) use files::{
    FileFingerprint, app_file, app_mount, app_name, identity_lock, installed_app_directory,
    lib_data_path, move_identity_resource, read_runtime_wasm, registered_app_inode,
    registered_wasm_file, registered_wasm_fingerprint, resource_directory, valid_id,
};
pub(crate) use format::PackageFiles;
#[cfg(test)]
pub(crate) use format::read_package;
#[cfg(test)]
pub(crate) use format::{package_metadata, package_openapi};
pub(crate) use manifest::{api_path_matches, api_paths_overlap};
pub use manifest::{validate_lib, validate_openapi};
#[cfg(feature = "multi-version")]
pub(crate) use registry::checked_documents;
pub(crate) use registry::{installed_packages, release_snapshot};
pub(crate) use store::install_store_package;
#[cfg(test)]
pub(crate) use store::{STORE_NAME, STORE_OWNER};
pub(crate) use version::{release_version, satisfies};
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

/// Derive the mount from the verified full package identity. A local
/// name beginning with "std/" does not confer a standard publisher.
pub(crate) fn api_prefix(id: &str) -> String {
    if id
        .split_once('/')
        .is_some_and(|(author, _)| is_standard_author(author))
    {
        "/std".to_owned()
    } else {
        format!("/{}", package_name(id))
    }
}

// The published same-version response includes the OpenAPI document but
// leaves the registry's endpoints array empty. Detail and new installs expand it.
fn describe_api(
    value: &mut serde_json::Value,
    api: &oas3::OpenApiV3Spec,
    expand: bool,
) -> Result<()> {
    value["openapi"] =
        serde_json::to_value(api).map_err(|error| Error::InvalidComponent(error.to_string()))?;
    if !expand {
        return Ok(());
    }
    let id = value["id"].as_str().ok_or_else(files::expanded_error)?;
    let prefix = api_prefix(id);
    let mut endpoints = Vec::new();
    for (path, item) in api.paths.iter().flatten() {
        for (method, operation) in item.methods() {
            endpoints.push(serde_json::json!({
                "method":method.as_str(),"path":format!("{prefix}{path}"),
                "description":operation.summary.as_deref().or(operation.description.as_deref()),
            }));
        }
    }
    endpoints.sort_by(|a, b| {
        a["path"]
            .as_str()
            .cmp(&b["path"].as_str())
            .then_with(|| a["method"].as_str().cmp(&b["method"].as_str()))
    });
    value["endpoints"] = endpoints.into();
    Ok(())
}

pub(crate) fn check_host(requirement: Option<&serde_json::Value>) -> crate::Result<()> {
    let Some(raw) = requirement else {
        return Ok(());
    };
    let (floor, required) = raw
        .as_str()
        .and_then(version::host_requirement)
        .ok_or_else(|| {
            crate::Error::InvalidComponent("invalid Pishoo version requirement".into())
        })?;
    let running = version::release(env!("CARGO_PKG_VERSION"))
        .ok_or_else(|| crate::Error::InvalidConfig("invalid running Pishoo version".into()))?;
    if !required.matches(&running) {
        return Err(crate::Error::PackagePolicy {
            code: if running < floor {
                "host_version_too_low"
            } else {
                "host_version_too_high"
            },
            status: http::StatusCode::CONFLICT,
        });
    }
    Ok(())
}

fn release_response(
    mut manifest: serde_json::Value,
    api: Option<&oas3::OpenApiV3Spec>,
) -> Result<serde_json::Value> {
    manifest["endpoints"] = serde_json::json!([]);
    if let Some(api) = api {
        describe_api(&mut manifest, api, true)?;
    }
    Ok(manifest)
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
    use axum::routing::{delete, get, post};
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
        .route("/std/sys/pkg/list", get(handler.clone()))
        .route("/std/sys/pkg/install", post(handler.clone()))
        .route("/std/sys/pkg", delete(handler.clone()))
        .route("/std/sys/pkg/{*name}", get(handler.clone()).delete(handler))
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
        .strip_prefix("/std/sys/pkg/")
        .filter(|name| !matches!(*name, "list" | "install"))
        .map(str::to_owned);
    let installing = method == Method::POST;
    let batch_remove = method == Method::DELETE && id.is_none();
    let reads_json = installing || batch_remove;
    let all_versions = cfg!(feature = "multi-version")
        && method == Method::GET
        && id.is_some()
        && request.uri().query() == Some("versions=all");
    if request.uri().query().is_some() && !all_versions {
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
        let (targets, scoped) = releases::parse(&bytes)?;
        tokio::task::spawn_blocking(move || {
            let mut sandbox = sandbox.write().unwrap();
            if sandbox.tasks.is_closed() {
                return Err(Error::Denied);
            }
            if scoped {
                install::remove_targets(&profile, &targets, &mut sandbox)?;
            } else {
                let ids = targets.iter().map(|t| t.id.as_str()).collect::<Vec<_>>();
                install::remove_packages(&profile, &ids)?;
                sandbox.update_packages(|next| {
                    for id in ids {
                        next.remove(id);
                    }
                });
            }
            Ok::<_, Error>(())
        })
        .await??;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if installing {
        let input: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| Error::BadRequest("invalid store installation JSON".into()))?;
        let release = |value: &serde_json::Value| {
            if value.as_object().is_none_or(|fields| {
                fields
                    .keys()
                    .any(|key| !matches!(key.as_str(), "author" | "name" | "version"))
            }) {
                return Err(Error::BadRequest("invalid package release fields".into()));
            }
            let text = |key: &str| {
                value[key]
                    .as_str()
                    .ok_or_else(|| Error::BadRequest(format!("missing or invalid {key}")))
            };
            let name = text("name")?;
            valid_id(name)?;
            if package_name(name) != name {
                return Err(Error::BadRequest(
                    "name must be a local package name".into(),
                ));
            }
            let author = match value.get("author") {
                None => "",
                Some(_) => {
                    let author = text("author")?;
                    if crate::identity::normalize_name(author).as_deref() != Some(author) {
                        return Err(Error::BadRequest("invalid author".into()));
                    }
                    author
                }
            };
            Ok((
                author.to_owned(),
                name.to_owned(),
                text("version")?.to_owned(),
            ))
        };
        if input
            .as_object()
            .is_some_and(|v| v.len() == 1 && v.contains_key("packages"))
        {
            let items = input["packages"]
                .as_array()
                .filter(|items| (1..=100).contains(&items.len()))
                .ok_or_else(|| Error::BadRequest("packages requires 1 to 100 releases".into()))?;
            let roots = items.iter().map(release).collect::<Result<Vec<_>>>()?;
            let values =
                store::install_store_packages(&profile, &endpoint, &roots, &sandbox).await?;
            return Ok(axum::Json(serde_json::json!({"packages":values})).into_response());
        }
        let (author, name, version) = release(&input)?;
        let value =
            install_store_package(&profile, &endpoint, &author, &name, &version, &sandbox).await?;
        return Ok(axum::Json(value).into_response());
    }
    if matches!(method, Method::GET | Method::HEAD) {
        let detail = id.is_some();
        let (mut value, loaded) = tokio::task::spawn_blocking(move || -> Result<_> {
            let sandbox = sandbox.read().unwrap();
            if all_versions {
                return Ok((
                    releases::detail(&profile, id.as_deref().unwrap(), &sandbox)?,
                    None,
                ));
            }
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
            describe_api(&mut value, &lib.openapi, true)?;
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
        if package_name(&registered) != name {
            return Err(Error::InvalidConfig(
                "invalid installed package name".into(),
            ));
        }
        install::remove_package(&profile, &registered)?;
        sandbox.update_packages(|next| next.remove(&registered));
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
