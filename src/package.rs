//! Package acquisition, validation, installation, registration and management HTTP.

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use crate::{Error, Result, identity::IdentityProfile, sandbox::Sandbox};

// The minimum signed requirement is stable across future host upgrades.
// Version negotiation still selects the actual running binary.
pub(crate) const NETWORK_HOST_FLOOR: semver::Version = semver::Version::new(0, 9, 5);

pub(crate) fn network_enabled() -> bool {
    version::release(env!("CARGO_PKG_VERSION")).is_some_and(|v| v >= NETWORK_HOST_FLOOR)
}

mod deploy;
mod files;
mod format;
pub(crate) mod install;
mod manifest;
mod model;
mod network;
mod plan;
mod registry;
mod releases;
mod signing;
mod store;
pub(crate) use jade_waz::version;

pub(crate) use deploy::DEPLOY_PATH;
pub(crate) use files::{
    FileFingerprint, app_file, app_mount, app_name, identity_lock, installed_app_directory,
    lib_data_path, move_identity_resource, read_runtime_wasm, registered_app_inode,
    registered_wasm_file, registered_wasm_fingerprint, resource_directory, valid_id,
};
pub(crate) use format::PackageFiles;
#[cfg(test)]
pub(crate) use format::{package_metadata, package_openapi};
#[cfg(test)]
pub(crate) use format::{read_package, signed_by};
pub(crate) use manifest::{
    ComponentSource, api_path_matches, api_paths_overlap, component_metadata,
};
pub use manifest::{validate_lib, validate_openapi};
pub(crate) use model::{Registration, ReleaseBinding, ReleaseOrigin, digest};
pub(crate) use network::direct_owner;
pub(crate) use plan::ReleaseGraph;
pub(crate) use registry::{catalog, network_binding, release_snapshot};
#[cfg(test)]
pub(crate) use store::install_store_package;
#[cfg(test)]
pub(crate) use store::{STORE_NAME, STORE_OWNER};
pub(crate) use version::{release, release_version};
#[cfg(test)]
#[path = "../tests/common/package_files.rs"]
mod fixture_files;
#[cfg(test)]
pub(crate) use fixture_files::remove_package;
#[cfg(test)]
pub(crate) use fixture_files::{
    disk_bytes, install_app, install_lib, install_package, installed_libs, installed_packages,
    lib_root, remove_app, remove_lib,
};

pub(crate) fn conflict(code: &'static str) -> Error {
    signing::policy(code, http::StatusCode::CONFLICT)
}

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

pub(crate) fn check_host(requirement: Option<&str>) -> crate::Result<()> {
    let Some(raw) = requirement else {
        return Ok(());
    };
    let (floor, required) = version::host_requirement(raw).ok_or_else(|| {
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

#[cfg(test)]
fn installed_catalog(
    profile: &IdentityProfile,
    name: Option<&str>,
    sandbox: Option<&Sandbox>,
) -> Result<serde_json::Value> {
    catalog_view(profile, name, sandbox, false)
}

fn catalog_view(
    profile: &IdentityProfile,
    name: Option<&str>,
    sandbox: Option<&Sandbox>,
    owner: bool,
) -> Result<serde_json::Value> {
    let mut db = crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    let describe = |row: &model::InstalledRelease| -> Result<_> {
        match sandbox {
            Some(sandbox) => row.network_view(sandbox, &tx, owner),
            None => Ok(row.document()),
        }
    };
    match name {
        Some(name) => {
            let row = registry::active_release(&tx, name)?;
            let mut value = describe(&row)?;
            if let Some(lib) = sandbox
                .and_then(|s| s.active(&row.release.id))
                .and_then(|slot| slot.lib.as_ref())
            {
                describe_api(&mut value, &lib.openapi, true)?;
            }
            Ok(value)
        }
        None => Ok(registry::active_releases(&tx)?
            .iter()
            .map(describe)
            .collect::<Result<Vec<_>>>()?
            .into()),
    }
}

pub(crate) fn pkg_management_router(
    apis: &mut crate::routes::api::Catalog,
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    sandbox: Arc<RwLock<Sandbox>>,
) -> axum::Router {
    let handler = move |request: http::Request<axum::body::Body>| {
        let (profile, endpoint, sandbox) = (profile.clone(), endpoint.clone(), sandbox.clone());
        async move {
            let version = crate::routes::ManagementVersion::parse(request.headers());
            let result = if matches!(
                request.uri().path(),
                crate::routes::signatures::INSPECT | crate::routes::signatures::COMMIT
            ) {
                network::handle(profile, endpoint, sandbox, request, version).await
            } else {
                pkg_management_request(profile, endpoint, sandbox, request, version).await
            };
            version.respond(result, true)
        }
    };
    let network = if network_enabled() {
        crate::routes::api::native_routes! { apis;
            crate::routes::signatures::INSPECT => post(handler.clone(), Owner, "Inspect the scope of a network decision");
            crate::routes::signatures::COMMIT => post(handler.clone(), Owner, "Apply one confirmed network decision");
        }
    } else {
        axum::Router::new()
    };
    crate::routes::api::native_routes! { apis;
        DEPLOY_PATH => post(handler.clone(), Named, "Install or replace unsigned development packages"),
            delete(handler.clone(), Named, "Remove an unsigned development release and retain its data");
        "/std/sys/pkg/list" => get(handler.clone(), Acl, "List installed packages");
        "/std/sys/pkg/install" => post(handler.clone(), Acl, "Install signed store releases");
        "/std/sys/pkg" => get(handler.clone(), Acl, "List packages and available upgrades"),
            post(handler.clone(), Acl, "Install packages or upgrade as the owner"),
            delete(handler.clone(), Owner, "Remove a batch of packages");
        "/std/sys/pkg/{*name}" => get(handler.clone(), Acl, "Read package details"),
            delete(handler, Acl, "Remove a package");
    }.merge(network)
}

async fn pkg_management_request(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    sandbox: Arc<RwLock<Sandbox>>,
    request: http::Request<axum::body::Body>,
    version: crate::routes::ManagementVersion,
) -> Result<axum::response::Response> {
    use axum::response::IntoResponse;
    use http::{Method, StatusCode};
    if let Some(response) = version.rejection() {
        return Ok(response);
    }
    if request.uri().path() == DEPLOY_PATH {
        return deploy::receive(profile, &endpoint, sandbox, request).await;
    }
    let path = request.uri().path();
    let method = request.method().clone();
    let id = path
        .strip_prefix("/std/sys/pkg/")
        .filter(|name| !matches!(*name, "list" | "install"))
        .map(str::to_owned);
    let installing = method == Method::POST;
    let collection = path == "/std/sys/pkg";
    let visitor = request
        .extensions()
        .get::<access_control::Visitor>()
        .cloned();
    let from_lib = request
        .extensions()
        .get::<Arc<crate::sandbox::Lib>>()
        .is_some();
    let updates =
        collection && method == Method::GET && request.uri().query() == Some("upgradable=true");
    let batch_remove = method == Method::DELETE && id.is_none();
    let reads_json = installing || batch_remove;
    let all_versions =
        method == Method::GET && id.is_some() && request.uri().query() == Some("versions=all");
    if request.uri().query().is_some() && !all_versions && !updates {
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
    if (installing || updates) && sandbox.read().unwrap().tasks.is_closed() {
        return Err(Error::Denied);
    }
    let owner = !installing && direct_owner(&endpoint, &request).is_ok();
    let expected_id = request.headers().get("expected-package-id").cloned();
    if expected_id.is_some() && (method != Method::DELETE || id.is_none()) {
        return Err(Error::BadRequest(
            "Expected-Package-Id is supported only for single-package removal".into(),
        ));
    }
    if batch_remove {
        if from_lib {
            return Err(Error::Denied);
        }
        crate::routes::require_owner(&endpoint, request.extensions().get())?;
    }
    let timeout = Duration::from_secs(if reads_json { 15 } else { 120 });
    let bytes = match crate::routes::management_body(request, reads_json, Some(timeout)).await {
        Ok(body) => body,
        Err(response) => return Ok(response),
    };
    if updates {
        let rows = store::updates::list(&profile, &endpoint).await?;
        return Ok(axum::Json(rows).into_response());
    }
    if installing {
        let input: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| Error::BadRequest("invalid store installation JSON".into()))?;
        let batch = input
            .as_object()
            .is_some_and(|o| o.len() == 1 && o.contains_key("packages"));
        let items = if batch {
            input["packages"]
                .as_array()
                .ok_or_else(|| Error::BadRequest("packages must be an array".into()))?
                .as_slice()
        } else {
            std::slice::from_ref(&input)
        };
        let upgrade = collection && items.iter().any(|item| item.get("from_version").is_some());
        let roots = items
            .iter()
            .map(|value| releases::InstallTarget::parse(value, upgrade))
            .collect::<Result<Vec<_>>>()?;
        // An ACL grant permits installation. Only a direct owner can upgrade.
        let direct = visitor.as_ref().filter(|_| !from_lib);
        let intent = if collection {
            store::Intent::Collection(direct)
        } else {
            store::Intent::Legacy(direct)
        };
        let mut results =
            store::install_store_packages(&profile, &endpoint, &roots, intent, &sandbox).await?;
        let body = if batch {
            serde_json::json!({"packages":results})
        } else {
            results[0].take()
        };
        return Ok(axum::Json(body).into_response());
    }
    if matches!(method, Method::GET | Method::HEAD) {
        let value = tokio::task::spawn_blocking(move || -> Result<_> {
            let sandbox = sandbox.read().unwrap();
            if all_versions {
                return releases::detail_view(&profile, id.as_deref().unwrap(), &sandbox, owner);
            }
            catalog_view(&profile, id.as_deref(), Some(&sandbox), owner)
        })
        .await??;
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
    let removal = match id {
        Some(name) => releases::Removal::Name(name, expected_id),
        None => releases::parse(&bytes)?,
    };
    remove_packages(profile, sandbox, removal).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn remove_packages(
    profile: IdentityProfile,
    sandbox: Arc<RwLock<Sandbox>>,
    removal: releases::Removal,
) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let mut sandbox = sandbox.write().unwrap();
        if sandbox.tasks.is_closed() {
            return Err(Error::Denied);
        }
        install::remove_targets(&profile, removal, &mut sandbox)
    })
    .await?
}

#[cfg(test)]
#[path = "../tests/unit/package/tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "../tests/common/package.rs"]
mod test_support;
#[cfg(test)]
pub(crate) use test_support::check_lib;
