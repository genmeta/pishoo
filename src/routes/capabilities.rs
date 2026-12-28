//! Host permission groups and groups declared by the active Libs.
use std::collections::{BTreeMap, BTreeSet};

use crate::sandbox::{Lib, Sandbox};
use access_control::{Operation, PermissionMatch, PermissionSet};
use axum::{Router, response::IntoResponse};
use serde_json::Value;

pub(crate) fn capabilities_router(
    apis: &mut crate::routes::api::Catalog,
    sandbox: std::sync::Arc<std::sync::RwLock<crate::sandbox::Sandbox>>,
) -> Router {
    let list = move || async move {
        let snapshot = sandbox.read().unwrap().clone();
        let response = match permission_catalog(&snapshot) {
            Ok(catalog) => axum::Json(catalog).into_response(),
            Err(reason) => crate::error::status_failure(http::StatusCode::CONFLICT, reason),
        };
        ([(http::header::CACHE_CONTROL, "no-store")], response)
    };
    super::api::native_routes! { apis;
        "/std/acl/permission/list" => get(list, Acl, "List permission groups");
    }
}

struct Group<'a> {
    title: &'a Value,
    endpoints: BTreeMap<String, BTreeSet<String>>,
}

// Keep translation out of identity and membership. The App entry exists
// only for a mounted front end of this exact loaded package.
fn release_groups<'a>(sandbox: &Sandbox, lib: &'a Lib) -> BTreeMap<(&'a str, &'a str), Group<'a>> {
    let mut groups = BTreeMap::new();
    let spec = &lib.openapi;
    let Some(declared) = spec
        .extensions
        .get("access-groups")
        .or_else(|| {
            spec.extensions
                .get("pishoo")
                .and_then(|extension| extension.get("access-groups"))
        })
        .and_then(Value::as_object)
    else {
        return groups;
    };
    let id = lib.id.as_str();
    let prefix = crate::package::api_prefix(id);
    for (key, group) in declared {
        let Some(title) = group.get("title") else {
            continue;
        };
        let mut endpoints = BTreeMap::new();
        if group["app"] == true
            && sandbox.active(id).is_some_and(|slot| {
                slot.app.is_some()
                    && slot
                        .lib
                        .as_deref()
                        .is_some_and(|active| std::ptr::eq(active, lib))
            })
        {
            endpoints.insert(
                format!("/app/{}", crate::package::app_name(id)),
                BTreeSet::from(["GET".to_owned()]),
            );
        }
        groups.insert((id, key.as_str()), Group { title, endpoints });
    }
    for (path, item) in spec.paths.iter().flatten() {
        for (method, operation) in item.methods() {
            let annotation = operation.extensions.get("access-group").or_else(|| {
                operation
                    .extensions
                    .get("pishoo")
                    .and_then(|extension| extension.get("access-group"))
            });
            if let Some(key) = annotation.and_then(Value::as_str)
                && let Some(group) = groups.get_mut(&(id, key))
            {
                group
                    .endpoints
                    .entry(format!("{prefix}{path}"))
                    .or_default()
                    .insert(method.as_str().to_owned());
            }
        }
    }
    groups
}

fn declared_groups(sandbox: &Sandbox) -> BTreeMap<(&str, &str), Group<'_>> {
    sandbox
        .default_libs()
        .flat_map(|lib| release_groups(sandbox, lib))
        .collect()
}

/// A snapshot records exactly what was presented, even if a later release
/// reuses the label or adds operations to the same group.
pub(super) fn permission(
    sandbox: &Sandbox,
    lib: &Lib,
    method: &str,
    api: &str,
) -> Option<PermissionMatch> {
    let template = if api.starts_with("/app/") {
        let (id, _, dir) = sandbox.mounted_app(api.strip_prefix("/app/")?)?;
        if id != lib.id || dir.is_none() || method != "GET" {
            return None;
        }
        api.to_owned()
    } else {
        lib.declared_template(method, api)?
    };
    let set = release_groups(sandbox, lib)
        .into_iter()
        .find(|(_, group)| {
            group.endpoints.iter().any(|(path, methods)| {
                path.trim_end_matches('/') == template && methods.contains(method)
            })
        })
        .map(|((package, key), group)| {
            let endpoints = group
                .endpoints
                .into_iter()
                .flat_map(|(path, methods)| {
                    methods.into_iter().map(move |method| Operation {
                        method,
                        path: path.trim_end_matches('/').to_owned(),
                    })
                })
                .collect();
            PermissionSet {
                package: package.into(),
                version: lib.openapi.info.version.clone(),
                key: key.into(),
                title: group.title.clone(),
                endpoints,
            }
        });
    Some(PermissionMatch {
        package: lib.id.clone(),
        template,
        set,
    })
}

fn permission_catalog(sandbox: &crate::sandbox::Sandbox) -> Result<Value, &'static str> {
    let mut entries = serde_json::Map::new();
    entries.insert(
        "pishoo · 应用部署 / Application deployment".into(),
        serde_json::json!({
            "title": {"zh-CN":"应用部署", "en":"Application deployment"},
            "endpoints": {(crate::package::DEPLOY_PATH): ["POST", "DELETE"]}
        }),
    );
    for ((id, _), group) in declared_groups(sandbox) {
        let title = group.title;
        let label = match (
            title.as_str(),
            title["zh-CN"].as_str(),
            title["en"].as_str(),
        ) {
            (Some(title), _, _) => title.to_owned(),
            (_, Some(zh), Some(en)) => format!("{zh} / {en}"),
            _ => continue,
        };
        let item = serde_json::json!({"title":title,"endpoints":group.endpoints});
        if entries.insert(format!("{id} · {label}"), item).is_some() {
            return Err("permission groups have the same display name");
        }
    }
    Ok(Value::Object(entries))
}
