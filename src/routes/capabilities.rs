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

/// One immutable declaration per loaded release. Only the App mount depends
/// on which release is active in a particular sandbox snapshot.
pub(crate) struct AccessGroup {
    title: Value,
    app: bool,
    endpoints: BTreeMap<String, BTreeSet<String>>,
}

pub(crate) fn release_groups(
    id: &str,
    spec: &oas3::OpenApiV3Spec,
) -> BTreeMap<String, AccessGroup> {
    let mut groups = BTreeMap::new();
    let Some(declared) = spec
        .extensions
        .get("access-groups")
        .or_else(|| spec.extensions.get("pishoo")?.get("access-groups"))
        .and_then(Value::as_object)
    else {
        return groups;
    };
    for (key, group) in declared {
        if let Some(title) = group.get("title") {
            groups.insert(
                key.clone(),
                AccessGroup {
                    title: title.clone(),
                    app: group["app"] == true,
                    endpoints: BTreeMap::new(),
                },
            );
        }
    }
    let prefix = crate::package::api_prefix(id);
    for (path, item) in spec.paths.iter().flatten() {
        for (method, operation) in item.methods() {
            let key = operation
                .extensions
                .get("access-group")
                .or_else(|| operation.extensions.get("pishoo")?.get("access-group"))
                .and_then(Value::as_str);
            if let Some(group) = key.and_then(|key| groups.get_mut(key)) {
                group
                    .endpoints
                    .entry(format!("{prefix}{path}"))
                    .or_default()
                    .insert(method.to_string());
            }
        }
    }
    groups
}

impl AccessGroup {
    fn app(&self, sandbox: &Sandbox, lib: &Lib) -> Option<String> {
        let slot = sandbox.active(&lib.id)?;
        (self.app && slot.app.is_some() && std::ptr::eq(slot.lib.as_deref()?, lib))
            .then(|| format!("/app/{}", crate::package::app_name(&lib.id)))
    }
}

/// The template was matched by the router, before ACL path normalization.
pub(super) fn permission(
    sandbox: &Sandbox,
    lib: &Lib,
    method: &str,
    template: String,
) -> PermissionMatch {
    let set = lib
        .groups
        .iter()
        .find(|(_, group)| {
            group
                .endpoints
                .get(&template)
                .is_some_and(|methods| methods.contains(method))
                || (template.starts_with("/app/")
                    && method == "GET"
                    && group.app(sandbox, lib).as_ref() == Some(&template))
        })
        .map(|(key, group)| {
            let mut endpoints = group
                .endpoints
                .iter()
                .flat_map(|(path, methods)| {
                    methods.iter().map(move |method| Operation {
                        method: method.clone(),
                        path: path.trim_end_matches('/').to_owned(),
                    })
                })
                .collect::<Vec<_>>();
            if let Some(path) = group.app(sandbox, lib) {
                endpoints.push(Operation {
                    method: "GET".into(),
                    path,
                });
                endpoints.sort_by(|a, b| (&a.path, &a.method).cmp(&(&b.path, &b.method)));
            }
            PermissionSet {
                package: lib.id.clone(),
                version: lib.openapi.info.version.clone(),
                key: key.clone(),
                title: group.title.clone(),
                endpoints,
            }
        });
    PermissionMatch {
        package: lib.id.clone(),
        template: template.trim_end_matches('/').to_owned(),
        set,
    }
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
    for lib in sandbox.default_libs() {
        let id = &lib.id;
        for group in lib.groups.values() {
            let title = &group.title;
            let label = match (
                title.as_str(),
                title["zh-CN"].as_str(),
                title["en"].as_str(),
            ) {
                (Some(title), _, _) => title.to_owned(),
                (_, Some(zh), Some(en)) => format!("{zh} / {en}"),
                _ => continue,
            };
            let mut item = serde_json::json!({"title":title,"endpoints":group.endpoints});
            if let Some(path) = group.app(sandbox, lib) {
                item["endpoints"][path] = serde_json::json!(["GET"]);
            }
            if entries.insert(format!("{id} · {label}"), item).is_some() {
                return Err("permission groups have the same display name");
            }
        }
    }
    Ok(Value::Object(entries))
}
