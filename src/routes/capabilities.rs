//! Permission groups from the OpenAPI documents cached by loaded Libs.
use std::collections::{BTreeMap, BTreeSet};

use axum::{Router, response::IntoResponse};
use serde_json::Value;

pub(crate) fn capabilities_router(
    sandbox: std::sync::Arc<std::sync::RwLock<crate::sandbox::Sandbox>>,
) -> Router {
    Router::new().route(
        "/std/acl/permission/list",
        axum::routing::get(move || async move {
            let snapshot = sandbox.read().unwrap().clone();
            let response = match permission_catalog(&snapshot) {
                Ok(catalog) => axum::Json(catalog).into_response(),
                Err(reason) => crate::error::status_failure(http::StatusCode::CONFLICT, reason),
            };
            ([(http::header::CACHE_CONTROL, "no-store")], response)
        }),
    )
}

struct Group<'a> {
    title: &'a Value,
    endpoints: BTreeMap<String, BTreeSet<String>>,
}

// Keep translation out of identity and membership. The App entry exists
// only for a mounted front end of this exact loaded package.
fn declared_groups(sandbox: &crate::sandbox::Sandbox) -> BTreeMap<(&str, &str), Group<'_>> {
    let mut groups = BTreeMap::new();
    for lib in sandbox.default_libs() {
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
            continue;
        };
        let id = lib.id.as_str();
        let prefix = crate::package::api_prefix(id);
        for (key, group) in declared {
            let Some(title) = group.get("title") else {
                continue;
            };
            let mut endpoints = BTreeMap::new();
            if group["app"] == true
                && sandbox
                    .active(id)
                    .and_then(|slot| slot.app.as_ref())
                    .is_some_and(|(version, _)| version == &spec.info.version)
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
    }
    groups
}

fn permission_catalog(sandbox: &crate::sandbox::Sandbox) -> Result<Value, &'static str> {
    let mut entries = serde_json::Map::new();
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
