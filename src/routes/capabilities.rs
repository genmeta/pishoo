//! Permission groups from the OpenAPI documents cached by loaded Libs.
use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use serde_json::Value;

pub(crate) fn capabilities_router(
    sandbox: std::sync::Arc<std::sync::RwLock<crate::sandbox::Sandbox>>,
) -> Router {
    Router::new().route(
        "/std/acl/permission/list",
        axum::routing::get(move || async move {
            let sandbox = sandbox.read().unwrap();
            (
                [(http::header::CACHE_CONTROL, "no-store")],
                axum::Json(permission_catalog(&sandbox)),
            )
        }),
    )
}

fn permission_catalog(sandbox: &crate::sandbox::Sandbox) -> Value {
    let mut entries = BTreeMap::new();
    for lib in sandbox.libs.values() {
        let spec = &lib.openapi;
        let groups = spec
            .extensions
            .get("access-groups")
            .or_else(|| {
                spec.extensions
                    .get("pishoo")
                    .and_then(|extension| extension.get("access-groups"))
            })
            .and_then(Value::as_object);
        let Some(groups) = groups else {
            continue;
        };
        let prefix = if lib
            .id
            .split_once('/')
            .is_some_and(|(author, _)| crate::package::is_standard_author(author))
        {
            "/std".to_owned()
        } else {
            format!("/{}", crate::package::package_name(&lib.id))
        };
        for (key, group) in groups {
            let Some(title) = group.get("title") else {
                continue;
            };
            let label = match (
                title.as_str(),
                title["zh-CN"].as_str(),
                title["en"].as_str(),
            ) {
                (Some(title), _, _) => title.to_owned(),
                (_, Some(zh), Some(en)) => format!("{zh} / {en}"),
                _ => continue,
            };
            let mut endpoints = BTreeMap::<String, BTreeSet<String>>::new();
            for (path, item) in spec.paths.as_ref().into_iter().flatten() {
                for (method, operation) in item.methods() {
                    let id = operation.extensions.get("access-group").or_else(|| {
                        operation
                            .extensions
                            .get("pishoo")
                            .and_then(|extension| extension.get("access-group"))
                    });
                    if id.and_then(Value::as_str) == Some(key) {
                        endpoints
                            .entry(format!("{prefix}{path}"))
                            .or_default()
                            .insert(method.as_str().to_owned());
                    }
                }
            }
            if group["app"] == true && sandbox.apps.contains_key(&lib.id) {
                endpoints
                    .entry(format!("/app/{}", crate::package::app_name(&lib.id)))
                    .or_default()
                    .insert("GET".into());
            }
            entries.insert(
                format!("{} · {label}", lib.id),
                serde_json::json!({"title":title,"endpoints":endpoints}),
            );
        }
    }
    serde_json::json!(entries)
}
