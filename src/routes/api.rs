//! ACL resource discovery. Registration supplies native operations, and each
//! read uses one immutable snapshot of the currently mounted packages.
use std::sync::{Arc, RwLock};

use axum::{Extension, Json, Router, body::Body, response::IntoResponse};
use http::Request;
use serde::Serialize;

use crate::{Error, sandbox::Sandbox};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Authorization {
    Acl,
    Named,
    Owner,
    Authenticated,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    Native,
    Lib,
    App,
}

#[derive(Clone, Serialize)]
struct Operation {
    source: Source,
    package: String,
    version: String,
    method: String,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    authorization: Authorization,
}

#[derive(Default, Clone, Serialize)]
pub(crate) struct Catalog {
    items: Vec<Operation>,
}

// Register the very same path and methods with the router and the catalog.
// Implicit HEAD for GET is not a separately declared operation.
macro_rules! native_routes {
    ($catalog:ident; $($path:expr => $first:ident($handler:expr, $access:ident, $desc:literal)
        $(, $method:ident($other:expr, $policy:ident, $description:literal))* ;)+) => {{
        use $crate::routes::api::Authorization;
        let router = axum::Router::new();
        $(
            let path: &str = $path;
            $catalog.native(path, stringify!($first), Authorization::$access, $desc);
            $($catalog.native(path, stringify!($method), Authorization::$policy, $description);)*
            let router = router.route(path, axum::routing::$first($handler)$(.$method($other))*);
        )+
        router
    }};
}
pub(crate) use native_routes;

impl Catalog {
    pub(crate) fn native(
        &mut self,
        path: &str,
        method: &str,
        authorization: Authorization,
        description: &str,
    ) {
        self.items.push(Operation {
            source: Source::Native,
            package: "pishoo".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            path: path.into(),
            method: if method == "any" {
                "*".into()
            } else {
                method.to_ascii_uppercase()
            },
            description: Some(description.into()),
            authorization,
        });
    }

    /// Reuse the native registrations, including their authorization contract.
    /// Choose the route before checking its method: /list must beat /{name}.
    pub(super) fn native_authorization(&self, method: &str, path: &str) -> Option<Authorization> {
        let matches = |pattern: &str| match pattern.split_once("{*") {
            Some((prefix, _)) => path
                .strip_prefix(prefix)
                .is_some_and(|tail| !tail.is_empty()),
            None => crate::package::api_path_matches(pattern, path),
        };
        let route = self
            .items
            .iter()
            .filter(|item| matches(&item.path))
            .max_by_key(|item| {
                (
                    item.path == path,
                    !item.path.contains("{*"),
                    item.path.len(),
                )
            })?;
        self.items
            .iter()
            .find(|item| item.path == route.path && (item.method == method || item.method == "*"))
            .map(|item| item.authorization)
    }

    fn with_packages(&self, sandbox: &Sandbox) -> Self {
        let mut result = self.clone();
        for (id, version, slot) in sandbox.default_releases() {
            if let Some(lib) = &slot.lib {
                let prefix = crate::package::api_prefix(id);
                for (path, item) in lib.openapi.paths.iter().flatten() {
                    for (method, op) in item.methods() {
                        result.items.push(Operation {
                            source: Source::Lib,
                            package: id.into(),
                            version: version.into(),
                            path: format!("{prefix}{path}"),
                            method: method.as_str().into(),
                            description: op.summary.clone().or_else(|| op.description.clone()),
                            authorization: Authorization::Acl,
                        });
                    }
                }
            }
            if slot.app.is_some() {
                result.items.push(Operation {
                    source: Source::App,
                    package: id.into(),
                    version: version.into(),
                    path: format!("/app/{}", crate::package::app_name(id)),
                    method: "GET".into(),
                    description: slot.app_description.clone(),
                    authorization: Authorization::Acl,
                });
            }
        }
        result.items.sort_by(|a, b| {
            (&a.path, &a.method, &a.package).cmp(&(&b.path, &b.method, &b.package))
        });
        result
    }
}

pub(crate) fn router(catalog: &mut Catalog, sandbox: Arc<RwLock<Sandbox>>) -> Router {
    let list = move |Extension(native): Extension<Arc<Catalog>>, request: Request<Body>| {
        let sandbox = sandbox.clone();
        async move {
            let version = super::ManagementVersion::parse(request.headers());
            let response = if let Some(rejection) = version.rejection() {
                rejection
            } else if request.uri().query().is_some() {
                crate::error::respond(Error::BadRequest("unexpected API catalog query".into()))
            } else if let Err(response) =
                super::management_body(request, false, Some(std::time::Duration::from_secs(15)))
                    .await
            {
                response
            } else {
                let snapshot = sandbox.read().unwrap().clone();
                Json(native.with_packages(&snapshot)).into_response()
            };
            version.respond(Ok(response), false)
        }
    };
    native_routes! { catalog;
        "/std/acl/api/list" => get(list, Acl, "List API operations and application entry points");
    }
    .layer(Extension(Arc::new(catalog.clone())))
}
