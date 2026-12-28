//! Resolve the same logical ACL resource for a request and a later decision.
//! Route existence comes from the router, never from a list of package names.
use std::sync::{Arc, RwLock};

use access_control::{Headers, ReviewTarget};
use axum::extract::Request;

use super::api::{Authorization, Catalog};
use crate::{
    Error,
    sandbox::{AuthorizedProvider, Lib, LibraryRejection, Sandbox},
    setup::ProxyLocation,
};

#[derive(Clone)]
pub(crate) struct HostRoutes {
    pub native: Arc<Catalog>,
    pub proxies: Arc<RwLock<Vec<ProxyLocation>>>,
}

#[derive(Clone)]
pub(crate) struct ReviewedApp(pub Arc<std::fs::File>);

#[derive(Clone)]
pub(crate) struct ReviewedProxy(pub ProxyLocation);

pub(super) enum Route {
    Native,
    App(ReviewedApp),
    Library(Arc<Lib>),
    Proxy(ReviewedProxy),
}

impl Route {
    pub(super) fn permission(
        &self,
        sandbox: &Sandbox,
        headers: &Headers,
    ) -> Option<access_control::PermissionMatch> {
        let lib = match self {
            Self::Library(lib) => lib,
            Self::App(_) => {
                let (id, _, _) = sandbox.mounted_app(headers.path.strip_prefix("/app/")?)?;
                sandbox.active(id)?.lib.as_ref()?
            }
            Self::Native | Self::Proxy(_) => return None,
        };
        super::capabilities::permission(sandbox, lib, headers.method.as_str(), &headers.path)
    }

    pub(super) fn bind(self, request: &mut Request) {
        match self {
            Self::Native => (),
            Self::App(app) => {
                request.extensions_mut().insert(app);
            }
            Self::Library(lib) => {
                request.extensions_mut().insert(AuthorizedProvider(lib));
            }
            Self::Proxy(proxy) => {
                request.extensions_mut().insert(proxy);
            }
        }
    }
}

pub(super) fn active_friend(
    db: &rusqlite::Connection,
    target: &ReviewTarget,
) -> Result<bool, access_control::Error> {
    let peer = target.visitor();
    if peer
        .name()
        .strip_suffix(".dhttp.net")
        .is_none_or(|name| super::identity_segment(peer.name(), &[]).as_deref().ok() != Some(name))
    {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM contact WHERE name=?1 AND subject_id=?2 AND status='active')",
        [peer.name(), peer.subject_id().as_str()],
        |row| row.get(0),
    )?)
}

fn mounted_app(sandbox: &Sandbox, method: &str, api: &str) -> Option<Route> {
    let tail = api.strip_prefix("/app/")?;
    let (id, _, directory) = sandbox.mounted_app(tail)?;
    if method != "GET" || crate::package::app_name(id) != tail {
        return None;
    }
    Some(Route::App(ReviewedApp(directory?.clone())))
}

// A declaration in any loaded release suffices for a decision. A real request
// always selects and pins its own version before a grant can be consumed.
pub(super) fn exists(
    sandbox: &Sandbox,
    native: Option<&Catalog>,
    proxies: &[ProxyLocation],
    target: &ReviewTarget,
) -> bool {
    let (method, api) = (target.method(), target.api());
    if let Some(auth) = native.and_then(|routes| routes.native_authorization(method, api)) {
        return matches!(auth, Authorization::Acl);
    }
    if sandbox.tasks.is_closed() {
        return false;
    }
    if let Some(set) = target.permission() {
        return sandbox
            .lib_at(&set.package, &set.version)
            .and_then(|lib| super::capabilities::permission(sandbox, lib, method, api))
            .is_some_and(|current| current.set.as_ref() == Some(set));
    }
    if api.starts_with("/app/") {
        return mounted_app(sandbox, method, api).is_some();
    }
    sandbox.all_libs().any(|lib| lib.declares(method, api))
        || super::proxy_route(proxies, api).is_some()
}

pub(super) fn resolve(
    sandbox: &Sandbox,
    request: &Request,
    headers: &Headers,
) -> Result<Option<Route>, LibraryRejection> {
    let host = request.extensions().get::<HostRoutes>();
    let (method, api) = (headers.method.as_str(), headers.path.as_str());
    if let Some(auth) = host.and_then(|routes| routes.native.native_authorization(method, api)) {
        return Ok(matches!(auth, Authorization::Acl).then_some(Route::Native));
    }
    if sandbox.tasks.is_closed() {
        return Ok(None);
    }
    if api.starts_with("/app/") {
        return Ok(mounted_app(sandbox, method, api));
    }
    match crate::sandbox::select_library(sandbox, request) {
        Ok(selection) => Ok(selection
            .lib
            .declares(method, api)
            .then_some(Route::Library(selection.lib))),
        Err(LibraryRejection::Other(Error::RouteNotFound)) => Ok(host.and_then(|routes| {
            let proxies = routes.proxies.read().unwrap();
            super::proxy_route(&proxies, api)
                .map(|(route, _)| Route::Proxy(ReviewedProxy(route.clone())))
        })),
        Err(error) => Err(error),
    }
}
