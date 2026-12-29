//! Resolve the same logical ACL resource for a request and a later decision.
//! Route existence comes from the router, never from a list of package names.
use std::sync::{Arc, RwLock};

use access_control::{OnMiss, ReviewTarget};
use axum::extract::Request;

use super::{
    api::{Authorization, Catalog},
    capabilities::permission,
};
use crate::{
    Error,
    sandbox::{LibraryRejection, Sandbox},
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

// Decisions have only the ACL key, which omits a trailing slash. Check both
// spellings here only. The actual request must match its exact declared route.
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
    let slash = format!("{api}/");
    let paths = [api, slash.as_str()];
    if let Some(set) = target.permission() {
        let Some(lib) = sandbox.lib_at(&set.package, &set.version) else {
            return false;
        };
        let confirmed =
            |template| permission(sandbox, lib, method, template).set.as_ref() == Some(set);
        if api.starts_with("/app/") {
            // The App belongs to the set only while this release is mounted.
            return confirmed(api.to_owned());
        }
        return paths
            .into_iter()
            .filter_map(|path| lib.declared_template(method, path))
            .any(confirmed);
    }
    if let Some(tail) = api.strip_prefix("/app/") {
        return method == "GET"
            && sandbox
                .mounted_app(tail)
                .is_some_and(|(id, _, dir)| dir.is_some() && crate::package::app_name(id) == tail);
    }
    paths.into_iter().any(|path| {
        sandbox
            .all_libs()
            .any(|lib| lib.declared_template(method, path).is_some())
            || super::proxy_route(proxies, path).is_some()
    })
}

// Snapshot the proxy outside the ACL transaction. The Lib router still takes
// precedence and dispatch checks the pin against the then-current routes.
pub(super) fn proxy(request: &Request, path: &str) -> Option<ReviewedProxy> {
    if super::reserved(path) || path.starts_with("/app/") {
        return None;
    }
    let host = request.extensions().get::<HostRoutes>()?;
    let proxies = host.proxies.read().unwrap();
    super::proxy_route(&proxies, path).map(|(route, _)| ReviewedProxy(route.clone()))
}

pub(super) fn resolve(
    sandbox: &Sandbox,
    request: &mut Request,
    target: &ReviewTarget,
    app_id: Option<&str>,
    proxy: Option<ReviewedProxy>,
) -> Result<OnMiss, LibraryRejection> {
    let method = target.method();
    let path = request.uri().path();
    let api = if path.strip_suffix('/') == Some(target.api()) {
        path
    } else {
        target.api()
    };
    if let Some(auth) = request
        .extensions()
        .get::<HostRoutes>()
        .and_then(|host| host.native.native_authorization(method, api))
    {
        return Ok(if matches!(auth, Authorization::Acl) {
            OnMiss::Review
        } else {
            OnMiss::Deny
        });
    }
    if sandbox.tasks.is_closed() {
        return Ok(OnMiss::Deny);
    }
    if api.starts_with("/app/") {
        let Some(slot) = app_id.and_then(|id| sandbox.active(id)) else {
            return Ok(OnMiss::Deny);
        };
        let Some(dir) = &slot.app else {
            return Ok(OnMiss::Deny);
        };
        let scope = slot.lib.as_ref().map_or(OnMiss::Review, |lib| {
            OnMiss::Operation(permission(sandbox, lib, method, target.api().into()))
        });
        request.extensions_mut().insert(ReviewedApp(dir.clone()));
        return Ok(scope);
    }
    match crate::sandbox::select_library(sandbox, request) {
        Ok(mut selected) => {
            let Some(template) = selected.review_template(request, method, api) else {
                return Ok(OnMiss::Deny);
            };
            let permission = permission(sandbox, &selected.lib, method, template);
            request.extensions_mut().insert(selected);
            Ok(OnMiss::Operation(permission))
        }
        Err(LibraryRejection::Other(Error::RouteNotFound)) => {
            let Some(proxy) = proxy else {
                return Ok(OnMiss::Deny);
            };
            request.extensions_mut().insert(proxy);
            Ok(OnMiss::Review)
        }
        Err(error) => Err(error),
    }
}
