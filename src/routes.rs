use axum::{
    body::Body as AxumBody,
    response::{IntoResponse, Response},
};
use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;

use self::proxy::proxy;
use crate::{Error, Result, setup::ProxyLocation};
mod access;
mod review;
pub(crate) use review::{HostRoutes, ReviewedApp, ReviewedProxy};
pub(crate) mod agents;
pub(crate) mod api;
mod capabilities;
pub(crate) mod delegation;
pub(crate) mod lib_version;
mod management;
mod outbound;
mod resource;
pub(crate) mod signatures;
pub(crate) use resource::{canonical as canonical_communication_path, identity_segment};

mod proxy;

pub(crate) const DHTTP_PREFIX: &str = "/std/forward/";

pub(crate) use access::{TaskGroupCall, access_router, authorize};
pub(crate) use capabilities::{AccessGroup, capabilities_router, release_groups};
pub(crate) use outbound::forward_dhttp;

pub(crate) const SERVER: http::HeaderValue =
    http::HeaderValue::from_static(concat!("pishoo/", env!("CARGO_PKG_VERSION")));

// A forwarded response belongs to the upstream, including when it omits Server.
#[derive(Clone)]
pub(crate) struct Upstream;

// Internal only. Unlike Upstream this also marks locally generated failures.
#[derive(Clone)]
pub(crate) struct MountLogPath(pub String);

pub(crate) async fn identify_server(
    request: Request<AxumBody>,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    if response.extensions().get::<Upstream>().is_none() {
        response.headers_mut().insert(header::SERVER, SERVER);
    }
    response
}

// Native requests constrain the running host. Lib requests select an installed release.
pub(crate) const ACCEPT_VERSION: &str = "accept-version";
pub(crate) const SUPPORTED_VERSION: &str = "supported-version";
// Reject stale selectors before an unsigned request can run the default release.
const RETIRED_SELECTOR: &str = "accept-versions";

#[derive(Clone, Copy)]
pub(crate) enum ManagementVersion {
    Unspecified,
    Accepted,
    Unavailable,
    Invalid,
}

impl ManagementVersion {
    pub(crate) fn parse(headers: &http::HeaderMap) -> Self {
        if headers.contains_key(RETIRED_SELECTOR) {
            return Self::Invalid;
        }
        let Ok(raw) = signatures::header(headers, ACCEPT_VERSION) else {
            return Self::Invalid;
        };
        let Some(raw) = raw else {
            return Self::Unspecified;
        };
        let Ok(req) = semver::VersionReq::parse(raw.trim_matches([' ', '\t'])) else {
            return Self::Invalid;
        };
        let host =
            semver::Version::parse(env!("CARGO_PKG_VERSION")).expect("Cargo package version");
        if req.matches(&host) {
            Self::Accepted
        } else {
            Self::Unavailable
        }
    }

    pub(crate) fn rejection(self) -> Option<Response> {
        match self {
            Self::Unspecified | Self::Accepted => None,
            Self::Invalid => Some(crate::error::failure(
                StatusCode::BAD_REQUEST,
                "invalid_host_version",
                "Invalid Accept-Version requirement",
            )),
            Self::Unavailable => {
                let mut response = crate::error::failure(
                    StatusCode::NOT_ACCEPTABLE,
                    "host_version_unavailable",
                    "The running Pishoo version does not match Accept-Version",
                );
                response.headers_mut().insert(
                    SUPPORTED_VERSION,
                    http::HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
                );
                Some(response)
            }
        }
    }

    pub(crate) fn respond(self, result: Result<Response>, package: bool) -> Response {
        let mut response = result.unwrap_or_else(|error| {
            let status = match &error {
                Error::Io(io) if io.kind() == std::io::ErrorKind::InvalidInput => {
                    StatusCode::CONFLICT
                }
                Error::InvalidComponent(_) if package => StatusCode::BAD_REQUEST,
                _ => error.status(),
            };
            let retry = package && matches!(error, Error::SigningStatusUnavailable);
            let mut response = crate::error::respond_status(status, error);
            if retry {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, http::HeaderValue::from_static("30"));
            }
            response
        });
        let headers = response.headers_mut();
        headers.insert(header::SERVER, SERVER);
        headers.insert(
            header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        #[cfg(feature = "compat-wire")]
        if package && matches!(self, Self::Unspecified) {
            crate::compat::package_host_version(headers);
        }
        response
    }
}

/// Both management APIs use a 64 KiB JSON limit and reject bodies on
/// read-only operations. Package requests also have a trailer and time policy.
pub(crate) async fn management_body(
    request: Request<AxumBody>,
    json: bool,
    timeout: Option<std::time::Duration>,
) -> std::result::Result<bytes::Bytes, Response> {
    use std::error::Error as _;
    if json
        && !request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response());
    }
    if timeout.is_some() && request.headers().contains_key(header::TRAILER) {
        return Err(crate::error::respond(Error::BadRequest(
            "Lib management trailers are unsupported".into(),
        )));
    }
    let body = axum::body::to_bytes(request.into_body(), if json { 64 * 1024 } else { 0 });
    let result = match timeout {
        Some(limit) => tokio::time::timeout(limit, body)
            .await
            .map_err(|_| crate::error::respond(Error::Deadline))?,
        None => body.await,
    };
    result.map_err(|e| {
        if e.source()
            .is_some_and(|s| s.is::<http_body_util::LengthLimitError>())
        {
            return if json {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            }
            .into_response();
        }
        let message = if timeout.is_some() {
            "failed to read management request body"
        } else {
            "failed to read request body"
        };
        crate::error::respond(Error::BadRequest(message.into()))
    })
}

pub(crate) fn reserved(path: &str) -> bool {
    path == "/std" || path.starts_with("/std/") || path == "/sys" || path.starts_with("/sys/")
}

pub(crate) fn reserved_standard_path(path: &str) -> bool {
    matches!(
        path.split('/').nth(1),
        Some("std" | "sys" | "acl" | "contact" | "pishoo" | "file" | "forward")
    )
}

pub(crate) fn require_owner(
    endpoint: &dhttp::Endpoint,
    visitor: Option<&access_control::Visitor>,
) -> Result<()> {
    let visitor = visitor.ok_or(Error::Denied)?;
    let local = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
    let subject = agents::subject(&local)?;
    if visitor.name() != local.name() || visitor.subject_id().as_str() != subject {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Canonicalize resource paths before evaluating ACL rules.
pub(crate) async fn normalize_uri(
    mut request: Request<AxumBody>,
    next: axum::middleware::Next,
) -> Response {
    match resource::normalize_uri(request.uri()) {
        Ok(uri) => {
            #[cfg(feature = "compat-wire")]
            if request
                .uri()
                .path()
                .strip_prefix("/std")
                .is_some_and(|path| crate::compat::provider(request.method(), path).is_some())
            {
                return next.run(request).await;
            }
            *request.uri_mut() = uri;
        }
        Err(error) => {
            return ([(header::CACHE_CONTROL, "no-store")], reject(error)).into_response();
        }
    }
    next.run(request).await
}

pub(crate) async fn no_store(request: Request<AxumBody>, next: axum::middleware::Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}

pub(crate) fn event_stream_content_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("text/event-stream")
}

pub(crate) fn accepts_events(value: &str) -> bool {
    value.split(',').any(|range| {
        let mut parts = range.split(';');
        parts
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/event-stream")
            && parts.all(|parameter| {
                let Some((name, value)) = parameter.trim().split_once('=') else {
                    return false;
                };
                !name.trim().eq_ignore_ascii_case("q")
                    || value
                        .trim()
                        .parse::<f64>()
                        .is_ok_and(|quality| quality > 0.0 && quality <= 1.0)
            })
    })
}

fn reject(error: Error) -> Response {
    crate::error::respond(error)
}

/// Convert native router rejections (e.g. method or JSON extraction errors).
pub(crate) async fn native_error_response(
    request: Request<AxumBody>,
    next: axum::middleware::Next,
) -> Response {
    let response = next.run(request).await;
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error())
        || response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| value == "application/json")
    {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 64 * 1024).await.ok();
    let reason = status.canonical_reason().unwrap_or("Request failed");
    let message = bytes
        .as_deref()
        .and_then(|value| std::str::from_utf8(value).ok())
        .filter(|value| !value.is_empty() && !status.is_server_error())
        .unwrap_or(reason);
    let (error, body) = crate::error::status_failure(status, message).into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.extend(error.headers);
    Response::from_parts(parts, body)
}

/// Match a configured proxy, including its canonical trailing-slash redirect.
fn proxy_route<'a>(proxies: &'a [ProxyLocation], path: &str) -> Option<(&'a ProxyLocation, bool)> {
    if reserved(path) {
        return None;
    }
    let exact = proxies
        .iter()
        .find(|p| p.location.strip_prefix("= ") == Some(path));
    if exact.is_none()
        && let Some(route) = proxies
            .iter()
            .find(|p| p.location.ends_with('/') && p.location.trim_end_matches('/') == path)
    {
        return Some((route, true));
    }
    let route = exact.or_else(|| {
        proxies
            .iter()
            .filter(|p| {
                p.location.starts_with('/')
                    && (p.location == "/"
                        || path == p.location.trim_end_matches('/')
                        || path.starts_with(&format!("{}/", p.location.trim_end_matches('/'))))
            })
            .max_by_key(|p| p.location.len())
    });
    route.map(|p| (p, false))
}

pub(crate) async fn proxy_pass(
    proxies: Vec<ProxyLocation>,
    request: Request<AxumBody>,
) -> Response {
    let mut mount = None;
    let result: Result<Response> = async {
        let path = request.uri().path();
        let (route, redirect) = proxy_route(&proxies, path).ok_or(Error::RouteNotFound)?;
        mount = Some(MountLogPath(route.log_path().to_owned()));
        if request
            .extensions()
            .get::<ReviewedProxy>()
            .is_some_and(|pin| &pin.0 != route)
        {
            return Err(crate::package::conflict(
                "package_changed_during_authorization",
            ));
        }
        if redirect {
            let location = match request.uri().query() {
                Some(q) => format!("{}?{q}", route.location),
                None => route.location.clone(),
            };
            return Ok((
                StatusCode::MOVED_PERMANENTLY,
                [(header::LOCATION, location)],
            )
                .into_response());
        }
        proxy(
            route.clone(),
            request.map(|b| b.map_err(Into::into).boxed_unsync()),
        )
        .await
        .map(|mut response| {
            response.extensions_mut().insert(Upstream);
            response.map(AxumBody::new)
        })
    }
    .await;
    let mut response = match result {
        Ok(response) => response,
        Err(Error::Io(error)) => {
            tracing::warn!(%error, "local proxy upstream failed");
            crate::error::status_failure(StatusCode::BAD_GATEWAY, "Local proxy upstream failed")
        }
        Err(error) => reject(error),
    };
    if let Some(mount) = mount {
        response.extensions_mut().insert(mount);
    }
    response
}

#[cfg(test)]
#[path = "../tests/unit/routes/tests.rs"]
pub(crate) mod tests;
