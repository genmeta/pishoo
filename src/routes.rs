use axum::{
    body::Body as AxumBody,
    response::{IntoResponse, Response},
};
use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;

use self::proxy::proxy;
use crate::{Error, Result, setup::ProxyLocation};
mod access;
pub(crate) mod agents;
mod capabilities;
pub(crate) mod delegation;
mod management;
mod outbound;
mod resource;
pub(crate) mod signatures;
pub(crate) use resource::{canonical as canonical_communication_path, identity_segment};

mod proxy;

pub(crate) const DHTTP_PREFIX: &str = "/std/forward/";

pub(crate) use access::{access_router, authorize};
pub(crate) use capabilities::capabilities_router;
pub(crate) use outbound::forward_dhttp;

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

pub(crate) async fn proxy_pass(
    proxies: Vec<ProxyLocation>,
    request: Request<AxumBody>,
) -> Response {
    let result: Result<Response> = async {
        let path = request.uri().path();
        if reserved(path) {
            return Err(Error::RouteNotFound);
        }
        let exact = proxies
            .iter()
            .find(|p| p.location.strip_prefix("= ") == Some(path));
        if exact.is_none()
            && let Some(route) = proxies
                .iter()
                .find(|p| p.location.ends_with('/') && p.location.trim_end_matches('/') == path)
        {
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
        let route = route.ok_or(Error::RouteNotFound)?;
        proxy(
            route.clone(),
            request.map(|b| b.map_err(Into::into).boxed_unsync()),
        )
        .await
        .map(|r| r.map(AxumBody::new))
    }
    .await;
    match result {
        Ok(response) => response,
        Err(Error::Io(error)) => {
            tracing::warn!(%error, "local proxy upstream failed");
            crate::error::status_failure(StatusCode::BAD_GATEWAY, "Local proxy upstream failed")
        }
        Err(error) => reject(error),
    }
}

#[cfg(test)]
#[path = "../tests/unit/routes/tests.rs"]
pub(crate) mod tests;
