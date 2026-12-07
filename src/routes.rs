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
pub(crate) mod grants;
mod outbound;
#[cfg(feature = "released-wire")]
mod released;
mod resource;
pub(crate) mod signatures;
pub(crate) use resource::{
    canonical as canonical_communication_path, conversation as conversation_segment,
    identity_segment,
};

mod proxy;

pub(crate) const DHTTP_PREFIX: &str = "/std/forward/";

pub(crate) use access::{access_router, authorize};
pub(crate) use capabilities::{capabilities_router, permission_catalog, permissions};
pub(crate) use outbound::forward_dhttp;

pub(crate) fn reserved(path: &str) -> bool {
    path == "/std" || path.starts_with("/std/") || path == "/sys" || path.starts_with("/sys/")
}

pub(crate) fn reserved_standard_path(path: &str) -> bool {
    matches!(
        path.split('/').nth(1),
        Some("std" | "sys" | "acl" | "contact" | "contacts" | "pishoo" | "file" | "forward")
    )
}

/// Normalize before ACL and routing, so authorization observes the effective method.
pub(crate) async fn normalize_method(
    mut request: Request<AxumBody>,
    next: axum::middleware::Next,
) -> Response {
    let mut values = request.headers().get_all("x-http-method-override").iter();
    if let Some(value) = values.next() {
        let method = Method::from_bytes(value.as_bytes());
        if values.next().is_some()
            || request.method() != Method::POST
            || !method.as_ref().is_ok_and(|method| {
                matches!(
                    *method,
                    Method::GET
                        | Method::HEAD
                        | Method::POST
                        | Method::PUT
                        | Method::PATCH
                        | Method::DELETE
                        | Method::OPTIONS
                )
            })
        {
            return (
                StatusCode::BAD_REQUEST,
                [(header::CACHE_CONTROL, "no-store")],
                "invalid X-HTTP-Method-Override",
            )
                .into_response();
        }
        *request.method_mut() = method.unwrap();
        request.headers_mut().remove("x-http-method-override");
    }
    match resource::normalize_uri(request.uri()) {
        Ok(uri) => *request.uri_mut() = uri,
        Err(error) => {
            return ([(header::CACHE_CONTROL, "no-store")], reject(error)).into_response();
        }
    }
    next.run(request).await
}

pub(crate) fn event_stream_content_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("text/event-stream")
}

// Wait for the next frame before checking its permission. Idle streams do
// not poll the database, and a revoked stream cannot release another frame.
fn guard_event_stream(
    response: Response,
    allowed: impl futures::Stream<Item = bool> + Send + 'static,
) -> Response {
    use futures::StreamExt;

    if !response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(event_stream_content_type)
    {
        return response;
    }
    response.map(|mut body| {
        let frames = async_stream::try_stream! {
            let mut allowed = std::pin::pin!(allowed);
            while let Some(frame) = body.frame().await {
                if allowed.next().await != Some(true) {
                    break;
                }
                if let Ok(data) = frame?.into_data() {
                    yield data;
                }
            }
        };
        AxumBody::from_stream(frames.map(|frame: std::result::Result<_, axum::Error>| frame))
    })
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
    let status = error.status();
    if status.is_server_error() {
        tracing::error!(%error, "request failed");
    }
    (
        status,
        status.canonical_reason().unwrap_or("request failed"),
    )
        .into_response()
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
            StatusCode::BAD_GATEWAY.into_response()
        }
        Err(error) => reject(error),
    }
}

#[cfg(test)]
#[path = "../tests/unit/routes/tests.rs"]
pub(crate) mod tests;
