//! Request routing and framing belong to the host. Keep end-to-end fields
//! (including duplicates) and check trailers when they actually arrive.
use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue, Request, header};
use http_body::Body;
use http_body_util::{BodyExt, StreamBody};
use jade_waz::archive::Network;
use wasmtime_wasi_http::{Error, Result, WasiBody};

use super::Destination;
use crate::sandbox::host::target::{Target, classify};
use Error::{HttpProtocolError as Invalid, HttpRequestDenied as Denied};

fn control(name: &str) -> bool {
    matches!(
        name,
        "pishoo-expect-subject"
            | "if-reviewed"
            | "pishoo-sign-request"
            | "pishoo-as"
            | "pishoo-operation-proof"
            | "pishoo-verified-request"
            | "pishoo-source-lib"
            | "pishoo-member-history"
            | "pishoo-stream-response"
    )
}

fn hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "transfer-encoding"
            | "upgrade"
            | "http2-settings"
    )
}

fn validate(fields: &HeaderMap, trailer: bool) -> Result<()> {
    for name in fields.keys() {
        let key = name.as_str().replace('_', "-");
        if control(&key) {
            return Err(Denied);
        }
        if hop(&key)
            || key == "host"
            || key == "expect"
            || (key == "content-length" && (trailer || name != header::CONTENT_LENGTH))
            || (key == "trailer" && trailer)
        {
            return Err(Invalid);
        }
    }
    Ok(())
}

pub(super) struct Framing {
    length: Option<u64>,
    announced: HeaderMap,
}

pub(super) fn validate_request(
    destination: &Destination,
    req: &mut Request<WasiBody>,
) -> Result<Framing> {
    let checked = &destination.checked;
    let original = req.uri();
    if req.method() != checked.method()
        || original.path_and_query() != checked.uri().path_and_query()
        || classify(original, &Network::V1 { domains: vec![] }, "")?
            != Target::Http(destination.origin.clone())
    {
        return Err(Denied);
    }
    let framing = framing(req).inspect_err(|error| {
        // Framing only returns Denied for a reserved control field. Never
        // include field names or values from the untrusted guest.
        if matches!(error, Denied) {
            destination
                .source
                .rejection(checked.declaration(), "control_header_denied");
        }
    })?;
    *req.uri_mut() = checked.uri().clone();
    let exchange = req
        .extensions_mut()
        .remove::<Arc<super::limits::Exchange>>();
    req.extensions_mut().clear();
    if let Some(exchange) = exchange {
        req.extensions_mut().insert(exchange);
    }
    Ok(framing)
}

fn framing(req: &mut Request<WasiBody>) -> Result<Framing> {
    let original = req.uri();
    // Wasmtime adds the original authority. Never trust it as a second
    // routing input. HTTP/1 gets a fresh canonical Host, HTTP/2 uses :authority.
    let authority = original.authority().ok_or(Invalid)?.as_str();
    let mut hosts = req.headers().get_all(header::HOST).iter();
    if hosts.next().is_some_and(|v| v != authority) || hosts.next().is_some() {
        return Err(Invalid);
    }
    req.headers_mut().remove(header::HOST);
    validate(req.headers(), false)?;
    let mut lengths = req.headers().get_all(header::CONTENT_LENGTH).iter();
    let length = if let Some(raw) = lengths.next() {
        let value = raw.to_str().map_err(|_| Invalid)?;
        if !value.bytes().all(|b| b.is_ascii_digit())
            || lengths.next().is_some()
            || req.headers().contains_key(header::TRAILER)
        {
            return Err(Invalid);
        }
        let length = value.parse::<u64>().map_err(|_| Invalid)?;
        if req.body().size_hint().exact().is_some_and(|n| n != length) {
            return Err(Invalid);
        }
        Some(length)
    } else {
        None
    };
    let mut announced = HeaderMap::new();
    for names in req.headers().get_all(header::TRAILER) {
        for name in names.to_str().map_err(|_| Invalid)?.split(',') {
            let name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| Invalid)?;
            announced
                .try_insert(name, HeaderValue::from_static(""))
                .map_err(|_| Invalid)?;
        }
    }
    validate(&announced, true)?;
    Ok(Framing { length, announced })
}

pub(super) fn checked_body(
    req: Request<WasiBody>,
    framing: Framing,
    h2: bool,
) -> Request<WasiBody> {
    let (mut parts, mut body) = req.into_parts();
    let Framing {
        length: mut remaining,
        announced,
    } = framing;
    if body.is_end_stream() {
        return Request::from_parts(parts, body);
    }
    // The host chooses the framing even for streamed GET and HEAD bodies.
    if !h2 && !parts.headers.contains_key(header::CONTENT_LENGTH) {
        parts.headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    let frames = async_stream::try_stream! {
        while let Some(frame) = body.frame().await {
            let frame = frame?;
            if let (Some(bytes), Some(left)) = (frame.data_ref(), remaining.as_mut()) {
                *left = left.checked_sub(bytes.len() as u64).ok_or(Invalid)?;
            }
            if let Some(fields) = frame.trailers_ref() {
                if remaining.is_some_and(|left| left != 0) {
                    Err(Invalid)?;
                }
                validate(fields, true)?;
                // hyper can only serialize previously announced H1 trailers.
                if !h2 && fields.keys().any(|name| !announced.contains_key(name)) {
                    Err(Invalid)?;
                }
            }
            yield frame;
        }
        if remaining.is_some_and(|left| left != 0) {
            Err(Invalid)?;
        }
    };
    Request::from_parts(parts, StreamBody::new(Box::pin(frames)).boxed_unsync())
}

pub(super) fn response(fields: &mut HeaderMap) {
    let named = fields
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| name.trim().parse::<HeaderName>().ok())
        .collect::<Vec<_>>();
    for name in named {
        fields.remove(name);
    }
    let controls: Vec<_> = fields
        .keys()
        .filter(|name| hop(name.as_str()) || control(&name.as_str().replace('_', "-")))
        .cloned()
        .collect();
    for name in controls {
        fields.remove(name);
    }
}
