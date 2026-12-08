use std::io::{Read, Write};

use serde::{Serialize, de::DeserializeOwned};
use wasip2::http::types::{
    Fields, IncomingBody, IncomingRequest, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

use super::ApiError;

pub fn header_single(request: &IncomingRequest, name: &str) -> Result<Option<String>, ApiError> {
    let values = request.headers().get(name);
    match values.as_slice() {
        [] => Ok(None),
        [value] => String::from_utf8(value.clone())
            .map(Some)
            .map_err(|_| ApiError::bad_request(format!("invalid {name} header"))),
        _ => Err(ApiError::bad_request(format!("duplicate {name} header"))),
    }
}

pub fn reject_cross_site(request: &IncomingRequest) -> Result<(), ApiError> {
    if header_single(request, "sec-fetch-site")?
        .is_some_and(|site| site.eq_ignore_ascii_case("cross-site"))
    {
        return Err(ApiError::forbidden("Cross-site mutations are not allowed."));
    }
    Ok(())
}

pub fn read_body(request: &IncomingRequest, max_bytes: usize) -> Result<Vec<u8>, ApiError> {
    let body = request
        .consume()
        .map_err(|_| ApiError::bad_request("invalid request body"))?;
    let stream = body
        .stream()
        .map_err(|_| ApiError::bad_request("invalid request body"))?;
    let mut bytes = Vec::new();
    stream
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| ApiError::bad_request("failed to read request body"))?;
    if bytes.len() > max_bytes {
        return Err(ApiError::payload_too_large(
            "request body exceeds the size limit",
        ));
    }
    let trailers = IncomingBody::finish(body);
    loop {
        if let Some(result) = trailers.get() {
            result
                .map_err(|()| ApiError::bad_request("request body already consumed"))?
                .map_err(|_| ApiError::bad_request("request body incomplete"))?;
            return Ok(bytes);
        }
        trailers.subscribe().block();
    }
}

pub fn read_json<T: DeserializeOwned>(
    request: &IncomingRequest,
    max_bytes: usize,
) -> Result<T, ApiError> {
    let media = header_single(request, "content-type")?;
    if !media
        .as_deref()
        .and_then(|media| media.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(ApiError::unsupported_media_type(
            "Content-Type must be application/json.",
        ));
    }
    serde_json::from_slice(&read_body(request, max_bytes)?)
        .map_err(|_| ApiError::bad_request("invalid JSON"))
}

pub fn respond_json(out: ResponseOutparam, status: u16, value: &impl Serialize) {
    match serde_json::to_vec(value) {
        Ok(bytes) => respond(out, status, Some(&bytes)),
        Err(_) => respond_error(out, &ApiError::internal("response serialization failed")),
    }
}

pub fn respond_empty(out: ResponseOutparam, status: u16) {
    respond(out, status, None);
}

pub fn respond_error(out: ResponseOutparam, error: &ApiError) {
    respond(out, error.status, Some(error.json_body().as_bytes()));
}

fn respond(out: ResponseOutparam, status: u16, bytes: Option<&[u8]>) {
    let headers = Fields::new();
    if bytes.is_some() {
        headers
            .append("content-type", b"application/json")
            .expect("valid header");
    }
    respond_bytes(out, status, headers, bytes.unwrap_or_default());
}

/// Writes an already encoded response using the caller's representation headers.
pub fn respond_bytes(out: ResponseOutparam, status: u16, headers: Fields, bytes: &[u8]) {
    let response = OutgoingResponse::new(headers);
    let status = if (100..=599).contains(&status) {
        status
    } else {
        500
    };
    if response.set_status_code(status).is_err() {
        ResponseOutparam::set(out, Err(wasip2::http::types::ErrorCode::HttpProtocolError));
        return;
    }
    let body = response.body().expect("new response body");
    ResponseOutparam::set(out, Ok(response));
    if !bytes.is_empty() {
        let Ok(mut stream) = body.write() else {
            return;
        };
        if stream.write_all(bytes).is_err() {
            return;
        }
    }
    let _ = OutgoingBody::finish(body, None);
}
