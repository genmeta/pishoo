//! Test-only guest for the WASI HTTP Lib tutorial. No host-specific imports.
use std::io::{Read, Write};
use wasip2::http::{outgoing_handler, types::*};

struct Demo;

// Construct a new request. Never forward the incoming URL, identity or credentials.
fn fetch() -> Result<IncomingResponse, ErrorCode> {
    let request = OutgoingRequest::new(Fields::new());
    request
        .set_method(&Method::Get)
        .map_err(|_| ErrorCode::HttpRequestMethodInvalid)?;
    request
        .set_scheme(Some(&Scheme::Https))
        .map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
    request
        .set_authority(Some("www.baidu.com"))
        .map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
    request
        .set_path_with_query(Some("/"))
        .map_err(|_| ErrorCode::HttpRequestUriInvalid)?;

    let pending = outgoing_handler::handle(request, None)?;
    loop {
        if let Some(result) = pending.get() {
            return result.map_err(|_| ErrorCode::HttpProtocolError)?;
        }
        pending.subscribe().block();
    }
}

fn body_size(response: &IncomingResponse) -> Result<u64, ErrorCode> {
    const LIMIT: u64 = 2 * 1024 * 1024;
    let body = response
        .consume()
        .map_err(|_| ErrorCode::HttpProtocolError)?;
    let stream = body.stream().map_err(|_| ErrorCode::HttpProtocolError)?;
    // Count the page without storing or returning its HTML. Drop the child
    // stream before finishing the body, including on a size error.
    let size = std::io::copy(&mut stream.take(LIMIT + 1), &mut std::io::sink())
        .map_err(|_| ErrorCode::HttpProtocolError)?;
    if size > LIMIT {
        return Err(ErrorCode::HttpResponseBodySize(Some(LIMIT)));
    }
    let trailers = IncomingBody::finish(body);
    loop {
        if let Some(result) = trailers.get() {
            let _ = result.map_err(|_| ErrorCode::HttpProtocolError)??;
            return Ok(size);
        }
        trailers.subscribe().block();
    }
}

fn report() -> (u16, String) {
    let response = match fetch() {
        Ok(response) => response,
        Err(ErrorCode::HttpRequestDenied) => return (403, "host_denied".into()),
        Err(ErrorCode::DnsError(_) | ErrorCode::DnsTimeout | ErrorCode::DestinationNotFound) => {
            return (502, "dns_error".into());
        }
        Err(ErrorCode::DestinationIpProhibited) => return (502, "ip_prohibited".into()),
        Err(
            ErrorCode::TlsCertificateError
            | ErrorCode::TlsProtocolError
            | ErrorCode::TlsAlertReceived(_),
        ) => {
            return (502, "tls_error".into());
        }
        Err(ErrorCode::ConnectionTimeout | ErrorCode::HttpResponseTimeout) => {
            return (502, "upstream_timeout".into());
        }
        Err(_) => return (502, "transport_error".into()),
    };
    // Keep the final HTTP status even if reading the body later fails.
    let status = response.status();
    match body_size(&response) {
        Ok(size) => (status, format!("upstream={status} bytes={size}")),
        Err(ErrorCode::HttpResponseBodySize(_)) => {
            (502, format!("upstream={status} body_too_large"))
        }
        Err(_) => (502, format!("upstream={status} body_error")),
    }
}

impl wasip2::exports::http::incoming_handler::Guest for Demo {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        let (status, text) = match (request.method(), request.path_with_query().as_deref()) {
            (Method::Get, Some("/fetch")) => report(),
            (_, Some("/fetch")) => (405, "method_not_allowed".into()),
            _ => (404, "not_found".into()),
        };
        let headers = Fields::new();
        headers
            .append("content-type", b"text/plain; charset=utf-8")
            .unwrap();
        headers.append("cache-control", b"no-store").unwrap();
        let response = OutgoingResponse::new(headers);
        response.set_status_code(status).unwrap();
        let body = response.body().unwrap();
        ResponseOutparam::set(out, Ok(response));
        // 204, 205 and 304 do not carry a response body.
        if !matches!(status, 204 | 205 | 304) {
            let mut stream = body.write().unwrap();
            if stream
                .write_all(text.as_bytes())
                .and_then(|_| Write::flush(&mut stream))
                .is_err()
            {
                return;
            }
        }
        let _ = OutgoingBody::finish(body, None);
    }
}

wasip2::http::proxy::export!(Demo);
