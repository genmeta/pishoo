//! Blocking HTTP(S) requests for releases with explicit network addressing.
use super::{ExchangeError, PendingBody, PendingExchange, Upload};
use http::{HeaderName, HeaderValue, Uri};
use serde::{Serialize, de::DeserializeOwned};
use wasip2::http::types::{ErrorCode, Fields, IncomingResponse, Method, Scheme};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpErrorKind {
    InvalidRequest,
    Denied,
    Timeout,
    Tls,
    Transport,
    BodyTooLarge,
    InvalidResponse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpError {
    kind: HttpErrorKind,
    status: Option<u16>,
}

impl HttpError {
    pub fn kind(&self) -> HttpErrorKind {
        self.kind
    }

    /// The upstream status, even if reading or decoding the body failed.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    fn new(kind: HttpErrorKind) -> Self {
        Self { kind, status: None }
    }

    fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {:?}", self.kind)?;
        if let Some(status) = self.status {
            write!(f, " (status {status})")?;
        }
        Ok(())
    }
}

impl std::error::Error for HttpError {}

impl From<ExchangeError> for HttpError {
    fn from(error: ExchangeError) -> Self {
        use HttpErrorKind::*;
        let kind = match error {
            ExchangeError::Wasi(
                ErrorCode::TlsCertificateError
                | ErrorCode::TlsProtocolError
                | ErrorCode::TlsAlertReceived(_),
            ) => Tls,
            ExchangeError::Wasi(
                ErrorCode::HttpRequestMethodInvalid
                | ErrorCode::HttpRequestUriInvalid
                | ErrorCode::HttpRequestUriTooLong
                | ErrorCode::HttpRequestHeaderSize(_)
                | ErrorCode::HttpRequestHeaderSectionSize(_),
            ) => InvalidRequest,
            ExchangeError::Wasi(
                ErrorCode::HttpRequestBodySize(_) | ErrorCode::HttpResponseBodySize(_),
            ) => BodyTooLarge,
            ExchangeError::Wasi(ErrorCode::HttpRequestDenied) => Denied,
            ExchangeError::Wasi(code) if super::timeout(&code) => Timeout,
            ExchangeError::InvalidResponse(_) => InvalidResponse,
            ExchangeError::Wasi(_) | ExchangeError::Network(_) => Transport,
        };
        Self::new(kind)
    }
}

const INVALID: HttpError = HttpError {
    kind: HttpErrorKind::InvalidRequest,
    status: None,
};

/// Create a GET request. Requires an explicit WAZ v2 network declaration.
pub fn get(url: &str) -> Result<Request, HttpError> {
    request(Method::Get, url)
}

/// Create a POST request. Use only with explicit network addressing.
pub fn post(url: &str) -> Result<Request, HttpError> {
    request(Method::Post, url)
}

/// Create a request for an ordinary HTTP(S) URL. Check the deployed release's
/// network declaration first: legacy hosts can interpret HTTPS as DHttp.
pub fn request(method: Method, url: &str) -> Result<Request, HttpError> {
    if matches!(method, Method::Connect)
        || matches!(&method, Method::Other(name) if name.eq_ignore_ascii_case("CONNECT") || http::Method::from_bytes(name.as_bytes()).is_err())
        || url.contains(['#', '\\'])
        || url.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(INVALID);
    }
    // Jade passes this build's manifest mode to Cargo. It is only a negative
    // check: explicit or unknown never grants access, which remains host policy.
    if option_env!("JADE_NETWORK_ADDRESSING") == Some("legacy") {
        return Err(HttpError::new(HttpErrorKind::Denied));
    }
    let uri: Uri = url.parse().map_err(|_| INVALID)?;
    let scheme = match uri.scheme_str() {
        Some("http") => Scheme::Http,
        Some("https") => Scheme::Https,
        _ => return Err(INVALID),
    };
    let authority = uri.authority().ok_or(INVALID)?;
    if authority.as_str().contains('@') {
        return Err(INVALID);
    }
    let host = authority.host();
    if host.starts_with('[') {
        host[1..host.len() - 1]
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| INVALID)?;
    } else {
        let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        if name == "dhttp.net"
            || name.ends_with(".dhttp.net")
            || name.split('.').any(|label| {
                label.is_empty()
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(INVALID);
        }
    }
    // port_u16 alone treats an invalid port as if no port was supplied.
    if authority.as_str().len() != host.len() {
        let port = uri.port().ok_or(INVALID)?;
        if port.as_u16() == 0 || !port.as_str().bytes().all(|b| b.is_ascii_digit()) {
            return Err(INVALID);
        }
    }
    let raw = uri.path_and_query().ok_or(INVALID)?.as_str();
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%'
            && !(bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                && bytes.next().is_some_and(|b| b.is_ascii_hexdigit()))
        {
            return Err(INVALID);
        }
    }
    Ok(Request {
        method,
        scheme,
        authority: authority.as_str().to_owned(),
        path: if raw.starts_with('?') {
            format!("/{raw}")
        } else {
            raw.to_owned()
        },
        headers: Vec::new(),
        body: None,
        json_content_type: false,
    })
}

pub struct Request {
    method: Method,
    scheme: Scheme,
    authority: String,
    path: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Option<Vec<u8>>,
    json_content_type: bool,
}

impl Request {
    /// Append an end-to-end field. Headers are validated before dispatch.
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        self.headers
            .push((name.to_ascii_lowercase(), value.as_ref().to_vec()));
        self
    }

    pub fn body(mut self, bytes: impl Into<Vec<u8>>) -> Result<Self, HttpError> {
        if self.body.is_some() {
            return Err(INVALID);
        }
        self.body = Some(bytes.into());
        Ok(self)
    }

    pub fn json(self, value: &impl Serialize) -> Result<Self, HttpError> {
        let mut request = self.body(serde_json::to_vec(value).map_err(|_| INVALID)?)?;
        // Defer the default until all user headers have been supplied.
        request.json_content_type = true;
        Ok(request)
    }

    fn validate(&self) -> Result<(), HttpError> {
        for (name, value) in &self.headers {
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| INVALID)?;
            HeaderValue::from_bytes(value).map_err(|_| INVALID)?;
            // Reject aliases accepted by CGI-style upstreams as well.
            match name.replace('_', "-").as_str() {
                "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "http2-settings"
                | "expect"
                | "if-reviewed"
                | "pishoo-expect-subject"
                | "pishoo-sign-request"
                | "pishoo-as"
                | "pishoo-operation-proof"
                | "pishoo-verified-request"
                | "pishoo-source-lib"
                | "pishoo-member-history"
                | "pishoo-stream-response" => return Err(INVALID),
                _ => {}
            }
        }
        Ok(())
    }

    /// Return the final response headers without interpreting status or body.
    pub fn send(self) -> Result<Response, HttpError> {
        self.validate()?;
        let fields = Fields::new();
        if self.json_content_type && !self.headers.iter().any(|(name, _)| name == "content-type") {
            fields
                .append("content-type", b"application/json")
                .map_err(|_| INVALID)?;
        }
        for (name, value) in self.headers {
            fields.append(&name, &value).map_err(|_| INVALID)?;
        }
        if let Some(bytes) = &self.body {
            // The host can check its own byte limit before DNS or dispatch.
            fields
                .append("content-length", bytes.len().to_string().as_bytes())
                .map_err(|_| INVALID)?;
        }
        let mut exchange = PendingExchange::start(
            fields,
            &self.method,
            self.scheme,
            &self.authority,
            &self.path,
            self.body,
            None,
        )
        .map_err(ExchangeError::Wasi)?;
        Ok(Response {
            incoming: exchange.wait()?,
            upload: exchange.upload,
        })
    }
}

pub struct Response {
    incoming: IncomingResponse,
    // Dropping an unfinished WASI body aborts the entire stream, including
    // a delayed rejection body. Retain it until the response is consumed.
    upload: Option<Upload>,
}

impl Response {
    pub fn status(&self) -> u16 {
        self.incoming.status()
    }

    pub fn headers(&self) -> Vec<(String, Vec<u8>)> {
        self.incoming.headers().entries()
    }

    /// Consume the body once, rejecting excess bytes rather than truncating.
    pub fn bytes(mut self, limit: usize) -> Result<Vec<u8>, HttpError> {
        let status = self.status();
        let upload = if (200..300).contains(&status) {
            self.upload.take()
        } else {
            None
        };
        PendingBody::open(self.incoming, limit)
            .and_then(|body| body.wait(upload))
            .map_err(|error| HttpError::from(error).with_status(status))
    }

    pub fn json<T: DeserializeOwned>(self, limit: usize) -> Result<T, HttpError> {
        let status = self.status();
        serde_json::from_slice(&self.bytes(limit)?)
            .map_err(|_| HttpError::new(HttpErrorKind::InvalidResponse).with_status(status))
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/ordinary_http.rs"]
mod tests;
