//! Bounded WASI HTTP exchanges for blocking callers and Pollable event loops.

use std::ops::ControlFlow;

use serde::{Serialize, de::DeserializeOwned};
use wasip2::{
    http::{outgoing_handler, types::*},
    io::{
        poll::Pollable,
        streams::{InputStream, OutputStream, StreamError},
    },
};

pub enum Target<'a> {
    Local,
    Peer {
        name: &'a str,
        sequence: Option<u64>,
    },
}

impl Target<'_> {
    fn authority(self) -> Option<String> {
        let Self::Peer { name, sequence } = self else {
            return Some("~".to_owned());
        };

        // Match the host's concrete DHttp identity rules without pulling its
        // native certificate and transport dependencies into the guest.
        const SUFFIX: &str = ".dhttp.net";
        let name = name.to_ascii_lowercase();
        let short = if let Some(short) = name.strip_suffix('~') {
            short
        } else {
            let name = name.strip_suffix('.').unwrap_or(&name);
            name.strip_suffix(SUFFIX).unwrap_or(name)
        };
        if short == "dhttp.net"
            || short.ends_with(SUFFIX)
            || short.len() + SUFFIX.len() > 253
            || short.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || label.bytes().all(|b| b.is_ascii_digit())
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        match sequence {
            Some(n) if n > i32::MAX as u64 => None,
            Some(n) => Some(format!("{short}{SUFFIX}:{n}")),
            None => Some(format!("{short}{SUFFIX}")),
        }
    }
}

pub enum ReviewMode {
    Break,
    Waiting,
}

pub enum Step<T> {
    Pending(Pollable),
    Ready(T),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    TlsSubjectMismatch,
    Denied,
    Timeout,
    BodyTooLarge,
    Network(String),
    InvalidRequest(String),
    InvalidResponse(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TlsSubjectMismatch => f.write_str("TLS subject mismatch"),
            Self::Denied => f.write_str("HTTP request denied"),
            Self::Timeout => f.write_str("HTTP request timed out"),
            Self::BodyTooLarge => f.write_str("HTTP body exceeds requested limit"),
            Self::Network(error) | Self::InvalidRequest(error) | Self::InvalidResponse(error) => {
                f.write_str(error)
            }
        }
    }
}

impl std::error::Error for ClientError {}

impl From<ErrorCode> for ClientError {
    fn from(error: ErrorCode) -> Self {
        match error {
            // This helper handles DHttp targets only.
            ErrorCode::TlsCertificateError => Self::TlsSubjectMismatch,
            ErrorCode::HttpRequestDenied => Self::Denied,
            ErrorCode::DnsTimeout
            | ErrorCode::ConnectionTimeout
            | ErrorCode::ConnectionReadTimeout
            | ErrorCode::ConnectionWriteTimeout
            | ErrorCode::HttpResponseTimeout => Self::Timeout,
            ErrorCode::HttpResponseBodySize(_) => Self::BodyTooLarge,
            error => Self::Network(format!("{error:?}")),
        }
    }
}

fn stream_error(error: StreamError) -> ClientError {
    match error {
        StreamError::LastOperationFailed(error) => http_error_code(&error)
            .map(ClientError::from)
            .unwrap_or_else(|| ClientError::Network(error.to_debug_string())),
        StreamError::Closed => ClientError::Network("HTTP output closed".into()),
    }
}

pub struct RequestBuilder<'a> {
    target: Target<'a>,
    method: Method,
    path: &'a str,
    headers: Vec<(&'a str, &'a str)>,
    subject: Option<&'a str>,
    review: Option<ReviewMode>,
    timeouts: [Option<u64>; 3],
    body: Option<Vec<u8>>,
}

impl<'a> RequestBuilder<'a> {
    pub fn new(target: Target<'a>, method: Method, path: &'a str) -> Self {
        Self {
            target,
            method,
            path,
            headers: Vec::new(),
            subject: None,
            review: None,
            timeouts: [None; 3],
            body: None,
        }
    }

    pub fn expect_subject(mut self, subject: &'a str) -> Self {
        self.subject = Some(subject);
        self
    }

    pub fn review_mode(mut self, mode: ReviewMode) -> Self {
        self.review = Some(mode);
        self
    }

    pub fn header(mut self, name: &'a str, value: &'a str) -> Self {
        self.headers.push((name, value));
        self
    }

    pub fn timeouts(
        mut self,
        connect_ms: Option<u64>,
        first_byte_ms: Option<u64>,
        between_bytes_ms: Option<u64>,
    ) -> Self {
        self.timeouts = [connect_ms, first_byte_ms, between_bytes_ms];
        self
    }

    pub fn json(mut self, body: &impl Serialize) -> Result<Self, ClientError> {
        self.body = Some(
            serde_json::to_vec(body)
                .map_err(|error| ClientError::InvalidRequest(error.to_string()))?,
        );
        Ok(self)
    }

    pub fn start(self) -> Result<PendingExchange, ClientError> {
        let invalid = || ClientError::Network("invalid HTTP request".into());
        let authority = self.target.authority().ok_or_else(invalid)?;
        let set_json_content_type = self.body.is_some()
            && !self
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
        let fields = Fields::new();
        for (name, value) in self.headers {
            fields
                .append(name, value.as_bytes())
                .map_err(|_| invalid())?;
        }
        if let Some(subject) = self.subject {
            fields
                .set("pishoo-expect-subject", &[subject.as_bytes().to_vec()])
                .map_err(|_| invalid())?;
        }
        if let Some(mode) = self.review {
            let value = match mode {
                ReviewMode::Break => b"break".to_vec(),
                ReviewMode::Waiting => b"waiting".to_vec(),
            };
            fields.set("if-reviewed", &[value]).map_err(|_| invalid())?;
        }
        if set_json_content_type {
            fields
                .set("content-type", &[b"application/json".to_vec()])
                .map_err(|_| invalid())?;
        }
        let request = OutgoingRequest::new(fields);
        request
            .set_scheme(Some(&Scheme::Https))
            .map_err(|_| invalid())?;
        request
            .set_authority(Some(&authority))
            .map_err(|_| invalid())?;
        request.set_method(&self.method).map_err(|_| invalid())?;
        request
            .set_path_with_query(Some(self.path))
            .map_err(|_| invalid())?;
        let options = RequestOptions::new();
        let [connect, first, between] = self
            .timeouts
            .map(|ms| ms.map(|ms| ms.saturating_mul(1_000_000)));
        options
            .set_connect_timeout(connect)
            .map_err(|_| invalid())?;
        options
            .set_first_byte_timeout(first)
            .map_err(|_| invalid())?;
        options
            .set_between_bytes_timeout(between)
            .map_err(|_| invalid())?;

        let upload = self
            .body
            .map(|bytes| {
                let body = request.body().map_err(|_| invalid())?;
                let stream = body.write().map_err(|_| invalid())?;
                Ok::<_, ClientError>(Upload {
                    stream,
                    body,
                    bytes,
                    offset: 0,
                })
            })
            .transpose()?;
        let response = outgoing_handler::handle(request, Some(options))?;
        Ok(PendingExchange { upload, response })
    }

    pub fn send_raw(self) -> Result<IncomingResponse, ClientError> {
        let mut exchange = self.start()?;
        loop {
            match exchange.poll_response()? {
                Step::Pending(wait) => wait.block(),
                Step::Ready(response) => return Ok(response),
            }
        }
    }

    pub fn send_json<T: DeserializeOwned>(self, max_bytes: usize) -> Result<(u16, T), ClientError> {
        let response = self.send_raw()?;
        let status = response.status();
        let mut body = PendingBody::new(response, max_bytes)?;
        loop {
            match body.poll_bytes()? {
                Step::Pending(wait) => wait.block(),
                Step::Ready(bytes) => {
                    let value = serde_json::from_slice(&bytes)
                        .map_err(|error| ClientError::InvalidResponse(error.to_string()))?;
                    return Ok((status, value));
                }
            }
        }
    }
}

struct Upload {
    stream: OutputStream,
    body: OutgoingBody,
    bytes: Vec<u8>,
    offset: usize,
}

enum UploadProgress<P> {
    Pending(P),
    Written,
    Complete,
}

impl Upload {
    fn write(&mut self) -> Result<UploadProgress<Pollable>, StreamError> {
        if self.offset == self.bytes.len() {
            return Ok(UploadProgress::Complete);
        }
        let capacity = self.stream.check_write()?;
        if capacity == 0 {
            return Ok(UploadProgress::Pending(self.stream.subscribe()));
        }
        let length = (capacity.min(16 * 1024) as usize).min(self.bytes.len() - self.offset);
        self.stream
            .write(&self.bytes[self.offset..self.offset + length])?;
        self.offset += length;
        Ok(UploadProgress::Written)
    }

    fn finish(self) -> Result<(), ClientError> {
        let Upload { stream, body, .. } = self;
        drop(stream);
        OutgoingBody::finish(body, None)?;
        Ok(())
    }
}

pub struct PendingExchange {
    upload: Option<Upload>,
    response: FutureIncomingResponse,
}

impl PendingExchange {
    pub fn poll_response(&mut self) -> Result<Step<IncomingResponse>, ClientError> {
        match poll_exchange(
            &mut self.upload,
            || self.response.get(),
            || self.response.subscribe(),
            Upload::write,
            Upload::finish,
        )? {
            ControlFlow::Break(result) => {
                let response = result.map_err(|()| {
                    ClientError::InvalidResponse("response already consumed".into())
                })??;
                Ok(Step::Ready(response))
            }
            ControlFlow::Continue(wait) => Ok(Step::Pending(wait)),
        }
    }
}

fn poll_exchange<U, R, P>(
    upload: &mut Option<U>,
    mut response: impl FnMut() -> Option<R>,
    wait_response: impl FnOnce() -> P,
    mut write: impl FnMut(&mut U) -> Result<UploadProgress<P>, StreamError>,
    mut finish: impl FnMut(U) -> Result<(), ClientError>,
) -> Result<ControlFlow<R, P>, ClientError> {
    loop {
        if let Some(result) = response() {
            upload.take();
            return Ok(ControlFlow::Break(result));
        }
        let Some(writer) = upload else {
            return Ok(ControlFlow::Continue(wait_response()));
        };
        match write(writer) {
            Ok(UploadProgress::Pending(wait)) => return Ok(ControlFlow::Continue(wait)),
            Ok(UploadProgress::Written) => {}
            Ok(UploadProgress::Complete) => finish(upload.take().unwrap())?,
            // An early final response may close the upload before its headers
            // are available. The response future still owns the outcome.
            Err(StreamError::Closed) => {
                upload.take();
            }
            Err(error) => return Err(stream_error(error)),
        }
    }
}

pub struct PendingBody {
    stream: Option<InputStream>,
    body: Option<IncomingBody>,
    trailers: Option<FutureTrailers>,
    bytes: Vec<u8>,
    max_bytes: usize,
}

impl PendingBody {
    pub fn new(response: IncomingResponse, max_bytes: usize) -> Result<Self, ClientError> {
        let invalid = || ClientError::InvalidResponse("invalid HTTP response body".into());
        let body = response.consume().map_err(|_| invalid())?;
        let stream = body.stream().map_err(|_| invalid())?;
        Ok(Self {
            stream: Some(stream),
            body: Some(body),
            trailers: None,
            bytes: Vec::new(),
            max_bytes,
        })
    }

    pub fn poll_bytes(&mut self) -> Result<Step<Vec<u8>>, ClientError> {
        while let Some(stream) = &self.stream {
            let amount = (self.max_bytes - self.bytes.len())
                .saturating_add(1)
                .min(16 * 1024);
            match stream.read(amount as u64) {
                Ok(bytes) if bytes.is_empty() => return Ok(Step::Pending(stream.subscribe())),
                Ok(bytes) if bytes.len() > self.max_bytes - self.bytes.len() => {
                    self.stream.take();
                    self.body.take();
                    return Err(ClientError::BodyTooLarge);
                }
                Ok(bytes) => self.bytes.extend(bytes),
                Err(StreamError::Closed) => {
                    self.stream.take();
                    self.trailers = self.body.take().map(IncomingBody::finish);
                }
                Err(error) => return Err(stream_error(error)),
            }
        }
        let trailers = self
            .trailers
            .as_ref()
            .ok_or_else(|| ClientError::InvalidResponse("response body already consumed".into()))?;
        match trailers.get() {
            None => Ok(Step::Pending(trailers.subscribe())),
            Some(result) => {
                self.trailers.take();
                result.map_err(|()| {
                    ClientError::InvalidResponse("trailers already consumed".into())
                })??;
                Ok(Step::Ready(std::mem::take(&mut self.bytes)))
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/http_client.rs"]
mod tests;
