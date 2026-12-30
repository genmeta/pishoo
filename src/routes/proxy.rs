use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures::{FutureExt, future::FusedFuture};
use http::{HeaderValue, Method, Request, StatusCode, Version, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{BodyExt, StreamBody};
use hyper_util::rt::TokioIo;
use sha1::{Digest, Sha1};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{oneshot, watch},
    time::{Instant, timeout_at},
};
use tokio_util::task::AbortOnDropHandle;

use crate::{Body, Error, Result, setup::ProxyLocation};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const RESPONSE_IDLE: Duration = Duration::from_secs(300);

// Hyper owns the request body. The header waiter only observes progress
// and can signal a final refusal, without locking the body across polls.
struct TrackedUpload {
    body: Option<Body>,
    progress: watch::Sender<Instant>,
    reject: Option<oneshot::Receiver<()>>,
}

impl HttpBody for TrackedUpload {
    type Data = bytes::Bytes;
    type Error = dhttp::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(reject) = &mut self.reject
            && let Poll::Ready(result) = Pin::new(reject).poll(cx)
        {
            self.reject = None;
            if result.is_ok() {
                self.body.take();
            }
        }
        let Some(body) = self.body.as_mut() else {
            // Faking EOF on an incomplete fixed-length request truncates
            // the rejection. Its response owns the driver until EOF/drop.
            return Poll::Pending;
        };
        let next = Pin::new(body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &next
            && frame.data_ref().is_some_and(|data| !data.is_empty())
            && self.reject.is_some()
        {
            let now = Instant::now();
            if now < *self.progress.borrow() + RESPONSE_IDLE {
                self.progress.send_replace(now);
            }
        }
        next
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_some_and(HttpBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.body
            .as_ref()
            .map(HttpBody::size_hint)
            .unwrap_or_default()
    }
}

// A clean response EOF and a downstream cancellation are different events.
// Only an early success may leave a live upload after the response ends.
struct ForwardBody {
    inner: hyper::body::Incoming,
    driver: Option<AbortOnDropHandle<()>>,
    continue_upload: bool,
}

impl ForwardBody {
    fn finish(&mut self) {
        if let Some(driver) = self.driver.take()
            && self.continue_upload
        {
            // The one-shot connection exits on upload EOF, disconnect or error.
            drop(driver.detach());
        }
    }
}

impl HttpBody for ForwardBody {
    type Data = bytes::Bytes;
    type Error = dhttp::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let next = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
        match next {
            Some(Err(error)) => {
                self.driver.take();
                Poll::Ready(Some(Err(Box::new(error))))
            }
            frame => {
                if frame.is_none()
                    || self.inner.is_end_stream()
                    || matches!(&frame, Some(Ok(frame)) if frame.is_trailers())
                {
                    self.finish();
                }
                Poll::Ready(frame.map(|item| item.map_err(Into::into)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl ProxyLocation {
    pub(super) fn log_path(&self) -> &str {
        // An exact match would otherwise record the entire request path.
        if self.location.starts_with("= ") {
            "/[exact]"
        } else {
            &self.location
        }
    }
}

struct ExternalAuthority {
    host: HeaderValue,
    forwarded_host: HeaderValue,
}

fn external_authority(request: &Request<Body>) -> Result<Option<ExternalAuthority>> {
    // A local service invocation has no external origin to advertise.
    let Some(handshake) = request.extensions().get::<dhttp::HandshakeSummary>() else {
        return Ok(None);
    };
    let local = handshake.local.as_ref().ok_or(Error::MissingHandshake)?;
    let uri = request.uri();
    let authority = uri.authority().ok_or(Error::IdentityMismatch)?;
    let host = authority.host();
    if uri.scheme_str() != Some("https")
        || authority.as_str().contains('@')
        || !host
            .strip_suffix('.')
            .unwrap_or(host)
            .eq_ignore_ascii_case(local.name())
    {
        return Err(Error::IdentityMismatch);
    }
    // Only X-Forwarded-Host carries a DHttp certificate sequence. An HTTP
    // upstream would interpret that suffix as a TCP port in Host.
    let host: HeaderValue = local.name().parse().map_err(|_| Error::IdentityMismatch)?;
    let forwarded_host = if let Some((_, sequence)) = authority.as_str().split_once(':') {
        let ski =
            dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
                .map_err(|_| Error::IdentityMismatch)?;
        let verified = ski.chain().sequence().get().to_string();
        if sequence != verified {
            return Err(Error::IdentityMismatch);
        }
        format!("{}:{verified}", local.name())
            .parse()
            .map_err(|_| Error::IdentityMismatch)?
    } else {
        host.clone()
    };
    Ok(Some(ExternalAuthority {
        host,
        forwarded_host,
    }))
}

fn is_forwarding_field(name: &http::HeaderName) -> bool {
    // CGI-style upstreams merge underscores and hyphens in field names.
    let mut parts = name.as_str().splitn(3, ['-', '_']);
    name == "forwarded"
        || (parts.next() == Some("x")
            && parts.next() == Some("forwarded")
            && parts.next().is_some())
}

fn prepare_proxy_headers(request: &mut Request<Body>) -> Result<Option<HeaderValue>> {
    let external = external_authority(request)?;
    let headers = request.headers_mut();
    // Hyper's HTTP/1 encoder uses Trailer as an allowlist for outgoing frames.
    // Keep unrelated end-to-end trailers while excluding forged late headers.
    if headers.contains_key(header::TRAILER) {
        let named = field_names(headers, header::CONNECTION)
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        let trailers = field_names(headers, header::TRAILER);
        headers.remove(header::TRAILER);
        let allowed = trailers
            .iter()
            .filter(|&name| {
                !is_forwarding_field(name)
                    && !HOP_FIELDS.contains(&name.as_str())
                    && !named.contains(name)
                    && !matches!(
                        *name,
                        header::TRAILER | header::HOST | header::CONTENT_LENGTH
                    )
            })
            .map(http::HeaderName::as_str)
            .collect::<Vec<_>>();
        if !allowed.is_empty() {
            let value = allowed
                .join(", ")
                .parse()
                .map_err(|_| Error::BadRequest("invalid trailer declaration".into()))?;
            headers.insert(header::TRAILER, value);
        }
    }
    clean_hop_headers(headers);
    let forwarded = headers
        .keys()
        .filter(|name| is_forwarding_field(name))
        .cloned()
        .collect::<Vec<_>>();
    for name in forwarded {
        headers.remove(name);
    }
    Ok(external.map(|authority| {
        headers.insert("x-forwarded-host", authority.forwarded_host);
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        authority.host
    }))
}

pub(crate) async fn proxy(
    route: ProxyLocation,
    mut request: Request<Body>,
) -> Result<http::Response<Body>> {
    // h3x carries the validated :protocol pseudo-header in this native extension.
    let websocket = request.method() == Method::CONNECT
        && request
            .extensions()
            .get::<Arc<str>>()
            .is_some_and(|p| p.as_ref() == "websocket");
    if websocket
        && (request
            .headers()
            .get("sec-websocket-version")
            .is_none_or(|v| v != "13")
            || request.headers().contains_key(header::TRAILER))
    {
        return Err(Error::BadRequest(
            "WebSocket requires version 13 and no trailers".into(),
        ));
    }
    let external_host = prepare_proxy_headers(&mut request)?;
    let offered = websocket.then(|| request.headers().clone());
    let upload = websocket.then(|| std::mem::take(request.body_mut()));
    *request.uri_mut() = proxy_uri(&route, request.uri())?;
    let authority = request
        .uri()
        .authority()
        .ok_or_else(|| Error::BadRequest("invalid proxy authority".into()))?;
    let address = authority
        .as_str()
        .parse::<SocketAddr>()
        .map_err(|_| Error::BadRequest("invalid proxy address".into()))?;
    if request.uri().scheme_str() != Some("http") || !address.ip().is_loopback() {
        return Err(Error::BadRequest(
            "proxy target must be local HTTP/TCP".into(),
        ));
    }
    let host = match external_host {
        Some(host) => host,
        None => authority
            .as_str()
            .parse()
            .map_err(|_| Error::BadRequest("invalid proxy authority".into()))?,
    };
    let path = request
        .uri()
        .path_and_query()
        .map(|path| path.as_str())
        .unwrap_or("/")
        .parse()
        .map_err(|_| Error::BadRequest("invalid upstream path".into()))?;
    *request.uri_mut() = path;
    *request.version_mut() = Version::HTTP_11;
    request.extensions_mut().clear();
    request.headers_mut().insert(header::HOST, host);

    let key = if websocket {
        *request.method_mut() = Method::GET;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e)))?;
        let key = STANDARD.encode(nonce);
        let headers = request.headers_mut();
        headers.remove(header::CONTENT_LENGTH);
        headers.remove("sec-websocket-accept");
        headers.insert(header::CONNECTION, "Upgrade".parse().unwrap());
        headers.insert(header::UPGRADE, "websocket".parse().unwrap());
        headers.insert("sec-websocket-version", "13".parse().unwrap());
        headers.insert("sec-websocket-key", key.parse().unwrap());
        Some(key)
    } else {
        None
    };

    // The configured mount prefix is safe to report locally. Never log the
    // request URI, which can contain credentials in its suffix or query.
    let deadline = |stage: &'static str, since: Instant, limit: Duration| {
        tracing::warn!(%address, mount = route.log_path(), stage,
            elapsed_ms = since.elapsed().as_millis(), limit_ms = limit.as_millis(),
            status = 504, "local proxy timeout");
        Error::Deadline
    };
    let connecting = Instant::now();
    let connect = async {
        let stream = TcpStream::connect(address).await?;
        hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
            .map_err(std::io::Error::other)
    };
    let (mut sender, connection) = tokio::time::timeout(HANDSHAKE_TIMEOUT, connect)
        .await
        .map_err(|_| deadline("connect", connecting, HANDSHAKE_TIMEOUT))??;
    let driver = AbortOnDropHandle::new(tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%error, "local proxy connection ended");
        }
    }));

    let started = Instant::now();
    let upgrade_by = started + HANDSHAKE_TIMEOUT;
    let progress = (!websocket && !request.body().is_end_stream()).then(|| {
        let (progress, observed) = watch::channel(started);
        let (reject, signal) = oneshot::channel();
        *request.body_mut() = TrackedUpload {
            body: Some(std::mem::take(request.body_mut())),
            progress,
            reject: Some(signal),
        }
        .boxed_unsync();
        (observed, reject)
    });
    let (stage, limit) = if websocket {
        ("websocket_handshake", HANDSHAKE_TIMEOUT)
    } else {
        ("response_headers", RESPONSE_IDLE)
    };
    let pending = sender.send_request(request);
    tokio::pin!(pending);
    // Recheck the timestamp only on expiry, without waking the waiter
    // for every frame. Keep the original request future throughout.
    let mut expires = started + limit;
    let mut response = loop {
        if let Ok(result) = timeout_at(expires, &mut pending).await {
            break result.map_err(|error| Error::Io(std::io::Error::other(error)))?;
        }
        if let Some((observed, _)) = &progress {
            expires = *observed.borrow() + limit;
        }
        if expires <= Instant::now() {
            if websocket {
                return Err(deadline(stage, started, limit));
            }
            tracing::warn!(%address, mount = route.log_path(), stage,
                idle_ms = (expires - limit).elapsed().as_millis(), limit_ms = limit.as_millis(),
                status = 504, "local proxy timeout");
            return Err(Error::Deadline);
        }
    };
    let continue_upload = response.status().is_success() && progress.is_some();
    if response.status().is_client_error() || response.status().is_server_error() {
        if let Some((_, reject)) = progress {
            let _ = reject.send(());
        }
        tracing::debug!(%address, mount = route.log_path(), stage = "upstream_response",
            status = response.status().as_u16(), elapsed_ms = started.elapsed().as_millis(),
            "local proxy received upstream response");
    }
    let forward = move |inner| {
        let mut body = ForwardBody {
            inner,
            driver: Some(driver),
            continue_upload,
        };
        if body.is_end_stream() {
            body.finish();
        }
        body.boxed_unsync()
    };
    if let (Some(key), Some(offered), Some(upload)) = (key, offered, upload) {
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            if response.status().is_success() {
                return Err(Error::Io(std::io::Error::other(
                    "upstream did not upgrade WebSocket",
                )));
            }
            // A rejected handshake remains an ordinary HTTP response, including its body.
            clean_hop_headers(response.headers_mut());
            return Ok(response.map(forward));
        }
        let accept = STANDARD.encode(Sha1::digest(format!(
            "{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        )));
        if !header_token(response.headers(), header::CONNECTION, "upgrade")
            || !header_token(response.headers(), header::UPGRADE, "websocket")
            || response
                .headers()
                .get_all("sec-websocket-accept")
                .iter()
                .count()
                != 1
            || response
                .headers()
                .get("sec-websocket-accept")
                .is_none_or(|v| v.as_bytes() != accept.as_bytes())
        {
            return Err(Error::Io(std::io::Error::other(
                "invalid upstream WebSocket handshake",
            )));
        }
        if let Some(protocol) = response.headers().get("sec-websocket-protocol") {
            let protocol = protocol
                .to_str()
                .map_err(|e| Error::Io(std::io::Error::other(e)))?;
            if protocol.is_empty()
                || protocol.contains(',')
                || response
                    .headers()
                    .get_all("sec-websocket-protocol")
                    .iter()
                    .count()
                    != 1
                || !offered
                    .get_all("sec-websocket-protocol")
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .flat_map(|v| v.split(','))
                    .any(|value| value.trim() == protocol)
            {
                return Err(Error::Io(std::io::Error::other(
                    "unoffered upstream WebSocket protocol",
                )));
            }
        }
        let upstream = timeout_at(upgrade_by, hyper::upgrade::on(&mut response))
            .await
            .map_err(|_| deadline("websocket_upgrade", started, HANDSHAKE_TIMEOUT))?
            .map_err(|e| Error::Io(std::io::Error::other(e)))?;
        clean_hop_headers(response.headers_mut());
        response.headers_mut().remove("sec-websocket-accept");
        response.headers_mut().remove(header::CONTENT_LENGTH);
        *response.status_mut() = StatusCode::OK;
        return Ok(response.map(|_| websocket_body(upstream, upload, address)));
    }
    clean_hop_headers(response.headers_mut());
    Ok(response.map(forward))
}

fn header_token(headers: &http::HeaderMap, name: http::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case(token))
}

fn websocket_body(
    upstream: hyper::upgrade::Upgraded,
    mut upload: Body,
    address: SocketAddr,
) -> Body {
    static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);
    let session = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
    let started = tokio::time::Instant::now();
    tracing::debug!(session, %address, "WebSocket tunnel opened");
    let mut end = scopeguard::guard("response_dropped", move |reason| {
        tracing::debug!(
            session, %address, reason,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "WebSocket tunnel ended"
        );
    });
    // The response owns both directions. Drop, EOF and I/O errors release the
    // upstream and native request body without a separate task or cancellation signal.
    let stream = async_stream::try_stream! {
        let (mut reader, mut writer) = tokio::io::split(TokioIo::new(upstream));
        let sending = async move {
            while let Some(frame) = upload.frame().await {
                let frame = frame.inspect_err(|_| {
                    tracing::debug!(session, "WebSocket request body failed");
                })?;
                let bytes = frame.into_data().map_err(|_| -> dhttp::BoxError {
                    Box::new(std::io::Error::other("WebSocket DATA cannot contain trailers"))
                })?;
                writer.write_all(&bytes).await?;
                // Flush small heartbeat frames while the stream stays open.
                writer.flush().await?;
                tracing::trace!(session, bytes = bytes.len(), "WebSocket to upstream");
            }
            tracing::debug!(session, "WebSocket request body reached EOF");
            writer.shutdown().await?;
            Ok::<_, dhttp::BoxError>(())
        }.fuse();
        tokio::pin!(sending);
        let mut buffer = [0u8; 16 * 1024];
        loop {
            let event = tokio::select! {
                result = &mut sending, if !sending.is_terminated() => result
                    .inspect_err(|_| *end = "upload_error")
                    .map(|_| None),
                result = reader.read(&mut buffer) => result
                    .inspect_err(|_| *end = "upstream_read_error")
                    .map(Some).map_err(|e| Box::new(e) as dhttp::BoxError),
            };
            if let Some(count) = event? {
                if count == 0 {
                    *end = "upstream_eof";
                    break;
                }
                tracing::trace!(session, bytes = count, "WebSocket from upstream");
                yield Frame::data(bytes::Bytes::copy_from_slice(&buffer[..count]));
            }
        }
    };
    StreamBody::new(stream).boxed_unsync()
}

pub(super) fn proxy_uri(route: &ProxyLocation, uri: &http::Uri) -> Result<http::Uri> {
    let mut parts = http::uri::Parts::default();
    parts.scheme = route.proxy_pass.scheme.clone();
    parts.authority = route.proxy_pass.authority.clone();
    parts.path_and_query = route.proxy_pass.path_and_query.clone();
    let path = if let Some(base) = &parts.path_and_query {
        let suffix = if route.location.starts_with("= ") {
            ""
        } else {
            uri.path()
                .strip_prefix(&route.location)
                .ok_or(Error::RouteNotFound)?
        };
        format!("{}{suffix}", base.path())
    } else {
        uri.path().to_owned()
    };
    let path = match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path,
    };
    parts.path_and_query = Some(
        path.parse()
            .map_err(|_| Error::BadRequest("invalid upstream path".into()))?,
    );
    http::Uri::from_parts(parts).map_err(|_| Error::BadRequest("invalid upstream URI".into()))
}

const HOP_FIELDS: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "transfer-encoding",
    "upgrade",
];

fn field_names(headers: &http::HeaderMap, field: http::HeaderName) -> Vec<http::HeaderName> {
    headers
        .get_all(field)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|s| s.trim().parse::<http::HeaderName>().ok())
        .collect()
}

pub(super) fn clean_hop_headers(headers: &mut http::HeaderMap) {
    for name in field_names(headers, header::CONNECTION) {
        headers.remove(name);
    }
    for name in HOP_FIELDS {
        headers.remove(name);
    }
}
