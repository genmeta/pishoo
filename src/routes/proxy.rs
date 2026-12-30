use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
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
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use sha1::{Digest, Sha1};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout_at},
};
use tokio_util::task::AbortOnDropHandle;

use crate::{Body, Error, Result, setup::ProxyLocation};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const RESPONSE_IDLE: Duration = Duration::from_secs(300);

// Share the body only while waiting for headers. A refusal must release the
// incoming stream even when a blocked socket keeps Hyper from polling it.
struct Upload {
    body: Option<Body>,
    deadline: Instant,
}

struct TrackedUpload(Arc<Mutex<Upload>>);

impl Drop for TrackedUpload {
    fn drop(&mut self) {
        // Hyper can finish the upload before the header waiter is done.
        if let Ok(mut upload) = self.0.lock() {
            upload.body.take();
        }
    }
}

impl HttpBody for TrackedUpload {
    type Data = bytes::Bytes;
    type Error = dhttp::BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let mut upload = self.0.lock().unwrap();
        let Some(body) = upload.body.as_mut() else {
            // Faking EOF on an incomplete fixed-length request truncates
            // the rejection. Its response owns the driver until EOF/drop.
            return Poll::Pending;
        };
        let next = Pin::new(body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &next
            && frame.data_ref().is_some_and(|data| !data.is_empty())
        {
            let now = Instant::now();
            if now < upload.deadline {
                upload.deadline = now + RESPONSE_IDLE;
            }
        }
        next
    }

    fn is_end_stream(&self) -> bool {
        let upload = self.0.lock().unwrap();
        upload.body.as_ref().is_some_and(HttpBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let upload = self.0.lock().unwrap();
        upload
            .body
            .as_ref()
            .map(HttpBody::size_hint)
            .unwrap_or_default()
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

fn external_authority(request: &Request<Body>) -> Result<Option<(HeaderValue, HeaderValue)>> {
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
    Ok(Some((host, forwarded_host)))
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

    Ok(external.map(|(host, forwarded_host)| {
        headers.insert("x-forwarded-host", forwarded_host);
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        host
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
    let upstream = proxy_uri(&route, request.uri())?;
    let authority = upstream
        .authority()
        .ok_or_else(|| Error::BadRequest("invalid proxy authority".into()))?;
    let address = authority
        .as_str()
        .parse::<SocketAddr>()
        .map_err(|_| Error::BadRequest("invalid proxy address".into()))?;
    if upstream.scheme_str() != Some("http") || !address.ip().is_loopback() {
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
    *request.uri_mut() = upstream
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .parse()
        .map_err(|_| Error::BadRequest("invalid upstream path".into()))?;
    *request.version_mut() = Version::HTTP_11;
    request.extensions_mut().clear();
    request.headers_mut().insert(header::HOST, host);

    let upgrade = if websocket {
        let offered = request.headers().clone();
        let upload = std::mem::take(request.body_mut());
        *request.method_mut() = Method::GET;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(std::io::Error::other)?;
        let key = STANDARD.encode(nonce);
        let headers = request.headers_mut();
        headers.remove(header::CONTENT_LENGTH);
        headers.remove("sec-websocket-accept");
        headers.insert(header::CONNECTION, "Upgrade".parse().unwrap());
        headers.insert(header::UPGRADE, "websocket".parse().unwrap());
        headers.insert("sec-websocket-version", "13".parse().unwrap());
        headers.insert("sec-websocket-key", key.parse().unwrap());
        Some((key, offered, upload))
    } else {
        None
    };

    // The configured mount prefix is safe to report locally. Never log the
    // request URI, which can contain credentials in its suffix or query.
    let handshake_timeout = |stage: &'static str, since: Instant| {
        tracing::warn!(%address, mount = route.log_path(), stage,
            elapsed_ms = since.elapsed().as_millis(), limit_ms = HANDSHAKE_TIMEOUT.as_millis(),
            status = 504, "local proxy timeout");
        Error::Deadline
    };
    let connecting = Instant::now();
    let connect = async {
        let stream = TcpStream::connect(address).await?;
        http1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
            .map_err(std::io::Error::other)
    };
    let (mut sender, connection) = tokio::time::timeout(HANDSHAKE_TIMEOUT, connect)
        .await
        .map_err(|_| handshake_timeout("connect", connecting))??;
    let driver = AbortOnDropHandle::new(tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%error, "local proxy connection ended");
        }
    }));

    let started = Instant::now();
    let upgrade_by = started + HANDSHAKE_TIMEOUT;
    let (mut response, continue_upload) = if upgrade.is_some() {
        let response = timeout_at(upgrade_by, sender.send_request(request))
            .await
            .map_err(|_| handshake_timeout("websocket_handshake", started))?
            .map_err(std::io::Error::other)?;
        (response, false)
    } else {
        send_http(sender, request, address, route.log_path()).await?
    };
    if response.status().is_client_error() || response.status().is_server_error() {
        tracing::debug!(%address, mount = route.log_path(), stage = "upstream_response",
            status = response.status().as_u16(), elapsed_ms = started.elapsed().as_millis(),
            "local proxy received upstream response");
    }
    if let Some((key, offered, upload)) = upgrade {
        if response.status().is_success() {
            return Err(Error::Io(std::io::Error::other(
                "upstream did not upgrade WebSocket",
            )));
        }
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            validate_upgrade(response.headers(), &key, &offered)?;
            let upstream = timeout_at(upgrade_by, hyper::upgrade::on(&mut response))
                .await
                .map_err(|_| handshake_timeout("websocket_upgrade", started))?
                .map_err(std::io::Error::other)?;
            clean_hop_headers(response.headers_mut());
            response.headers_mut().remove("sec-websocket-accept");
            response.headers_mut().remove(header::CONTENT_LENGTH);
            *response.status_mut() = StatusCode::OK;
            return Ok(response.map(|_| websocket_body(upstream, upload, address)));
        }
    }
    // An upstream handshake rejection is also an ordinary HTTP response.
    clean_hop_headers(response.headers_mut());
    Ok(response.map(|mut body| {
        // HEAD and 204 may never be polled.
        if body.is_end_stream() {
            if continue_upload {
                drop(driver.detach());
            }
            return Body::default();
        }
        // Dropping the stream aborts the driver. Only detach after a clean
        // end, before handing off a final data frame or trailers.
        let frames = async_stream::stream! {
            let last = loop {
                match body.frame().await {
                    Some(Ok(frame)) if !body.is_end_stream() && !frame.is_trailers() => yield Ok(frame),
                    last => break last,
                }
            };
            if continue_upload && !matches!(last, Some(Err(_))) {
                drop(driver.detach());
            } else {
                drop(driver);
            }
            if let Some(frame) = last {
                yield frame;
            }
        };
        StreamBody::new(frames).map_err(Into::into).boxed_unsync()
    }))
}

async fn send_http(
    mut sender: http1::SendRequest<Body>,
    mut request: Request<Body>,
    address: SocketAddr,
    mount: &str,
) -> Result<(http::Response<hyper::body::Incoming>, bool)> {
    let mut expires = Instant::now() + RESPONSE_IDLE;
    let tracked = (!request.body().is_end_stream()).then(|| {
        let upload = Arc::new(Mutex::new(Upload {
            body: Some(std::mem::take(request.body_mut())),
            deadline: expires,
        }));
        *request.body_mut() = TrackedUpload(upload.clone()).boxed_unsync();
        upload
    });
    let pending = sender.send_request(request);
    tokio::pin!(pending);
    // Recheck progress only on expiry. Never dispatch the request twice.
    let response = loop {
        if let Ok(result) = timeout_at(expires, &mut pending).await {
            break result.map_err(std::io::Error::other)?;
        }
        if let Some(upload) = &tracked {
            expires = upload.lock().unwrap().deadline;
        }
        if expires <= Instant::now() {
            tracing::warn!(%address, mount, stage = "response_headers",
                idle_ms = (expires - RESPONSE_IDLE).elapsed().as_millis(),
                limit_ms = RESPONSE_IDLE.as_millis(), status = 504, "local proxy timeout");
            return Err(Error::Deadline);
        }
    };
    let status = response.status();
    let continue_upload = status.is_success() && tracked.is_some();
    if (status.is_client_error() || status.is_server_error())
        && let Some(upload) = tracked
    {
        upload.lock().unwrap().body.take();
    }
    Ok((response, continue_upload))
}

fn validate_upgrade(headers: &http::HeaderMap, key: &str, offered: &http::HeaderMap) -> Result<()> {
    let accept = STANDARD.encode(Sha1::digest(format!(
        "{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    )));
    if !header_token(headers, header::CONNECTION, "upgrade")
        || !header_token(headers, header::UPGRADE, "websocket")
        || headers.get_all("sec-websocket-accept").iter().count() != 1
        || headers
            .get("sec-websocket-accept")
            .is_none_or(|v| v.as_bytes() != accept.as_bytes())
    {
        return Err(Error::Io(std::io::Error::other(
            "invalid upstream WebSocket handshake",
        )));
    }
    if let Some(protocol) = headers.get("sec-websocket-protocol") {
        let protocol = protocol.to_str().map_err(std::io::Error::other)?;
        if protocol.is_empty()
            || protocol.contains(',')
            || headers.get_all("sec-websocket-protocol").iter().count() != 1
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
    Ok(())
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
    let started = Instant::now();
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
            let count = tokio::select! {
                result = &mut sending, if !sending.is_terminated() => match result {
                    Ok(()) => continue,
                    Err(error) => { *end = "upload_error"; Err(error) }
                },
                result = reader.read(&mut buffer) => result
                    .inspect_err(|_| *end = "upstream_read_error").map_err(Into::into),
            }?;
            if count == 0 {
                *end = "upstream_eof";
                break;
            }
            tracing::trace!(session, bytes = count, "WebSocket from upstream");
            yield Frame::data(bytes::Bytes::copy_from_slice(&buffer[..count]));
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
