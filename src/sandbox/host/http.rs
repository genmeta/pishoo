//! Standard WASI HTTP through explicitly granted native resources.
use std::time::Duration;

use ::http::{HeaderMap, HeaderValue, Request, header};
use dhttp_identity::{certificate::OwnerHash, identity::extract_dhttp_subject_key_identifier};
use http_body_util::{BodyExt, StreamBody};
use tower::ServiceExt;
use wasmtime_wasi_http::{Error as HttpError, RequestOptions, WasiBody, WasiHttpHooks};

use super::{
    super::Outgoing,
    target::{Target, classify},
};
use crate::routes::signatures;
use jade_waz::archive::Network;

impl WasiHttpHooks for Outgoing {
    fn p2_outgoing_body_buffer_chunks(&mut self) -> usize {
        2
    }
    fn p2_outgoing_body_chunk_size(&mut self) -> usize {
        16 * 1024
    }

    fn send_request(
        &mut self,
        mut request: Request<WasiBody>,
        options: Option<RequestOptions>,
        response_done: Box<dyn Future<Output = Result<(), HttpError>> + Send>,
    ) -> Box<
        dyn Future<
                Output = Result<
                    (
                        http::Response<WasiBody>,
                        Box<dyn Future<Output = Result<(), HttpError>> + Send>,
                    ),
                    HttpError,
                >,
            > + Send,
    > {
        let resources = match self {
            #[cfg(test)]
            Self::Probe(probe) => return probe.send_request(request, options, response_done),
            Self::Granted {
                endpoint,
                profile,
                api,
                source,
                invocation,
            } => Some((
                endpoint.clone(),
                profile.clone(),
                api.clone(),
                source.clone(),
                invocation.clone(),
            )),
            Self::Denied => None,
        };
        Box::new(async move {
            let (endpoint, profile, api, source, invocation) =
                resources.ok_or(HttpError::HttpRequestDenied)?;
            let config = options.unwrap_or_default();
            let local_name = endpoint.name().ok_or(HttpError::HttpRequestDenied)?;
            let network = match source.as_deref() {
                Some(lib) => &lib.release.network,
                // Direct transport fixtures have no guest invocation.
                #[cfg(test)]
                None => &Network::Legacy,
                #[cfg(not(test))]
                None => return Err(HttpError::HttpRequestDenied),
            };
            if network != &Network::Legacy {
                // Only the loaded, identity-bound release can use explicit addressing.
                let bound = source
                    .as_ref()
                    .and_then(|lib| lib.network_source.as_ref())
                    .ok_or(HttpError::HttpRequestDenied)?;
                if !crate::package::network_enabled()
                    || bound.profile.name() != local_name
                    || profile
                        .as_ref()
                        .is_none_or(|p| p.path() != bound.profile.path())
                    || invocation.as_ref().is_none_or(|ctx| {
                        ctx.cancelled.is_cancelled() || ctx.identity.local.name != local_name
                    })
                {
                    return Err(HttpError::HttpRequestDenied);
                }
            }
            let (target, sequence, local_target) =
                match classify(request.uri(), network, local_name)? {
                    Target::Local(seq) => (local_name.to_owned(), seq, true),
                    Target::Peer(name, seq) => (name, seq, false),
                    Target::Http(origin) => {
                        let lib = source.ok_or(HttpError::HttpRequestDenied)?;
                        let context = invocation.ok_or(HttpError::HttpRequestDenied)?;
                        let source = lib
                            .network_source
                            .as_ref()
                            .ok_or(HttpError::HttpRequestDenied)?;
                        return lib
                            .runtime
                            .network
                            .outgoing(source, context, origin, request, config, response_done)
                            .await;
                    }
                };
            let canonical = if let Some(sequence) = sequence {
                if local_target {
                    let local = endpoint
                        .local_authority()
                        .map_err(network_error)?
                        .ok_or(HttpError::TlsCertificateError)?;
                    let ski = extract_dhttp_subject_key_identifier(local.certificates())
                        .map_err(|_| HttpError::TlsCertificateError)?;
                    if ski.chain().sequence() != sequence {
                        return Err(HttpError::TlsCertificateError);
                    }
                }
                format!("{target}:{}", sequence.get())
            } else {
                target.clone()
            };
            let mut parts = request.uri().clone().into_parts();
            parts.authority = Some(
                canonical
                    .parse()
                    .map_err(|_| HttpError::HttpRequestUriInvalid)?,
            );
            *request.uri_mut() =
                ::http::Uri::from_parts(parts).map_err(|_| HttpError::HttpRequestUriInvalid)?;
            if request.headers().contains_key(header::TRAILER) {
                return Err(HttpError::HttpProtocolError);
            }
            if request.headers().contains_key(signatures::SIGN)
                || request.headers().contains_key(signatures::AS)
            {
                return Err(HttpError::HttpRequestDenied);
            }
            let expected = take_control_header(request.headers_mut(), "pishoo-expect-subject")?
                .map(|value| parse_owner(&value))
                .transpose()?;
            signatures::clear(request.headers_mut());
            clean_headers(request.headers_mut());
            let stream_requested = request
                .headers()
                .get_all(header::ACCEPT)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .any(crate::routes::accepts_events);
            request.extensions_mut().clear();
            if local_target && let Some(source) = source {
                request.extensions_mut().insert(source);
            }
            let waiting = request
                .headers()
                .get("if-reviewed")
                .is_some_and(|value| value == "waiting");
            let connect = timeout(config.connect_timeout, 10, 30);
            let first = timeout(
                config.first_byte_timeout,
                15,
                if waiting { 300 } else { 30 },
            );
            let upload_idle = timeout(config.between_bytes_timeout, 30, 60);
            let (parts, mut body) = request.into_parts();
            let frames = async_stream::try_stream! {
                let mut bytes = 0usize;
                while let Some(frame) = tokio::time::timeout(upload_idle, body.frame()).await
                    .map_err(|_| HttpError::ConnectionTimeout)? {
                    let frame = frame?;
                    let data = frame.into_data().map_err(|_| HttpError::HttpProtocolError)?;
                    bytes = bytes.saturating_add(data.len());
                    if bytes > 20 * 1024 * 1024 {
                        Err(HttpError::HttpRequestBodySize(None))?;
                    }
                    yield http_body::Frame::data(data);
                }
            };
            let request: Request<WasiBody> =
                Request::from_parts(parts, StreamBody::new(Box::pin(frames)).boxed_unsync());

            let (response, worker) = if local_target {
                if let Some(expected) = expected {
                    let local = endpoint
                        .local_authority()
                        .map_err(network_error)?
                        .ok_or(HttpError::TlsCertificateError)?;
                    let ski = extract_dhttp_subject_key_identifier(local.certificates())
                        .map_err(|_| HttpError::TlsCertificateError)?;
                    if ski.owner_hash() != &expected {
                        return Err(HttpError::TlsCertificateError);
                    }
                }
                let response =
                    tokio::time::timeout(first, api.oneshot(request.map(axum::body::Body::new)))
                        .await
                        .map_err(|_| HttpError::HttpResponseTimeout)?
                        .unwrap_or_else(|never| match never {});
                let response = response.map(|body| {
                    body.map_err(|error| HttpError::InternalError(Some(error.to_string())))
                        .boxed_unsync()
                });
                (response, None)
            } else {
                let current = profile
                    .as_ref()
                    .map(|profile| crate::contact::bound_subject(profile, &target))
                    .transpose()
                    .map_err(|error| HttpError::InternalError(Some(error.to_string())))?
                    .flatten();
                let current = current
                    .as_deref()
                    .map(OwnerHash::try_from)
                    .transpose()
                    .map_err(|_| HttpError::HttpRequestDenied)?;
                if current
                    .as_ref()
                    .zip(expected.as_ref())
                    .is_some_and(|(bound, expected)| bound != expected)
                {
                    return Err(HttpError::TlsCertificateError);
                }
                let (mut parts, body) = request.into_parts();
                parts.headers.insert(
                    header::HOST,
                    parts
                        .uri
                        .authority()
                        .unwrap()
                        .as_str()
                        .parse()
                        .map_err(|_| HttpError::HttpRequestUriInvalid)?,
                );
                if let Some(owner) = expected.or(current) {
                    parts.extensions.insert(owner);
                }
                let (sending, response) = tokio::time::timeout(
                    connect,
                    endpoint.exchange(Request::from_parts(parts, body)),
                )
                .await
                .map_err(|_| HttpError::ConnectionTimeout)?
                .map_err(network_error)?;
                let upload = wasmtime_wasi::runtime::spawn(async move {
                    if let Err(error) = sending.await {
                        tracing::warn!(%error, "WASI DHTTP upload stopped");
                    }
                });
                let response = tokio::time::timeout(first, response)
                    .await
                    .map_err(|_| HttpError::HttpResponseTimeout)?
                    .map_err(network_error)?;
                (
                    response.map(|body| {
                        body.map_err(|error| HttpError::InternalError(Some(error.to_string())))
                            .boxed_unsync()
                    }),
                    Some(upload),
                )
            };
            let streaming = stream_requested
                && response.status().is_success()
                && response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(crate::routes::event_stream_content_type);
            let (mut parts, mut body) = response.into_parts();
            clean_headers(&mut parts.headers);
            let idle = timeout(
                config.between_bytes_timeout,
                if streaming { 45 } else { 30 },
                60,
            );
            let frames = async_stream::try_stream! {
                let mut bytes = 0usize;
                while let Some(frame) = tokio::time::timeout(idle, body.frame()).await
                    .map_err(|_| HttpError::HttpResponseTimeout)? {
                    let frame = frame?;
                    if let Some(data) = frame.data_ref() {
                        bytes = bytes.saturating_add(data.len());
                        if bytes > 1024 * 1024 * 1024 {
                            Err(HttpError::HttpResponseBodySize(None))?;
                        }
                    }
                    yield frame;
                }
            };
            let completion = Box::new(async move {
                // Keep the transport upload owned until completion or cancellation.
                if let Some(worker) = worker {
                    worker.await;
                }
                Box::into_pin(response_done).await
            })
                as Box<dyn Future<Output = Result<(), HttpError>> + Send>;
            Ok((
                http::Response::from_parts(parts, StreamBody::new(Box::pin(frames)).boxed_unsync()),
                completion,
            ))
        })
    }
}

fn take_control_header(
    headers: &mut HeaderMap,
    name: &'static str,
) -> Result<Option<HeaderValue>, HttpError> {
    if headers.get_all(name).iter().count() > 1 {
        return Err(HttpError::HttpRequestDenied);
    }
    Ok(headers.remove(name))
}

fn parse_owner(value: &HeaderValue) -> Result<OwnerHash, HttpError> {
    let value = value.to_str().map_err(|_| HttpError::HttpRequestDenied)?;
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(HttpError::HttpRequestDenied);
    }
    OwnerHash::try_from(value).map_err(|_| HttpError::HttpRequestDenied)
}

fn timeout(value: Option<Duration>, default: u64, maximum: u64) -> Duration {
    value
        .unwrap_or(Duration::from_secs(default))
        .min(Duration::from_secs(maximum))
}

// Reserve WASI's TlsCertificateError for DHTTP subject pinning failures.
// The SDK exposes this specific result as ClientError::TlsSubjectMismatch.
fn network_error(error: dhttp::Error) -> HttpError {
    use std::io::ErrorKind;
    if matches!(error, dhttp::Error::RemoteIdentityChanged) {
        return HttpError::TlsCertificateError;
    }
    // The pinned DHTTP transport carries resolver failures in the QUIC close
    // reason. Other NoViablePath failures lack this resolver marker.
    if let dhttp::Error::Quic(source) = &error
        && source.to_string().contains(", reason: DNS lookup for ")
    {
        return HttpError::DnsError {
            rcode: None,
            info_code: None,
        };
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            match io.kind() {
                ErrorKind::TimedOut => return HttpError::ConnectionTimeout,
                ErrorKind::ConnectionRefused => return HttpError::ConnectionRefused,
                ErrorKind::NotFound => {
                    return HttpError::DnsError {
                        rcode: None,
                        info_code: None,
                    };
                }
                _ => {}
            }
        }
        source = cause.source();
    }
    HttpError::InternalError(Some(error.to_string()))
}

fn clean_headers(headers: &mut ::http::HeaderMap) {
    let named = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse::<::http::HeaderName>().ok())
        .collect::<Vec<_>>();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "pishoo-source-lib",
        "pishoo-member-history",
        "pishoo-stream-response",
        "pishoo-expect-subject",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}
