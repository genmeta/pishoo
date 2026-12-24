//! Establish one connection from a checked socket and retain its peer
//! inspector only for the lifetime of that connection's protocol driver.
use std::{
    future::poll_fn,
    io,
    net::TcpStream as Socket,
    sync::{Arc, Weak},
    time::Duration,
};

use bytes::Bytes;
use futures::future::BoxFuture;
use http::{HeaderValue, Request, Response, Version, header, uri::Scheme};
use http_body::Body;
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use wasmtime_wasi_http::{Error, Result, WasiBody};

use super::{Caller, Grant, Key, credentials, dial, fields, http2};
use Error::{HttpProtocolError as Invalid, HttpRequestDenied as Denied};

type Pending = BoxFuture<'static, Result<Response<WasiBody>>>;

enum Sender {
    Http1(http1::SendRequest<WasiBody>),
    Http2(h2::client::SendRequest<Bytes>),
}

pub(super) struct Connection {
    pub key: Key,
    peer: dial::Peer,
    socket: Weak<Socket>,
    revoked: CancellationToken,
    sender: Sender,
    upload: Weak<super::limits::Exchange>,
}

fn tls_error(error: io::Error) -> Error {
    match error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented) => {
            Error::TlsCertificateError
        }
        Some(rustls::Error::AlertReceived(alert)) => Error::TlsAlertReceived {
            alert_id: Some(u8::from(*alert)),
            alert_message: None,
        },
        Some(_) => Error::TlsProtocolError,
        None => Error::Tls(error),
    }
}

fn drive(socket: Arc<Socket>, revoked: CancellationToken, protocol: impl Future + Send + 'static) {
    tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = revoked.cancelled() => (),
            _ = protocol => (),
        }
        drop(socket);
    });
}

async fn http1<T>(io: T, socket: Arc<Socket>, revoked: CancellationToken) -> Result<Sender>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, protocol) = http1::handshake(TokioIo::new(io)).await?;
    drive(socket, revoked, protocol);
    Ok(Sender::Http1(sender))
}

impl Connection {
    pub(super) async fn open(
        grant: &Grant,
        caller: &Caller,
        key: Key,
        resolver: &impl dial::Resolver,
        budget: Duration,
    ) -> Result<Self> {
        let checked = &grant.checked;
        let (tcp, peer) = checked.connect(resolver, budget).await?;
        // No new resolution, connection, or proxy lookup below this point.
        // A duplicate descriptor lets recheck query the actual live socket
        // after hyper/h2 have taken exclusive ownership of the async I/O.
        let raw = tcp.into_std().map_err(Error::Connect)?;
        let inspect = Arc::new(raw.try_clone().map_err(Error::Connect)?);
        let socket = Arc::downgrade(&inspect);
        let tcp = TcpStream::from_std(raw).map_err(Error::Connect)?;
        let revoked = grant.cancelled.child_token();
        grant.recheck()?;
        let sender = if grant.origin.scheme == Scheme::HTTPS {
            let name = checked.server_name()?;
            let config = match (&key.material, grant.selection()) {
                (Some(p), Some(selection)) => {
                    let (expected, config) = p
                        .tls_config(&selection, caller, checked.method(), checked.path())
                        .map_err(|_| Denied)?;
                    if expected != name {
                        return Err(Denied);
                    }
                    config
                }
                (None, None) => credentials::system_tls().map_err(|_| Error::ConfigurationError)?,
                _ => return Err(Denied),
            };
            let tls = TlsConnector::from(Arc::new(config))
                .connect(name, tcp)
                .await
                .map_err(tls_error)?;
            match tls.get_ref().1.alpn_protocol() {
                Some(b"h2") => {
                    let (sender, protocol) = h2::client::Builder::new()
                        .enable_push(false)
                        .handshake(tls)
                        .await
                        .map_err(|_| Invalid)?;
                    drive(inspect, revoked.clone(), protocol);
                    Sender::Http2(sender)
                }
                None | Some(b"http/1.1") if !grant.http2_only => {
                    http1(tls, inspect, revoked.clone()).await?
                }
                _ => return Err(Error::TlsProtocolError),
            }
        } else {
            http1(tcp, inspect, revoked.clone()).await?
        };
        Ok(Self {
            key,
            peer,
            socket,
            revoked,
            sender,
            upload: Weak::new(),
        })
    }

    pub(super) fn alive(&self) -> bool {
        !self.revoked.is_cancelled()
            && self.socket.strong_count() > 0
            && !matches!(&self.sender, Sender::Http1(sender) if sender.is_closed())
    }

    pub(super) fn available(&self) -> bool {
        match &self.sender {
            Sender::Http1(sender) => {
                sender.is_ready()
                    && self
                        .upload
                        .upgrade()
                        .is_none_or(|e| e.stopped.is_cancelled())
            }
            Sender::Http2(_) => true,
        }
    }

    pub(super) async fn ready(
        &mut self,
        grant: &Grant,
        resolver: &impl dial::Resolver,
        budget: Duration,
        reused: bool,
    ) -> Result<()> {
        match &mut self.sender {
            Sender::Http1(sender) => sender.ready().await?,
            Sender::Http2(sender) => poll_fn(|cx| sender.poll_ready(cx))
                .await
                .map_err(|_| Error::ConnectionTerminated)?,
        }
        if reused {
            let actual = self
                .socket
                .upgrade()
                .ok_or(Error::ConnectionTerminated)?
                .peer_addr()
                .map_err(Error::Connect)?;
            self.peer
                .recheck(&grant.checked, actual, resolver, budget)
                .await?;
        }
        Ok(())
    }

    pub(super) fn dispatch(
        &mut self,
        grant: &Grant,
        caller: &Caller,
        mut request: Request<WasiBody>,
        framing: fields::Framing,
    ) -> Result<Pending> {
        let checked = &grant.checked;
        grant.recheck()?;
        if let Some(p) = &self.key.material {
            p.inject_after_tls(
                &grant.selection().ok_or(Denied)?,
                caller,
                checked.method(),
                checked.path(),
                request.headers_mut(),
            )
            .map_err(|_| Denied)?;
        }
        if self.revoked.is_cancelled() || grant.cancelled.is_cancelled() {
            return Err(Denied);
        }
        let mut request = fields::checked_body(
            request,
            framing,
            self.key.material.clone(),
            matches!(self.sender, Sender::Http2(_)),
        );
        if let Some(exchange) = request.extensions().get::<Arc<super::limits::Exchange>>() {
            if matches!(self.sender, Sender::Http1(_)) {
                exchange.attach(self.revoked.clone())?;
                self.upload = Arc::downgrade(exchange);
            }
            if !request.body().is_end_stream() {
                exchange.progress();
            }
        }
        match &mut self.sender {
            Sender::Http1(sender) => {
                *request.version_mut() = Version::HTTP_11;
                let host = checked.uri().authority().ok_or(Invalid)?.as_str();
                request.headers_mut().insert(
                    header::HOST,
                    HeaderValue::from_str(host).map_err(|_| Invalid)?,
                );
                *request.uri_mut() = checked
                    .uri()
                    .path_and_query()
                    .ok_or(Invalid)?
                    .clone()
                    .into();
                let response = sender.send_request(request);
                Ok(Box::pin(async move {
                    Ok(response
                        .await?
                        .map(|body| body.map_err(Error::Hyper).boxed_unsync()))
                }))
            }
            Sender::Http2(sender) => {
                *request.version_mut() = Version::HTTP_2;
                Ok(Box::pin(http2::dispatch(sender, request)?))
            }
        }
    }
}
