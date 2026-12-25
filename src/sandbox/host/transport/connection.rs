//! Establish one connection from a checked socket and retain its peer
//! inspector only for the lifetime of that connection's protocol driver.
use std::{
    future::poll_fn,
    io,
    net::TcpStream as Socket,
    sync::{Arc, Weak},
};

use bytes::Bytes;
use futures::future::BoxFuture;
use http::{HeaderValue, Request, Response, Version, header};
use http_body::Body;
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::Instant,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use wasmtime_wasi_http::{Error, Result, WasiBody};

use super::{Destination, Key, dial, fields, http2};
use Error::{HttpProtocolError as Invalid, HttpRequestDenied as Denied};

type Pending = BoxFuture<'static, Result<Response<WasiBody>>>;

enum Sender {
    Http1(http1::SendRequest<WasiBody>),
    Http2(h2::client::SendRequest<Bytes>),
}

/// No HTTP request has been dispatched yet. With a fresh DNS answer, use
/// exactly those candidates even if the idle connection died during lookup.
pub(super) enum Checkout {
    Ready,
    Redial(Option<dial::Candidates>),
}

pub(super) struct Connection {
    pub key: Key,
    peer: dial::Peer,
    socket: Weak<Socket>,
    retired: CancellationToken,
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

fn drive(socket: Arc<Socket>, retired: CancellationToken, protocol: impl Future + Send + 'static) {
    tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = retired.cancelled() => (),
            _ = protocol => (),
        }
        drop(socket);
    });
}

async fn http1<T>(io: T, socket: Arc<Socket>, retired: CancellationToken) -> Result<Sender>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, protocol) = http1::handshake(TokioIo::new(io)).await?;
    drive(socket, retired, protocol);
    Ok(Sender::Http1(sender))
}

impl Connection {
    pub(super) async fn open(
        destination: &Destination,
        key: Key,
        resolver: &impl dial::Resolver,
        deadline: Instant,
        candidates: Option<dial::Candidates>,
        pool: &super::Pool,
    ) -> Result<Self> {
        let checked = &destination.checked;
        // Select the wire protocol before dialing. Only an explicitly checked
        // HTTP origin can use a plain socket, including after a pool refresh.
        let tls = match checked.uri().scheme_str() {
            Some("https") => Some((
                TlsConnector::from(pool.tls_config()?),
                checked.server_name()?,
            )),
            Some("http") => None,
            _ => return Err(Denied),
        };
        let (tcp, peer) = match candidates {
            Some(approved) => checked.connect_approved(approved, deadline).await?,
            None => {
                checked
                    .connect(resolver, deadline.saturating_duration_since(Instant::now()))
                    .await?
            }
        };
        // No new resolution, connection, or proxy lookup below this point.
        // A duplicate descriptor lets recheck query the actual live socket
        // after hyper/h2 have taken exclusive ownership of the async I/O.
        let raw = tcp.into_std().map_err(Error::Connect)?;
        let inspect = Arc::new(raw.try_clone().map_err(Error::Connect)?);
        let socket = Arc::downgrade(&inspect);
        let tcp = TcpStream::from_std(raw).map_err(Error::Connect)?;
        let retired = destination.source.retired.child_token();
        let sender = if let Some((connector, name)) = tls {
            let stream = connector.connect(name, tcp).await.map_err(tls_error)?;
            match stream.get_ref().1.alpn_protocol() {
                Some(b"h2") => {
                    let (sender, protocol) = h2::client::Builder::new()
                        .enable_push(false)
                        .handshake(stream)
                        .await
                        .map_err(|_| Invalid)?;
                    drive(inspect, retired.clone(), protocol);
                    Sender::Http2(sender)
                }
                None | Some(b"http/1.1") => http1(stream, inspect, retired.clone()).await?,
                _ => return Err(Error::TlsProtocolError),
            }
        } else {
            http1(tcp, inspect, retired.clone()).await?
        };
        let mut connection = Self {
            key,
            peer,
            socket,
            retired,
            sender,
            upload: Weak::new(),
        };
        connection.ready().await?;
        Ok(connection)
    }

    pub(super) fn alive(&self) -> bool {
        !self.retired.is_cancelled()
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

    async fn ready(&mut self) -> Result<()> {
        match &mut self.sender {
            Sender::Http1(sender) => sender.ready().await.map_err(|error| {
                if error.is_closed() {
                    Error::ConnectionTerminated
                } else {
                    error.into()
                }
            }),
            Sender::Http2(sender) => poll_fn(|cx| sender.poll_ready(cx)).await.map_err(|error| {
                if error.is_io() || error.reason() == Some(h2::Reason::NO_ERROR) {
                    Error::ConnectionTerminated
                } else {
                    Invalid
                }
            }),
        }
    }

    async fn still_ready(&mut self) -> Result<bool> {
        match self.ready().await {
            Ok(()) => Ok(self.alive()),
            Err(Error::ConnectionTerminated) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn checkout(
        &mut self,
        destination: &Destination,
        resolver: &impl dial::Resolver,
        deadline: Instant,
        registration: &mut Option<crate::sandbox::network::Registration>,
    ) -> Result<Checkout> {
        if !self.still_ready().await? {
            return Ok(Checkout::Redial(None));
        }
        let Some(socket) = self.socket.upgrade() else {
            return Ok(Checkout::Redial(None));
        };
        let actual = match socket.peer_addr() {
            Ok(address) => address,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotConnected
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                return Ok(Checkout::Redial(None));
            }
            Err(error) => return Err(Error::Connect(error)),
        };
        drop(socket);
        if self.peer.current(&destination.checked, actual)? {
            return Ok(Checkout::Ready);
        }
        *registration = Some(destination.before_lookup().await?);
        let remaining = deadline.saturating_duration_since(Instant::now());
        match self
            .peer
            .recheck(&destination.checked, actual, resolver, remaining)
            .await?
        {
            dial::Recheck::Current => Ok(Checkout::Ready),
            dial::Recheck::Renewed(_) if self.still_ready().await? => Ok(Checkout::Ready),
            dial::Recheck::Renewed(fresh) | dial::Recheck::Rotated(fresh) => {
                Ok(Checkout::Redial(Some(fresh)))
            }
        }
    }

    pub(super) fn dispatch(
        &mut self,
        destination: &Destination,
        request: Request<WasiBody>,
        framing: fields::Framing,
    ) -> Result<Pending> {
        let checked = &destination.checked;
        if self.retired.is_cancelled() || destination.source.retired.is_cancelled() {
            return Err(Denied);
        }
        let mut request =
            fields::checked_body(request, framing, matches!(self.sender, Sender::Http2(_)));
        if matches!(self.sender, Sender::Http1(_))
            && let Some(exchange) = request.extensions().get::<Arc<super::limits::Exchange>>()
        {
            exchange.attach(self.retired.clone())?;
            self.upload = Arc::downgrade(exchange);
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
