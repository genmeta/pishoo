//! End-to-end authorization, DNS, material and transport tests over loopback.
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, StatusCode, Version, header};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, StreamBody};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::{ServerConfig, crypto::ring::default_provider, pki_types::PrivateKeyDer};
use tokio::{net::TcpListener, sync::mpsc, time::timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use wasmtime_wasi_http::{Error, RequestOptions, Result, WasiBody};

use super::*;
use crate::sandbox::{
    host::{
        dial::{Answer, Resolver},
        transport::Pool,
    },
    permissions::{Grant, Source},
};

const HOST: &str = "api.example.com";
const PATH: &str = "/exchange?a=1&a=%2F&b=%20";
const LIMIT: Duration = Duration::from_secs(8);
const DATA: Bytes = Bytes::from_static(b"\x00\xff\x10");

#[derive(Default)]
struct Dns {
    calls: AtomicUsize,
    expire: bool,
}

impl Resolver for Dns {
    async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
        assert_eq!(name, HOST);
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.expire && call > 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(Answer {
            addresses: vec![([127, 0, 0, 1], port).into()],
            ttl: self.expire.then_some(Duration::ZERO),
        })
    }
}

fn source(profile: &IdentityProfile, version: &str) -> Arc<Source> {
    let id = "dev.test.dhttp.net/agent";
    let release = crate::package::network_binding(&database(profile), id, version).unwrap();
    Source::new(
        profile.clone(),
        id.into(),
        version.into(),
        release,
        CancellationToken::new(),
    )
    .unwrap()
}

fn grant(source: &Arc<Source>, scheme: &str, port: u16) -> Grant {
    let dest = origin(&format!("{scheme}://{HOST}:{port}{PATH}"));
    source
        .authorize(OWNER, dest, &Method::POST, &PATH.parse().unwrap())
        .unwrap()
}

async fn setup(scheme: &str) -> (tempfile::TempDir, Grant, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (dir, profile) = fixture();
    database(&profile)
        .execute(
            "UPDATE package_network_policy SET scheme=?1,port=?2,address_range='127.0.0.1'",
            rusqlite::params![scheme, port],
        )
        .unwrap();
    let permit = grant(&source(&profile, "1.0.0"), scheme, port);
    (dir, permit, listener)
}

fn request(grant: &Grant, body: WasiBody) -> Request<WasiBody> {
    Request::post(grant.checked.uri().clone())
        .header(
            header::HOST,
            grant.checked.uri().authority().unwrap().as_str(),
        )
        .header("x-repeat", "one")
        .header("X-Repeat", "two")
        .header("Signature", "business")
        .body(body)
        .unwrap()
}

fn empty(grant: &Grant) -> Request<WasiBody> {
    request(grant, Empty::new().map_err(Error::from).boxed_unsync())
}

async fn send(
    pool: &Pool,
    permit: &Grant,
    req: Request<WasiBody>,
    dns: &Dns,
) -> Result<Response<WasiBody>> {
    timeout(
        LIMIT,
        pool.send(
            permit,
            &Caller::Anonymous,
            req,
            dns,
            RequestOptions::default(),
        ),
    )
    .await
    .expect("ordinary request stalled")
}

fn bind(grant: &Grant, purpose: Purpose, data: &[u8]) {
    let select = grant.selection().unwrap();
    select
        .change(&select.inspect().unwrap(), purpose, Some(data))
        .unwrap();
}

fn tls(grant: &Grant, name: &str, alpn: &[u8]) -> TlsAcceptor {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    bind(grant, Purpose::Ca, issuer.pem().as_bytes());
    let mut server = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
    if !alpn.is_empty() {
        server.alpn_protocols.push(alpn.to_vec());
    }
    TlsAcceptor::from(Arc::new(server))
}

fn repeat(headers: &HeaderMap) {
    assert_eq!(
        headers.get_all("x-repeat").iter().collect::<Vec<_>>(),
        ["one", "two"]
    );
}

#[path = "transport/http1.rs"]
mod http1;
#[path = "transport/http2.rs"]
mod http2;
#[path = "transport/reconnect.rs"]
mod reconnect;

fn upload(permit: &Grant) -> (mpsc::Sender<Frame<Bytes>>, Request<WasiBody>) {
    let (tx, rx) = mpsc::channel(1);
    let frames = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|frame| (Ok(frame), rx))
    });
    (
        tx,
        request(permit, StreamBody::new(Box::pin(frames)).boxed_unsync()),
    )
}

#[tokio::test]
async fn wrong_tls_name_and_missing_required_alpn_do_not_retry() {
    for (name, alpn) in [("wrong.example.com", "h2"), (HOST, "")] {
        let (_dir, permit, listener) = setup("https").await;
        database(&permit.source.profile)
            .execute("UPDATE package_network_policy SET http2_only=1", [])
            .unwrap();
        let permit = grant(&permit.source, "https", permit.origin.port);
        let tls = tls(&permit, name, alpn.as_bytes());
        let server = async {
            let _ = tls.accept(listener.accept().await.unwrap().0).await;
        };
        let pool = Pool::default();
        let dns = Dns::default();
        let ((), result) = timeout(LIMIT, async {
            tokio::join!(server, send(&pool, &permit, empty(&permit), &dns))
        })
        .await
        .unwrap();
        if name != HOST {
            assert!(
                matches!(result, Err(Error::TlsCertificateError)),
                "{result:?}"
            );
        } else {
            assert!(matches!(result, Err(Error::TlsProtocolError)), "{result:?}");
        }
        assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn control_fields_and_stale_permissions_fail_before_dns() {
    let (_dir, permit, _listener) = setup("https").await;
    let pool = Pool::default();
    let dns = Dns::default();
    for name in [
        "Pishoo-Expect-Subject",
        "If-Reviewed",
        "Pishoo-Sign-Request",
        "Pishoo-As",
        "Pishoo-Operation-Proof",
        "Pishoo-Verified-Request",
        "Pishoo-Source-Lib",
        "Pishoo-Member-History",
        "Pishoo-Stream-Response",
        "PISHOO_AS",
    ] {
        let mut req = empty(&permit);
        for v in ["a", "b"] {
            req.headers_mut()
                .append(name.parse::<HeaderName>().unwrap(), v.parse().unwrap());
        }
        assert!(
            matches!(
                send(&pool, &permit, req, &dns).await,
                Err(Error::HttpRequestDenied)
            ),
            "{name}"
        );
    }
    for name in [
        "host",
        "connection",
        "transfer-encoding",
        "upgrade",
        "content-length",
    ] {
        let mut req = empty(&permit);
        req.headers_mut().append(name, "1".parse().unwrap());
        assert!(
            matches!(
                send(&pool, &permit, req, &dns).await,
                Err(Error::HttpProtocolError)
            ),
            "{name}"
        );
    }
    database(&permit.source.profile)
        .execute("DELETE FROM package_network_rule", [])
        .unwrap();
    assert!(matches!(
        send(&pool, &permit, empty(&permit), &dns).await,
        Err(Error::HttpRequestDenied)
    ));
    assert_eq!(dns.calls.load(Ordering::SeqCst), 0);
}

#[path = "transport/wasi.rs"]
mod wasi;
