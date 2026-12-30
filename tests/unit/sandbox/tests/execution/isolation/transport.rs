//! Only the socket address and trust root are substituted in these HTTPS tests.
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

use crate::sandbox::{
    host::{
        dial::{Answer, Resolver},
        target::{Origin, Target, classify},
        transport::Pool,
    },
    network::{Destination, Source},
};
use crate::{
    identity::IdentityProfile,
    setup::{initialize_config, open_config},
};
use http::{HeaderMap, HeaderName, Method};
use rusqlite::{Connection, OpenFlags};
use std::net::SocketAddr;

const HOST: &str = "api.example.com";
const PATH: &str = "/exchange?a=1&a=%2F&b=%20";
const LIMIT: Duration = Duration::from_secs(8);
const DATA: Bytes = Bytes::from_static(b"\x00\xff\x10");

const OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PUBLISHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BUILD: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const DEV: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn database(profile: &IdentityProfile) -> Connection {
    open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap()
}

fn origin(uri: &str) -> Origin {
    let mode = jade_waz::archive::Network::V1 { domains: vec![] };
    let Target::Http(origin) = classify(&uri.parse().unwrap(), &mode, "alice.dhttp.net").unwrap()
    else {
        panic!("expected ordinary origin")
    };
    origin
}

struct Dns {
    calls: AtomicUsize,
    expire: bool,
    address: SocketAddr,
}

impl Dns {
    fn new(pool: &Pool) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            expire: false,
            address: pool.test_address(),
        }
    }
}

impl Resolver for Dns {
    async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
        assert_eq!(name, HOST);
        assert_eq!(port, 443);
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.expire && call > 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(Answer {
            addresses: vec![],
            test_peer: Some(self.address),
            ttl: self.expire.then_some(Duration::ZERO),
        })
    }
}

fn source(profile: &IdentityProfile, version: &str) -> Arc<Source> {
    let id = "dev.test.dhttp.net/agent";
    let release = crate::package::catalog(&database(profile))
        .unwrap()
        .registrations()
        .find(|r| r.id == id && r.version.as_str() == version)
        .unwrap()
        .binding()
        .unwrap();
    Source::new(
        profile.clone(),
        id.into(),
        version.into(),
        release,
        CancellationToken::new(),
    )
    .unwrap()
}

fn destination(source: &Arc<Source>) -> Destination {
    let dest = origin(&format!("https://{HOST}{PATH}"));
    source
        .prepare(OWNER, dest, &Method::POST, &PATH.parse().unwrap())
        .unwrap()
}

async fn setup() -> (tempfile::TempDir, Destination, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(dir.path().join("alice")).unwrap();
    initialize_config(&profile).unwrap();
    database(&profile).execute_batch(&format!(r#"BEGIN;
        INSERT INTO package(name,author,author_subject,installed_at,default_version)
            VALUES('agent','dev.test.dhttp.net','{PUBLISHER}',1,'1.0.0');
        INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at,network_version,package_sha256,component_sha256,signer_fp,meta_json)
            VALUES('agent','1.0.0',1,0,1,1,1,'{BUILD}','{OWNER}','{OWNER}','{{"pishoo_version":">=0.9.5"}}'),
                  ('agent','1.1.0',1,0,1,1,1,'{DEV}','{OWNER}',NULL,'{{"pishoo_version":">=0.9.5"}}');
        INSERT INTO package_network_domain(package_name,package_version,domain)
            VALUES('agent','1.0.0','{HOST}'),('agent','1.1.0','{HOST}');
        COMMIT;"#)).unwrap();
    let permit = destination(&source(&profile, "1.0.0"));
    (dir, permit, listener)
}

fn request(destination: &Destination, body: WasiBody) -> Request<WasiBody> {
    Request::post(destination.checked.uri().clone())
        .header(
            header::HOST,
            destination.checked.uri().authority().unwrap().as_str(),
        )
        .header("x-repeat", "one")
        .header("X-Repeat", "two")
        .header("Signature", "business")
        .body(body)
        .unwrap()
}

fn empty(destination: &Destination) -> Request<WasiBody> {
    request(
        destination,
        Empty::new().map_err(Error::from).boxed_unsync(),
    )
}

async fn send(
    pool: &Pool,
    permit: &Destination,
    req: Request<WasiBody>,
    dns: &Dns,
) -> Result<Response<WasiBody>> {
    timeout(
        LIMIT,
        pool.send(permit, req, dns, RequestOptions::default()),
    )
    .await
    .expect("ordinary request stalled")
}

fn tls(pool: &Pool, listener: &TcpListener, name: &str, alpn: &[u8]) -> TlsAcceptor {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    pool.test_https_peer(listener.local_addr().unwrap(), issuer.der().clone());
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

fn upload(permit: &Destination) -> (mpsc::Sender<Frame<Bytes>>, Request<WasiBody>) {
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
async fn wrong_tls_name_is_a_certificate_error_and_does_not_retry() {
    let (_dir, permit, listener) = setup().await;
    let pool = Pool::default();
    let tls = tls(&pool, &listener, "wrong.example.com", b"h2");
    let server = async {
        let _ = tls.accept(listener.accept().await.unwrap().0).await;
    };
    let dns = Dns::new(&pool);
    let ((), result) = timeout(LIMIT, async {
        tokio::join!(server, send(&pool, &permit, empty(&permit), &dns))
    })
    .await
    .unwrap();
    assert!(
        matches!(result, Err(Error::TlsCertificateError)),
        "{result:?}"
    );
    assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn control_fields_and_stale_declarations_fail_before_dns() {
    let (_dir, permit, listener) = setup().await;
    let pool = Pool::default();
    let _tls = tls(&pool, &listener, HOST, b"h2");
    let dns = Dns::new(&pool);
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
        .execute("DELETE FROM package_network_domain", [])
        .unwrap();
    assert!(matches!(
        send(&pool, &permit, empty(&permit), &dns).await,
        Err(Error::HttpRequestDenied)
    ));
    assert_eq!(dns.calls.load(Ordering::SeqCst), 0);
}

#[path = "transport/wasi.rs"]
mod wasi;

#[tokio::test]
async fn diagnostics_attribute_egress_to_the_selected_release_without_logging_inputs() {
    use tracing::instrument::WithSubscriber;
    let (dir, permit, listener) = setup().await;
    let log = dir.path().join("egress.log");
    let pool = Pool::default();
    let tls = tls(&pool, &listener, HOST, b"h2");
    let active = source(&permit.source.profile, "1.1.0");
    let attempt = |host: &str, control| {
        let uri = format!("https://{host}/secret-path?key=secret-query");
        let mut req = Request::post(&uri)
            .header("authorization", "Bearer secret-header")
            .header("cookie", "sid=secret-cookie")
            .body(
                http_body_util::Full::new(Bytes::from_static(b"secret-body"))
                    .map_err(Error::from)
                    .boxed_unsync(),
            )
            .unwrap();
        if control {
            req.headers_mut()
                .insert("if-reviewed", "secret-control".parse().unwrap());
        }
        pool.outgoing(
            &active,
            Arc::new(crate::sandbox::HttpInvocation {
                subject: OWNER.to_owned(),
                cancelled: CancellationToken::new(),
            }),
            origin(&uri),
            req,
            RequestOptions::default(),
            Box::new(async { Ok(()) }),
        )
    };
    let client = async {
        for denied in [attempt("undeclared.example", false), attempt(HOST, true)] {
            tokio::select! {
                _ = listener.accept() => panic!("dialed a rejected origin"),
                result = denied => assert!(matches!(result, Err(Error::HttpRequestDenied))),
            }
        }
        let (response, _done) = attempt(HOST, false).await.unwrap();
        assert_eq!(response.status(), 403);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "secret-reply"
        );
        assert_eq!(pool.exchanges(), 0);
    };
    let peer = async {
        let socket = tls
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        let mut conn = h2::server::handshake(socket).await.unwrap();
        let (_request, mut respond) = conn.accept().await.unwrap().unwrap();
        let mut send = respond
            .send_response(Response::builder().status(403).body(()).unwrap(), false)
            .unwrap();
        send.send_data(Bytes::from_static(b"secret-reply"), true)
            .unwrap();
        assert!(conn.accept().await.is_none());
    };
    tokio::select! {
        _ = peer => panic!("unexpected second request or closed connection"),
        result = timeout(LIMIT, client.with_subscriber(crate::test_support::diagnostics(&log))) => result.unwrap(),
    }
    let text = std::fs::read_to_string(&log).unwrap();
    let events: Vec<_> = text
        .lines()
        .filter(|line| line.contains("stage: egress_"))
        .collect();
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(
        events[0].contains("origin_not_declared")
            && events[0].contains("https://undeclared.example")
    );
    assert!(events[1].contains("control_header_denied"));
    assert!(events[2].contains("egress_response") && events[2].contains("status: 403"));
    for event in events {
        assert!(event.contains("package: agent") && event.contains("version: 1.1.0"));
        assert!(!event.contains("secret-"));
    }
}
