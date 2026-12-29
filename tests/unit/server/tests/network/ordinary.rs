//! Run an installed WASI HTTP component through the real router and TLS stack.
use super::*;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ID: &str = "publisher.dhttp.net/agent";
const DETAILS: &str = "/std/sys/pkg/agent?versions=all";

struct Caller {
    local: dhttp::LocalAuthority,
    owner: dhttp::RemoteAuthority,
    peer: dhttp::RemoteAuthority,
}

impl Caller {
    async fn new(root: &std::path::Path) -> Self {
        let (local, owner, peer) = credentials::owner_and_peer(root).await;
        Self { local, owner, peer }
    }
    fn handshake(&self, owner: bool) -> dhttp::HandshakeSummary {
        dhttp::HandshakeSummary {
            alpn: None,
            local: Some(self.local.clone()),
            remote: Some(if owner {
                self.owner.clone()
            } else {
                self.peer.clone()
            }),
        }
    }
    async fn send(
        &self,
        server: &Server,
        mut request: Request<AxumBody>,
        owner: bool,
    ) -> (StatusCode, Bytes) {
        request.extensions_mut().insert(self.handshake(owner));
        let response = server.router.clone().oneshot(request).await.unwrap();
        (
            response.status(),
            axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
    }
    async fn json(&self, server: &Server, request: Request<AxumBody>) -> Value {
        let (status, body) = self.send(server, request, true).await;
        assert_eq!(status, 200, "{body:?}");
        serde_json::from_slice(&body).unwrap()
    }
    async fn get(&self, server: &Server, path: &str) -> Value {
        self.json(server, Request::get(path).body(AxumBody::empty()).unwrap())
            .await
    }
    async fn probe(&self, server: &Server, owner: bool, version: &str, target: &str) -> String {
        let request = Request::get(format!(
            "https://alice.dhttp.net/agent/network?{target}/test"
        ))
        .header("accept-version", format!("={version}"))
        .body(AxumBody::empty())
        .unwrap();
        let (status, body) = self.send(server, request, owner).await;
        assert_eq!(status, 200, "{body:?}");
        String::from_utf8(body.to_vec()).unwrap()
    }
}

const PROBE: &[u8] = include_bytes!("../../../../fixtures/pishoo-stream-probe.wasm");

fn probe_files(version: &str, domains: Option<&[&str]>) -> BTreeMap<String, Vec<u8>> {
    let doc = json!({"openapi":"3.1.0","info":{"title":"Probe","version":version,"description":"Offline","license":{"name":"MIT"}},
        "paths":{"/network":{"get":{"operationId":"network","summary":"Probe","responses":{"200":{"description":"OK"}}}}}});
    let mut wasm = PROBE.to_vec();
    append_openapi(&mut wasm, &serde_json::to_vec(&doc).unwrap());
    let mut manifest = json!({"format":"waz/2","wasm":"wasm/agent.wasm","dependencies":[],
      "package":{"author":"publisher","name":"agent","version":version,"title":"Probe",
      "description":"Offline","license":"MIT","release-notes":"test","pishoo-version":">=0.9.5"},
      "network":{"version":1,"domains":domains}});
    if domains.is_none() {
        manifest.as_object_mut().unwrap().remove("network");
        manifest["package"]
            .as_object_mut()
            .unwrap()
            .remove("pishoo-version");
    }
    BTreeMap::from([
        (
            "manifest.toml".into(),
            toml::to_string(&manifest).unwrap().into_bytes(),
        ),
        ("wasm/agent.wasm".into(), wasm),
    ])
}

fn install(server: &Server, version: &str, domain: &str) {
    let files = probe_files(version, Some(&[domain]));
    let component = format!("{:x}", Sha256::digest(&files["wasm/agent.wasm"]));
    let bytes = crate::package::signed_by(
        files,
        &crate::package::tests::publisher("publisher.dhttp.net", 'a'),
    );
    let sha = format!("{:x}", Sha256::digest(&bytes));
    println!(
        "{ID}@{version} WAZ={sha} component={component} probe={:x}",
        Sha256::digest(PROBE)
    );
    let mut sandbox = server.sandbox.write().unwrap();
    crate::package::tests::install_fixture_packages(
        &server.profile,
        &[(ID.to_owned(), bytes)],
        &mut sandbox,
    )
    .unwrap();
    let lib = sandbox.lib_at(ID, version).unwrap();
    assert_eq!(lib.release.package_sha256.as_ref().unwrap(), &sha);
    assert_eq!(lib.release.component_sha256.as_ref().unwrap(), &component);
    let db = crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap();
    assert_eq!(
        crate::package::catalog(&db)
            .unwrap()
            .registrations()
            .find(|r| r.id == ID && r.version.as_str() == version)
            .unwrap()
            .binding()
            .unwrap(),
        lib.release
    );
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i32>(0))
            .unwrap(),
        6
    );
    println!(
        "verified {} v6 {}, owner {}",
        server.profile.name(),
        db.path().unwrap(),
        crate::routes::agents::subject(&server.endpoint.local_authority().unwrap().unwrap())
            .unwrap()
    );
}

const API: &str = "https://api.example.com";
const MODEL: &str = "https://model.example.com";

struct Upstream {
    address: std::net::SocketAddr,
    ca: rustls::pki_types::CertificateDer<'static>,
    accepted: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Upstream {
    async fn start() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![
            "api.example.com".into(),
            "model.example.com".into(),
            "dns.example.com".into(),
        ])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
        server.alpn_protocols.push(b"http/1.1".to_vec());
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = tcp.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let mut stream = acceptor.accept(socket).await.unwrap();
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    assert!(bytes.len() < 4096);
                    bytes.push(stream.read_u8().await.unwrap());
                }
                assert!(bytes.starts_with(b"GET /test HTTP/1.1"));
                let sni = stream.get_ref().1.server_name().unwrap();
                let authority = if sni == "dns.example.com" {
                    format!("{sni}:{}", address.port())
                } else {
                    sni.to_owned()
                };
                let head = std::str::from_utf8(&bytes).unwrap().to_ascii_lowercase();
                assert!(head.contains(&format!("\r\nhost: {authority}\r\n")));
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        Self {
            address,
            ca: issuer.der().clone(),
            accepted,
            task,
        }
    }

    async fn load(&self, profile: IdentityProfile) -> Server {
        let runtime = Arc::new(WasmRuntime::new().unwrap());
        runtime.test_https_peer(self.address, self.ca.clone());
        load_server(profile, runtime).await.unwrap()
    }

    fn hits(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

#[tokio::test]
#[ignore = "isolated WAZ and loopback TCP, run alone"]
async fn signed_http_origin_survives_restart_and_denies_other_ports() {
    let root = tempfile::tempdir().unwrap();
    dhttp::init().await.unwrap();
    let caller = Caller::new(root.path()).await;
    let profile = profile(root.path(), "alice");
    let load = || load_server(profile.clone(), Arc::new(WasmRuntime::new().unwrap()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target = format!("http://{addr}");
    let server = load().await.unwrap();
    install(&server, "1.0.0", &target);
    drop(server);
    let server = load().await.unwrap();
    assert!(server.sandbox.read().unwrap().no_failures());
    for other in [format!("https://{addr}"), "http://127.0.0.1:1".to_owned()] {
        assert_eq!(
            caller.probe(&server, true, "1.0.0", &other).await,
            "HttpRequestDenied"
        );
    }
    let upstream = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n") {
            data.push(stream.read_u8().await.unwrap());
            assert!(data.len() < 8192);
        }
        let head = String::from_utf8(data).unwrap().to_lowercase();
        assert!(head.starts_with("get /test http/1.1\r\n"));
        assert!(head.contains(&format!("\r\nhost: {addr}\r\n")));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    };
    let (_, result) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(upstream, caller.probe(&server, true, "1.0.0", &target))
    })
    .await
    .unwrap();
    assert_eq!(result, "200:ok");
}

#[tokio::test]
#[ignore = "isolated WAZ and loopback TLS, run alone"]
async fn signed_waz_checks_dns_address_and_port_before_tls() {
    let root = tempfile::tempdir().unwrap();
    dhttp::init().await.unwrap();
    let caller = Caller::new(root.path()).await;
    let upstream = Upstream::start().await;
    let server = upstream.load(profile(root.path(), "alice")).await;

    // Both declarations resolve to the same socket. The first has the wrong port.
    let wrong = "https://dns.example.com:1";
    install(&server, "1.0.0", wrong);
    assert_eq!(
        caller.probe(&server, true, "1.0.0", wrong).await,
        "ErrorCode::DestinationIpProhibited"
    );
    assert_eq!(upstream.hits(), 0);

    let target = format!("https://dns.example.com:{}", upstream.address.port());
    install(&server, "1.1.0", &target);
    assert_eq!(
        caller.probe(&server, true, "1.1.0", &target).await,
        "200:ok"
    );
    assert_eq!(upstream.hits(), 1);
}

#[tokio::test]
#[ignore = "isolated test roots and loopback TCP/UDP, run alone"]
async fn signed_waz_lifecycle() {
    let root = tempfile::tempdir().unwrap();
    dhttp::init().await.unwrap();
    let caller = Caller::new(root.path()).await;
    let profile = profile(root.path(), "alice");
    let upstream = Upstream::start().await;
    let server = upstream.load(profile.clone()).await;
    install(&server, "1.0.0", "api.example.com");
    for target in [
        MODEL,
        "https://sub.api.example.com",
        "http://api.example.com",
        "https://api.example.com:8443",
        "https://127.0.0.1",
    ] {
        assert_eq!(
            caller.probe(&server, true, "1.0.0", target).await,
            "HttpRequestDenied",
            "{target}"
        );
    }
    assert_eq!(upstream.hits(), 0);
    assert_eq!(caller.probe(&server, true, "1.0.0", API).await, "200:ok");
    let subject =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(caller.peer.certificates())
            .unwrap();
    server
        .access
        .set_subject(
            caller.peer.name(),
            access_control::SubjectId::parse(subject.owner_hash().as_str()).unwrap(),
        )
        .await
        .unwrap();
    for path in ["/agent/network", "/std/sys/pkg"] {
        server
            .access
            .set_rule(
                access_control::Method::Specified(Method::GET),
                path,
                access_control::Effect::Allow,
                access_control::Grantee::Named,
            )
            .await
            .unwrap();
    }
    assert_eq!(caller.probe(&server, false, "1.0.0", API).await, "200:ok");
    assert_eq!(
        caller.probe(&server, false, "1.0.0", MODEL).await,
        "HttpRequestDenied"
    );
    let (status, body) = caller
        .send(
            &server,
            Request::get(DETAILS).body(AxumBody::empty()).unwrap(),
            false,
        )
        .await;
    assert_eq!(status, 200, "{body:?}");
    let guest: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        guest["versions"][0]["network"],
        json!({"version":1,"domains":["api.example.com"]})
    );
    assert_eq!(
        caller.get(&server, DETAILS).await["versions"][0]["network"],
        guest["versions"][0]["network"]
    );
    install(&server, "1.1.0", "model.example.com");
    assert_eq!(caller.probe(&server, true, "1.1.0", MODEL).await, "200:ok");
    assert_eq!(
        caller.probe(&server, true, "1.1.0", API).await,
        "HttpRequestDenied"
    );
    drop(server);
    let server = upstream.load(profile).await;
    assert!(server.sandbox.read().unwrap().no_failures());
    assert_eq!(caller.probe(&server, true, "1.0.0", API).await, "200:ok");
    assert_eq!(
        caller.probe(&server, true, "1.0.0", MODEL).await,
        "HttpRequestDenied"
    );
    assert_eq!(caller.probe(&server, true, "1.1.0", MODEL).await, "200:ok");
    let detail = caller.get(&server, DETAILS).await;
    assert_eq!(detail["default_version"], "1.1.0");
    assert_eq!(
        detail["versions"][0]["network"],
        json!({"version":1,"domains":["model.example.com"]})
    );
    assert_eq!(
        detail["versions"][1]["network"],
        json!({"version":1,"domains":["api.example.com"]})
    );
    if let Some(path) = std::env::var_os("N24_PK03") {
        std::fs::File::create_new(path)
            .map(|file| serde_json::to_writer_pretty(file, &detail).unwrap())
            .unwrap();
    }
    let request = Request::delete("/std/sys/pkg")
        .header("content-type", "application/json")
        .body(AxumBody::from(
            json!({"packages":[{"id":ID,"version":"1.1.0"}]}).to_string(),
        ))
        .unwrap();
    let (status, body) = caller.send(&server, request, true).await;
    assert_eq!(status, 204, "{body:?}");
    assert_eq!(
        caller.get(&server, DETAILS).await["default_version"],
        "1.0.0"
    );

    assert_eq!(caller.probe(&server, true, "1.0.0", API).await, "200:ok");
    assert_eq!(
        caller.probe(&server, true, "1.0.0", MODEL).await,
        "HttpRequestDenied"
    );
    assert_eq!(upstream.hits(), 6);
    println!(
        "Exact domains enforced on first call, visitor, upgrade, restart and rollback. HTTPS connections = 6"
    );
}

#[tokio::test]
#[ignore = "run alone with private TLS roots and a temporary development release"]
async fn development_replacement_uses_only_current_declarations() {
    let root = tempfile::tempdir().unwrap();
    let caller = Caller::new(root.path()).await;
    let profile = profile(root.path(), "alice");
    let upstream = Upstream::start().await;
    let server = upstream.load(profile.clone()).await;
    let legacy = crate::package::signed_by(
        probe_files("0.9.0", None),
        &crate::package::tests::publisher("publisher.dhttp.net", 'a'),
    );
    println!("legacy WAZ={:x}", Sha256::digest(&legacy));
    crate::package::tests::install_fixture_packages(
        &profile,
        &[(ID.into(), legacy)],
        &mut server.sandbox.write().unwrap(),
    )
    .unwrap();
    install(&server, "1.0.0", "api.example.com");
    let subject =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(caller.peer.certificates())
            .unwrap();
    server
        .access
        .set_subject(
            caller.peer.name(),
            access_control::SubjectId::parse(subject.owner_hash().as_str()).unwrap(),
        )
        .await
        .unwrap();
    server
        .access
        .set_rule(
            access_control::Method::Specified(Method::POST),
            crate::package::DEPLOY_PATH,
            access_control::Effect::Allow,
            access_control::Grantee::One(caller.peer.name().to_owned()),
        )
        .await
        .unwrap();
    let a = jade_waz::archive::write_v2(&probe_files("1.2.0", Some(&[]))).unwrap();
    let b =
        jade_waz::archive::write_v2(&probe_files("1.2.0", Some(&["model.example.com"]))).unwrap();
    println!(
        "non-Owner deployment A={:x} B={:x}",
        Sha256::digest(&a),
        Sha256::digest(&b)
    );
    let deploy = |archive: &Vec<u8>| {
        caller.send(
            &server,
            Request::post(crate::package::DEPLOY_PATH)
                .header("content-type", "application/zip")
                .body(AxumBody::from(archive.clone()))
                .unwrap(),
            false,
        )
    };
    let (status, body) = deploy(&a).await;
    assert_eq!(status, 200, "{body:?}");
    assert_eq!(
        caller.probe(&server, true, "1.2.0", API).await,
        "HttpRequestDenied"
    );
    assert_eq!(
        caller.probe(&server, true, "1.2.0", MODEL).await,
        "HttpRequestDenied"
    );
    assert_eq!(deploy(&b).await.0, 200);
    assert_eq!(
        caller.probe(&server, true, "1.2.0", API).await,
        "HttpRequestDenied"
    );
    assert_eq!(caller.probe(&server, true, "1.2.0", MODEL).await, "200:ok");
    assert_eq!(deploy(&a).await.0, 200);
    assert_eq!(
        caller.probe(&server, true, "1.2.0", MODEL).await,
        "HttpRequestDenied"
    );
    drop(server);
    let server = upstream.load(profile).await;
    assert!(server.sandbox.read().unwrap().no_failures());
    let details = caller.get(&server, DETAILS).await;
    let versions = &details["versions"];
    assert_eq!(versions[0]["network"], json!({"version":1,"domains":[]}));
    assert_eq!(
        versions[1]["network"],
        json!({"version":1,"domains":["api.example.com"]})
    );
    assert_eq!(versions[2]["network"], json!({"version":0}));
    assert_eq!(
        caller.probe(&server, true, "1.2.0", MODEL).await,
        "HttpRequestDenied"
    );
    assert_eq!(caller.probe(&server, true, "1.0.0", API).await, "200:ok");
    assert_eq!(upstream.hits(), 2);
    println!(
        "Development [] -> model.example.com -> [] and cold load OK. Store and legacy versions kept separate"
    );
}

#[path = "ordinary/tutorial.rs"]
mod tutorial;
