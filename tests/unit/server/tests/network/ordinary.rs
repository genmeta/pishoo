//! Isolated standard-WASI application and direct Owner management acceptance.
use super::*;
use crate::routes::signatures::{COMMIT, INSPECT, NETWORK_TAG, terminal};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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
    async fn post(&self, server: &Server, path: &str, input: &Value) -> Value {
        self.json(
            server,
            terminal(
                &self.local,
                path,
                NETWORK_TAG,
                &serde_json::to_vec(input).unwrap(),
                None,
            ),
        )
        .await
    }
    async fn inspect(&self, server: &Server, version: &str, action: &str, domain: &str) -> Value {
        let rows = self.get(server, DETAILS).await;
        let entry = rows["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["version"] == version)
            .unwrap();
        let input = json!({"name":"agent","version":version,"package_sha256":entry["package_sha256"],"target":{"domain":domain},"action":action});
        self.post(server, INSPECT, &input).await
    }
    async fn probe(&self, server: &Server, owner: bool, version: &str, port: u16) -> String {
        let request = Request::get(format!(
            "https://alice.dhttp.net/agent/network?http://localhost:{port}/test"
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

fn install(server: &Server, version: &str) {
    let files = probe_files(version, Some(&["localhost"]));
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
        crate::package::network_binding(&db, ID, version).unwrap(),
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

async fn cli(server: &Server, home: &std::path::Path, binary: std::ffi::OsString) {
    let peer = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = peer.socket().address();
    let app = server.router.clone();
    let _listener = server
        .endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |request: Request<Body>| {
                let app = app.clone();
                async move { app.oneshot(request.map(AxumBody::new)).await }
            }),
        )
        .unwrap();
    println!(
        "genmeta driver SHA-256={:x} udp={address}",
        Sha256::digest(std::fs::read(&binary).unwrap())
    );
    let home = home.to_owned();
    let result = tokio::task::spawn_blocking(move || {
        std::process::Command::new(binary)
            .args([
                "--exact",
                "install::network::tests::loopback::n24_direct_owner",
                "--ignored",
                "--nocapture",
            ])
            .env("N24_HOME", home)
            .env("N24_UDP", address.to_string())
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&result.stdout);
    println!("{out}");
    assert!(
        result.status.success() && out.contains("1 passed"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[tokio::test]
#[ignore = "isolated test roots and loopback TCP/UDP, run alone"]
async fn signed_waz_lifecycle() {
    let root = tempfile::tempdir().unwrap();
    dhttp::init().await.unwrap();
    let caller = Caller::new(root.path()).await;
    let profile = profile(root.path(), "alice");
    let server = load_server(profile.clone(), Arc::new(WasmRuntime::new().unwrap()))
        .await
        .unwrap();
    install(&server, "1.0.0");
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = accepted.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = tcp.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut bytes = vec![0; 4096];
            let n = socket.read(&mut bytes).await.unwrap();
            assert!(bytes[..n].starts_with(b"GET /test HTTP/1.1"));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        }
    });
    let hits = || accepted.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        caller.probe(&server, true, "1.0.0", port).await,
        "HttpRequestDenied"
    );
    let before = caller.get(&server, DETAILS).await;
    assert_eq!(
        before["versions"][0]["network"]["owner"]["recent_denials"][0]["count"],
        1
    );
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
    assert_eq!(
        caller.probe(&server, false, "1.0.0", port).await,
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
        json!({"version":1,"domains":["localhost"]})
    );
    assert_eq!(caller.get(&server, DETAILS).await, before);
    assert_eq!(hits(), 0);
    println!("Owner missing -> denied; visitor did not refresh hint or read decisions; TCP=0");
    if let Some(binary) = std::env::var_os("N24_GENMETA") {
        cli(&server, root.path(), binary).await;
    } else {
        let allow = caller.inspect(&server, "1.0.0", "allow", "localhost").await;
        caller.post(&server, COMMIT, &allow).await;
    }
    let mut change = caller
        .inspect(&server, "1.0.0", "replace_policies", "localhost")
        .await;
    assert_eq!(change["confirmation"]["current"][0]["effect"], "allow");
    change["policies"] = json!([{"scheme":"http","port":port,"address_range":"127.0.0.1","method":"GET","path_prefix":"/test","http2_only":false,"materials":[]}]);
    caller.post(&server, COMMIT, &change).await;
    assert_eq!(hits(), 0);
    assert_eq!(caller.probe(&server, true, "1.0.0", port).await, "200:ok");
    assert_eq!(hits(), 1);
    let stale = caller
        .inspect(&server, "1.0.0", "revoke", "localhost")
        .await;
    install(&server, "1.1.0");
    let (status, body) = caller
        .send(
            &server,
            terminal(
                &caller.local,
                COMMIT,
                NETWORK_TAG,
                &serde_json::to_vec(&stale).unwrap(),
                None,
            ),
            true,
        )
        .await;
    assert_eq!(status, 409, "{body:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "network_confirmation_stale"
    );
    assert_eq!(caller.probe(&server, true, "1.1.0", port).await, "200:ok");
    println!("fresh request OK; upgrade inherited publisher approval; stale affected set -> 409");
    drop(server);
    let server = load_server(profile.clone(), Arc::new(WasmRuntime::new().unwrap()))
        .await
        .unwrap();
    assert!(server.sandbox.read().unwrap().no_failures());
    assert_eq!(caller.probe(&server, true, "1.0.0", port).await, "200:ok");
    assert_eq!(caller.probe(&server, true, "1.1.0", port).await, "200:ok");
    let detail = caller.get(&server, DETAILS).await;
    assert!(!detail.to_string().contains("127.0.0.1"));
    if let Some(path) = std::env::var_os("N24_PK03") {
        std::fs::File::create_new(path)
            .map(|file| serde_json::to_writer_pretty(file, &detail).unwrap())
            .unwrap();
    }
    let revoke = caller
        .inspect(&server, "1.1.0", "revoke", "localhost")
        .await;
    let receipt = caller.post(&server, COMMIT, &revoke).await;
    assert_eq!(receipt["affected"].as_array().unwrap().len(), 2);
    assert_eq!(receipt["current"][0]["effect"], "undecided");
    for version in ["1.0.0", "1.1.0"] {
        assert_eq!(
            caller.probe(&server, true, version, port).await,
            "HttpRequestDenied"
        );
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
    assert_eq!(
        caller.probe(&server, true, "1.0.0", port).await,
        "HttpRequestDenied"
    );
    assert_eq!(hits(), 4);
    task.abort();
    println!("cold start both versions OK; revoked both; rollback 1.0.0 denied; total TCP=4");
}

#[tokio::test]
#[ignore = "run alone with private TLS roots and a fresh Owner credential"]
async fn owner_signatures_limits_and_replay() {
    let root = tempfile::tempdir().unwrap();
    let caller = Caller::new(root.path()).await;
    let profile = profile(root.path(), "alice");
    let server = load_server(profile.clone(), Arc::new(WasmRuntime::new().unwrap()))
        .await
        .unwrap();
    install(&server, "1.0.0");
    let row = &caller.get(&server, DETAILS).await["versions"][0];
    let input=json!({"name":"agent","version":"1.0.0","package_sha256":row["package_sha256"],"target":{"domain":"localhost"},"action":"allow"}).to_string();
    let signed = |path: &str, tag: &str| terminal(&caller.local, path, tag, input.as_bytes(), None);
    let owner = |request| caller.send(&server, request, true);
    for path in [INSPECT, COMMIT] {
        let unsigned = Request::post(path)
            .body(AxumBody::from(input.clone()))
            .unwrap();
        assert_eq!(owner(unsigned).await.0, 403);
        for tag in ["pishoo.agent.v1", "pishoo.request.v1"] {
            assert_eq!(owner(signed(path, tag)).await.0, 403);
        }
        for key in ["pishoo-sign-request", "pishoo-as"] {
            let mut request = signed(path, NETWORK_TAG);
            request.headers_mut().insert(key, "1".parse().unwrap());
            assert_eq!(owner(request).await.0, 403);
        }
        assert_eq!(
            caller
                .send(&server, signed(path, NETWORK_TAG), false)
                .await
                .0,
            403
        );
        let mut lib = signed(path, NETWORK_TAG);
        lib.extensions_mut()
            .insert(server.sandbox.read().unwrap().lib(ID).unwrap().clone());
        assert_eq!(owner(lib).await.0, 403);
        let mut tampered = signed(path, NETWORK_TAG);
        *tampered.body_mut() = AxumBody::from("{}");
        assert_eq!(owner(tampered).await.0, 403);
        let mut large = signed(path, NETWORK_TAG);
        large
            .headers_mut()
            .insert("content-length", "65537".parse().unwrap());
        *large.body_mut() =
            AxumBody::from_stream(futures::stream::pending::<std::io::Result<Bytes>>());
        let (status, _) = tokio::time::timeout(Duration::from_secs(1), owner(large))
            .await
            .unwrap();
        assert_eq!(status, 413);
        let mut streamed = signed(path, NETWORK_TAG);
        *streamed.body_mut() = AxumBody::from_stream(
            futures::stream::iter([
                Ok::<_, std::io::Error>(Bytes::from(vec![b' '; 65536])),
                Ok(Bytes::from_static(b"x")),
            ])
            .chain(futures::stream::pending()),
        );
        let (status, _) = tokio::time::timeout(Duration::from_secs(1), owner(streamed))
            .await
            .unwrap();
        assert_eq!(status, 413);
        // A generic signature over the full URI used to select the 20 MiB
        // verifier. Even an empty query is invalid and must not poll the body.
        for suffix in ["?", "?x=1"] {
            for tag in ["pishoo.request.v1", NETWORK_TAG] {
                let mut query = signed(&format!("{path}{suffix}"), tag);
                *query.body_mut() = AxumBody::from_stream(futures::stream::poll_fn(
                    |_| -> std::task::Poll<Option<std::io::Result<Bytes>>> {
                        panic!("network management query reached a body reader")
                    },
                ));
                assert_eq!(owner(query).await.0, 403);
            }
        }
        let mut oversized_query = signed(&format!("{path}?x"), "pishoo.request.v1");
        oversized_query
            .headers_mut()
            .insert("content-length", "65537".parse().unwrap());
        assert_eq!(owner(oversized_query).await.0, 413);
    }
    for alias in [
        "/std/sys/network/%69nspect",
        "/std/sys/network/inspect?x",
        "/std/sys/network/inspect/",
        "/std/sys/pkg",
        "/std/forward/alice/std/sys/network/inspect",
    ] {
        assert_eq!(owner(signed(alias, NETWORK_TAG)).await.0, 403, "{alias}");
    }
    for bad in [
        input.replace("\"localhost\"", "\"localhost\",\"domain\":\"localhost\""),
        input.replace("\"agent\"", "\"agent\",\"extra\":true"),
        input.replace("\"agent\"", "null"),
        input.replace("\"localhost\"", "\"dhttp.net\""),
        input.replace("\"localhost\"", "\"localhost\",\"ip\":\"::1\""),
    ] {
        assert_eq!(
            owner(terminal(
                &caller.local,
                INSPECT,
                NETWORK_TAG,
                bad.as_bytes(),
                None
            ))
            .await
            .0,
            400,
            "{bad}"
        );
    }
    let padded = input.clone() + &" ".repeat(65536 - input.len());
    let inspection = caller
        .json(
            &server,
            terminal(&caller.local, INSPECT, NETWORK_TAG, padded.as_bytes(), None),
        )
        .await;
    let bytes = serde_json::to_vec(&inspection).unwrap();
    let first = terminal(&caller.local, COMMIT, NETWORK_TAG, &bytes, None);
    let (parts, body) = first.into_parts();
    let replay = Request::from_parts(parts.clone(), AxumBody::from(bytes.clone()));
    // Model an unanswered commit. Do not depend on its receipt to verify success.
    drop(owner(Request::from_parts(parts, body)).await);
    let readback = caller.inspect(&server, "1.0.0", "allow", "localhost").await;
    assert_eq!(readback["confirmation"]["current"][0]["effect"], "allow");
    assert_eq!(owner(replay).await.0, 403);
    assert_eq!(
        owner(terminal(&caller.local, COMMIT, NETWORK_TAG, &bytes, None))
            .await
            .0,
        409
    );
    let mut stale = readback.clone();
    stale["confirmation"]["release"]["package_sha256"] = "1".repeat(64).into();
    assert_eq!(
        owner(terminal(
            &caller.local,
            COMMIT,
            NETWORK_TAG,
            &serde_json::to_vec(&stale).unwrap(),
            None
        ))
        .await
        .0,
        409
    );
    let mut change = caller
        .inspect(&server, "1.0.0", "replace_policies", "localhost")
        .await;
    change["policies"] = json!([{"scheme":"https","port":443,"address_range":"127.0.0.1","http2_only":false,"materials":[]}]);
    caller.post(&server, COMMIT, &change).await;
    let mut request = caller
        .inspect(&server, "1.0.0", "replace_policies", "localhost")
        .await;
    request["policies"] = request["confirmation"]["current"][0]["policies"].clone();
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let _store = crate::setup::network_secrets::Store::open(&profile, true).unwrap();
    let mut file = vec![3; 32];
    file.extend_from_slice(
        br#"{"policy":0,"purpose":"header","header_name":"x-test-credential"}
isolated-test-value"#,
    );
    let hash = format!("{:x}", Sha256::digest(&file));
    let path = profile
        .join(".network-secrets")
        .join(format!("import-{hash}"));
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(&file)
        .unwrap();
    let sign = || {
        terminal(
            &caller.local,
            COMMIT,
            NETWORK_TAG,
            &serde_json::to_vec(&request).unwrap(),
            Some(&hash),
        )
    };
    let mut unsigned = sign();
    unsigned.headers_mut().remove("if-match");
    assert_eq!(owner(unsigned).await.0, 403);
    assert!(path.exists());
    let receipt = caller.json(&server, sign()).await;
    assert!(!path.exists());
    assert_eq!(
        receipt["current"][0]["policies"][0]["materials"][0]["revision"],
        1
    );
    assert!(!receipt.to_string().contains("isolated-test-value"));
    let view = caller.get(&server, DETAILS).await;
    assert_eq!(
        view["versions"][0]["network"]["owner"]["decisions"][0]["managed"]["managed_headers"],
        true
    );
    for hidden in [
        "x-test-credential",
        "material_ref",
        "isolated-test-value",
        "127.0.0.1",
    ] {
        assert!(!view.to_string().contains(hidden));
    }
    println!("local import precondition required; stored revision 1; catalog redacted");
    println!(
        "direct Owner only, label separation and aliases, 65536 OK / 65537 -> 413, readback, replay -> 403, stale -> 409"
    );
}

#[tokio::test]
#[ignore = "run alone with private TLS roots and a temporary development release"]
async fn deployment_rechecks_the_reviewed_archive_and_does_not_inherit_grants() {
    let root = tempfile::tempdir().unwrap();
    let caller = Caller::new(root.path()).await;
    let profile = profile(root.path(), "alice");
    let server = load_server(profile.clone(), Arc::new(WasmRuntime::new().unwrap()))
        .await
        .unwrap();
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
    install(&server, "1.0.0");
    let grant = caller.inspect(&server, "1.0.0", "allow", "localhost").await;
    caller.post(&server, COMMIT, &grant).await;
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
    let b = jade_waz::archive::write_v2(&probe_files("1.2.0", Some(&["other.example"]))).unwrap();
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
    let dev = caller.inspect(&server, "1.2.0", "allow", "localhost").await;
    assert_eq!(dev["confirmation"]["scope"], "build");
    assert_eq!(dev["confirmation"]["current"][0]["effect"], "undecided");
    let payload = serde_json::to_vec(&dev).unwrap();
    let request = || terminal(&caller.local, COMMIT, NETWORK_TAG, &payload, None);
    assert_eq!(caller.send(&server, request(), false).await.0, 403);
    caller.post(&server, COMMIT, &dev).await;
    let old = caller.inspect(&server, "1.2.0", "deny", "localhost").await;
    assert_eq!(deploy(&b).await.0, 200);
    let (status, body) = caller
        .send(
            &server,
            terminal(
                &caller.local,
                COMMIT,
                NETWORK_TAG,
                &serde_json::to_vec(&old).unwrap(),
                None,
            ),
            true,
        )
        .await;
    assert_eq!(status, 409, "{body:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "network_confirmation_stale"
    );
    assert_eq!(deploy(&a).await.0, 200);
    drop(server);
    let server = load_server(profile, Arc::new(WasmRuntime::new().unwrap()))
        .await
        .unwrap();
    assert!(server.sandbox.read().unwrap().no_failures());
    let details = caller.get(&server, DETAILS).await;
    let versions = &details["versions"];
    assert_eq!(versions[0]["network"]["domains"], json!([]));
    assert_eq!(versions[0]["network"]["owner"]["channel"], "development");
    assert_eq!(versions[0]["network"]["owner"]["decisions"], json!([]));
    assert_eq!(
        versions[1]["network"]["owner"]["decisions"][0]["effect"],
        "allow"
    );
    assert_eq!(versions[2]["network"], json!({"version":0}));
    let dev = caller.inspect(&server, "1.2.0", "allow", "localhost").await;
    assert_eq!(dev["confirmation"]["current"][0]["effect"], "undecided");
    println!(
        "non-Owner deployed but cannot approve; same-version A->B stale 409; B->A cold load undecided; legacy, explicit empty and publisher modes distinct"
    );
}
