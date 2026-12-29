//! Explicit real QUIC acceptance test. Run alone: it owns process-wide TLS/DNS/home state.
use std::{collections::BTreeMap, fmt, time::Duration};

use bytes::Bytes;
use dhttp::resolve::{EndpointAddr, Family, Resolve, ResolveFuture, Source};
use futures::{FutureExt, StreamExt};
use http::{Method, StatusCode};
use tokio::time::Instant;

use super::{ocsp::renew_ocsp, *};
use crate::{identity::IdentityHome, test_support::credentials};

async fn load_server(profile: IdentityProfile, runtime: Arc<WasmRuntime>) -> Result<Server> {
    let config = load_server_config(&profile)?;
    Server::load(
        profile,
        config,
        runtime,
        Router::new(),
        Arc::new(Notify::new()),
    )
    .await
    .map_err(|error| match error {
        LoadError::Other(error) | LoadError::Ocsp(error) => error,
    })
}

#[path = "network/ordinary.rs"]
mod ordinary;

#[path = "network/communication_workspace.rs"]
mod communication_workspace;

#[path = "network/transport.rs"]
mod transport;

#[path = "network/lib_http.rs"]
mod lib_http;

#[path = "network/signed_http.rs"]
mod signed_http;

#[path = "network/system.rs"]
mod system;

#[tokio::test]
#[ignore = "run alone; requires OpenSSL/local TCP+UDP and owns global TLS/DNS/DHTTP_HOME"]
async fn websocket_real_h3_ha_roundtrip() {
    websocket_roundtrip(&[]).await;
}

#[tokio::test]
#[ignore = "run alone; 70s real time, requires OpenSSL/local TCP+UDP and owns global TLS/DNS/DHTTP_HOME"]
async fn websocket_real_h3_idle_then_periodic_binary_frames() {
    websocket_roundtrip(&[35, 5, 5, 5, 5, 5, 5, 5]).await;
}

async fn websocket_roundtrip(mut binary_delays_secs: &[u64]) {
    use futures::TryStreamExt;
    use http_body_util::BodyExt;
    use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};
    use tokio_util::io::StreamReader;

    use crate::routes::tests::websocket::{ha_exchange, ha_request, ha_upstream};

    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[
            ("receiver", "receiver.dhttp.net"),
            ("alice", "alice.dhttp.net"),
        ],
    );
    let old_home = std::env::var_os("DHTTP_HOME");
    unsafe {
        std::env::set_var("DHTTP_HOME", root.path());
    }
    let _environment = scopeguard::guard(old_home, |previous| unsafe {
        match previous {
            Some(value) => std::env::set_var("DHTTP_HOME", value),
            None => std::env::remove_var("DHTTP_HOME"),
        }
    });
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([dhttp::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let peer = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(peer.socket().address());

    qdns::NameService::add(Arc::new(PeerResolver(address)));
    let client = crate::test_support::identity::load("alice").await.unwrap();
    let (upstream, task) = ha_upstream().await;
    let _upstream = scopeguard::guard(task, |task| task.abort());
    let profile = profile(root.path(), "receiver");
    let config =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    for loaded_lib in [false, true] {
        if loaded_lib {
            let mut wasm =
                include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm")
                    .to_vec();
            let manifest = br#"{"openapi":"3.1.0","info":{"title":"Note fixture","version":"1.0.0"},"paths":{"/upload":{"post":{}}},"x-pishoo":{"name":"note"}}"#;
            append_openapi(&mut wasm, manifest);
            crate::package::install_lib(
                &profile,
                "note",
                &crate::package::tests::package_component(&wasm),
                &runtime,
            )
            .unwrap();
        }
        config.execute("DELETE FROM proxy_location", []).unwrap();
        // HA owns its ordinary /api paths, independently of loaded /std/api Libs.
        let location = if loaded_lib { "/api" } else { "/" };
        config
            .execute(
                "INSERT INTO proxy_location VALUES(?1,?2)",
                [location, &format!("http://{upstream}")],
            )
            .unwrap();
        if loaded_lib {
            config
                .execute(
                    "INSERT INTO proxy_location VALUES('/api/noteworthy',?1)",
                    [format!("http://{upstream}")],
                )
                .unwrap();
        }
        let mut server = load_server(profile.clone(), runtime.clone()).await.unwrap();
        assert_eq!(
            server
                .sandbox
                .read()
                .unwrap()
                .lib_ids()
                .any(|id| crate::package::package_name(id) == "note"),
            loaded_lib
        );
        server
            .access
            .set_rule(
                access_control::Method::Unspecified,
                "/api/websocket",
                access_control::Effect::Deny,
                access_control::Grantee::Named,
            )
            .await
            .unwrap();
        // This is exactly the Router constructed by production Server.load,
        // including Sandbox, proxy matching and the daccess authorization layer.
        let app = server.router.clone();
        let listener = server
            .endpoint
            .listen(
                dhttp::Scope::Loopback.into(),
                tower::service_fn(move |request: Request<Body>| {
                    let app = app.clone();
                    async move { app.oneshot(request.map(AxumBody::new)).await }
                }),
            )
            .unwrap();
        let listener_task = listener;
        let mut request = ha_request("https://receiver.dhttp.net/api/websocket?case=ha", ());
        request.headers_mut().remove(http::header::CONNECTION);
        request.headers_mut().remove("x-drop");
        let (writer, response) = crate::test_support::identity::open_stream(&client, request)
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), response)
                .await
                .unwrap()
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        drop(writer);
        server
            .access
            .set_rule(
                access_control::Method::Unspecified,
                "/api/websocket",
                access_control::Effect::Allow,
                access_control::Grantee::Named,
            )
            .await
            .unwrap();
        for path in ["/api/states", "/api/note"] {
            server
                .access
                .set_rule(
                    access_control::Method::Unspecified,
                    path,
                    access_control::Effect::Allow,
                    access_control::Grantee::Named,
                )
                .await
                .unwrap();
        }
        let response = client
            .get("https://receiver.dhttp.net/api/states".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "[]"
        );
        for _ in 0..2 {
            let mut request = ha_request("https://receiver.dhttp.net/api/websocket?case=ha", ());
            request.headers_mut().remove(http::header::CONNECTION);
            request.headers_mut().remove("x-drop");
            let (writer, response) = crate::test_support::identity::open_stream(&client, request)
                .await
                .unwrap();
            let response = tokio::time::timeout(Duration::from_secs(5), response)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.version(), http::Version::HTTP_3);
            assert_eq!(response.headers()["sec-websocket-protocol"], "ha");
            let reader = StreamReader::new(
                response
                    .into_body()
                    .into_data_stream()
                    .map_err(std::io::Error::other),
            );
            let mut ws = WebSocketStream::from_raw_socket(
                tokio::io::join(reader, writer),
                Role::Client,
                None,
            )
            .await;
            // Exercise the long interval only once, with a Lib installed beside the mount.
            let delays = if loaded_lib {
                std::mem::take(&mut binary_delays_secs)
            } else {
                &[]
            };
            ha_exchange(&mut ws, delays).await;
        }
        drop(listener_task);
        server.close().await.unwrap();
    }
}

#[derive(Debug)]
struct PeerResolver(EndpointAddr);
impl fmt::Display for PeerResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Workspace QUIC acceptance peer")
    }
}

impl qdns::Publish for PeerResolver {
    fn publish(&self, _: &mut dyn Iterator<Item = EndpointAddr>) -> qdns::PublishFuture<'_> {
        Box::pin(std::future::ready(Ok(())))
    }
}
impl Resolve for PeerResolver {
    fn lookup<'a>(&'a self, name: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        async move {
            let peer = matches!(
                name,
                "receiver.dhttp.net"
                    | "store.dhttp.net"
                    | "alice.dhttp.net"
                    | "bob.dhttp.net"
                    | "zero.ai.dhttp.net"
                    | "usopp.li.dhttp.net"
                    | "late.dhttp.net"
                    | "broken.dhttp.net"
                    | "bad-lib.dhttp.net"
            );
            Ok(futures::stream::iter(peer.then_some((Source::System, self.0))).boxed())
        }
        .boxed()
    }
}

fn profile(root: &std::path::Path, name: &str) -> IdentityProfile {
    let profile = IdentityProfile::try_from(root.join(name)).unwrap();
    std::fs::create_dir_all(profile.join(".volume/sys/setting")).unwrap();
    crate::configure(&profile, None, true).unwrap();
    profile
}

fn append_openapi(wasm: &mut Vec<u8>, document: &[u8]) {
    let mut section = vec![14];
    section.extend_from_slice(b"pishoo:openapi");
    section.extend_from_slice(document);
    wasm.push(0);
    let mut length = section.len();
    while length > 127 {
        wasm.push((length & 127) as u8 | 128);
        length >>= 7;
    }
    wasm.push(length as u8);
    wasm.extend(section);
}

async fn owner_request(
    server: &Server,
    method: Method,
    path: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let bytes = if method == Method::GET || method == Method::DELETE {
        Vec::new()
    } else {
        serde_json::to_vec(&body).unwrap()
    };
    owner_bytes(server, method, path, &bytes, "application/json").await
}

async fn owner_bytes(
    server: &Server,
    method: Method,
    path: &str,
    bytes: &[u8],
    content_type: &'static str,
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method(method)
        .uri(format!("https://{}{path}", server.name()))
        .header(http::header::CONTENT_TYPE, content_type)
        .body(http_body_util::Full::new(Bytes::copy_from_slice(bytes)))
        .unwrap();
    let response = server.endpoint.send(request).await.unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
    let status = response.status();
    let bytes = axum::body::to_bytes(AxumBody::new(response.into_body()), 1024 * 1024)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| serde_json::json!({"body": String::from_utf8_lossy(&bytes)}))
    };
    (status, json)
}

async fn ocsp_fixture(root: &tempfile::TempDir) -> tokio::net::TcpListener {
    credentials::generate(root.path(), &[("receiver", "receiver.dhttp.net")]);
    let responder = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}/ocsp", responder.local_addr().unwrap());
    let openssl = |args: &[&str]| {
        let output = std::process::Command::new(
            std::env::var_os("DHTTP_TEST_OPENSSL").unwrap_or_else(|| "openssl".into()),
        )
        .args(args)
        .current_dir(root.path())
        .output()
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let mut extensions = std::fs::read_to_string(root.path().join("leaf.ext")).unwrap();
    extensions.push_str(&format!("authorityInfoAccess=OCSP;URI:{uri}\n"));
    std::fs::write(root.path().join("leaf.ext"), extensions).unwrap();
    openssl(&[
        "x509",
        "-req",
        "-sha256",
        "-in",
        "leaf.csr",
        "-CA",
        "ca.crt",
        "-CAkey",
        "ca.key",
        "-set_serial",
        "01",
        "-out",
        "receiver/ssl/fullchain.crt",
        "-days",
        "6",
        "-extfile",
        "leaf.ext",
    ]);
    let cert_path = root.path().join("receiver/ssl/fullchain.crt");
    let mut chain = std::fs::read(&cert_path).unwrap();
    chain.extend(std::fs::read(root.path().join("ca.crt")).unwrap());
    std::fs::write(cert_path, chain).unwrap();
    let sign_ocsp = |path: &str, days: &str| {
        openssl(&[
            "ocsp",
            "-rmd",
            "sha256",
            "-index",
            "index.txt",
            "-rsigner",
            "ca.crt",
            "-rkey",
            "ca.key",
            "-CA",
            "ca.crt",
            "-issuer",
            "ca.crt",
            "-cert",
            "receiver/ssl/fullchain.crt",
            "-respout",
            path,
            "-ndays",
            days,
        ])
    };
    sign_ocsp("receiver/ssl/stapling.ocsp", "4");
    sign_ocsp("shorter.ocsp", "1");
    sign_ocsp("renewed.ocsp", "6");
    sign_ocsp("cached.ocsp", "8");
    responder
}

fn serve_ocsp<const N: usize>(
    responder: tokio::net::TcpListener,
    responses: [Vec<u8>; N],
) -> tokio::task::JoinHandle<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::spawn(async move {
        for body in responses {
            let (mut socket, _) = responder.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut buffer = [0; 4096];
                let length = socket.read(&mut buffer).await.unwrap();
                assert_ne!(length, 0);
                request.extend_from_slice(&buffer[..length]);
                if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&request[..end]).unwrap();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap();
                    if request.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            assert!(request.starts_with(b"POST /ocsp "));
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
            socket.shutdown().await.unwrap();
        }
    })
}

#[tokio::test]
#[ignore = "run alone; requires OpenSSL/local TCP+UDP and owns global TLS"]
async fn startup_ocsp_failure_retries_until_verified_and_then_listens() {
    use crate::identity::HomeScope;
    let root = tempfile::tempdir().unwrap();
    let responder = ocsp_fixture(&root).await;
    let home = IdentityHome::new(root.path().into());
    let receiver = profile(root.path(), "receiver");
    crate::setup::open_config(&receiver, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
        .unwrap()
        .execute("INSERT INTO setting VALUES('listen','loopback')", [])
        .unwrap();
    let valid = std::fs::read(receiver.ocsp_path()).unwrap();
    let stale = b"invalid cached response";
    std::fs::write(receiver.ocsp_path(), stale).unwrap();
    let responder = serve_ocsp(responder, [b"invalid OCSP".to_vec(), valid.clone()]);
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let (commands, _control) = tokio::sync::mpsc::channel(1);
    let mut host = reconcile::Reconciler::new(
        home.clone(),
        crate::system::open(&home).unwrap(),
        Arc::new(WasmRuntime::new().unwrap()),
        commands,
        Arc::new(Notify::new()),
    );
    host.reconcile(None).await.unwrap();
    assert!(host.servers.is_empty());
    assert_eq!(std::fs::read(receiver.ocsp_path()).unwrap(), stale);
    tokio::time::pause();
    assert!(
        tokio::time::timeout(Duration::from_secs(9), host.wait_for_ocsp_retry())
            .await
            .is_err()
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::timeout(Duration::from_secs(1), host.wait_for_ocsp_retry())
        .await
        .unwrap();
    tokio::time::resume();
    host.retry_ocsp(HomeScope::User).await.unwrap();
    let server = &host.servers[receiver.name()];
    assert!(server.listener.is_some());
    assert!(server.renewal.is_some());
    assert_eq!(
        server.endpoint.local_authority().unwrap().unwrap().ocsp(),
        valid
    );
    assert_eq!(std::fs::read(receiver.ocsp_path()).unwrap(), valid);
    assert!(futures::poll!(std::pin::pin!(host.wait_for_ocsp_retry())).is_pending());
    responder.await.unwrap();
    host.close().await.unwrap();
}

#[tokio::test]
#[ignore = "run alone; requires OpenSSL/local TCP+UDP and owns global TLS/DNS/DHTTP_HOME"]
async fn ocsp_refresh_replaces_live_credentials_without_reloading_application() {
    use std::{os::unix::fs::PermissionsExt as _, time::SystemTime};

    use der::Decode;

    let root = tempfile::tempdir().unwrap();
    let responder = ocsp_fixture(&root).await;
    let shorter = std::fs::read(root.path().join("shorter.ocsp")).unwrap();
    let renewed = std::fs::read(root.path().join("renewed.ocsp")).unwrap();
    let cached = std::fs::read(root.path().join("cached.ocsp")).unwrap();
    let before = std::fs::read(root.path().join("receiver/ssl/stapling.ocsp")).unwrap();
    assert_ne!(renewed, before);

    let responses = [
        before.clone(), // Only the first scheduled renewal should request this.
        shorter.clone(),
        before.clone(),
        renewed.clone(),
        renewed.clone(),
        b"invalid OCSP".to_vec(),
    ];
    let responder_task = serve_ocsp(responder, responses);
    let _responder = scopeguard::guard(responder_task, |task| task.abort());
    // A system service can load a profile outside its own default home. Keep a
    // same-name profile there so reloading by name would silently use its old staple.
    let process_home = tempfile::tempdir().unwrap();
    let default_ssl = process_home.path().join("receiver/ssl");
    std::fs::create_dir_all(&default_ssl).unwrap();
    for name in ["fullchain.crt", "privkey.pem", "stapling.ocsp"] {
        std::fs::copy(
            root.path().join("receiver/ssl").join(name),
            default_ssl.join(name),
        )
        .unwrap();
    }
    std::fs::write(root.path().join("receiver/ssl/stapling.ocsp"), &shorter).unwrap();
    let old_home = std::env::var_os("DHTTP_HOME");
    unsafe {
        std::env::set_var("DHTTP_HOME", process_home.path());
    }
    let _environment = scopeguard::guard(old_home, |previous| unsafe {
        match previous {
            Some(value) => std::env::set_var("DHTTP_HOME", value),
            None => std::env::remove_var("DHTTP_HOME"),
        }
    });
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([dhttp::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let peer = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(peer.socket().address());

    qdns::NameService::add(Arc::new(PeerResolver(address)));
    let profile = profile(root.path(), "receiver");
    crate::configure(&profile, Some("all"), true).unwrap();
    let mut server = load_server(profile, Arc::new(WasmRuntime::new().unwrap()))
        .await
        .unwrap();
    // A valid one-day staple starts without fetching and renews 12 hours after issuance.
    assert_eq!(
        server.endpoint.local_authority().unwrap().unwrap().ocsp(),
        shorter
    );
    assert_eq!(std::fs::read(server.profile.ocsp_path()).unwrap(), shorter);
    let check = |now| renew_ocsp(&server.profile, &server.endpoint, &server.ocsp_key, now);
    let authority = server.endpoint.local_authority().unwrap().unwrap();
    let proof = authority.ocsp();
    let response = x509_ocsp::OcspResponse::from_der(proof)
        .unwrap()
        .response_bytes
        .unwrap();
    let basic = x509_ocsp::BasicOcspResponse::from_der(response.response.as_bytes()).unwrap();
    let single = &basic.tbs_response_data.responses[0];
    let issued = SystemTime::UNIX_EPOCH + single.this_update.0.to_unix_duration();
    let due = issued + Duration::from_secs(12 * 3600);
    assert_eq!(check(SystemTime::now()).await.unwrap(), due);
    assert_eq!(check(due - Duration::from_secs(1)).await.unwrap(), due);
    let expired = single.next_update.unwrap().0.to_unix_duration() + Duration::from_secs(1);
    assert!(
        qtls::validate_ocsp(
            proof,
            authority.certificates(),
            qtls::UnixTime::since_unix_epoch(expired)
        )
        .is_err()
    );
    let next_due = check(due).await.unwrap();
    assert_eq!(std::fs::read(server.profile.ocsp_path()).unwrap(), before);
    assert_eq!(
        check(next_due - Duration::from_secs(1)).await.unwrap(),
        next_due
    );
    // Keep the in-memory configuration and application resources through the update.
    let endpoint_clone = server.endpoint.clone();
    let app = server.router.clone();
    let listener = server
        .endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |request: Request<Body>| {
                let app = app.clone();
                async move { app.oneshot(request.map(AxumBody::new)).await }
            }),
        )
        .unwrap();
    let _listener = listener;
    let (status, _) = owner_request(
        &server,
        Method::GET,
        "/std/sys/listen",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // A disk config change must stay unapplied; no identity/Lib reload occurs.
    crate::configure(&server.profile, Some("internal"), true).unwrap();
    let staged = rcgen::generate_simple_self_signed(vec![server.name().to_owned()]).unwrap();
    std::fs::write(server.profile.cert_path(), staged.cert.pem()).unwrap();
    let staged_key = server.profile.ssl_dir().join("staged-privkey.pem");
    std::fs::write(&staged_key, staged.signing_key.serialize_pem()).unwrap();
    std::fs::set_permissions(&staged_key, std::fs::Permissions::from_mode(0o400)).unwrap();
    std::fs::rename(staged_key, server.profile.key_path()).unwrap();

    // Shorter/equal responses must leave bytes intact and enter retry backoff.
    let modified = std::fs::metadata(server.profile.ocsp_path())
        .unwrap()
        .modified()
        .unwrap();
    for _ in 0..2 {
        assert!(
            check(next_due)
                .await
                .unwrap_err()
                .to_string()
                .contains("did not extend")
        );
        assert_eq!(
            server.endpoint.local_authority().unwrap().unwrap().ocsp(),
            before
        );
        assert_eq!(std::fs::read(server.profile.ocsp_path()).unwrap(), before);
        assert_eq!(
            std::fs::metadata(server.profile.ocsp_path())
                .unwrap()
                .modified()
                .unwrap(),
            modified
        );
    }

    let renewed_due = check(next_due).await.unwrap();
    assert!(renewed_due > next_due);
    assert_eq!(
        server.endpoint.local_authority().unwrap().unwrap().ocsp(),
        renewed
    );
    assert_eq!(
        endpoint_clone.local_authority().unwrap().unwrap().ocsp(),
        renewed
    );
    assert_eq!(std::fs::read(server.profile.ocsp_path()).unwrap(), renewed);
    assert_eq!(
        std::fs::read(default_ssl.join("stapling.ocsp")).unwrap(),
        before
    );
    assert_eq!(server.config.listen, "all");
    // The existing pooled connection remains usable after renewal.
    let (status, settings) = owner_request(
        &server,
        Method::GET,
        "/std/sys/listen",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings}");
    // Anonymous traffic creates a different connection and verifies the renewed TLS staple.
    let request = Request::builder()
        .uri("https://receiver.dhttp.net/std/sys/listen")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let response = dhttp::Endpoint::anonymous().send(request).await.unwrap();
    // TLS succeeds with the renewed staple; native ACL still denies anonymous access.
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .extensions()
            .get::<dhttp::RemoteAuthority>()
            .unwrap()
            .name(),
        server.name()
    );
    // Equal lifetime after a successful renewal also preserves the selected response.
    assert!(check(renewed_due).await.is_err());
    assert_eq!(
        server.endpoint.local_authority().unwrap().unwrap().ocsp(),
        renewed
    );
    assert_eq!(std::fs::read(server.profile.ocsp_path()).unwrap(), renewed);

    assert!(check(renewed_due).await.is_err());
    assert_eq!(
        server.endpoint.local_authority().unwrap().unwrap().ocsp(),
        renewed
    );
    assert_eq!(std::fs::read(server.profile.ocsp_path()).unwrap(), renewed);
    tokio::time::timeout(
        Duration::from_secs(2),
        scopeguard::ScopeGuard::into_inner(_responder),
    )
    .await
    .unwrap()
    .unwrap();

    // A longer proof installed on disk since startup is loaded without a network fetch.
    // The responder has closed, so any attempted fetch would fail this renewal.
    std::fs::write(server.profile.ocsp_path(), &cached).unwrap();
    check(renewed_due).await.unwrap();
    assert_eq!(
        server.endpoint.local_authority().unwrap().unwrap().ocsp(),
        cached
    );
    assert_eq!(std::fs::read(server.profile.ocsp_path()).unwrap(), cached);

    // A long-lived in-memory proof also skips fetching and repairs an invalid disk cache.
    std::fs::write(server.profile.ocsp_path(), b"invalid cache").unwrap();
    check(SystemTime::now()).await.unwrap();
    assert_eq!(
        server.endpoint.local_authority().unwrap().unwrap().ocsp(),
        cached
    );
    assert_eq!(std::fs::read(server.profile.ocsp_path()).unwrap(), cached);
    server.close().await.unwrap();
}

#[tokio::test]
#[ignore = "run alone; requires OpenSSL and owns global TLS/DHTTP_HOME"]
async fn identity_validation_failure_skips_profile_and_loads_other_identities() {
    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[
            ("valid", "valid.dhttp.net"),
            ("bad-key", "bad-key.dhttp.net"),
            ("bad-config", "bad-config.dhttp.net"),
            ("bad-lib", "bad-lib.dhttp.net"),
        ],
    );
    let old_home = std::env::var_os("DHTTP_HOME");
    unsafe {
        std::env::set_var("DHTTP_HOME", root.path());
    }
    let _environment = scopeguard::guard(old_home, |previous| unsafe {
        match previous {
            Some(value) => std::env::set_var("DHTTP_HOME", value),
            None => std::env::remove_var("DHTTP_HOME"),
        }
    });
    qtls::RootCerts::set([dhttp::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();

    for name in ["missing", "malformed", "expired"] {
        std::fs::create_dir_all(root.path().join(name).join("ssl")).unwrap();
    }
    std::fs::write(root.path().join("malformed/ssl/fullchain.crt"), b"not PEM").unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["expired.dhttp.net".into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let expired = params.self_signed(&key).unwrap();
    std::fs::write(
        root.path().join("expired/ssl/fullchain.crt"),
        format!("{}{}", expired.pem(), expired.pem()),
    )
    .unwrap();
    std::fs::write(root.path().join("expired/ssl/stapling.ocsp"), [1]).unwrap();
    let bad_key = root.path().join("bad-key/ssl/privkey.pem");
    let original_key = std::fs::read(&bad_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(&bad_key, b"not a private key").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_key, std::fs::Permissions::from_mode(0o400)).unwrap();
    }

    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let error = load_server(
        IdentityProfile::try_from(root.path().join("expired")).unwrap(),
        runtime.clone(),
    )
    .await
    .err()
    .expect("expired certificate must fail validation before OCSP fetching");
    assert!(
        error.to_string().contains("outside its validity period"),
        "{error}"
    );
    // Browser credentials alone must not enroll an identity in Pishoo, at startup
    // or on subsequent discovery scans. Use valid credentials to catch initialization.
    let browser = IdentityProfile::try_from(root.path().join("valid")).unwrap();
    assert!(!browser.join(".volume/sys/setting/database").exists());
    assert!(
        load_profile(browser.clone(), runtime.clone())
            .await
            .unwrap()
            .is_none()
    );
    let mut servers = BTreeMap::new();
    reconcile_profiles(
        &IdentityHome::new(root.path().to_path_buf()),
        &mut servers,
        runtime.clone(),
    )
    .await
    .unwrap();
    assert!(servers.is_empty());
    assert!(!browser.join(".volume/sys/setting").exists());
    assert!(!browser.join("file").exists());
    // Configured identities with invalid credentials are isolated from the healthy host.
    for name in ["missing", "malformed", "expired", "bad-key"] {
        let identity = profile(root.path(), name);
        crate::configure(&identity, Some("all"), false).unwrap();
        assert!(
            load_profile(identity, runtime.clone())
                .await
                .unwrap()
                .is_none(),
            "{name} must be skipped"
        );
    }
    let valid = profile(root.path(), "valid");
    crate::configure(&valid, Some("all"), false).unwrap();
    let mut hosted = load_profile(valid, runtime.clone())
        .await
        .unwrap()
        .expect("the valid identity must load");
    assert_eq!(hosted.name(), "valid.dhttp.net");
    assert_eq!(hosted.config.listen, "all");
    hosted.close().await.unwrap();

    // A corrected identity must not be remembered as permanently invalid.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(&bad_key, original_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_key, std::fs::Permissions::from_mode(0o400)).unwrap();
    }
    let mut repaired = load_profile(profile(root.path(), "bad-key"), runtime.clone())
        .await
        .unwrap()
        .expect("a repaired identity must load on a later scan");
    repaired.close().await.unwrap();

    let config = profile(root.path(), "bad-config");
    crate::setup::open_config(&config, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
        .unwrap()
        .execute_batch("INSERT INTO setting(key,value) VALUES('listen','99') ON CONFLICT(key) DO UPDATE SET value='99';")
        .unwrap();
    assert!(matches!(
        load_profile(config, runtime.clone()).await,
        Err(Error::InvalidConfig(_))
    ));
    // Seed the released package schema before opting the fixture into upgrades.
    let profile = IdentityProfile::try_from(root.path().join("bad-lib")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
        .unwrap()
        .execute_batch(
            "INSERT INTO setting VALUES ('listen','loopback') ON CONFLICT(key) DO UPDATE SET value='loopback';
             BEGIN;
             INSERT INTO package(name,author,default_version,installed_at) VALUES
             ('broken','alice.dhttp.net','1.0.0',1),('std/profile','std.dhttp.net','1.0.0',1),
             ('std/health-probe','std.dhttp.net','1.0.0',1),('tools/broken','alice.dhttp.net','1.0.0',1);
             INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at)
             SELECT name,default_version,name!='tools/broken',name='tools/broken',1,1 FROM package;
             COMMIT;",
        ).unwrap();
    crate::configure(&profile, None, true).unwrap();
    std::fs::create_dir_all(profile.join("lib/std")).unwrap();
    std::fs::write(profile.join("lib/broken.wasm.1.0.0"), b"not WASM").unwrap();
    let mut legacy = wat::parse_str(
        r#"(component
        (import "pishoo:identity/request-identity@0.2.0" (instance (export "context" (func)))))"#,
    )
    .unwrap();
    let api = br#"{"openapi":"3.1.0","info":{"title":"Legacy fixture","version":"1.0.0"},
        "paths":{"/profile":{"post":{}},"/native":{"get":{}},"/sys/pkg/list":{"get":{}}}}"#;
    append_openapi(&mut legacy, api);
    let wasm = profile.join("lib/std/profile.wasm.1.0.0");
    std::fs::write(&wasm, legacy).unwrap();
    let mut probe = include_bytes!("../../../fixtures/pishoo-host-client.wasm").to_vec();
    append_openapi(
        &mut probe,
        br#"{"openapi":"3.1.0","info":{"title":"Standard read probe","version":"1.0.0"},"paths":{"/health-probe":{"get":{}}}}"#,
    );
    std::fs::write(profile.join("lib/std/health-probe.wasm.1.0.0"), probe).unwrap();
    let data = profile.join(".volume/std/profile");
    std::fs::create_dir_all(data.join(".file")).unwrap();
    let old_db = data.join("profile.db");
    rusqlite::Connection::open(&old_db)
        .unwrap()
        .execute_batch("CREATE TABLE test(value); INSERT INTO test VALUES (42);")
        .unwrap();
    let before = std::fs::read(&old_db).unwrap();
    std::fs::write(data.join(".file/legacy"), b"legacy bytes").unwrap();

    dhttp::init().await.unwrap();
    qtls::RootCerts::set([dhttp::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    qdns::NameService::add(Arc::new(PeerResolver(EndpointAddr::direct(
        socket.socket().address(),
    ))));
    let mut server = load_server(profile.clone(), runtime).await.unwrap();
    server.listen().unwrap();
    assert!(server.listener.is_some());
    let nil = serde_json::Value::Null;
    let (status, catalog) =
        owner_request(&server, Method::GET, "/std/sys/pkg/list", nil.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let items = catalog.as_array().unwrap();
    assert_eq!(items.len(), 4);
    for item in items
        .iter()
        .filter(|item| item["name"] != "std/health-probe")
    {
        assert_eq!(item["load_status"], "failed");
        assert_eq!(item["version"], "1.0.0");
        assert!(item["id"].as_str().unwrap().contains('/'));
    }
    let (status, detail) = owner_request(
        &server,
        Method::GET,
        "/std/sys/pkg/std/profile",
        nil.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        detail["load_errors"]["lib"]
            .as_str()
            .unwrap()
            .contains("request-identity@0.2.0"),
        "{detail}"
    );
    for path in ["/std/profile", "/broken/"] {
        let (status, body) = owner_request(&server, Method::GET, path, nil.clone()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(body["error"], "package_load_failed");
    }
    let app = server
        .endpoint
        .get(
            format!("https://{}/app/tools/broken/deep", server.name())
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(app.version(), http::Version::HTTP_3);
    assert_eq!(app.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(app.headers()[http::header::CACHE_CONTROL], "no-store");
    let body = axum::body::to_bytes(AxumBody::new(app.into_body()), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "package_load_failed");
    for path in [
        "/std/acl/permission/list",
        "/std/sys/listen",
        "/std/contact/list",
    ] {
        assert_eq!(
            owner_request(&server, Method::GET, path, nil.clone())
                .await
                .0,
            StatusCode::OK,
            "{path}"
        );
    }
    server
        .access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/std/profile",
            access_control::Effect::Deny,
            access_control::Grantee::Named,
        )
        .await
        .unwrap();
    let visitor = crate::test_support::identity::load("valid").await.unwrap();
    for (method, path) in [
        (Method::DELETE, "/std/sys/pkg/broken"),
        (Method::GET, "/std/profile"),
    ] {
        let response = visitor
            .send(
                Request::builder()
                    .method(method)
                    .uri(format!("https://{}{}", server.name(), path))
                    .body(http_body_util::Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }

    use access_control::{Effect, Grantee, Method as AccessMethod};
    let read = AccessMethod::Specified(Method::GET);
    server
        .access
        .set_rule(
            read.clone(),
            "/std/health-probe",
            Effect::Allow,
            Grantee::Named,
        )
        .await
        .unwrap();
    let config =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let review_count = || {
        config
            .query_row("SELECT count(*) FROM access_review", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    let reviews_before = review_count();
    for effect in [Effect::Deny, Effect::Review] {
        server
            .access
            .set_rule(read.clone(), "/std/native", effect, Grantee::Named)
            .await
            .unwrap();
        let response = visitor
            .get(
                format!("https://{}/std/health-probe", server.name())
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(AxumBody::new(response.into_body()), 4096)
            .await
            .unwrap();
        let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result["error"], "status 503", "{result}");
        assert_eq!(review_count(), reviews_before);
    }
    let local = server.endpoint.local_authority().unwrap().unwrap();
    let caller = visitor.local_authority().unwrap().unwrap();
    let remote = credentials::remote_authority(&caller, &local);
    let source = server
        .sandbox
        .read()
        .unwrap()
        .lib("std.dhttp.net/std/health-probe")
        .unwrap()
        .clone();
    let response = server
        .router
        .clone()
        .oneshot(
            Request::get("/std/native")
                .extension(dhttp::HandshakeSummary {
                    local: Some(local),
                    remote: Some(remote),
                    alpn: None,
                })
                .extension(source)
                .body(AxumBody::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[http::header::CACHE_CONTROL], "no-store");
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result["error"], "package_load_failed");
    assert_eq!(review_count(), reviews_before);

    assert_eq!(
        owner_request(&server, Method::DELETE, "/std/sys/pkg/broken", nil.clone())
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert!(
        !server
            .sandbox
            .read()
            .unwrap()
            .failed("alice.dhttp.net/broken", "1.0.0")
    );
    assert_eq!(std::fs::read(&old_db).unwrap(), before);
    assert!(!data.join("database").exists());
    assert_eq!(
        std::fs::read(data.join(".file/legacy")).unwrap(),
        b"legacy bytes"
    );

    // This replacement serves WASI HTTP without importing host db or fs.
    let mut modern =
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm").to_vec();
    let api = br#"{"openapi":"3.1.0","info":{"title":"HTTP fixture","version":"1.0.0"},"paths":{"/profile":{"post":{}}}}"#;
    append_openapi(&mut modern, api);
    std::fs::write(wasm, modern).unwrap();
    let database = data.join("database");
    // An attempted native avatar migration would open this malformed database.
    std::fs::write(&database, b"unreadable database").unwrap();
    Sandbox::refresh_running(&server.sandbox, &profile, true).unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-request-trailer", "preserved".parse().unwrap());
    let body = http_body_util::StreamBody::new(futures::stream::iter([
        Ok::<_, std::convert::Infallible>(http_body::Frame::data(Bytes::from_static(
            b"hello-hello-hello-hello-hello-hello-hello-hello",
        ))),
        Ok(http_body::Frame::trailers(trailers)),
    ]));
    let response = server
        .endpoint
        .send(
            Request::post(format!("https://{}/std/profile", server.name()))
                .body(body)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    axum::body::to_bytes(AxumBody::new(response.into_body()), 1024)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&database).unwrap(), b"unreadable database");
    assert_eq!(std::fs::read(old_db).unwrap(), before);
    assert_eq!(
        std::fs::read(data.join(".file/legacy")).unwrap(),
        b"legacy bytes"
    );
    server.close().await.unwrap();
}

#[tokio::test]
#[ignore = "run alone; requires OpenSSL/local UDP and owns global TLS/DNS/DHTTP_HOME"]
async fn config_api_real_h3_persistence_authorization_and_restart() {
    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[
            ("receiver", "receiver.dhttp.net"),
            ("alice", "alice.dhttp.net"),
        ],
    );
    let old_home = std::env::var_os("DHTTP_HOME");
    unsafe {
        std::env::set_var("DHTTP_HOME", root.path());
    }
    let _environment = scopeguard::guard(old_home, |previous| unsafe {
        match previous {
            Some(value) => std::env::set_var("DHTTP_HOME", value),
            None => std::env::remove_var("DHTTP_HOME"),
        }
    });
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([dhttp::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let peer = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(peer.socket().address());

    qdns::NameService::add(Arc::new(PeerResolver(address)));
    let mut server = load_server(
        profile(root.path(), "receiver"),
        Arc::new(WasmRuntime::new().unwrap()),
    )
    .await
    .unwrap();
    let listen = |server: &Server| {
        let router = server.router.clone();
        server
            .endpoint
            .listen(
                dhttp::Scope::Loopback.into(),
                tower::service_fn(move |request: Request<Body>| {
                    let router = router.clone();
                    async move { router.oneshot(request.map(AxumBody::new)).await }
                }),
            )
            .unwrap()
    };
    let listener = listen(&server);

    // Exercise the new disk APIs through real TLS, daccess and H3 transport.
    let mut wasm =
        include_bytes!("../../../fixtures/wasi-http-stream-response-until-cancelled.wasm").to_vec();
    let doc = br#"{"openapi":"3.1.0","info":{"title":"Test","version":"1.0.0"},"paths":{"/upload":{"post":{}}},"x-pishoo":{"name":"note"}}"#;
    append_openapi(&mut wasm, doc);
    let (status, saved) = owner_bytes(
        &server,
        Method::PUT,
        "/std/sys/pkg/note",
        &wasm,
        "application/wasm",
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{saved}");
    let (status, saved) = owner_bytes(
        &server,
        Method::POST,
        "/std/sys/pkg/install",
        &wasm,
        "application/wasm",
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{saved}");
    // Seed an existing registered resource through the internal store-storage
    // helper; public HTTP writes no longer accept a local package body.
    let runtime = server.sandbox.read().unwrap().runtime.clone();
    crate::package::install_lib(
        &server.profile,
        "note",
        &crate::package::tests::package_component(&wasm),
        &runtime,
    )
    .unwrap();
    assert!(
        !server
            .sandbox
            .read()
            .unwrap()
            .lib_ids()
            .any(|id| crate::package::package_name(id) == "note")
    );
    assert_eq!(
        owner_request(
            &server,
            Method::GET,
            "/std/sys/pkg/list",
            serde_json::Value::Null
        )
        .await
        .1[0]["id"],
        "alice.dhttp.net/note"
    );
    assert!(server.sandbox.read().unwrap().libs_count() == 0);
    for (location, upstream) in [
        ("/one", "127.0.0.1:8080"),
        ("/two", "http://127.0.0.1:8081/"),
    ] {
        assert_eq!(
            owner_request(
                &server,
                Method::PUT,
                "/std/sys/mount",
                serde_json::json!({"location":location,"proxy_pass":upstream})
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    let (status, mounts) = owner_request(
        &server,
        Method::GET,
        "/std/sys/mount/list",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mounts["items"][0]["location"], "/one");
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("location", "/one")
        .append_pair(
            "proxy_pass",
            mounts["items"][0]["proxy_pass"].as_str().unwrap(),
        )
        .finish();
    assert_eq!(
        owner_request(
            &server,
            Method::DELETE,
            &format!("/std/sys/mount?{query}"),
            serde_json::Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );

    let (status, settings) = owner_request(
        &server,
        Method::GET,
        "/std/sys/listen",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings}");
    assert_eq!(settings, serde_json::json!({"listen":"off"}));
    let (status, settings) = owner_request(
        &server,
        Method::PATCH,
        "/std/sys/listen",
        serde_json::json!({"listen":"internal"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings}");
    assert_eq!(settings, serde_json::json!({"listen":"internal"}));
    assert_eq!(
        crate::setup::load_server_config(&server.profile)
            .unwrap()
            .listen,
        "internal"
    );
    assert_eq!(
        server.config.listen, "off",
        "settings remain desired until the run loop applies them"
    );
    let proxies =
        serde_json::json!([{"location":"/service/","proxy_pass":"http://127.0.0.1:8080/"}]);
    let (status, saved) =
        owner_request(&server, Method::PUT, "/std/sys/mount", proxies[0].clone()).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert!(saved["items"].as_array().unwrap().contains(&proxies[0]));
    assert!(
        server.config.proxy_locations.is_empty(),
        "proxies remain desired until the run loop applies them"
    );
    drop(listener);
    server.close().await.unwrap();
    server = load_server(
        server.profile.clone(),
        Arc::new(WasmRuntime::new().unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(
        server.config.listen, "internal",
        "restart loads the saved listen setting"
    );
    assert!(
        server
            .config
            .proxy_locations
            .iter()
            .any(|proxy| proxy.location == "/service/")
    );
    let _listener = listen(&server);
    assert!(
        server
            .sandbox
            .read()
            .unwrap()
            .lib_ids()
            .any(|id| crate::package::package_name(id) == "note")
    );
    use http_body_util::BodyExt;
    let mut response = server
        .endpoint
        .post(
            format!("https://{}/note/upload", server.name())
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert!(
        response
            .body_mut()
            .frame()
            .await
            .unwrap()
            .unwrap()
            .is_data()
    );
    drop(response);

    let (status, saved) = owner_request(
        &server,
        Method::GET,
        "/std/sys/mount/list",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert!(saved["items"].as_array().unwrap().contains(&proxies[0]));
    let (status, _) = owner_request(
        &server,
        Method::PUT,
        "/std/sys/mount",
        serde_json::json!({"location":"/std/sys/listen","proxy_pass":"127.0.0.1:8080"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        owner_request(
            &server,
            Method::GET,
            "/std/sys/mount/list",
            serde_json::Value::Null
        )
        .await
        .1,
        saved
    );

    assert_eq!(
        owner_request(
            &server,
            Method::GET,
            "/std/sys/pkg/list",
            serde_json::Value::Null
        )
        .await
        .1[0]["id"],
        "alice.dhttp.net/note"
    );
    assert_eq!(
        owner_request(
            &server,
            Method::DELETE,
            "/std/sys/pkg/note",
            serde_json::Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert!(server.sandbox.read().unwrap().libs_count() == 0);
    assert!(!server.profile.join("lib/note.wasm.1.0.0").exists());
    assert!(server.profile.join(".volume/note").is_dir());
    // The named peer may list packages. Listen settings require the identity owner.
    server
        .access
        .set_rule(
            access_control::Method::Unspecified,
            "/std/sys",
            access_control::Effect::Allow,
            access_control::Grantee::Named,
        )
        .await
        .unwrap();
    let alice = crate::test_support::identity::load("alice").await.unwrap();
    let response = alice
        .get(
            format!("https://{}/std/sys/listen", server.name())
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = alice
        .get(
            format!("https://{}/std/sys/pkg/list", server.name())
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = dhttp::Endpoint::anonymous()
        .get(
            format!("https://{}/std/sys/listen", server.name())
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Rules still govern the owner, as on existing management endpoints.
    server
        .access
        .set_rule(
            access_control::Method::Unspecified,
            "/std/sys",
            access_control::Effect::Deny,
            access_control::Grantee::One(server.name().to_owned()),
        )
        .await
        .unwrap();
    let (status, _) = owner_request(
        &server,
        Method::GET,
        "/std/sys/listen",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    server.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone; exercises the live run loop with OpenSSL/local HTTP+QUIC, process TLS/DNS/home and SIGTERM"]
async fn live_run_discovers_enables_disables_and_updates_proxies_without_restart() {
    let local = tokio::task::LocalSet::new();
    let scenario = async {
        let root = tempfile::tempdir().unwrap();
        let identity_home = root.path().join(".dhttp");
        std::fs::create_dir(&identity_home).unwrap();
        credentials::generate(
            identity_home.as_path(),
            &[
                ("receiver", "receiver.dhttp.net"),
                ("late", "late.dhttp.net"),
                ("broken", "broken.dhttp.net"),
            ],
        );
        let old_home = std::env::var_os("DHTTP_HOME");
        unsafe {
            std::env::set_var("DHTTP_HOME", &identity_home);
        }
        let _environment = scopeguard::guard(old_home, |previous| unsafe {
            match previous {
                Some(value) => std::env::set_var("DHTTP_HOME", value),
                None => std::env::remove_var("DHTTP_HOME"),
            }
        });
        let signal = |signal: &str| {
            assert!(
                std::process::Command::new("/bin/kill")
                    .args([signal, &std::process::id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
        };
        dhttp::init().await.unwrap();
        qtls::RootCerts::set([dhttp::CertificateDer::from(
            std::fs::read(identity_home.as_path().join("ca.der")).unwrap(),
        )])
        .unwrap();
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter("warn,pishoo=info")
            .try_init();
        let peer = qprotocol::Dock::global()
            .ephemeral_socket("127.0.0.1:0".parse().unwrap())
            .unwrap();
        qdns::NameService::add(Arc::new(PeerResolver(EndpointAddr::direct(
            peer.socket().address(),
        ))));
        let receiver_profile = profile(identity_home.as_path(), "receiver");
        let db = crate::setup::open_config(
            &receiver_profile,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        db.execute("INSERT INTO setting(key,value) VALUES('listen','loopback') ON CONFLICT(key) DO UPDATE SET value='loopback'", [])
            .unwrap();
        for name in ["late", "broken"] {
            let identity = profile(identity_home.as_path(), name);
            crate::setup::open_config(&identity, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .unwrap()
                .execute("INSERT INTO setting(key,value) VALUES('listen','loopback') ON CONFLICT(key) DO UPDATE SET value='loopback'", [])
                .unwrap();
            std::fs::rename(
                identity.path(),
                root.path()
                    .join(".dhttp")
                    .as_path()
                    .join(format!(".{name}")),
            )
            .unwrap();
        }
        std::fs::create_dir_all(receiver_profile.join("file")).unwrap();
        std::fs::write(receiver_profile.join("file/keep.txt"), b"kept").unwrap();
        let receiver = crate::test_support::identity::load("receiver")
            .await
            .unwrap();
        let mut running = scopeguard::guard(tokio::task::spawn_local(run()), |task| task.abort());
        wait_live_body(&receiver, "/std/sys/file/keep.txt", b"kept").await;

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let _upstream = scopeguard::guard(
            tokio::spawn(async move {
                loop {
                    let (socket, _) = upstream.accept().await.unwrap();
                    tokio::spawn(async move {
                        hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                hyper_util::rt::TokioIo::new(socket),
                                hyper::service::service_fn(
                                    |request: Request<hyper::body::Incoming>| async move {
                                        Ok::<_, std::convert::Infallible>(http::Response::new(
                                            http_body_util::Full::new(Bytes::from(format!(
                                                "{}{}",
                                                request.headers()[http::header::HOST]
                                                    .to_str()
                                                    .unwrap(),
                                                request.uri()
                                            ))),
                                        ))
                                    },
                                ),
                            )
                            .await
                            .unwrap();
                    });
                }
            }),
            |task| task.abort(),
        );
        // HTTP writes return the desired settings; the run loop applies them asynchronously.
        let request = Request::builder()
            .method(Method::PUT)
            .uri("https://receiver.dhttp.net/std/sys/mount")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(())
            .unwrap();
        let (mut writer, response) = crate::test_support::identity::open_stream(&receiver, request)
            .await
            .unwrap();
        use tokio::io::AsyncWriteExt;
        writer.write_all(serde_json::to_string(&serde_json::json!({"location":"/live", "proxy_pass":format!("http://{upstream_address}")})).unwrap().as_bytes()).await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);
        // Check the upstream Host both on initial mount and after reloading the stored rule.
        let expected = b"receiver.dhttp.net/live";
        wait_live_body(&receiver, "/live", expected).await;

        let request = Request::builder()
            .method(Method::PATCH)
            .uri("https://receiver.dhttp.net/std/sys/listen")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(http_body_util::Full::new(Bytes::from_static(
                br#"{"listen":"off"}"#,
            )))
            .unwrap();
        assert_eq!(
            receiver.send(request).await.unwrap().status(),
            StatusCode::OK
        );
        wait_live_rejection(&receiver, "/std/sys/file/keep.txt").await;
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM setting WHERE key='listen'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        db.execute("INSERT INTO setting VALUES('listen','loopback')", [])
            .unwrap();
        signal("-HUP");
        wait_live_body(&receiver, "/std/sys/file/keep.txt", b"kept").await;
        wait_live_body(&receiver, "/live", expected).await;

        // A broken new profile is retried without preventing a later valid one from loading.
        std::fs::write(
            identity_home.as_path().join(".broken/ssl/fullchain.crt"),
            b"broken",
        )
        .unwrap();
        std::fs::rename(
            identity_home.as_path().join(".broken"),
            identity_home.as_path().join("broken"),
        )
        .unwrap();
        std::fs::rename(
            identity_home.as_path().join(".late"),
            identity_home.as_path().join("late"),
        )
        .unwrap();
        let late_profile = IdentityProfile::try_from(identity_home.as_path().join("late")).unwrap();
        std::fs::create_dir_all(late_profile.join("file")).unwrap();
        std::fs::write(late_profile.join("file/late.txt"), b"discovered").unwrap();
        let late = crate::test_support::identity::load("late").await.unwrap();
        let response = receiver
            .post("https://receiver.dhttp.net/sys/reload".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        axum::body::to_bytes(AxumBody::new(response.into_body()), 1024)
            .await
            .unwrap();
        wait_live_body(&late, "/std/sys/file/late.txt", b"discovered").await;
        wait_live_body(&receiver, "/live", expected).await;
        let request = Request::builder()
            .method(Method::DELETE)
            .uri("https://receiver.dhttp.net/sys/user/late")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        assert_eq!(
            receiver.send(request).await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
        assert!(!late_profile.path().exists());
        wait_live_rejection(&late, "/std/sys/file/late.txt").await;
        wait_live_body(&receiver, "/live", expected).await;

        signal("-TERM");
        tokio::time::timeout(Duration::from_secs(20), &mut *running)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            dhttp::active_bindings().is_err(),
            "shutdown left DHTTP running"
        );
    };
    local.run_until(scenario).await;
}

async fn wait_live_body(endpoint: &dhttp::Endpoint, path: &str, expected: &[u8]) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let uri = format!("https://{}{path}", endpoint.name().unwrap())
            .parse()
            .unwrap();
        if let Ok(Ok(response)) =
            tokio::time::timeout(Duration::from_secs(2), endpoint.get(uri)).await
            && response.status() == StatusCode::OK
            && let Ok(Ok(bytes)) = tokio::time::timeout(
                Duration::from_secs(2),
                axum::body::to_bytes(AxumBody::new(response.into_body()), 64 * 1024),
            )
            .await
            && bytes.as_ref() == expected
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{path} did not return expected body"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_live_rejection(endpoint: &dhttp::Endpoint, path: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let uri = format!("https://{}{path}", endpoint.name().unwrap())
            .parse()
            .unwrap();
        if let Ok(Err(_)) = tokio::time::timeout(Duration::from_secs(2), endpoint.get(uri)).await {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{path} still accepts requests after disable/removal"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone with OpenSSL and local UDP; changes process-wide DHTTP trust and resolution"]
async fn contact_direct_delivery_over_quic_and_denial_leave_no_outbound_queue() {
    let temp = tempfile::tempdir().unwrap();
    credentials::generate(
        temp.path(),
        &[
            ("alice", "alice.dhttp.net"),
            ("bob", "bob.dhttp.net"),
            ("receiver", "receiver.dhttp.net"),
        ],
    );
    let old_home = std::env::var_os("DHTTP_HOME");
    unsafe {
        std::env::set_var("DHTTP_HOME", temp.path());
    }
    let _environment = scopeguard::guard(old_home, |old| unsafe {
        match old {
            Some(old) => std::env::set_var("DHTTP_HOME", old),
            None => std::env::remove_var("DHTTP_HOME"),
        }
    });
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(temp.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(socket.socket().address());

    qdns::NameService::add(Arc::new(PeerResolver(address)));
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut servers = Vec::new();
    for name in ["alice", "bob", "receiver"] {
        let profile = IdentityProfile::try_from(temp.path().join(name)).unwrap();
        crate::configure(&profile, None, true).unwrap();
        servers.push(load_server(profile, runtime.clone()).await.unwrap());
    }
    let alice = &servers[0];
    let bob = &servers[1];
    let slow = &servers[2];
    let ready = bob.router.clone();
    let received = bob
        .endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |request: http::Request<Body>| {
                let ready = ready.clone();
                async move { ready.oneshot(request.map(AxumBody::new)).await }
            }),
        )
        .unwrap();
    let timed_out = slow
        .endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(|_: http::Request<Body>| {
                std::future::pending::<Result<http::Response<AxumBody>>>()
            }),
        )
        .unwrap();
    let _listeners = [received, timed_out];
    let alice_owner = alice.endpoint.local_authority().unwrap().unwrap();
    let bob_owner = bob.endpoint.local_authority().unwrap().unwrap();
    let route = |name: &str| format!("/std/contact/{name}");
    let contact = |method: Method,
                   server: &Server,
                   authority: dhttp::LocalAuthority,
                   peer: &str,
                   body: serde_json::Value| {
        let router = server.router.clone();
        let request = Request::builder()
            .method(method)
            .uri(route(peer))
            .extension(authority)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(AxumBody::from(body.to_string()))
            .unwrap();
        async move { router.oneshot(request).await.unwrap() }
    };

    let response = contact(
        Method::POST,
        alice,
        alice_owner.clone(),
        "bob",
        serde_json::json!({
            "description":"connect","offers":{"/example":["GET"]},
            "requested_access":{"/example":["POST"]}
        }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::ACCEPTED,
        "{}",
        String::from_utf8_lossy(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap()
        )
    );
    let lookup = async |server: &Server, authority: dhttp::LocalAuthority, peer: &str| {
        let response = contact(
            Method::GET,
            server,
            authority,
            peer,
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap()
    };
    let wait_for_decision = async |expected: &str| {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let contacts = lookup(alice, alice_owner.clone(), "list").await;
                let status = &contacts["items"][0]["status"];
                if status == expected {
                    break;
                }
                assert_eq!(status, "recipient", "{contacts}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("contact never reached {expected}"));
    };
    let outgoing = lookup(alice, alice_owner.clone(), "list").await;
    assert_eq!(outgoing["items"][0]["status"], "recipient");
    assert_eq!(
        lookup(bob, bob_owner.clone(), "alice").await["status"],
        "applicant"
    );
    let path = "https://bob.dhttp.net/std/contact";
    let receipt = alice
        .endpoint
        .request(Method::GET, path.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(receipt.status(), StatusCode::OK);
    let stranger = slow
        .endpoint
        .request(Method::GET, path.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(stranger.status(), StatusCode::NOT_FOUND);
    assert!(
        crate::contact::bound_subject(&alice.profile, bob.endpoint.name().unwrap())
            .unwrap()
            .is_some()
    );
    assert!(
        crate::contact::bound_subject(&bob.profile, alice.endpoint.name().unwrap())
            .unwrap()
            .is_some()
    );
    assert_eq!(
        alice
            .access
            .list_rules_for_grantee(bob.endpoint.name().unwrap())
            .await
            .unwrap()
            .len(),
        1
    );
    let approved = contact(
        Method::PATCH,
        bob,
        bob_owner.clone(),
        "alice",
        serde_json::json!({"action":"approve"}),
    )
    .await;
    assert_eq!(approved.status(), StatusCode::OK);
    wait_for_decision("active").await;
    assert_eq!(
        bob.access
            .list_rules_for_grantee(alice.endpoint.name().unwrap())
            .await
            .unwrap()
            .len(),
        1
    );

    let removed = contact(
        Method::DELETE,
        alice,
        alice_owner.clone(),
        "bob",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
    assert!(
        alice
            .access
            .list_rules_for_grantee(bob.endpoint.name().unwrap())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        contact(
            Method::DELETE,
            bob,
            bob_owner.clone(),
            "alice",
            serde_json::Value::Null
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        contact(
            Method::POST,
            alice,
            alice_owner.clone(),
            "bob",
            serde_json::json!({}),
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        contact(
            Method::PATCH,
            bob,
            bob_owner.clone(),
            "alice",
            serde_json::json!({"action":"reject"}),
        )
        .await
        .status(),
        StatusCode::OK
    );
    wait_for_decision("rejected").await;
    assert_eq!(
        contact(
            Method::POST,
            alice,
            alice_owner.clone(),
            "bob",
            serde_json::json!({}),
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(lookup(bob, bob_owner, "alice").await["status"], "applicant");
    assert_eq!(
        contact(
            Method::DELETE,
            alice,
            alice_owner.clone(),
            "bob",
            serde_json::Value::Null
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    bob.access
        .set_rule(
            access_control::Method::Specified(Method::POST),
            "/std/contact/alice",
            access_control::Effect::Deny,
            access_control::Grantee::Named,
        )
        .await
        .unwrap();
    let denied = contact(
        Method::POST,
        alice,
        alice_owner.clone(),
        "bob",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(
        crate::contact::bound_subject(&alice.profile, bob.endpoint.name().unwrap())
            .unwrap()
            .is_none()
    );
    let (offline, timeout) = tokio::join!(
        contact(
            Method::POST,
            alice,
            alice_owner.clone(),
            "offline.contact",
            serde_json::json!({})
        ),
        contact(
            Method::POST,
            alice,
            alice_owner,
            "receiver",
            serde_json::json!({})
        ),
    );
    assert!(matches!(
        offline.status(),
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
    ));
    assert_eq!(timeout.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(
        crate::contact::bound_subject(&alice.profile, "offline.contact.dhttp.net")
            .unwrap()
            .is_none()
    );
    assert!(
        crate::contact::bound_subject(&alice.profile, "receiver.dhttp.net")
            .unwrap()
            .is_none()
    );
    let db = crate::setup::open_config(&alice.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap();
    assert!(
        db.prepare("SELECT * FROM outbound_contact_request")
            .is_err()
    );
}

#[path = "network/identity_upgrade.rs"]
mod identity_upgrade;
