//! End-to-end acceptance with a separate Registry process, not a package mock.
//! Run via scripts/verify-local-refactor.py --local-store, never a live profile.
use std::{fs, net::SocketAddr, path::PathBuf};

use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use serde_json::{Value, json};

use super::*;
use crate::package::{STORE_NAME, STORE_OWNER, tests::released};

const ALICE: &str = "alice.dhttp.net";
const INSTALL: &str = "/std/sys/pkg/install";
const LIST: &str = "/std/sys/pkg/list";
const STORE: &str = "/std/forward/store.dhttp.net/store/v1/";

fn fixtures() -> PathBuf {
    PathBuf::from(std::env::var_os("PISHOO_RELEASE_FIXTURES").unwrap())
}

#[test]
#[ignore = "local Registry suite only, creates disposable credentials"]
fn prepare_identities() {
    let dir = fixtures().join("identities");
    fs::create_dir(&dir).unwrap();
    credentials::generate_with_owner(
        &dir,
        &[
            ("alice", ALICE),
            ("bob", "bob.dhttp.net"),
            ("store", STORE_NAME),
        ],
        Some((STORE_NAME, STORE_OWNER)),
    );
}

#[derive(Debug)]
struct Loopback {
    host: EndpointAddr,
    store: EndpointAddr,
}

impl fmt::Display for Loopback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("local application store test")
    }
}

impl Resolve for Loopback {
    fn lookup<'a>(&'a self, name: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        async move {
            let peer = match name {
                STORE_NAME => Some(self.store),
                ALICE | "bob.dhttp.net" => Some(self.host),
                _ => None,
            };
            Ok(futures::stream::iter(peer.map(|addr| (Source::System, addr))).boxed())
        }
        .boxed()
    }
}

impl qdns::Publish for Loopback {
    fn publish(&self, _: &mut dyn Iterator<Item = EndpointAddr>) -> qdns::PublishFuture<'_> {
        Box::pin(std::future::ready(Ok(())))
    }
}

async fn call(
    endpoint: &dhttp::Endpoint,
    path: &str,
    body: Option<Value>,
    status: StatusCode,
) -> Value {
    let bytes = body.as_ref().map(Value::to_string).unwrap_or_default();
    let request = Request::builder()
        .method(if body.is_some() {
            Method::POST
        } else {
            Method::GET
        })
        .uri(format!("https://{}{path}", endpoint.name().unwrap()))
        .header("content-type", "application/json")
        .header("if-reviewed", "break")
        .body(http_body_util::Full::new(Bytes::from(bytes)))
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(30), endpoint.send(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    assert_eq!(parts.status, status, "{path}: {bytes:?}");
    serde_json::from_slice(&bytes).unwrap()
}

fn target(name: &str, version: &str) -> Value {
    json!({"author":"dev.genmeta.tech.dhttp.net","name":name,"version":version})
}

async fn check_updates(endpoint: &dhttp::Endpoint, expected: usize) {
    let rows = call(endpoint, LIST, None, StatusCode::OK).await;
    let installed = rows.as_array().unwrap();
    assert_eq!(installed.len(), 5);
    let items: Vec<_> = installed
        .iter()
        .map(|row| {
            target(
                row["name"].as_str().unwrap(),
                row["version"].as_str().unwrap(),
            )
        })
        .collect();
    let updates = call(
        endpoint,
        &format!("{STORE}updates"),
        Some(json!({"packages":items,"pishoo_version":env!("CARGO_PKG_VERSION")})),
        StatusCode::OK,
    )
    .await;
    let updates = updates["packages"].as_array().unwrap();
    assert_eq!(updates.len(), installed.len());
    for (row, item) in installed.iter().zip(updates) {
        assert_eq!(row["id"], item["id"]);
        assert!(item["status"] == "current" || item["status"] == "update");
    }
    assert_eq!(
        updates
            .iter()
            .filter(|row| row["status"] == "update")
            .count(),
        expected
    );
}

// The frontend runs from this checkout's Vite build. Preserve the host's
// Workspace HEAD and forward only the reads and two POSTs required by the UI.
async fn bridge(endpoint: dhttp::Endpoint, host: SocketAddr, req: Request<AxumBody>) -> Response {
    let path = req.uri().path();
    let origin = format!("http://{host}");
    if req.headers().get("host").and_then(|h| h.to_str().ok()) != Some(host.to_string().as_str())
        || req
            .headers()
            .get("origin")
            .is_some_and(|h| h != origin.as_str())
        || req
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|h| h != "same-origin" && h != "none")
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if req.method() == Method::GET
        && let Some(relative) = path.strip_prefix("/app/workspace/")
    {
        let leaf = if relative.starts_with("assets/")
            || relative.starts_with("media/")
            || !relative.contains('/') && relative.contains('.')
        {
            relative
        } else {
            "index.html"
        };
        if !leaf.split('/').all(|part| !matches!(part, "." | ".." | "")) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let dist = fixtures().parent().unwrap().join("ws/dist");
        let Ok(bytes) = tokio::fs::read(dist.join(leaf)).await else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let mime = mime_guess::from_path(leaf).first_or_octet_stream();
        return ([(http::header::CONTENT_TYPE, mime.essence_str())], bytes).into_response();
    }
    let allowed = match *req.method() {
        Method::HEAD => path == "/app/workspace/",
        Method::GET => {
            path.starts_with(&format!("{STORE}packages"))
                || path.starts_with("/std/sys/pkg/")
                || path.starts_with("/std/profile")
                || path.starts_with("/std/comm/")
                || path.starts_with("/std/acl/")
                || path == "/std/contact/list"
        }
        Method::POST => {
            req.headers()
                .get("origin")
                .is_some_and(|h| h == origin.as_str())
                && (path == INSTALL || path == format!("{STORE}updates"))
        }
        _ => false,
    };
    if !allowed {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut outbound = Request::builder().method(req.method()).uri(format!(
        "https://{ALICE}{}",
        req.uri().path_and_query().unwrap()
    ));
    for name in [
        "accept",
        "content-type",
        "if-reviewed",
        "pishoo-package-version",
        "if-none-match",
    ] {
        if let Some(value) = req.headers().get(name) {
            outbound = outbound.header(name, value);
        }
    }
    let Ok(data) = axum::body::to_bytes(req.into_body(), 65536).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let request = outbound.body(http_body_util::Full::new(data)).unwrap();
    match endpoint.send(request).await {
        Ok(response) => {
            let mut response = response.map(AxumBody::new);
            *response.version_mut() = http::Version::HTTP_11;
            response
        }
        Err(error) => (StatusCode::BAD_GATEWAY, error.to_string()).into_response(),
    }
}

async fn browser(server: &Server) {
    let tcp = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = tcp.local_addr().unwrap();
    let endpoint = server.endpoint.clone();
    let router = Router::new().fallback(any(move |req| bridge(endpoint.clone(), addr, req)));
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = tcp.accept().await.unwrap();
            let router = router.clone();
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        hyper_util::rt::TokioIo::new(stream),
                        hyper::service::service_fn(move |request| router.clone().oneshot(request)),
                    )
                    .await;
            });
        }
    });
    let driver =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../integration/local-store/workspace.cjs");
    let result = tokio::time::timeout(
        Duration::from_secs(100),
        tokio::process::Command::new("node")
            .arg(driver)
            .arg(format!("http://{addr}"))
            .arg(std::env::var("PISHOO_STORE_PHASE").unwrap())
            .kill_on_drop(true)
            .status(),
    )
    .await;
    task.abort();
    assert!(result.unwrap().unwrap().success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the isolated v0.1.7 Registry listener and real signed WAZs"]
async fn install_from_local_store() {
    let root = fixtures().join("identities");
    let phase = std::env::var("PISHOO_STORE_PHASE").unwrap();
    let restart = matches!(phase.as_str(), "restart" | "ranges-restart");
    let candidate = matches!(phase.as_str(), "ranges" | "ranges-restart");
    let store: SocketAddr = if candidate && !restart {
        candidate_store().await
    } else {
        std::env::var("PISHOO_STORE_UDP").unwrap().parse().unwrap()
    };
    assert!(store.ip().is_loopback() && store.port() != 0);
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        fs::read(root.join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    qdns::NameService::add(Arc::new(Loopback {
        host: EndpointAddr::direct(socket.socket().address()),
        store: EndpointAddr::direct(store),
    }));
    let profile = if restart {
        IdentityProfile::try_from(root.join("alice")).unwrap()
    } else {
        profile(&root, "alice")
    };
    let server = load_server(profile, Arc::new(WasmRuntime::new().unwrap()))
        .await
        .unwrap();
    let router = server.router.clone();
    let client = &server.endpoint;
    let listener = client
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |req: Request<Body>| {
                let request = router.clone().oneshot(req.map(AxumBody::new));
                async move {
                    if candidate {
                        request.await
                    } else {
                        released::with_archive_receipts(request).await
                    }
                }
            }),
        )
        .unwrap();
    if candidate {
        range_upgrade(&server, restart).await;
        drop(listener);
        dhttp::shutdown().await.unwrap();
        return;
    }
    if !restart {
        assert_eq!(call(client, LIST, None, StatusCode::OK).await, json!([]));
        let initial = call(
            client,
            INSTALL,
            Some(target("workspace", "0.4.0")),
            StatusCode::OK,
        )
        .await;
        assert_eq!(initial["version"], "0.4.0");
        released::check_archives(
            &server.profile,
            &server.sandbox.read().unwrap(),
            &fixtures().join("old"),
            released::ORIGINAL,
        )
        .unwrap();
        check_updates(client, 4).await;
        let before = crate::package::installed_packages(&server.profile, None).unwrap();
        let failure = call(
            client,
            INSTALL,
            Some(target("std/comm/message", "0.3.9")),
            StatusCode::CONFLICT,
        )
        .await;
        assert_eq!(failure["error"], "dependency_version_conflict");
        assert_eq!(
            before,
            crate::package::installed_packages(&server.profile, None).unwrap()
        );
        let group = call(
            client,
            INSTALL,
            Some(target("std/comm/group", "0.1.6")),
            StatusCode::CONFLICT,
        )
        .await;
        assert_eq!(group["error"], "dependency_version_conflict");
        assert_eq!(
            before,
            crate::package::installed_packages(&server.profile, None).unwrap()
        );
        println!(
            "LOCAL_STORE fresh install verified, four updates, Message-only and Group-only conflicts preserved all five registrations"
        );
        browser(&server).await;
    }
    check_updates(client, 0).await;
    {
        let active = server.sandbox.read().unwrap();
        assert!(active.no_failures());
        released::check_archives(
            &server.profile,
            &active,
            &fixtures().join("new"),
            released::UPDATE,
        )
        .unwrap();
        released::check_archives(
            &server.profile,
            &active,
            &fixtures().join("old"),
            &released::ORIGINAL[..1],
        )
        .unwrap();
    }
    println!(
        "LOCAL_STORE five packages current, verified Wasm and Web payloads, restart={restart}"
    );
    drop(listener);
    dhttp::shutdown().await.unwrap();
}

async fn candidate_store() -> SocketAddr {
    let root = fixtures();
    let signed = root.join("signed");
    // Verification uses the shared test issuer. The receipt signer exists for
    // this process only and is never used by the published-archive control.
    for name in [
        "profile",
        "introduction",
        "workspace",
        "message",
        "group",
        "patch",
        "group-patch",
        "future",
    ] {
        let bytes = fs::read(signed.join(format!("{name}.waz"))).unwrap();
        let mut proof = crate::package::tests::packages::release_proof(&bytes);
        proof["published_at"] = proof["signature"]["verified_at"].clone();
        proof["status"] = json!("published");
        fs::write(
            signed.join(format!("{name}.json")),
            serde_json::to_vec(&proof).unwrap(),
        )
        .unwrap();
    }
    fs::write(root.join("ready"), []).unwrap();
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            if let Ok(address) = fs::read_to_string(root.join("udp")) {
                return address.parse().unwrap();
            }
            assert!(!root.join("stop").exists(), "Registry did not start");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap()
}

async fn range_upgrade(alice: &Server, restart: bool) {
    let root = fixtures().join("identities");
    let member = if restart {
        IdentityProfile::try_from(root.join("bob")).unwrap()
    } else {
        profile(&root, "bob")
    };
    let bob = load_server(member, Arc::new(WasmRuntime::new().unwrap()))
        .await
        .unwrap();
    let router = bob.router.clone();
    let _listener = bob
        .endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |req: Request<Body>| {
                router.clone().oneshot(req.map(AxumBody::new))
            }),
        )
        .unwrap();
    let evidence = fixtures().join("message-history.json");
    if restart {
        let state = serde_json::from_slice(&fs::read(evidence).unwrap()).unwrap();
        super::identity_upgrade::message_transition::verify_restarted_patch(alice, &bob, state)
            .await;
        check_updates(&alice.endpoint, 0).await;
        return;
    }
    let future = call(
        &alice.endpoint,
        INSTALL,
        Some(target("introduction", "9.0.0")),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(future["error"], "host_version_too_low");
    assert_eq!(
        call(&alice.endpoint, LIST, None, StatusCode::OK).await,
        json!([])
    );
    let denied = call(
        &alice.endpoint,
        INSTALL,
        Some(target("std/comm/message", "0.3.8")),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(denied["error"], "dependency_unavailable");
    assert_eq!(
        call(&alice.endpoint, LIST, None, StatusCode::OK).await,
        json!([])
    );
    let initial = json!({"packages":[target("workspace","0.3.18"),target("std/comm/message","0.3.8"),
        target("std/comm/group","0.1.5"),target("std/profile","0.3.4"),target("introduction","0.1.6")]});
    for host in [alice, &bob] {
        let accepted = call(
            &host.endpoint,
            INSTALL,
            Some(initial.clone()),
            StatusCode::OK,
        )
        .await;
        assert_eq!(accepted["packages"].as_array().unwrap().len(), 5);
        check_updates(&host.endpoint, 2).await;
    }
    let before = crate::package::installed_packages(&alice.profile, None).unwrap();
    let group = alice
        .sandbox
        .read()
        .unwrap()
        .lib("dev.genmeta.tech.dhttp.net/std/comm/group")
        .unwrap()
        .clone();
    let mut state =
        super::identity_upgrade::message_transition::across_message_patch(alice, &bob, async {
            browser(alice).await;
            let active = alice.sandbox.read().unwrap();
            assert!(Arc::ptr_eq(
                &group,
                active
                    .lib("dev.genmeta.tech.dhttp.net/std/comm/group")
                    .unwrap()
            ));
        })
        .await;
    let after = crate::package::installed_packages(&alice.profile, None).unwrap();
    for row in before.as_array().unwrap() {
        if row["name"] != "std/comm/message" {
            assert!(
                after.as_array().unwrap().contains(row),
                "unchanged target {}",
                row["id"]
            );
        }
    }
    let row = after
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "std/comm/message")
        .unwrap();
    assert_eq!(row["version"], "0.3.9");
    assert_eq!(row["dependencies"][0]["version"], "^0.1.5");
    check_updates(&alice.endpoint, 1).await;
    check_updates(&bob.endpoint, 2).await;
    let reused = call(
        &alice.endpoint,
        INSTALL,
        Some(target("std/comm/message", "0.3.9")),
        StatusCode::OK,
    )
    .await;
    assert_eq!(reused["version"], "0.3.9");
    assert_eq!(
        after,
        crate::package::installed_packages(&alice.profile, None).unwrap()
    );
    println!(
        "LOCAL_STORE range missing rejected, one Message upgrade, four registrations unchanged and same-version reuse verified"
    );
    // Upgrade the member's Group first, leaving its Message at 0.3.8.
    for (host, key) in [(&bob, "member"), (alice, "owner")] {
        let old = crate::package::installed_packages(&host.profile, None).unwrap();
        let updated = call(
            &host.endpoint,
            INSTALL,
            Some(target("std/comm/group", "0.1.6")),
            StatusCode::OK,
        )
        .await;
        assert_eq!(updated["version"], "0.1.6");
        let current = crate::package::installed_packages(&host.profile, None).unwrap();
        for row in old
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["name"] != "std/comm/group")
        {
            assert!(current.as_array().unwrap().contains(row));
        }
        state[key] = current;
        super::identity_upgrade::message_transition::check_group_patch(
            alice, &bob, key, &mut state,
        )
        .await;
    }
    check_updates(&alice.endpoint, 0).await;
    check_updates(&bob.endpoint, 1).await;
    let before = crate::package::installed_packages(&alice.profile, None).unwrap();
    let rejection = call(
        &alice.endpoint,
        INSTALL,
        Some(json!({"packages":[
            target("std/comm/message","0.3.8"),target("introduction","9.0.0")
        ]})),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(rejection["error"], "host_version_too_low");
    assert_eq!(
        before,
        crate::package::installed_packages(&alice.profile, None).unwrap()
    );
    fs::write(evidence, serde_json::to_vec(&state).unwrap()).unwrap();
    println!(
        "LOCAL_STORE Group-only upgrade on member then owner, all four combinations, incompatible single and batch rejected"
    );
}
