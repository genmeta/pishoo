//! Native Contact acceptance over two authenticated DHTTP identities.
use dhttp::resolve::{EndpointAddr, Family, Resolve, ResolveFuture, Source};
use futures::{FutureExt, StreamExt};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tower::ServiceExt;

use super::*;

#[derive(Debug)]
struct Peer(EndpointAddr);
impl std::fmt::Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Contact peer")
    }
}
impl Resolve for Peer {
    fn lookup<'a>(&'a self, _: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        async move { Ok(futures::stream::iter([(Source::System, self.0)]).boxed()) }.boxed()
    }
}
async fn call(
    endpoint: &dhttp::Endpoint,
    method: http::Method,
    host: &str,
    path: &str,
    payload: Value,
) -> (u16, Value) {
    let bytes = if payload.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&payload).unwrap()
    };
    let request = http::Request::builder()
        .method(method)
        .uri(format!("https://{host}{path}"))
        .header("content-type", "application/json")
        .body(dhttp::WndBuf::new(64 * 1024))
        .unwrap();
    let (mut writer, response) = endpoint.from_request(request).await.unwrap();
    writer.write_all(&bytes).await.unwrap();
    writer.shutdown().await.unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), response)
        .await
        .unwrap()
        .unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"body":String::from_utf8_lossy(&bytes)}))
    };
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone, requires OpenSSL/UDP and owns global TLS/DNS/home"]
async fn native_contact_real_quic_uses_one_relationship() {
    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[("alice", "alice.dhttp.net"), ("bob", "bob.dhttp.net")],
    );
    let previous = std::env::var_os("DHTTP_HOME");
    unsafe {
        std::env::set_var("DHTTP_HOME", root.path());
    }
    let _environment = scopeguard::guard(previous, |value| unsafe {
        match value {
            Some(value) => std::env::set_var("DHTTP_HOME", value),
            None => std::env::remove_var("DHTTP_HOME"),
        }
    });
    dhttp::DhttpNetwork::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = Arc::new(qprotocol::UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap());
    let address = EndpointAddr::direct(socket.local_addr().unwrap());
    qprotocol::Dock::global()
        .add(socket.clone())
        .unwrap()
        .unwrap();
    let _socket = scopeguard::guard(socket, |socket| {
        qprotocol::Dock::global().remove(&socket);
    });
    dhttp::resolve::Resolver::add(Arc::new(Peer(address)));
    let alice = dhttp::Endpoint::load("alice").await.unwrap();
    let bob = dhttp::Endpoint::load("bob").await.unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut resources = Vec::new();
    for endpoint in [&alice, &bob] {
        let profile = dhttp_home::identity::IdentityProfile::try_from(
            root.path()
                .join(endpoint.name().trim_end_matches(".dhttp.net")),
        )
        .unwrap();
        std::fs::create_dir_all(profile.join("db")).unwrap();
        std::fs::create_dir_all(profile.join("lib")).unwrap();
        crate::setup::load_server_config(&profile).unwrap();
        let server = Server::load(profile.clone(), runtime.clone())
            .await
            .unwrap();
        let router = server.router.clone();
        let listener = endpoint
            .listen(
                dhttp::Scope::Loopback.into(),
                tower::service_fn(move |request: http::Request<Body>| {
                    let router = router.read().unwrap().clone();
                    async move { router.oneshot(request.map(axum::body::Body::new)).await }
                }),
            )
            .await
            .unwrap();
        let listener = tokio::spawn(listener);
        resources.push((profile, listener));
    }
    let listeners = scopeguard::guard(resources, |resources| {
        for (_, listener) in resources {
            listener.abort();
        }
    });
    let profile = &listeners[0].0;
    let alice_contact = "/std/contact/alice.dhttp.net";
    let bob_contact = "/std/contact/bob.dhttp.net";
    let apply = || {
        call(
            &alice,
            http::Method::PUT,
            "alice.dhttp.net",
            bob_contact,
            json!({"description":"Friend"}),
        )
    };
    let (status, pending) = apply().await;
    assert_eq!(status, 200, "{pending}");
    assert_eq!(pending["status"], "pending");

    let (_, incoming) = call(
        &bob,
        http::Method::GET,
        "bob.dhttp.net",
        alice_contact,
        Value::Null,
    )
    .await;
    assert_eq!(incoming["status"], "pending", "{incoming}");
    assert_eq!(incoming["description"], "Friend");
    let (status, received) = call(
        &alice,
        http::Method::GET,
        "bob.dhttp.net",
        alice_contact,
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{received}");
    assert_eq!(received["status"], "pending");
    assert!(received.get("alias").is_none());

    let (status, decision) = call(
        &bob,
        http::Method::PATCH,
        "bob.dhttp.net",
        alice_contact,
        json!({"status":"active"}),
    )
    .await;
    assert_eq!(status, 204, "{decision}");
    let (status, active) = apply().await;
    assert_eq!(status, 200, "{active}");
    assert_eq!(active["status"], "active");
    let (status, contact) = call(
        &alice,
        http::Method::GET,
        "alice.dhttp.net",
        bob_contact,
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{contact}");
    assert_eq!(contact["status"], "active");
    assert_eq!(contact["granted_access"], json!({}));

    assert_eq!(
        call(
            &alice,
            http::Method::DELETE,
            "alice.dhttp.net",
            bob_contact,
            Value::Null
        )
        .await
        .0,
        204
    );

    assert_eq!(
        call(
            &bob,
            http::Method::DELETE,
            "bob.dhttp.net",
            alice_contact,
            Value::Null
        )
        .await
        .0,
        204
    );
    let (status, pending) = apply().await;
    assert_eq!(status, 200, "{pending}");
    assert_eq!(pending["status"], "pending");
    let (status, decision) = call(
        &bob,
        http::Method::PATCH,
        "bob.dhttp.net",
        alice_contact,
        json!({"status":"denied"}),
    )
    .await;
    assert_eq!(status, 204, "{decision}");
    let (status, denied) = apply().await;
    assert_eq!(status, 200, "{denied}");
    assert_eq!(denied["status"], "denied");

    let db = rusqlite::Connection::open(profile.join(".volume/sys/access/database")).unwrap();
    let count = db
        .query_row(
            "SELECT count(*) FROM contacts WHERE name='bob.dhttp.net'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    assert!(!profile.join(".volume/sys/contact/database").exists());
}
