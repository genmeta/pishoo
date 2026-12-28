//! Run alone. All identities and volumes are generated in a temporary home.
use super::*;
use tower::ServiceExt;

fn mount(server: &Server, package: &str, env: &str) {
    let bytes = std::fs::read(std::env::var_os(env).expect(env)).unwrap();
    let files = jade_waz::archive::waz_read(&bytes).unwrap();
    load_guest(
        server,
        package,
        jade_waz::archive::waz_backend(&files).unwrap(),
    );
    eprintln!(
        "{} {package} {env} sha256={:x}",
        server.name(),
        Sha256::digest(bytes)
    );
}

fn message_version(server: &Server) -> i64 {
    Connection::open_with_flags(
        server.profile.join(".volume/std/comm/message/database"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
    .pragma_query_value(None, "user_version", |row| row.get(0))
    .unwrap()
}

async fn decide(server: &Server, action: &str) -> String {
    let pending = server.access.list_pending_reviews().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].reason, "friend_default");
    assert_eq!(pending[0].visitor, "alice.dhttp.net");
    let path = format!("/std/acl/review/{}", pending[0].id);
    json_request(
        &server.endpoint,
        server,
        Method::PATCH,
        &path,
        json!({"action":action}),
        StatusCode::NO_CONTENT,
    )
    .await;
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "run alone with PISHOO_CALENDAR_WAZ, PISHOO_PREVIOUS_MESSAGE_WAZ, PISHOO_MESSAGE_WAZ and loopback UDP"]
async fn friend_review_over_h3() {
    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[
            ("alice", "alice.dhttp.net"),
            ("bob", "bob.dhttp.net"),
            ("zero.ai", "zero.ai.dhttp.net"),
        ],
    );
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    qdns::NameService::add(Arc::new(PeerResolver(EndpointAddr::direct(
        socket.socket().address(),
    ))));
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let alice = load_server(profile(root.path(), "alice"), runtime.clone())
        .await
        .unwrap();
    let bob = load_server(profile(root.path(), "bob"), runtime.clone())
        .await
        .unwrap();
    let other = load_server(profile(root.path(), "zero.ai"), runtime)
        .await
        .unwrap();
    let mut listeners = Vec::new();
    for server in [&alice, &bob] {
        mount(server, "std/comm/message", "PISHOO_PREVIOUS_MESSAGE_WAZ");
        let router = server.router.clone();
        listeners.push(
            server
                .endpoint
                .listen(
                    dhttp::Scope::Loopback.into(),
                    tower::service_fn(move |req: Request<Body>| {
                        let router = router.clone();
                        async move { router.oneshot(req.map(AxumBody::new)).await }
                    }),
                )
                .unwrap(),
        );
    }
    mount(&bob, "std/calendar", "PISHOO_CALENDAR_WAZ");
    let (a, b) = (&alice.endpoint, &bob.endpoint);
    let _ = approve_contacts(&alice, &bob).await;
    let calendar = "/std/calendar/event/list?from=1&to=86400001";
    assert_eq!(
        send(&other.endpoint, &bob, Method::GET, calendar, &[], b"")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(bob.access.list_pending_reviews().await.unwrap().is_empty());
    let read = json_request(
        a,
        &bob,
        Method::GET,
        calendar,
        Value::Null,
        StatusCode::ACCEPTED,
    )
    .await;
    assert_eq!(read["status"], "pending_review");
    let url = decide(&bob, "allow").await;
    assert_eq!(read["status_url"], url);
    assert_eq!(
        json_request(a, &bob, Method::GET, &url, Value::Null, StatusCode::OK).await["status"],
        "allowed"
    );
    let events = json_request(a, &bob, Method::GET, calendar, Value::Null, StatusCode::OK).await;
    assert_eq!(events["items"], json!([]));
    assert_eq!(
        json_request(a, &bob, Method::GET, &url, Value::Null, StatusCode::OK).await["status"],
        "consumed"
    );
    let outbox = "/std/comm/message/bob";
    let inbox = "/std/comm/message/alice";
    json_request(a, &alice, Method::GET, outbox, Value::Null, StatusCode::OK).await;
    assert_eq!(message_version(&alice), 11);
    mount(&alice, "std/comm/message", "PISHOO_MESSAGE_WAZ");
    let draft =
        |key: &str| json!({"client_message_id":key,"content":"hello","media_type":"text/plain"});
    for (key, action) in [("one", "allow"), ("two", "deny")] {
        let queued = json_request(
            a,
            &alice,
            Method::PUT,
            outbox,
            draft(key),
            StatusCode::CREATED,
        )
        .await;
        assert_eq!(queued["state"], "queued");
        assert_eq!(queued["review_status"], "pending");
        assert_eq!(message_version(&alice), 12);
        let before = json_request(b, &bob, Method::GET, inbox, Value::Null, StatusCode::OK).await;
        assert!(
            before["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|m| m["client_message_id"] != key)
        );
        // Reload the sender component and read its durable queue before resuming.
        mount(&alice, "std/comm/message", "PISHOO_MESSAGE_WAZ");
        let history =
            json_request(a, &alice, Method::GET, outbox, Value::Null, StatusCode::OK).await;
        assert_eq!(
            history["items"].as_array().unwrap().last().unwrap()["review_status"],
            "pending"
        );
        decide(&bob, action).await;
        let stream = Request::get(format!("https://{}/std/comm/message/list", alice.name()))
            .header(header::ACCEPT, "text/event-stream")
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        let response = a.send(stream).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let item = tokio::time::timeout(Duration::from_secs(20), async {
            let mut data = Vec::new();
            while let Some(frame) = body.frame().await {
                if let Ok(bytes) = frame.unwrap().into_data() {
                    data.extend_from_slice(&bytes);
                }
                while let Some(end) = data.iter().position(|c| *c == b'\n') {
                    let line = data.drain(..=end).collect::<Vec<_>>();
                    if let Some(raw) = line.strip_prefix(b"data:") {
                        let row: Value = serde_json::from_slice(raw).unwrap();
                        if row["client_message_id"] == key && row["state"] != "queued" {
                            return row;
                        }
                    }
                }
            }
            panic!("message stream closed before delivery");
        })
        .await
        .unwrap();
        assert_eq!(item["id"], queued["id"]);
        if action == "allow" {
            assert_eq!(item["state"], "sent");
            assert!(item.get("review_status").is_none());
        } else {
            assert_eq!(item["state"], "failed");
            assert_eq!(item["review_status"], "denied");
        }
        let after = json_request(b, &bob, Method::GET, inbox, Value::Null, StatusCode::OK).await;
        assert_eq!(after["items"].as_array().unwrap().len(), 1);
        assert_eq!(after["items"][0]["client_message_id"], "one");
        assert_eq!(message_version(&bob), 11);
        assert!(bob.access.list_pending_reviews().await.unwrap().is_empty());
    }

    // Deleting a contact expires the original receipt but keeps committed mail.
    let pending = json_request(
        a,
        &bob,
        Method::GET,
        calendar,
        Value::Null,
        StatusCode::ACCEPTED,
    )
    .await;
    json_request(
        b,
        &bob,
        Method::DELETE,
        "/std/contact/alice",
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    let status = json_request(
        a,
        &bob,
        Method::GET,
        pending["status_url"].as_str().unwrap(),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(status["status"], "expired");
    assert_eq!(
        send(a, &bob, Method::GET, calendar, &[], b"").await.0,
        StatusCode::FORBIDDEN
    );
    let history = json_request(b, &bob, Method::GET, inbox, Value::Null, StatusCode::OK).await;
    assert_eq!(history["items"][0]["client_message_id"], "one");
}
