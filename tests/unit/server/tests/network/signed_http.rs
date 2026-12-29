use http_body_util::BodyExt;
use rusqlite::params;

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "uses independent loopback QUIC listeners and the process-wide test certificate root"]
async fn signed_forward_checks_appointment_and_records_the_authenticated_result() {
    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[("alice", "alice.dhttp.net"), ("bob", "bob.dhttp.net")],
    );
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(socket.socket().address());
    qdns::NameService::add(Arc::new(PeerResolver(address)));
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut a = load_server(profile(root.path(), "alice"), runtime.clone())
        .await
        .unwrap();
    let mut b = load_server(profile(root.path(), "bob"), runtime)
        .await
        .unwrap();
    for (local, peer) in [(&a, &b), (&b, &a)] {
        let subject = dhttp_identity::identity::extract_dhttp_subject_key_identifier(
            peer.endpoint
                .local_authority()
                .unwrap()
                .unwrap()
                .certificates(),
        )
        .unwrap()
        .owner_hash()
        .as_str()
        .to_owned();
        crate::setup::open_config(&local.profile,rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap().execute(
            "INSERT INTO contact(name,subject_id,status,created_at,updated_at) VALUES(?1,?2,'active',1,2)",
            params![peer.name(),subject]).unwrap();
        local
            .access
            .set_subject(
                peer.name(),
                access_control::SubjectId::parse(&subject).unwrap(),
            )
            .await
            .unwrap();
    }
    b.access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/std/sys/listen",
            access_control::Effect::Allow,
            access_control::Grantee::One(a.endpoint.name().unwrap().to_owned()),
        )
        .await
        .unwrap();
    let document = serde_json::json!({
        "info":{"title":"Test App","version":"1.0.0","description":"Ordinary ACL test","license":{"name":"MIT"}},
        "x-pishoo":{"kind":"app","publisher":"std.dhttp.net","name":"introduction","entry":"/","dependencies":[]}
    });
    let package = crate::package::tests::package_fixture(
        &document,
        &[],
        BTreeMap::from([("index.html".into(), b"ordinary ACL".to_vec())]),
        &crate::package::tests::publisher("std.dhttp.net", 'a'),
    );
    crate::package::install_app(&b.profile, "std.dhttp.net/introduction", &package).unwrap();
    b.sandbox.write().unwrap().load_libs(&b.profile).unwrap();
    b.router = fixture_router(&b, Router::new());
    a.config.listen = "loopback".into();
    b.config.listen = "loopback".into();
    a.listen().unwrap();
    b.listen().unwrap();
    let subject = dhttp_identity::identity::extract_dhttp_subject_key_identifier(
        a.endpoint
            .local_authority()
            .unwrap()
            .unwrap()
            .certificates(),
    )
    .unwrap()
    .owner_hash()
    .as_str()
    .to_owned();
    let (status, first) = owner_request(
        &b,
        Method::PUT,
        "/std/sys/identity/agent/alice",
        serde_json::json!({"subject_id":subject}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (status, repeated) = owner_request(
        &b,
        Method::PUT,
        "/std/sys/identity/agent/alice",
        serde_json::json!({"subject_id":subject}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["version"], repeated["version"]);
    a.access
        .set_rule(
            access_control::Method::Specified(Method::PUT),
            "/std/comm/message/delegation/origin",
            access_control::Effect::Allow,
            access_control::Grantee::One(b.endpoint.name().unwrap().into()),
        )
        .await
        .unwrap();
    let forward_uri = "https://alice.dhttp.net/std/forward/bob.dhttp.net/std/comm/message/carol";
    let preflight = |origin: &'static str| {
        a.endpoint
            .options(forward_uri.parse().unwrap())
            .header(http::header::ORIGIN, http::HeaderValue::from_static(origin))
            .header(
                "access-control-request-method".parse().unwrap(),
                "PUT".parse().unwrap(),
            )
            .header(
                "access-control-request-headers".parse().unwrap(),
                "content-type,if-reviewed,pishoo-as".parse().unwrap(),
            )
    };
    let response = preflight("https://bob~").await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        response.headers()["access-control-allow-origin"],
        "https://bob~"
    );
    assert_eq!(
        response.headers()["access-control-allow-credentials"],
        "true"
    );
    let allow = response.headers()["access-control-allow-headers"]
        .to_str()
        .unwrap()
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    for required in ["content-type", "if-reviewed", "pishoo-as"] {
        assert!(allow.iter().any(|s| s == required));
    }
    assert!(!allow.iter().any(|s| s == "*"));
    assert_eq!(
        preflight("https://carol~").await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let call = || {
        a.endpoint
            .get(
                "https://alice.dhttp.net/std/forward/bob/std/sys/listen"
                    .parse()
                    .unwrap(),
            )
            .header("pishoo-as".parse().unwrap(), "bob".parse().unwrap())
            .header(
                crate::test_support::SELECT_VERSION.parse().unwrap(),
                "0.3.8".parse().unwrap(),
            )
    };
    let response = call().await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{}",
        String::from_utf8_lossy(&body)
    );
    for (server, direction) in [(&a, "out"), (&b, "in")] {
        let db =
            crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        let (json, status): (String, u16) = db
            .query_row(
                "SELECT evidence_json,http_status FROM signed_http_operation WHERE direction=?",
                [direction],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let proof: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(status, 403);
        assert_eq!(proof["operator"], "alice.dhttp.net");
        assert_eq!(proof["represented"], "bob.dhttp.net");
        assert!(
            proof["signature_input"]
                .as_str()
                .unwrap()
                .contains(&format!("\"{}\"", crate::test_support::SELECT_VERSION))
        );
        assert!(proof["signed_content"].as_str().unwrap().contains(&format!(
            "\"{}\": 0.3.8",
            crate::test_support::SELECT_VERSION
        )));
        assert_eq!(proof["target_uri"], "https://bob.dhttp.net/std/sys/listen");
        if direction == "in" {
            assert_eq!(proof["appointment_id"], first["version"]);
        }
    }
    // An authenticated write carries an independently recomputable body digest.
    b.access
        .set_rule(
            access_control::Method::Specified(Method::PATCH),
            "/std/sys/listen",
            access_control::Effect::Allow,
            access_control::Grantee::One(a.endpoint.name().unwrap().into()),
        )
        .await
        .unwrap();
    let baseline = crate::setup::load_server_config(&b.profile).unwrap().listen;
    let write = br#"{"listen":"internal"}"#;
    let uri = "https://alice.dhttp.net/std/forward/bob/std/sys/listen"
        .parse()
        .unwrap();
    let response = a
        .endpoint
        .request(Method::PATCH, uri)
        .header("pishoo-as".parse().unwrap(), "bob".parse().unwrap())
        .header(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        )
        .bytes(Bytes::from_static(write))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let mut db =
        crate::setup::open_config(&b.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        crate::setup::read_server_config(&mut db).unwrap().listen,
        baseline
    );
    let before: i64 = db
        .query_row(
            "SELECT count(*) FROM signed_http_operation WHERE direction='in'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    // Exercise the normal verifier with an invalid digest; no write reaches settings.
    let target = "https://bob.dhttp.net/std/sys/listen";
    let (mut parts, _) = http::Request::builder()
        .method(Method::PATCH)
        .uri(target)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(())
        .unwrap()
        .into_parts();
    let b_subject = dhttp_identity::identity::extract_dhttp_subject_key_identifier(
        b.endpoint
            .local_authority()
            .unwrap()
            .unwrap()
            .certificates(),
    )
    .unwrap()
    .owner_hash()
    .as_str()
    .to_owned();
    crate::routes::signatures::sign(
        &a.profile,
        &a.endpoint,
        &mut parts,
        write,
        Some((b.endpoint.name().unwrap(), &b_subject)),
        None,
    )
    .unwrap();
    let response = a
        .endpoint
        .send(http::Request::from_parts(
            parts,
            http_body_util::Full::new(Bytes::from_static(br#"{"listen":"off"}"#)),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        crate::setup::read_server_config(&mut db).unwrap().listen,
        baseline
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM signed_http_operation WHERE direction='in'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        before
    );
    let revoke = b
        .endpoint
        .delete(
            "https://bob.dhttp.net/std/sys/identity/agent/alice"
                .parse()
                .unwrap(),
        )
        .header(
            http::header::IF_MATCH,
            format!("\"{}\"", first["version"].as_str().unwrap())
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke.status(), StatusCode::NO_CONTENT);
    assert_eq!(call().await.unwrap().status(), StatusCode::FORBIDDEN);
    assert_eq!(
        a.endpoint
            .get("https://bob.dhttp.net/std/sys/listen".parse().unwrap())
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Revoking the appointment blocks delegated calls, but Alice remains
    // Bob's contact. Only her direct App request should create a review.
    assert!(b.access.list_pending_reviews().await.unwrap().is_empty());
    let uri: http::Uri = "https://bob.dhttp.net/app/introduction/".parse().unwrap();
    let response = a.endpoint.get(uri.clone()).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let receipt: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(receipt["status"], "pending_review");
    let pending = b.access.list_pending_reviews().await.unwrap();
    assert_eq!(pending.len(), 1);
    let review = &pending[0];
    assert_eq!(receipt["review_id"], review.id);
    assert_eq!(review.visitor, a.name());
    assert_eq!(review.method, "GET");
    assert_eq!(review.api, "/app/introduction");
    assert_eq!(review.reason, "friend_default");

    let grantee = access_control::Grantee::One(a.name().into());
    b.access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/app/introduction",
            access_control::Effect::Deny,
            grantee.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        a.endpoint.get(uri.clone()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert!(b.access.list_pending_reviews().await.unwrap().is_empty());
    b.access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/app/introduction",
            access_control::Effect::Allow,
            grantee,
        )
        .await
        .unwrap();
    let response = a.endpoint.get(uri).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        &b"ordinary ACL"[..]
    );
}
