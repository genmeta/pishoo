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
    let _socket = scopeguard::guard(socket, |s| {
        qprotocol::Dock::global().remove(&s);
    });
    dhttp::resolve::Resolver::add(Arc::new(PeerResolver(address)));
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut a = Server::load(profile(root.path(), "alice"), runtime.clone())
        .await
        .unwrap();
    let mut b = Server::load(profile(root.path(), "bob"), runtime)
        .await
        .unwrap();
    for (local, peer) in [(&a, &b), (&b, &a)] {
        let subject = dhttp_home::certificate::extract_dhttp_subject_key_identifier(
            peer.endpoint.local_authority().unwrap().certificates(),
        )
        .unwrap()
        .owner_hash()
        .as_str()
        .to_owned();
        crate::setup::open_config(&local.profile,rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap().execute(
            "INSERT INTO acl.contacts(name,subject_id,status,created_at,updated_at,expired_after) VALUES(?1,?2,2,1,2,3)",
            params![peer.endpoint.name(),subject.as_bytes()]).unwrap();
    }
    b.access
        .set_policy(
            access_control::Method::Specified(Method::GET),
            "/std/sys/listen",
            access_control::Effect::Allow,
            access_control::Grantee::One(a.endpoint.name().to_owned()),
        )
        .await
        .unwrap();
    a.config.listen = "loopback".into();
    b.config.listen = "loopback".into();
    let _a = scopeguard::guard(tokio::spawn(a.listen().await.unwrap()), |t| t.abort());
    let _b = scopeguard::guard(tokio::spawn(b.listen().await.unwrap()), |t| t.abort());
    let subject = dhttp_home::certificate::extract_dhttp_subject_key_identifier(
        a.endpoint.local_authority().unwrap().certificates(),
    )
    .unwrap()
    .owner_hash()
    .as_str()
    .to_owned();
    let (status, first) = owner_request(
        &b,
        Method::PUT,
        "/std/sys/identity/agents/alice",
        serde_json::json!({"subject_id":subject}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (status, repeated) = owner_request(
        &b,
        Method::PUT,
        "/std/sys/identity/agents/alice",
        serde_json::json!({"subject_id":subject}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["version"], repeated["version"]);
    a.access
        .set_policy(
            access_control::Method::Specified(Method::PUT),
            "/std/comm/message/delegation/origin",
            access_control::Effect::Allow,
            access_control::Grantee::One(b.endpoint.name().into()),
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
                "content-type,if-reviewed,pishoo-as,pishoo-package-version"
                    .parse()
                    .unwrap(),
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
    for required in [
        "content-type",
        "if-reviewed",
        "pishoo-as",
        "pishoo-package-version",
    ] {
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
                "pishoo-package-version".parse().unwrap(),
                "0.3.8".parse().unwrap(),
            )
    };
    let response = call().await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    for (server, direction) in [(&a, "out"), (&b, "in")] {
        let db =
            crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        let (json, status): (String, u16) = db
            .query_row(
                "SELECT evidence,http_status FROM signed_http_operation WHERE direction=?",
                [direction],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let proof: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(status, 200);
        assert_eq!(proof["operator"], "alice.dhttp.net");
        assert_eq!(proof["represented"], "bob.dhttp.net");
        assert!(
            proof["signature_input"]
                .as_str()
                .unwrap()
                .contains("\"pishoo-package-version\"")
        );
        assert!(
            proof["signed_content"]
                .as_str()
                .unwrap()
                .contains("\"pishoo-package-version\": 0.3.8")
        );
        assert_eq!(proof["target_uri"], "https://bob.dhttp.net/std/sys/listen");
        if direction == "in" {
            assert_eq!(proof["appointment_id"], first["version"]);
        }
    }
    // An authenticated write carries an independently recomputable body digest.
    use tokio::io::AsyncWriteExt;
    b.access
        .set_policy(
            access_control::Method::Specified(Method::PATCH),
            "/std/sys/listen",
            access_control::Effect::Allow,
            access_control::Grantee::One(a.endpoint.name().into()),
        )
        .await
        .unwrap();
    let write = br#"{"listen":"internal"}"#;
    let uri = "https://alice.dhttp.net/std/forward/bob/std/sys/listen"
        .parse()
        .unwrap();
    let (mut writer, response) = a
        .endpoint
        .request(Method::PATCH, uri)
        .header("pishoo-as".parse().unwrap(), "bob".parse().unwrap())
        .header(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        )
        .body(dhttp::WndBuf::new(65536))
        .await
        .unwrap();
    writer.write_all(write).await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(response.await.unwrap().status(), StatusCode::OK);
    let mut db =
        crate::setup::open_config(&b.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        crate::setup::read_server_config(&mut db).unwrap().listen,
        "internal"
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
    let b_subject = dhttp_home::certificate::extract_dhttp_subject_key_identifier(
        b.endpoint.local_authority().unwrap().certificates(),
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
        Some((b.endpoint.name(), &b_subject)),
        None,
    )
    .unwrap();
    let (mut writer, response) = a
        .endpoint
        .from_request(http::Request::from_parts(parts, dhttp::WndBuf::new(65536)))
        .await
        .unwrap();
    writer.write_all(br#"{"listen":"off"}"#).await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(response.await.unwrap().status(), StatusCode::FORBIDDEN);
    assert_eq!(
        crate::setup::read_server_config(&mut db).unwrap().listen,
        "internal"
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
            "https://bob.dhttp.net/std/sys/identity/agents/alice"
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
        StatusCode::OK
    );
}
