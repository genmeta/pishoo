//! Native device administration across genuine peer authentication and HTTP/3.
use super::*;

// Observe each grant and revocation in order on one loopback event loop.
// The transport suite separately exercises the multi-threaded QUIC scheduler.
#[tokio::test]
#[ignore = "run alone; owns process-global TLS roots and resolver and binds loopback UDP"]
async fn device_admin_registration_and_authorization_over_h3() {
    use http_body_util::BodyExt;

    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[
            ("receiver", "receiver.dhttp.net"),
            ("alice", "alice.dhttp.net"),
            ("bob", "bob.dhttp.net"),
        ],
    );
    let home = IdentityHome::new(root.path().join("device"));
    std::fs::create_dir(home.as_path()).unwrap();
    std::fs::rename(root.path().join("receiver"), home.join("receiver")).unwrap();
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let peer = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(peer.socket().address());

    qdns::NameService::add(Arc::new(PeerResolver(address)));
    let database = crate::system::open(&home).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let (commands, _receiver) = tokio::sync::mpsc::channel(8);
    let receiver = IdentityProfile::try_from(home.join("receiver")).unwrap();
    // Import the original catalog grant through the released split-database path.
    crate::test_support::legacy_catalog(&receiver)
        .execute(
            "INSERT INTO access_rules VALUES (1,'*?','GET','/std/acl/permissions','allow',1,2)",
            [],
        )
        .unwrap();
    let mut server = Server::load(
        receiver.clone(),
        load_server_config(&receiver).unwrap(),
        runtime,
        crate::system::router(
            home.clone(),
            database.clone(),
            commands,
            Arc::new(Notify::new()),
        ),
        Arc::new(Notify::new()),
    )
    .await
    .unwrap();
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
    let alice = crate::identity::IdentityProfile::try_from(root.path().join("alice"))
        .unwrap()
        .load_endpoint()
        .await
        .unwrap();
    let bob = crate::identity::IdentityProfile::try_from(root.path().join("bob"))
        .unwrap()
        .load_endpoint()
        .await
        .unwrap();
    async fn check_version(client: &dhttp::Endpoint, phase: &str, expected: StatusCode) {
        let caller = client.name().unwrap();
        let status = tokio::time::timeout(Duration::from_secs(10), async {
            let response = client
                .get("https://receiver.dhttp.net/sys/version".parse().unwrap())
                .await
                .unwrap();
            assert_eq!(response.version(), http::Version::HTTP_3);
            let status = response.status();
            response.into_body().collect().await.unwrap();
            status
        })
        .await
        .unwrap_or_else(|_| panic!("GET /sys/version timed out for {caller} {phase}"));
        assert_eq!(status, expected, "GET /sys/version for {caller} {phase}");
    }
    check_version(&alice, "before host registration", StatusCode::FORBIDDEN).await;
    let catalog = |client: dhttp::Endpoint| async move {
        let response = client
            .get(
                "https://receiver.dhttp.net/std/acl/permission/list?details=1"
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<serde_json::Value>(
            &response.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap()
    };
    let permission = "pishoo · 系统管理 / System administration";
    assert!(catalog(alice.clone()).await.get(permission).is_none());
    assert!(
        catalog(server.endpoint.clone())
            .await
            .get(permission)
            .is_none()
    );
    assert_eq!(
        database
            .lock()
            .await
            .query_row("SELECT count(*) FROM administrator", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    crate::system::register_host(&database, &server.profile, &server.endpoint)
        .await
        .unwrap();
    check_version(&server.endpoint, "after host registration", StatusCode::OK).await;
    assert!(
        catalog(server.endpoint.clone())
            .await
            .get(permission)
            .is_some()
    );
    check_version(&alice, "before admin grant", StatusCode::FORBIDDEN).await;
    let local = alice.local_authority().unwrap().unwrap();
    let owner =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
            .unwrap();
    let (status, _) = owner_request(
        &server,
        Method::PUT,
        "/sys/admin/alice",
        serde_json::json!({"subject_id":owner.owner_hash().as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    check_version(&alice, "after admin grant", StatusCode::OK).await;
    assert_eq!(
        catalog(alice.clone()).await[permission]["management"],
        "administrator"
    );
    check_version(&bob, "after granting Alice", StatusCode::FORBIDDEN).await;
    assert!(catalog(bob).await.get(permission).is_none());
    let (status, administrators) = owner_request(
        &server,
        Method::GET,
        "/sys/admin/list",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let added = administrators["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "alice.dhttp.net")
        .unwrap();
    assert_eq!(added.as_object().unwrap().len(), 2);
    assert!(added.get("subject_id").is_some());
    assert_eq!(
        owner_request(
            &server,
            Method::DELETE,
            "/sys/admin/alice",
            serde_json::Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    check_version(&alice, "after admin revocation", StatusCode::FORBIDDEN).await;
    assert!(catalog(alice).await.get(permission).is_none());
    server.close().await.unwrap();
}
