use super::*;

#[tokio::test]
async fn administrator_group_visibility_follows_verified_device_membership() {
    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    let local = server.endpoint.local_authority().unwrap().unwrap();
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
        .unwrap();
    server.access = Arc::new(
        crate::test_support::access(
            "sqlite::memory:",
            local.name(),
            &access_control::SubjectId::parse(ski.owner_hash().as_str()).unwrap(),
        )
        .await
        .unwrap(),
    );
    let home = IdentityHome::new(root.path().into());
    let database = crate::system::open(&home).unwrap();
    let (commands, _receiver) = tokio::sync::mpsc::channel(8);
    server.router = fixture_router(
        &server,
        crate::system::router(home, database.clone(), commands, Arc::new(Notify::new())),
    );
    server
        .access
        .set_rule(
            access_control::Method::Specified(http::Method::GET),
            "/std/acl/permission/list",
            access_control::Effect::Allow,
            access_control::Grantee::All,
        )
        .await
        .unwrap();
    let forged = access_control::Visitor::new(
        local.name(),
        access_control::SubjectId::parse(ski.owner_hash().as_str()).unwrap(),
    );
    let catalog = |details: bool, anonymous: bool| {
        let app = server.router.clone();
        let local = local.clone();
        let forged = forged.clone();
        async move {
            let mut request = Request::builder()
                .uri(if details {
                    "/std/acl/permission/list?details=1"
                } else {
                    "/std/acl/permission/list"
                })
                .body(AxumBody::empty())
                .unwrap();
            if anonymous {
                request.extensions_mut().insert(dhttp::HandshakeSummary {
                    alpn: None,
                    local: Some(local),
                    remote: None,
                });
                // Even an injected owner Visitor must not reveal the device group.
                request.extensions_mut().insert(forged);
            } else {
                request.extensions_mut().insert(local);
            }
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(response.headers()[http::header::CACHE_CONTROL], "no-store");
            serde_json::from_slice::<serde_json::Value>(
                &axum::body::to_bytes(response.into_body(), 65536)
                    .await
                    .unwrap(),
            )
            .unwrap()
        }
    };
    let baseline = catalog(true, false).await;
    assert_eq!(baseline.as_object().unwrap().len(), 1);
    assert!(
        baseline
            .get("pishoo · 应用部署 / Application deployment")
            .is_some()
    );
    crate::system::register_host(&database, &server.profile, &server.endpoint)
        .await
        .unwrap();
    let id = "pishoo · 系统管理 / System administration";
    let visible = catalog(true, false).await;
    let group = &visible[id];
    assert_eq!(group["management"], "administrator");
    assert_eq!(group["title"]["zh-CN"], "系统管理");
    assert_eq!(group["members"], serde_json::json!([server.name()]));
    assert_eq!(
        group["endpoints"]["/sys/restart"],
        serde_json::json!(["POST"])
    );
    assert!(group["endpoints"].get("/sys").is_none());
    assert_eq!(group["endpoints"].as_object().unwrap().len(), 8);
    for (key, value) in baseline.as_object().unwrap() {
        assert_eq!(&visible[key], value);
    }
    let plain = catalog(false, false).await;
    assert_eq!(plain[id]["title"], group["title"]);
    assert_eq!(plain[id]["endpoints"], group["endpoints"]);
    assert_eq!(catalog(true, true).await, baseline);
    database
        .lock()
        .await
        .execute(
            "UPDATE administrator SET subject_id=?1 WHERE name=?2",
            rusqlite::params!["b".repeat(64), server.name()],
        )
        .unwrap();
    assert_eq!(catalog(true, false).await, baseline);
    database
        .lock()
        .await
        .execute(
            "UPDATE administrator SET subject_id=?1 WHERE name=?2",
            rusqlite::params![ski.owner_hash().as_str(), server.name()],
        )
        .unwrap();
    assert!(catalog(true, false).await.get(id).is_some());
    database
        .lock()
        .await
        .execute("DELETE FROM administrator", [])
        .unwrap();
    assert_eq!(catalog(true, false).await, baseline);
}
