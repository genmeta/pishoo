use access_control::{AuthResult, Headers};
use axum::body::{Body, to_bytes};
use http::{Method, Request};
use tower::ServiceExt;

use super::*;

async fn fixture() -> (tempfile::TempDir, Contacts, Router) {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let endpoint = crate::test_support::identity::endpoint(profile.name());
    let sid = SubjectId::parse(&"a".repeat(64)).unwrap();
    let access = Arc::new(
        AccessService::from_connection(
            open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap(),
            endpoint.name().unwrap(),
            sid,
            Default::default(),
        )
        .unwrap(),
    );
    let router = contact_router(
        &mut Default::default(),
        profile.clone(),
        endpoint.clone(),
        access.clone(),
    );
    (
        root,
        Contacts {
            profile,
            endpoint,
            access,
        },
        router,
    )
}

fn app_request(method: Method, visitor: Visitor, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri("/std/contact/alice")
        .extension(visitor)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn incoming_application_approval_and_deletion_share_the_identity_database() {
    let (_root, state, router) = fixture().await;
    let sid = SubjectId::parse(&"b".repeat(64)).unwrap();
    let peer = Visitor::new("alice.dhttp.net", sid);
    let owner = Visitor::new(
        state.endpoint.name().unwrap(),
        SubjectId::parse(&"a".repeat(64)).unwrap(),
    );
    let rule = || Headers {
        method: Method::POST,
        path: "/notes".into(),
        fields: Default::default(),
    };
    let body = json!({"description":"request","requested_access":{"/notes":["POST"]}});
    for _ in 0..2 {
        let response = router
            .clone()
            .oneshot(app_request(Method::POST, peer.clone(), body.clone()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let json: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(json["subject_id"], "a".repeat(64));
        assert!(json.get("application_id").is_none());
        assert_eq!(json["status"], "applicant");
    }
    let impostor = Visitor::new(peer.name(), SubjectId::parse(&"c".repeat(64)).unwrap());
    assert_eq!(
        router
            .clone()
            .oneshot(app_request(Method::POST, impostor.clone(), body))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    let bad = json!({"action":"approve","alias":"must roll back","granted_access":null});
    let rejected = router
        .clone()
        .oneshot(app_request(Method::PATCH, owner.clone(), bad))
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let pending = fact(&db, peer.name()).unwrap();
    assert_eq!(pending["status"], "applicant");
    assert!(pending["alias"].is_null());
    assert!(
        state
            .access
            .list_rules_for_grantee(peer.name())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        router
            .clone()
            .oneshot(app_request(
                Method::PATCH,
                owner.clone(),
                json!({"action":"approve"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert!(matches!(
        state.access.auth(rule(), Some(&peer)).await.unwrap(),
        AuthResult::Allowed
    ));
    assert!(matches!(
        state.access.auth(rule(), Some(&impostor)).await.unwrap(),
        AuthResult::Reviewing(_) | AuthResult::Denied
    ));
    assert_eq!(
        router
            .oneshot(app_request(Method::DELETE, owner, Value::Null))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(
        state
            .access
            .list_rules_for_grantee(peer.name())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        bound_subject(&state.profile, peer.name())
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn new_incoming_application_reopens_a_rejected_contact() {
    let (_root, state, router) = fixture().await;
    let peer = Visitor::new(
        "alice.dhttp.net",
        SubjectId::parse(&"b".repeat(64)).unwrap(),
    );
    let owner = Visitor::new(
        state.endpoint.name().unwrap(),
        SubjectId::parse(&"a".repeat(64)).unwrap(),
    );
    let initial = router
        .clone()
        .oneshot(app_request(
            Method::POST,
            peer.clone(),
            json!({"description":"first"}),
        ))
        .await
        .unwrap();
    assert_eq!(initial.status(), StatusCode::ACCEPTED);

    let rejected = router
        .clone()
        .oneshot(app_request(
            Method::PATCH,
            owner,
            json!({"action":"reject"}),
        ))
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::OK);
    let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(fact(&db, peer.name()).unwrap()["status"], "rejected");

    let wrong_subject = Visitor::new(peer.name(), SubjectId::parse(&"c".repeat(64)).unwrap());
    let conflict = router
        .clone()
        .oneshot(app_request(
            Method::POST,
            wrong_subject,
            json!({"description":"different subject"}),
        ))
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(fact(&db, peer.name()).unwrap()["status"], "rejected");

    let reapplied = router
        .clone()
        .oneshot(app_request(
            Method::POST,
            peer.clone(),
            json!({"description":"new application"}),
        ))
        .await
        .unwrap();
    assert_eq!(reapplied.status(), StatusCode::ACCEPTED);
    let reopened = fact(&db, peer.name()).unwrap();
    assert_eq!(reopened["status"], "applicant");
    assert_eq!(reopened["description"], "new application");
    let writable = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    writable
        .execute(
            "UPDATE contact SET expired_after=unixepoch()-1 WHERE name=?1",
            [peer.name()],
        )
        .unwrap();
    assert_eq!(fact(&db, peer.name()).unwrap()["status"], "expired");
    let fresh = router
        .clone()
        .oneshot(app_request(
            Method::POST,
            peer.clone(),
            json!({"description":"after expiry"}),
        ))
        .await
        .unwrap();
    assert_eq!(fresh.status(), StatusCode::ACCEPTED);
    assert_eq!(fact(&db, peer.name()).unwrap()["status"], "applicant");
    let receipt = router
        .oneshot(
            Request::get("/std/contact")
                .extension(peer.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let receipt: Value =
        serde_json::from_slice(&to_bytes(receipt.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(receipt["status"], "applicant");
    assert!(receipt.get("application_id").is_none());
    assert!(
        state
            .access
            .list_rules_for_grantee(peer.name())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn application_receipt_queries_use_only_the_authenticated_applicant() {
    let (_root, state, router) = fixture().await;
    let peer = crate::test_support::identity::endpoint("alice");
    let authority = peer.local_authority().unwrap().unwrap();
    let visitor = Visitor::new(
        peer.name().unwrap(),
        SubjectId::parse(&"a".repeat(64)).unwrap(),
    );
    let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute(
        "INSERT INTO contact (name, subject_id, status, expired_after, created_at, updated_at)
         VALUES (?1, ?2, 'applicant', unixepoch()+3600, 1, 1),
                ('other.dhttp.net', ?2, 'active', NULL, 1, 1),
                ('recipient.dhttp.net', ?2, 'recipient', unixepoch()+3600, 1, 1)",
        params![visitor.name(), visitor.subject_id().as_str()],
    )
    .unwrap();
    let router = router.layer(axum::middleware::from_fn_with_state(
        state.access.clone(),
        crate::routes::authorize,
    ));
    let read = |query: &str| {
        let request = Request::get(format!("/std/contact{query}"))
            .extension(authority.clone())
            .body(Body::empty())
            .unwrap();
        router.clone().oneshot(request)
    };

    for (query, status, application_id) in [
        ("", StatusCode::OK, None),
        #[cfg(feature = "compat-wire")]
        ("?name=ALICE%2Edhttp%2Enet", StatusCode::OK, None),
        #[cfg(feature = "compat-wire")]
        (
            "?application_id=request%2D1",
            StatusCode::OK,
            Some("request-1"),
        ),
        #[cfg(feature = "compat-wire")]
        (
            "?name=alice&application_id=request-1",
            StatusCode::OK,
            Some("request-1"),
        ),
        #[cfg(feature = "compat-wire")]
        ("?name=other.dhttp.net", StatusCode::FORBIDDEN, None),
    ] {
        let response = read(query).await.unwrap();
        assert_eq!(response.status(), status, "{query}");
        if status == StatusCode::OK {
            let body: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(body["name"], state.endpoint.name().unwrap());
            assert_eq!(body["subject_id"], "a".repeat(64));
            assert_eq!(
                body["status"],
                if query.is_empty() {
                    "applicant"
                } else {
                    "pending"
                }
            );
            assert_eq!(
                body.get("application_id").and_then(Value::as_str),
                application_id
            );
        }
    }

    for query in [
        "?",
        "?other=1",
        "?name=alice&name=alice",
        "?application_id=1&application_id=2",
        "?name=",
        "?application_id=",
        "?application_id=%0A",
        &format!("?application_id={}", "x".repeat(129)),
        #[cfg(not(feature = "compat-wire"))]
        "?name=alice.dhttp.net",
        #[cfg(not(feature = "compat-wire"))]
        "?application_id=request-1",
    ] {
        assert_eq!(
            read(query).await.unwrap().status(),
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }

    #[cfg(feature = "compat-wire")]
    {
        db.execute(
            "UPDATE contact SET subject_id=?2 WHERE name=?1",
            params![visitor.name(), "b".repeat(64)],
        )
        .unwrap();
        assert_eq!(
            read("?application_id=request-1").await.unwrap().status(),
            StatusCode::NOT_FOUND
        );

        let recipient = crate::test_support::identity::endpoint("recipient");
        let response = router
            .oneshot(
                Request::get("/std/contact?name=recipient")
                    .extension(recipient.local_authority().unwrap().unwrap())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}

#[cfg(feature = "compat-wire")]
#[tokio::test]
async fn released_incoming_contact_normalizes_granted_access_offers() {
    let (_root, state, router) = fixture().await;
    let peer = Visitor::new(
        "alice.dhttp.net",
        SubjectId::parse(&"b".repeat(64)).unwrap(),
    );
    let owner = Visitor::new(
        state.endpoint.name().unwrap(),
        SubjectId::parse(&"a".repeat(64)).unwrap(),
    );
    let send = |body: Value| {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/std/contact")
            .extension(peer.clone())
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        router.clone().oneshot(request)
    };

    let response = send(json!({
        "from": "alice.dhttp.net",
        "to": state.endpoint.name().unwrap(),
        "application_id": "a".repeat(64),
        "class": "Human",
        "description": "released hello",
        "requested_access": {"/std/comm/message": ["POST"]},
        "offers": {"/std/comm/message": {"allow": ["POST"], "review": [], "deny": []}},
    }))
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let receipt: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(receipt["status"], "pending");
    assert_eq!(receipt["application_id"], "a".repeat(64));

    let detail = router
        .clone()
        .oneshot(
            Request::get("/std/contact/alice")
                .extension(owner)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail.status(), StatusCode::OK);
    let detail: Value =
        serde_json::from_slice(&to_bytes(detail.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(detail["offers"], json!({"/std/comm/message": ["POST"]}));

    for invalid_offers in [
        json!({"/std/comm/message": {"allow": ["POST"], "extra": []}}),
        json!({"/std/comm/message": {"allow": ["POST"], "review": [123]}}),
    ] {
        let rejected = send(json!({
            "from": "alice.dhttp.net",
            "to": state.endpoint.name().unwrap(),
            "application_id": "b".repeat(64),
            "description": "bad offers",
            "offers": invalid_offers,
        }))
        .await
        .unwrap();
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn standard_contact_readers_include_checkup_and_deny_other_libs() {
    let (_root, state, router) = fixture().await;
    let peer = crate::test_support::identity::endpoint("alice");
    let authority = peer.local_authority().unwrap().unwrap();
    let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute(
        "INSERT INTO contact (name, subject_id, status, expired_after, created_at, updated_at)
         VALUES (?1, ?2, 'active', NULL, 1, 1)",
        params![peer.name().unwrap(), "b".repeat(64)],
    )
    .unwrap();
    let router = router.layer(axum::middleware::from_fn_with_state(
        state.access.clone(),
        crate::routes::authorize,
    ));
    let runtime = Arc::new(crate::sandbox::WasmRuntime::new().unwrap());
    let mut component =
        include_bytes!("../../fixtures/wasi-http-stream-response-until-cancelled.wasm").to_vec();
    let openapi = br#"{"openapi":"3.1.0","info":{"title":"HTTP","version":"1.0.0"},"paths":{}}"#;
    let mut section = Vec::new();
    let leb = |mut n: usize, output: &mut Vec<u8>| loop {
        let byte = (n & 127) as u8;
        n >>= 7;
        output.push(byte | if n != 0 { 128 } else { 0 });
        if n == 0 {
            break;
        }
    };
    leb(b"pishoo:openapi".len(), &mut section);
    section.extend_from_slice(b"pishoo:openapi");
    section.extend_from_slice(openapi);
    component.push(0);
    leb(section.len(), &mut component);
    component.extend(section);
    let lib_root = tempfile::tempdir().unwrap();

    for (id, expected) in [
        (
            "dev.genmeta.tech.dhttp.net/std/comm/message",
            StatusCode::OK,
        ),
        ("dev.genmeta.tech.dhttp.net/std/comm/group", StatusCode::OK),
        ("dev.genmeta.tech.dhttp.net/std/checkup", StatusCode::OK),
        (
            "dev.genmeta.tech.dhttp.net/std/profile",
            StatusCode::FORBIDDEN,
        ),
        ("other.dhttp.net/std/checkup", StatusCode::FORBIDDEN),
    ] {
        let dir = lib_root.path().join(id.replace('/', "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let lib = Arc::new(
            crate::sandbox::Lib::load(runtime.clone(), id.into(), &component, &dir).unwrap(),
        );
        let response = router
            .clone()
            .oneshot(
                Request::get("/std/contact/alice")
                    .extension(authority.clone())
                    .extension(lib)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{id}");
        if expected == StatusCode::OK {
            let body: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(
                body,
                json!({
                    "name": peer.name().unwrap(),
                    "status": "active",
                    "subject_id": "b".repeat(64),
                })
            );
        }
    }
}

#[tokio::test]
async fn approving_an_empty_selection_does_not_install_requested_permissions() {
    let (_root, state, router) = fixture().await;
    let peer = Visitor::new(
        "alice.dhttp.net",
        SubjectId::parse(&"b".repeat(64)).unwrap(),
    );
    let owner = Visitor::new(
        state.endpoint.name().unwrap(),
        SubjectId::parse(&"a".repeat(64)).unwrap(),
    );
    let body = json!({"requested_access":{"/notes":["POST"]}});
    assert_eq!(
        router
            .clone()
            .oneshot(app_request(Method::POST, peer.clone(), body))
            .await
            .unwrap()
            .status(),
        202
    );
    let approve = json!({"action":"approve","granted_access":{}});
    assert_eq!(
        router
            .oneshot(app_request(Method::PATCH, owner, approve))
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(
        state
            .access
            .list_rules_for_grantee(peer.name())
            .await
            .unwrap()
            .is_empty()
    );
}
