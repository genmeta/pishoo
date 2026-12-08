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
    let router = contact_router(profile.clone(), endpoint.clone(), access.clone());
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
    let body = json!({"application_id":"1".repeat(64),"description":"request","requested_access":{"/notes":["POST"]}});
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
        assert_eq!(json["application_id"], "1".repeat(64));
        assert_eq!(json["status"], "pending");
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
