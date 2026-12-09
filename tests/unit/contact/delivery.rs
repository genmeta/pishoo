use std::{collections::VecDeque, sync::Mutex};

use serde_json::json;

use super::*;

const LOCAL: &str = "alice.dhttp.net";
const TARGET: &str = "bob.dhttp.net";
const SUBJECT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_SUBJECT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct Step {
    method: Method,
    path: &'static str,
    pin: Option<&'static str>,
    subject: &'static str,
    status: StatusCode,
    body: Value,
}

impl Step {
    #[cfg(feature = "compat-wire")]
    fn catalog(path: &'static str, pin: Option<&'static str>, status: StatusCode) -> Self {
        Self {
            method: Method::GET,
            path,
            pin,
            subject: SUBJECT,
            status,
            // Protocol discovery uses the authenticated status alone.
            body: Value::Null,
        }
    }

    fn contact(method: Method, path: &'static str, pin: Option<&'static str>) -> Self {
        Self {
            method,
            path,
            pin,
            subject: SUBJECT,
            status: StatusCode::OK,
            body: json!({
                "name": TARGET, "subject_id": SUBJECT, "status": "applicant",
                "valid_before": 2_000_000_000i64,
            }),
        }
    }
}

struct Peer(Mutex<VecDeque<Step>>);

impl Peer {
    fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        Self(Mutex::new(steps.into_iter().collect()))
    }

    async fn respond(&self, request: Request) -> Result<PeerResponse> {
        let step = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected request");
        assert_eq!(request.method(), step.method);
        assert_eq!(request.uri().host(), Some(TARGET));
        assert_eq!(request.uri().path_and_query().unwrap().as_str(), step.path);
        assert_eq!(request.headers()["if-reviewed"], "break");
        assert_eq!(
            request
                .extensions()
                .get::<dhttp::OwnerHash>()
                .map(dhttp::OwnerHash::as_str),
            step.pin,
        );
        let mut reply = step.body;
        if step.method == Method::POST {
            assert_eq!(request.headers()[header::CONTENT_TYPE], "application/json");
            let payload = request.into_body().collect().await.unwrap().to_bytes();
            let payload: Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(payload["description"], "hello");
            if step.path == "/std/contact" {
                assert_eq!(payload["from"], LOCAL);
                assert_eq!(payload["to"], TARGET);
                assert_eq!(payload["application_id"].as_str().unwrap().len(), 64);
                assert_eq!(
                    payload["offers"],
                    json!({"/std/comm/message/bob": {"allow": ["POST"], "review": [], "deny": []}})
                );
                if reply.get("application_id") == Some(&Value::Null) {
                    reply["application_id"] = payload["application_id"].clone();
                }
            } else {
                assert!(payload.get("application_id").is_none());
                assert_eq!(
                    payload["offers"],
                    json!({"/std/comm/message/bob": ["POST"]})
                );
            }
        }
        let body = if reply.is_null() {
            String::new()
        } else {
            reply.to_string()
        };
        let body = Full::new(bytes::Bytes::from(body))
            .map_err(|never| match never {})
            .boxed_unsync();
        Ok((
            http::Response::builder()
                .status(step.status)
                .body(body)
                .unwrap(),
            step.subject.into(),
        ))
    }

    fn done(&self) {
        assert!(self.0.lock().unwrap().is_empty(), "expected more requests");
    }
}

async fn submit(peer: &Peer, subject: Option<&str>) -> Result<Receipt> {
    let application = serde_json::from_value(json!({
        "description": "hello",
        "offers": {"/std/comm/message/bob": ["POST"]},
    }))
    .unwrap();
    send_with(LOCAL, TARGET, &application, subject, |request| {
        peer.respond(request)
    })
    .await
}

async fn decide(peer: &Peer) -> Result<Receipt> {
    decision_with(
        #[cfg(feature = "compat-wire")]
        (LOCAL, OTHER_SUBJECT),
        TARGET,
        SUBJECT,
        |request| peer.respond(request),
    )
    .await
}

#[tokio::test]
async fn modern_contact_delivery_uses_named_post_and_bare_receipt() {
    let peer = Peer::new([
        #[cfg(feature = "compat-wire")]
        Step::catalog("/std/acl/permission/list", None, StatusCode::OK),
        Step::contact(
            Method::POST,
            "/std/contact/alice",
            if cfg!(feature = "compat-wire") {
                Some(SUBJECT)
            } else {
                None
            },
        ),
        #[cfg(feature = "compat-wire")]
        Step::catalog("/std/acl/permission/list", Some(SUBJECT), StatusCode::OK),
        Step::contact(Method::GET, "/std/contact", Some(SUBJECT)),
    ]);
    let receipt = submit(&peer, None).await.unwrap();
    assert_eq!(receipt.subject, SUBJECT);
    assert_eq!(receipt.status, "recipient");
    let receipt = decide(&peer).await.unwrap();
    assert_eq!(receipt.status, "recipient");
    assert_eq!(receipt.valid_before, Some(2_000_000_000));
    peer.done();
}

#[tokio::test]
async fn business_rejections_do_not_retry_contact_endpoints() {
    for status in [
        StatusCode::FORBIDDEN,
        StatusCode::CONFLICT,
        StatusCode::NOT_FOUND,
        StatusCode::METHOD_NOT_ALLOWED,
    ] {
        let peer = Peer::new([
            #[cfg(feature = "compat-wire")]
            Step::catalog("/std/acl/permission/list", Some(SUBJECT), StatusCode::OK),
            Step {
                status,
                ..Step::contact(Method::POST, "/std/contact/alice", Some(SUBJECT))
            },
            #[cfg(feature = "compat-wire")]
            Step::catalog("/std/acl/permission/list", Some(SUBJECT), StatusCode::OK),
            Step {
                status,
                ..Step::contact(Method::GET, "/std/contact", Some(SUBJECT))
            },
        ]);
        assert_eq!(submit(&peer, Some(SUBJECT)).await.err().unwrap().0, status);
        assert_eq!(decide(&peer).await.err().unwrap().0, status);
        peer.done();
    }
}

#[cfg(feature = "compat-wire")]
#[tokio::test]
async fn released_contact_delivery_uses_collection_post_and_applicant_query() {
    let mut submission = Step::contact(Method::POST, "/std/contact", Some(SUBJECT));
    submission.body["status"] = "pending".into();
    submission.body["application_id"] = Value::Null;
    let mut decision = Step::contact(
        Method::GET,
        "/std/contact?name=alice.dhttp.net",
        Some(SUBJECT),
    );
    decision.body["name"] = LOCAL.into();
    decision.body["subject_id"] = OTHER_SUBJECT.into();
    decision.body["status"] = "active".into();
    let peer = Peer::new([
        Step::catalog("/std/acl/permission/list", None, StatusCode::FORBIDDEN),
        Step::catalog("/std/acl/permissions", Some(SUBJECT), StatusCode::OK),
        submission,
        Step::catalog(
            "/std/acl/permission/list",
            Some(SUBJECT),
            StatusCode::NOT_FOUND,
        ),
        Step::catalog("/std/acl/permissions", Some(SUBJECT), StatusCode::OK),
        decision,
    ]);
    assert_eq!(submit(&peer, None).await.unwrap().status, "recipient");
    let approved = decide(&peer).await.unwrap();
    assert_eq!(approved.status, "active");
    assert_eq!(approved.subject, SUBJECT);
    peer.done();
}

#[cfg(feature = "compat-wire")]
#[tokio::test]
async fn released_contact_decision_requires_the_applicant_identity() {
    for (name, subject) in [(TARGET, OTHER_SUBJECT), (LOCAL, SUBJECT)] {
        let peer = Peer::new([
            Step::catalog(
                "/std/acl/permission/list",
                Some(SUBJECT),
                StatusCode::FORBIDDEN,
            ),
            Step::catalog("/std/acl/permissions", Some(SUBJECT), StatusCode::OK),
            Step {
                body: json!({"name": name, "subject_id": subject, "status": "active"}),
                ..Step::contact(
                    Method::GET,
                    "/std/contact?name=alice.dhttp.net",
                    Some(SUBJECT),
                )
            },
        ]);
        assert_eq!(
            decide(&peer).await.err().unwrap().0,
            StatusCode::BAD_GATEWAY
        );
        peer.done();
    }
}

#[cfg(feature = "compat-wire")]
#[tokio::test]
async fn discovery_stops_on_subject_mismatch_or_unexpected_catalog_status() {
    let first = || {
        Step::catalog(
            "/std/acl/permission/list",
            None,
            StatusCode::METHOD_NOT_ALLOWED,
        )
    };
    for (second, expected) in [
        (
            Step {
                subject: OTHER_SUBJECT,
                ..Step::catalog("/std/acl/permissions", Some(SUBJECT), StatusCode::OK)
            },
            StatusCode::CONFLICT,
        ),
        (
            Step::catalog("/std/acl/permissions", Some(SUBJECT), StatusCode::CONFLICT),
            StatusCode::CONFLICT,
        ),
        (
            Step::catalog("/std/acl/permissions", Some(SUBJECT), StatusCode::ACCEPTED),
            StatusCode::BAD_GATEWAY,
        ),
    ] {
        let peer = Peer::new([first(), second]);
        assert_eq!(submit(&peer, None).await.err().unwrap().0, expected);
        peer.done();
    }

    let peer = Peer::new([Step::catalog(
        "/std/acl/permission/list",
        Some(SUBJECT),
        StatusCode::BAD_REQUEST,
    )]);
    assert_eq!(
        decide(&peer).await.err().unwrap().0,
        StatusCode::BAD_REQUEST
    );
    peer.done();
}

#[cfg(feature = "compat-wire")]
#[tokio::test]
async fn discovery_defaults_to_modern_when_neither_catalog_responds_with_ok() {
    let peer = Peer::new([
        Step::catalog(
            "/std/acl/permission/list",
            Some(SUBJECT),
            StatusCode::FORBIDDEN,
        ),
        Step::catalog(
            "/std/acl/permissions",
            Some(SUBJECT),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        Step::contact(Method::POST, "/std/contact/alice", Some(SUBJECT)),
    ]);
    assert_eq!(
        submit(&peer, Some(SUBJECT)).await.unwrap().status,
        "recipient"
    );
    peer.done();
}

#[cfg(feature = "compat-wire")]
#[tokio::test]
async fn released_submission_requires_the_same_application_id() {
    let mut submission = Step::contact(Method::POST, "/std/contact", Some(SUBJECT));
    submission.body["application_id"] = "different".into();
    let peer = Peer::new([
        Step::catalog("/std/acl/permission/list", None, StatusCode::FORBIDDEN),
        Step::catalog("/std/acl/permissions", Some(SUBJECT), StatusCode::OK),
        submission,
    ]);
    assert_eq!(
        submit(&peer, None).await.err().unwrap().0,
        StatusCode::BAD_GATEWAY
    );
    peer.done();
}

#[tokio::test]
async fn receipt_requires_the_authenticated_peer_name_and_subject() {
    for (key, value) in [("name", LOCAL), ("subject_id", OTHER_SUBJECT)] {
        let mut decision = Step::contact(Method::GET, "/std/contact", Some(SUBJECT));
        decision.body[key] = value.into();
        let peer = Peer::new([
            #[cfg(feature = "compat-wire")]
            Step::catalog("/std/acl/permission/list", Some(SUBJECT), StatusCode::OK),
            decision,
        ]);
        assert_eq!(
            decide(&peer).await.err().unwrap().0,
            StatusCode::BAD_GATEWAY
        );
        peer.done();
    }
}
