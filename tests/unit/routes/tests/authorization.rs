use super::*;

#[tokio::test]
async fn static_cache_validation_and_ranges_never_skip_current_authorization() {
    use access_control::{Effect, Grantee};
    use tower::ServiceExt;

    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), b"0123456789").unwrap();
    let directory = Arc::new(std::fs::File::open(root.path()).unwrap());
    let (access, _) = authorization_app(Effect::Deny).await;
    access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/app/workspace",
            Effect::Allow,
            Grantee::All,
        )
        .await
        .unwrap();
    let app = Router::new()
        .fallback(axum::routing::any(move |request: Request<AxumBody>| {
            let directory = directory.clone();
            async move {
                tokio::task::spawn_blocking(move || {
                    crate::sandbox::app_response(&directory, "/", &request).unwrap()
                })
                .await
                .unwrap()
            }
        }))
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ));
    let mut initial = anonymous_request();
    *initial.uri_mut() = "/app/workspace/".parse().unwrap();
    let response = app.clone().oneshot(initial).await.unwrap();
    let etag = response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "private, no-cache"
    );

    for (caller, expected) in [(None, ""), (Some("bob.dhttp.net"), "bob.dhttp.net")] {
        let mut request = anonymous_request();
        *request.uri_mut() = "/app/workspace/".parse().unwrap();
        *request.method_mut() = Method::HEAD;
        request
            .headers_mut()
            .insert(header::IF_NONE_MATCH, etag.parse().unwrap());
        if let Some(caller) = caller {
            request.extensions_mut().remove::<dhttp::HandshakeSummary>();
            request.extensions_mut().insert(
                crate::test_support::identity::endpoint(caller)
                    .local_authority()
                    .unwrap()
                    .unwrap(),
            );
        }
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(response.headers()["pishoo-viewer-name"], expected);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "10");
        assert!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }
    for effect in [Effect::Allow, Effect::Deny] {
        access
            .set_rule(
                access_control::Method::Specified(Method::GET),
                "/app/workspace",
                effect,
                Grantee::All,
            )
            .await
            .unwrap();
        for conditional in [true, false] {
            let mut request = anonymous_request();
            *request.uri_mut() = "/app/workspace/".parse().unwrap();
            request
                .headers_mut()
                .insert(header::RANGE, "bytes=3-5".parse().unwrap());
            if conditional {
                request
                    .headers_mut()
                    .insert(header::IF_NONE_MATCH, etag.parse().unwrap());
            }
            let response = app.clone().oneshot(request).await.unwrap();
            let expected = if effect == Effect::Deny {
                StatusCode::FORBIDDEN
            } else if conditional {
                StatusCode::NOT_MODIFIED
            } else {
                StatusCode::PARTIAL_CONTENT
            };
            assert_eq!(response.status(), expected);
            if effect == Effect::Deny {
                assert!(!response.headers().contains_key(header::ETAG));
                assert!(!response.headers().contains_key(header::CONTENT_RANGE));
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            } else if !conditional {
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    "345"
                );
            }
        }
    }
}

#[tokio::test]
async fn app_head_exposes_verified_viewer_without_a_new_endpoint() {
    use access_control::{Effect, Grantee};
    use tower::ServiceExt;

    let (access, _) = authorization_app(Effect::Deny).await;
    access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/app/workspace",
            Effect::Allow,
            Grantee::All,
        )
        .await
        .unwrap();
    let app = Router::new()
        .fallback(axum::routing::any(|| async {
            // Any stale upstream value must be replaced with the current caller.
            (
                [
                    ("pishoo-viewer-name", "stale.dhttp.net"),
                    ("pishoo-owner-subject", "forged"),
                    ("cache-control", "public, max-age=3600"),
                ],
                "page",
            )
        }))
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ));

    for caller in [None, Some("bob.dhttp.net")] {
        let mut request = anonymous_request();
        *request.method_mut() = Method::HEAD;
        *request.uri_mut() = "/app/workspace/intro".parse().unwrap();
        request
            .headers_mut()
            .insert("pishoo-viewer-name", "forged.dhttp.net".parse().unwrap());
        if let Some(name) = caller {
            request.extensions_mut().remove::<dhttp::HandshakeSummary>();
            request.extensions_mut().insert(
                crate::test_support::identity::endpoint(name)
                    .local_authority()
                    .unwrap()
                    .unwrap(),
            );
        }
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["pishoo-viewer-name"],
            caller.unwrap_or("")
        );
        assert_eq!(
            response
                .headers()
                .get("pishoo-owner-subject")
                .map(|v| v.as_bytes().len()),
            caller.map(|_| 64)
        );
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/app/workspace",
            Effect::Deny,
            Grantee::All,
        )
        .await
        .unwrap();
    let mut request = anonymous_request();
    *request.method_mut() = Method::HEAD;
    *request.uri_mut() = "/app/workspace/intro".parse().unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!response.headers().contains_key("pishoo-viewer-name"));
}

#[tokio::test]
async fn frontend_pages_assets_and_head_share_the_root_get_rule_without_opening_backend_apis() {
    use access_control::{Effect, Grantee};
    use tower::ServiceExt;

    let (access, _) = authorization_app(Effect::Deny).await;
    let app = Router::new()
        .fallback(axum::routing::any(
            |request: Request<AxumBody>| async move {
                // Authorization must not rewrite the URI used for static routing.
                request.uri().to_string()
            },
        ))
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ));
    access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/app/workspace/assets",
            Effect::Deny,
            Grantee::All,
        )
        .await
        .unwrap();
    access
        .set_rule(
            access_control::Method::Specified(Method::HEAD),
            "/app/workspace",
            Effect::Deny,
            Grantee::All,
        )
        .await
        .unwrap();
    for (effect, expected) in [
        (Effect::Allow, StatusCode::OK),
        (Effect::Deny, StatusCode::FORBIDDEN),
    ] {
        access
            .set_rule(
                access_control::Method::Specified(Method::GET),
                "/app/workspace",
                effect,
                Grantee::All,
            )
            .await
            .unwrap();
        for method in [Method::GET, Method::HEAD] {
            for path in [
                "/app/workspace",
                "/app/workspace/intro?view=1",
                "/app/workspace/assets/app.js",
            ] {
                let mut request = anonymous_request();
                *request.uri_mut() = path.parse().unwrap();
                *request.method_mut() = method.clone();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), expected, "{method} {path}");
                if expected == StatusCode::OK && method == Method::GET {
                    assert_eq!(
                        response.into_body().collect().await.unwrap().to_bytes(),
                        path
                    );
                }
            }
        }
        for path in [
            "/std/comm/message",
            "/notebook/entries",
            "/app/workspace-other/",
        ] {
            let mut request = anonymous_request();
            *request.uri_mut() = path.parse().unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
    }
    access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/notebook/entries",
            Effect::Allow,
            Grantee::All,
        )
        .await
        .unwrap();
    let mut request = anonymous_request();
    *request.uri_mut() = "/notebook/entries".parse().unwrap();
    assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn authorization_uses_current_library_allow_and_deny_results() {
    use tower::ServiceExt;
    use tracing::instrument::WithSubscriber;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("acl.log");
    for (effect, expected) in [
        (access_control::Effect::Allow, StatusCode::NO_CONTENT),
        (access_control::Effect::Deny, StatusCode::FORBIDDEN),
    ] {
        let (access, app) = authorization_app(effect).await;
        for mode in ["waiting", "break"] {
            let mut request = anonymous_request();
            request
                .headers_mut()
                .insert("if-reviewed", mode.parse().unwrap());
            let response = app
                .clone()
                .oneshot(request)
                .with_subscriber(crate::test_support::diagnostics(&log))
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            let events = std::fs::read_to_string(&log).unwrap();
            assert_eq!(
                events.contains("stage: inbound_acl"),
                expected == StatusCode::FORBIDDEN
            );
            assert!(!events.contains("x=1"));
        }
        assert!(access.list_pending_reviews().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn authorization_requires_a_trusted_summary_even_for_anonymous_allow() {
    use tower::ServiceExt;
    let (_, app) = authorization_app(access_control::Effect::Allow).await;
    let mut request = anonymous_request();
    request.extensions_mut().remove::<dhttp::HandshakeSummary>();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn anonymous_reviews_are_denied_without_creating_a_record() {
    use tower::ServiceExt;
    let (access, app) = authorization_app(access_control::Effect::Review).await;
    assert_eq!(
        app.oneshot(anonymous_request()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert!(access.list_pending_reviews().await.unwrap().is_empty());
}

#[tokio::test]
async fn persistent_reviews_are_scoped_to_the_subject_and_write_durable_acl() {
    use access_control::{AuthResult, Effect, Grantee, Headers, PendingReviewResponse};
    use tower::ServiceExt;
    let (access, _) = authorization_app(Effect::Deny).await;
    access
        .set_rule(
            access_control::Method::Unspecified,
            "/protected",
            Effect::Review,
            Grantee::Named,
        )
        .await
        .unwrap();
    let visitor = Visitor::new(
        "alice.dhttp.net",
        SubjectId::parse(&"a".repeat(64)).unwrap(),
    );
    let headers = Headers {
        method: Method::GET,
        path: "/protected?x=1".into(),
        fields: http::HeaderMap::new(),
    };
    let AuthResult::Reviewing(review) = access.auth(headers.clone(), Some(&visitor)).await.unwrap()
    else {
        panic!("expected a persistent review")
    };
    let id = review.id();
    let pending = serde_json::to_value(PendingReviewResponse::from(review)).unwrap();
    let path = pending["status_url"].as_str().unwrap();
    let app = access_router(&mut Default::default(), access.clone());
    for (subject, expected) in [
        (visitor.subject_id().clone(), StatusCode::OK),
        (
            SubjectId::parse(&"b".repeat(64)).unwrap(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let mut request = Request::builder()
            .uri(path)
            .body(AxumBody::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(Visitor::new(visitor.name(), subject));
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            expected
        );
    }
    access
        .decide_persistent_review(id, Action::Allow, true)
        .await
        .unwrap();
    assert!(matches!(
        access.auth(headers.clone(), Some(&visitor)).await.unwrap(),
        AuthResult::Allowed
    ));
    assert!(matches!(
        access.auth(headers, Some(&visitor)).await.unwrap(),
        AuthResult::Allowed
    ));
}

#[tokio::test]
async fn status_routes_reject_a_forged_visitor_on_an_anonymous_connection() {
    use tower::ServiceExt;
    let (access, _) = authorization_app(access_control::Effect::Allow).await;
    let app = access_router(&mut Default::default(), access.clone())
        .layer(axum::middleware::from_fn_with_state(access, authorize));
    for (path, expected) in [
        ("/std/acl/review/1", StatusCode::FORBIDDEN),
        ("/std/contact/status", StatusCode::FORBIDDEN),
    ] {
        let mut request = anonymous_request();
        *request.uri_mut() = path.parse().unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            expected
        );
    }
}

fn reviewed_request(mode: &str) -> Request<AxumBody> {
    let mut request = anonymous_request();
    let name = "alice.dhttp.net";
    let mut params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
    let ski = format!("0:0:{}", "a".repeat(64));
    let mut der = vec![4, ski.len() as u8];
    der.extend_from_slice(ski.as_bytes());
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 14],
            der,
        ));
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let local = dhttp::LocalAuthority::new(
        &qtls::default_provider(),
        Arc::from(name),
        vec![cert.der().clone()],
        qtls::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        vec![1],
    )
    .unwrap();
    request.extensions_mut().remove::<dhttp::HandshakeSummary>();
    request.extensions_mut().insert(local);
    request
        .headers_mut()
        .insert("if-reviewed", mode.parse().unwrap());
    request
}

fn reviewed_mount_request(mode: &str) -> Request<AxumBody> {
    let mut request = reviewed_request(mode);
    let route = ProxyLocation {
        location: "= /protected".into(),
        proxy_pass: http::uri::Parts::default(),
    };
    request.extensions_mut().insert(HostRoutes {
        native: Default::default(),
        proxies: Arc::new(std::sync::RwLock::new(vec![route])),
    });
    request
}

#[tokio::test]
async fn business_requests_trigger_break_and_waiting_reviews_without_a_permission_preflight() {
    use tower::ServiceExt;
    let (access, _) = authorization_app(access_control::Effect::Deny).await;
    access
        .set_rule(
            access_control::Method::Unspecified,
            "/protected",
            access_control::Effect::Review,
            access_control::Grantee::Named,
        )
        .await
        .unwrap();
    let app = Router::new()
        .route(
            "/protected",
            axum::routing::get(|| async { StatusCode::NO_CONTENT }),
        )
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ));
    let response = app
        .clone()
        .oneshot(reviewed_mount_request("break"))
        .await
        .unwrap();
    assert_eq!(response.status(), 202);
    assert_eq!(
        response.extensions().get::<MountLogPath>().unwrap().0,
        "/[exact]"
    );
    assert_eq!(response.headers()["retry-after"], "3");
    let pending: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(pending["status"], "pending_review");
    assert!(pending.get("error").is_none());
    assert_eq!(access.list_pending_reviews().await.unwrap().len(), 1);
    let management = access_router(&mut Default::default(), access.clone());
    for action in ["allow", "deny", "cancel"] {
        access
            .remove_rule(
                access_control::Method::Specified(Method::GET),
                "/protected",
                access_control::Grantee::One("alice.dhttp.net".into()),
            )
            .await
            .unwrap();
        let task = tokio::spawn(app.clone().oneshot(reviewed_request("waiting")));
        let live = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let response = management
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/std/acl/review/list?kind=live")
                            .body(AxumBody::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let body: serde_json::Value = serde_json::from_slice(
                    &response.into_body().collect().await.unwrap().to_bytes(),
                )
                .unwrap();
                if let Some(live) = body["pending"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|item| item["kind"] == "live")
                {
                    break live.clone();
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(live["kind"], "live");
        assert!(live["expired_after"].is_null());
        if action == "cancel" {
            task.abort();
            let _ = task.await;
        } else {
            let response = management
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PATCH")
                        .uri(format!("/std/acl/review/{}", live["id"]))
                        .header("content-type", "application/json")
                        .body(AxumBody::from(
                            serde_json::json!({"live":true,"action":action,"remember":true})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 204);
            assert_eq!(
                task.await.unwrap().unwrap().status(),
                if action == "allow" { 204 } else { 403 }
            );
            for mode in ["break", "waiting"] {
                assert_eq!(
                    app.clone()
                        .oneshot(reviewed_request(mode))
                        .await
                        .unwrap()
                        .status(),
                    if action == "allow" { 204 } else { 403 }
                );
            }
        }
        let response = management
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/std/acl/review/list?kind=live")
                    .body(AxumBody::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert!(
            body["pending"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["kind"] != "live")
        );
    }
    assert_eq!(
        app.oneshot(reviewed_request("invalid"))
            .await
            .unwrap()
            .status(),
        400
    );
}

#[tokio::test]
async fn waiting_timeout_cleans_up_without_granting_acl() {
    use tower::ServiceExt;
    let (access, _) = authorization_app(access_control::Effect::Deny).await;
    access
        .set_rule(
            access_control::Method::Unspecified,
            "/protected",
            access_control::Effect::Review,
            access_control::Grantee::Named,
        )
        .await
        .unwrap();
    let app = Router::new()
        .route(
            "/protected",
            axum::routing::get(|| async { StatusCode::NO_CONTENT }),
        )
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ));
    tokio::time::pause();
    let task = tokio::spawn(app.oneshot(reviewed_mount_request("waiting")));
    let management = access_router(&mut Default::default(), access.clone());
    loop {
        let response = management
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/std/acl/review/list?kind=live")
                    .body(AxumBody::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        if body["pending"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    tokio::time::advance(std::time::Duration::from_secs(301)).await;
    let response = task.await.unwrap().unwrap();
    assert_eq!(response.status(), 504);
    assert_eq!(
        response.extensions().get::<MountLogPath>().unwrap().0,
        "/[exact]"
    );
    let body: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["error"], "review_timeout");
    let response = management
        .oneshot(
            Request::builder()
                .uri("/std/acl/review/list?kind=live")
                .body(AxumBody::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["pending"], serde_json::json!([]));
    tokio::time::resume();
    assert!(access.list_pending_reviews().await.unwrap().is_empty());
    assert!(
        access
            .list_rules_for_grantee("alice.dhttp.net")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn hierarchical_app_pages_and_head_use_the_complete_registered_root_permission() {
    use tower::ServiceExt;
    let (access, _) = authorization_app(access_control::Effect::Deny).await;
    access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/app/live/dashboard",
            access_control::Effect::Allow,
            access_control::Grantee::All,
        )
        .await
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut sandbox = crate::sandbox::Sandbox::new(Arc::new(crate::WasmRuntime::new().unwrap()));
    sandbox.insert_app(
        "alice.dhttp.net/live/dashboard".into(),
        (
            "1.0.0".into(),
            Arc::new(std::fs::File::open(root.path()).unwrap()),
        ),
    );
    let app = Router::new()
        .fallback(axum::routing::any(|| async { StatusCode::NO_CONTENT }))
        .layer(axum::middleware::from_fn_with_state(access, authorize))
        .layer(axum::Extension(Arc::new(std::sync::RwLock::new(sandbox))));
    for method in [Method::GET, Method::HEAD] {
        for path in [
            "/app/live/dashboard",
            "/app/live/dashboard/assets/app.js",
            "/app/live/dashboard/settings/account",
        ] {
            let mut request = anonymous_request();
            *request.uri_mut() = path.parse().unwrap();
            *request.method_mut() = method.clone();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::NO_CONTENT,
                "{method} {path}"
            );
        }
    }
    let mut request = anonymous_request();
    *request.uri_mut() = "/app/live/other/".parse().unwrap();
    assert_eq!(
        app.oneshot(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[test]
fn communication_resources_share_canonical_path_spelling() {
    use crate::routes::resource::canonical;
    for (raw, expected) in [
        (
            "/std/comm/message/ZERO.ai.dhttp.net/",
            "/std/comm/message/zero.ai",
        ),
        (
            "/std/comm/message/histor%79.dhttp.net",
            "/std/comm/message/history",
        ),
        (
            "/std/comm/group/usopp.li.dhttp.net~%23dev/member/%7Aero.ai.dhttp.net/",
            "/std/comm/group/usopp.li~%23dev/member/zero.ai",
        ),
        ("/std/contact/list.dhttp.net", "/std/contact/list.dhttp.net"),
        ("/std/contact/li%73t", "/std/contact/list"),
        (
            "/std/forward/BOB~/std/contact/Alice.dhttp.net",
            "/std/forward/bob.dhttp.net/std/contact/alice",
        ),
        (
            "/std/forward/BOB:007/std/forward/Alice~/std/contact/li%73t",
            "/std/forward/bob.dhttp.net:7/std/forward/alice.dhttp.net/std/contact/list",
        ),
    ] {
        assert_eq!(canonical(raw).unwrap(), expected);
    }
    for tail in [
        "usopp.li%2Fdev",
        "usopp.li%252Fdev",
        "%2e%2e",
        "zero.ai//file",
        "usopp.li~%2523dev",
        "zero%5cai",
        "%Z1",
        "%00",
    ] {
        assert!(
            canonical(&format!("/std/comm/message/{tail}")).is_err(),
            "{tail}"
        );
    }
}

#[cfg(feature = "compat-wire")]
#[tokio::test]
async fn legacy_and_named_private_messages_use_one_effective_policy() {
    use access_control::{Effect, Grantee};
    use tower::ServiceExt;
    let (access, _) = authorization_app(Effect::Deny).await;
    let peer = crate::test_support::identity::endpoint("zero.ai.dhttp.net");
    let endpoint = crate::test_support::identity::endpoint("usopp.li.dhttp.net");
    let rule = access_control::Method::Specified(Method::POST);
    access
        .set_rule(
            rule.clone(),
            "/std/comm/message/zero.ai",
            Effect::Allow,
            Grantee::Named,
        )
        .await
        .unwrap();
    let app = Router::new()
        .fallback(axum::routing::any(|| async { StatusCode::NO_CONTENT }))
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ))
        .layer(axum::Extension(endpoint))
        .layer(axum::middleware::from_fn(normalize_uri));
    let send = |path: &str| {
        Request::post(path)
            .extension(peer.local_authority().unwrap().unwrap().clone())
            .header("content-type", "application/json")
            .body(AxumBody::from(
                r#"{"type":"text","to":"usopp.li","content":"hi","client_message_id":"1"}"#,
            ))
            .unwrap()
    };
    for (effect, expected) in [
        (Effect::Allow, 204),
        (Effect::Deny, 403),
        (Effect::Review, 202),
    ] {
        access
            .set_rule(
                rule.clone(),
                "/std/comm/message/zero.ai",
                effect,
                Grantee::Named,
            )
            .await
            .unwrap();
        let legacy = app
            .clone()
            .oneshot(send("/std/comm/message"))
            .await
            .unwrap();
        let resource = app
            .clone()
            .oneshot(send("/std/comm/message/zero.ai.dhttp.net/"))
            .await
            .unwrap();
        assert_eq!(legacy.status(), expected);
        assert_eq!(resource.status(), expected);
        if expected == 202 {
            assert_eq!(
                legacy.headers()[header::LOCATION],
                resource.headers()[header::LOCATION]
            );
            assert!(
                legacy.headers()[header::LOCATION]
                    .to_str()
                    .unwrap()
                    .starts_with("/std/acl/review/")
            );
        }
    }
}

#[tokio::test]
async fn revoking_event_access_closes_an_open_workspace_stream_before_the_next_frame() {
    check_stream_revocation("/std/comm/message/list", "/std/comm/message/list").await;
}

#[tokio::test]
async fn revoking_forward_access_closes_the_remote_event_stream_before_the_next_frame() {
    check_stream_revocation(
        "/std/forward/host.dhttp.net/std/comm/message/history",
        "/std/forward",
    )
    .await;
}

async fn check_stream_revocation(path: &'static str, grant: &str) {
    use access_control::{Effect, Grantee};
    use tower::ServiceExt;
    let (access, _) = authorization_app(Effect::Deny).await;
    let method = access_control::Method::Unspecified;
    access
        .set_rule(method.clone(), grant, Effect::Allow, Grantee::Named)
        .await
        .unwrap();
    let release = Arc::new(tokio::sync::Notify::new());
    let resume = release.clone();
    let handler = axum::routing::get(move || {
        let resume = resume.clone();
        async move {
            let frames = async_stream::stream! {
                yield Ok::<_,std::convert::Infallible>(bytes::Bytes::from_static(b"data: first\n\n"));
                resume.notified().await;
                yield Ok(bytes::Bytes::from_static(b"data: private\n\n"));
            };
            http::Response::builder()
                .header(header::CONTENT_TYPE, "Text/Event-Stream; charset=utf-8")
                .body(AxumBody::from_stream(frames))
                .unwrap()
        }
    });
    let app = Router::new()
        .route(path, handler)
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ));
    let peer = crate::test_support::identity::endpoint("zero.ai.dhttp.net");
    let request = || {
        Request::get(path)
            .extension(peer.local_authority().unwrap().unwrap())
            .body(AxumBody::empty())
            .unwrap()
    };
    let response = app.clone().oneshot(request()).await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    assert_eq!(
        body.frame().await.unwrap().unwrap().into_data().unwrap(),
        bytes::Bytes::from_static(b"data: first\n\n")
    );
    access
        .remove_rule(method, grant, Grantee::Named)
        .await
        .unwrap();
    release.notify_one();
    assert!(body.frame().await.is_none());
    assert_eq!(app.oneshot(request()).await.unwrap().status(), 403);
}

#[tokio::test]
async fn only_owner_and_appointed_group_service_can_change_acl_rules() {
    use crate::test_support::credentials;
    use access_control::{Effect, Grantee};
    use tower::ServiceExt;

    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[
            ("owner", "owner.dhttp.net"),
            ("list", "list.dhttp.net"),
            ("agent", "agent.dhttp.net"),
        ],
    );
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let mut authorities = Vec::new();
    for name in ["owner", "list", "agent"] {
        let profile = crate::identity::IdentityProfile::try_from(root.path().join(name)).unwrap();
        authorities.push(
            dhttp::LocalAuthority::new(
                &qtls::default_provider(),
                Arc::from(format!("{name}.dhttp.net")),
                profile.load_certificates().await.unwrap(),
                profile.load_private_key().await.unwrap(),
                profile.load_ocsp().await.unwrap(),
            )
            .unwrap(),
        );
    }
    let local = &authorities[0];
    let member = credentials::remote_authority(&authorities[1], local);
    let owner = credentials::remote_authority(local, local);
    let agent = credentials::remote_authority(&authorities[2], local);
    let profile = crate::identity::IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let owner_subject = crate::routes::agents::subject(local).unwrap();
    let agent_subject = crate::routes::agents::subject(&authorities[2]).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute(
        "INSERT INTO identity_delegation VALUES (?1,?2,?3,?4,?5,unixepoch(),NULL)",
        rusqlite::params![
            "appointment",
            local.name(),
            owner_subject,
            agent.name(),
            agent_subject,
        ],
    )
    .unwrap();

    let runtime = Arc::new(crate::WasmRuntime::new().unwrap());
    let metadata = wat::parse_str(
        r#"(component (@custom "pishoo:openapi" "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"ACL test\",\"version\":\"1.0.0\"},\"paths\":{}}"))"#,
    )
    .unwrap();
    let mut component =
        include_bytes!("../../../fixtures/wasi-http-stream-response-until-cancelled.wasm").to_vec();
    component.extend_from_slice(&metadata[8..]);
    let load = |id: &str, volume: &str| {
        Arc::new(
            crate::sandbox::Lib::load(
                runtime.clone(),
                id.into(),
                &component,
                &root.path().join(volume),
            )
            .unwrap(),
        )
    };
    let group = load("std.dhttp.net/std/comm/group", "group-lib");
    let message = load("std.dhttp.net/std/comm/message", "message-lib");
    let unofficial = load("alice.dhttp.net/std/comm/group", "other-lib");

    let access = Arc::new(
        crate::test_support::access(
            "sqlite::memory:",
            local.name(),
            &SubjectId::parse(&owner_subject).unwrap(),
        )
        .await
        .unwrap(),
    );
    // Even an ordinary allow on the ACL API cannot delegate rule management.
    access
        .set_rule(
            access_control::Method::Unspecified,
            "/std/acl/rule",
            Effect::Allow,
            Grantee::Named,
        )
        .await
        .unwrap();
    let app = crate::routes::access_router(&mut Default::default(), access.clone()).layer(
        axum::middleware::from_fn_with_state(access.clone(), authorize),
    );
    let send = |visitor: &dhttp::RemoteAuthority,
                service: Option<&Arc<crate::sandbox::Lib>>,
                method,
                tail: &str,
                effect: &str,
                appointed: bool| {
        let uri: http::Uri = format!("/std/acl/rule/{tail}").parse().unwrap();
        let mut request = Request::builder()
            .method(method)
            .uri(crate::routes::resource::normalize_uri(&uri).unwrap_or(uri))
            .extension(dhttp::HandshakeSummary {
                alpn: None,
                local: Some(local.clone()),
                remote: Some(visitor.clone()),
            })
            .header("content-type", "application/json")
            .body(AxumBody::from(
                serde_json::json!({"effect":effect}).to_string(),
            ))
            .unwrap();
        request.extensions_mut().insert(profile.clone());
        if appointed {
            request
                .extensions_mut()
                .insert(crate::routes::signatures::Verified(
                    serde_json::json!({"appointment_id":"appointment"}),
                ));
        }
        if let Some(service) = service {
            request.extensions_mut().insert(service.clone());
        }
        app.clone().oneshot(request)
    };

    let hosted = [
        "GET/std/comm/group/owner~%23topic",
        "HEAD/std/comm/group/owner~%23topic/avatar",
        "PATCH/std/comm/group/owner~%23topic/member/list.dhttp.net",
        "GET/std/comm/message/owner~%23topic",
        "HEAD/std/comm/message/owner~%23topic/file",
        "POST/std/comm/message/owner~%23topic",
    ];
    for (visitor, service, appointed, expected) in [
        (&owner, None, false, StatusCode::NO_CONTENT),
        (&owner, Some(&group), false, StatusCode::NO_CONTENT),
        (&agent, Some(&group), true, StatusCode::NO_CONTENT),
        (&member, Some(&group), false, StatusCode::FORBIDDEN),
        (&agent, Some(&group), false, StatusCode::FORBIDDEN),
    ] {
        for rule in hosted {
            let tail = format!("list.dhttp.net/{rule}");
            for method in [Method::PUT, Method::DELETE] {
                assert_eq!(
                    send(visitor, service, method.clone(), &tail, "allow", appointed)
                        .await
                        .unwrap()
                        .status(),
                    expected,
                    "{method} {tail}",
                );
                assert_eq!(
                    access
                        .list_rules_for_grantee("list.dhttp.net")
                        .await
                        .unwrap()
                        .len(),
                    usize::from(method == Method::PUT && expected == StatusCode::NO_CONTENT),
                );
            }
        }
    }

    let legacy = "GET/std/comm/group/owner~%23topic/member";
    access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            legacy.strip_prefix("GET").unwrap(),
            Effect::Allow,
            Grantee::One("list.dhttp.net".into()),
        )
        .await
        .unwrap();
    assert_eq!(
        send(
            &agent,
            Some(&group),
            Method::DELETE,
            &format!("list.dhttp.net/{legacy}"),
            "allow",
            true,
        )
        .await
        .unwrap()
        .status(),
        StatusCode::NO_CONTENT,
    );
    for service in [Some(&message), Some(&unofficial)] {
        assert_eq!(
            send(
                &owner,
                service,
                Method::PUT,
                &format!("list.dhttp.net/{}", hosted[0]),
                "allow",
                false,
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN,
        );
    }
    for service in [None, Some(&message), Some(&unofficial)] {
        assert_eq!(
            send(
                &agent,
                service,
                Method::PUT,
                &format!("list.dhttp.net/{}", hosted[0]),
                "allow",
                true,
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN,
        );
    }
    for effect in ["deny", "review"] {
        assert_eq!(
            send(
                &agent,
                Some(&group),
                Method::PUT,
                &format!("list.dhttp.net/{}", hosted[0]),
                effect,
                true,
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN,
        );
    }
    for tail in [
        "**/GET/std/comm/group/owner~%23topic",
        "*%3F/GET/std/comm/group/owner~%23topic",
        "%3F/GET/std/comm/group/owner~%23topic",
        "owner.dhttp.net/GET/std/comm/group/owner~%23topic",
        "list.dhttp.net/*/std/comm/group/owner~%23topic",
        "list.dhttp.net/GET/std/comm/group",
        "list.dhttp.net/GET/std/comm/group/owner~%23topic/member",
        "list.dhttp.net/PATCH/std/comm/group/owner~%23topic/member/list",
        "list.dhttp.net/PATCH/std/comm/group/owner~%23topic/member/agent",
        "list.dhttp.net/PATCH/std/comm/group/remote~%23topic",
        "remote.dhttp.net/GET/std/comm/message/remote~%23topic",
        "list.dhttp.net/GET/std/comm/message/agent",
        "list.dhttp.net/PUT/std/contact//std/acl",
    ] {
        for (visitor, appointed) in [(&owner, false), (&agent, true)] {
            assert_eq!(
                send(visitor, Some(&group), Method::PUT, tail, "allow", appointed)
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN,
                "{tail}",
            );
        }
    }
    db.execute("UPDATE identity_delegation SET revoked_at=unixepoch()", [])
        .unwrap();
    assert_eq!(
        send(
            &agent,
            Some(&group),
            Method::PUT,
            &format!("list.dhttp.net/{}", hosted[0]),
            "allow",
            true
        )
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN,
    );
    assert!(
        access
            .list_rules_for_grantee("list.dhttp.net")
            .await
            .unwrap()
            .is_empty()
    );
}

#[test]
fn task_topic_scope_is_canonical_and_never_a_legacy_topic() {
    use crate::routes::resource::canonical;
    for root in ["/std/comm/message", "/std/comm/group"] {
        let addr = format!("{root}/alice~%24login.api");
        assert_eq!(canonical(&addr).unwrap(), addr);
        assert_ne!(canonical(&addr.replace("%24", "%23")).unwrap(), addr);
        #[cfg(feature = "compat-wire")]
        assert!(
            crate::compat::provider(&Method::GET, addr.strip_prefix("/std").unwrap()).is_none()
        );
        for bad in [
            "alice~%2524x",
            "alice~%24x..a",
            "alice~%24x.y.z",
            "alice~%24x_a",
            "alice~$login",
            "alice~%24a%23b",
        ] {
            assert!(canonical(&format!("{root}/{bad}")).is_err(), "{bad}");
        }
    }
    assert!(canonical("/std/contact/alice~%24login").is_err());
    let acl = "/std/acl/rule/bob.dhttp.net/GET/std/comm/message/alice~%24login";
    assert_eq!(canonical(acl).unwrap(), acl);
}

#[test]
fn task_group_scope_only_manages_the_verified_peer_on_the_same_task() {
    use crate::routes::TaskGroupCall;
    let actor = "bob.dhttp.net";
    let room = "alice~%24api.qa";
    let submit =
        TaskGroupCall::from_request(&Method::POST, &format!("/comm/group/{room}/task")).unwrap();
    assert!(
        TaskGroupCall::from_request(&Method::GET, &format!("/comm/group/{room}/task")).is_none()
    );
    assert!(TaskGroupCall::from_request(&Method::POST, "/comm/group/alice~%23api/task").is_none());
    assert!(TaskGroupCall::from_request(&Method::POST, "/comm/group/alice~%24api/other").is_none());
    assert!(submit.permits(actor, "bob.dhttp.net/GET/std/comm/group/alice~%24api.tests"));
    assert!(!submit.permits(
        actor,
        "bob.dhttp.net/GET/std/comm/group/alice~%24apis.tests"
    ));
    assert!(!submit.permits(
        actor,
        "other.dhttp.net/GET/std/comm/group/alice~%24api.tests"
    ));
    assert!(!submit.permits(actor, "bob.dhttp.net/GET/std/task/alice~%24api"));
    let incoming =
        TaskGroupCall::from_request(&Method::PUT, &format!("/comm/group/{room}/member/bob"))
            .unwrap();
    assert!(incoming.permits(
        "alice.dhttp.net",
        "alice.dhttp.net/POST/std/comm/group/alice~%24api.qa/task"
    ));
    assert!(!incoming.permits(
        "alice.dhttp.net",
        "alice.dhttp.net/POST/std/comm/group/alice~%24api.dev/task"
    ));
}

#[test]
fn task_member_is_neither_a_contact_nor_a_topic() {
    use crate::routes::resource::canonical;
    let path = "/std/comm/group/alice~%24login.api/member/bob~%24impl";
    assert_eq!(canonical(path).unwrap(), path);
    for invalid in [
        path.replace("group/", "message/"),
        path.replace("alice~%24", "alice~%23"),
        format!("{path}.topic"),
        format!("{path}/profile"),
        path.replace("bob~%24", "bob~%2524"),
    ] {
        assert!(canonical(&invalid).is_err(), "{invalid}");
    }
}

#[test]
fn task_private_grants_stop_at_the_fixed_conversation() {
    use crate::routes::TaskGroupCall;
    let actor = "bob.dhttp.net";
    let scope =
        TaskGroupCall::from_request(&Method::POST, "/comm/group/alice~%24api/private").unwrap();
    assert!(
        TaskGroupCall::from_request(&Method::POST, "/comm/group/alice~%24api.one/private")
            .is_none()
    );
    for suffix in [
        "GET/std/comm/group/alice~%24dm.1",
        "GET/std/comm/message/alice~%24dm.1",
        "POST/std/comm/message/alice~%24dm.1",
        "HEAD/std/comm/message/alice~%24dm.1/file",
    ] {
        assert!(scope.permits(actor, &format!("{actor}/{suffix}")));
        assert!(!scope.permits(actor, &format!("carol.dhttp.net/{suffix}")));
    }
    for suffix in [
        "GET/std/comm/group/alice~%24dm.0",
        "GET/std/comm/group/alice~%24dm.01",
        "GET/std/comm/group/carol~%24dm.1",
        "GET/std/comm/group/alice~%24api",
        "POST/std/comm/group/alice~%24dm.1/task",
        "PUT/std/comm/group/alice~%24dm.1/member/bob",
        "GET/std/task/alice~%24api",
    ] {
        assert!(!scope.permits(actor, &format!("{actor}/{suffix}")));
    }
}
