use access_control::{Effect, Grantee, Method as AccessMethod, SubjectId, Visitor};
use http::{Method, StatusCode};
use serde_json::json;

use super::*;

fn request(
    local: &dhttp::LocalAuthority,
    remote: Option<&dhttp::LocalAuthority>,
    method: Method,
    path: &str,
    body: &str,
) -> Request<AxumBody> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(AxumBody::from(body.to_owned()))
        .unwrap();
    if let Some(remote) = remote {
        request.extensions_mut().insert(remote.clone());
    } else {
        request.extensions_mut().insert(dhttp::HandshakeSummary {
            alpn: None,
            local: Some(local.clone()),
            remote: None,
        });
    }
    request
}

#[tokio::test]
async fn mount_and_listen_remain_owner_only_under_explicit_path_acl() {
    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    let local = server.endpoint.local_authority().unwrap().unwrap();
    let subject = SubjectId::parse(&"a".repeat(64)).unwrap();
    server.access = Arc::new(
        crate::test_support::access("sqlite::memory:", local.name(), &subject)
            .await
            .unwrap(),
    );
    let delegate = crate::test_support::identity::endpoint("delegate.name")
        .local_authority()
        .unwrap()
        .unwrap();
    let stranger = crate::test_support::identity::endpoint("stranger.name")
        .local_authority()
        .unwrap()
        .unwrap();
    server
        .access
        .set_subject(delegate.name(), subject.clone())
        .await
        .unwrap();
    let app = fixture_router(&server, Router::new());
    let operations = [
        (Method::GET, "/std/sys/listen", ""),
        (Method::PATCH, "/std/sys/listen", r#"{"listen":"external"}"#),
        (Method::GET, "/std/sys/mount/list", ""),
        (
            Method::PUT,
            "/std/sys/mount",
            r#"{"location":"/delegated","proxy_pass":"127.0.0.1:8080"}"#,
        ),
        (Method::GET, "/std/sys/pkg/list", ""),
        (Method::GET, "/std/sys/pkg/echo", ""),
        (Method::POST, "/std/sys/pkg/install", "{}"),
        (Method::DELETE, "/std/sys/pkg/echo", ""),
        (
            Method::DELETE,
            "/std/sys/pkg",
            r#"{"packages":["alice.dhttp.net/echo"]}"#,
        ),
    ];
    for (method, path, body) in &operations {
        assert_eq!(
            app.clone()
                .oneshot(request(&local, Some(&delegate), method.clone(), path, body))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN,
            "{method} {path} without a grant"
        );
    }
    server
        .access
        .set_rule(
            AccessMethod::Specified(Method::GET),
            "/std/sys/listen",
            Effect::Allow,
            Grantee::One(delegate.name().to_owned()),
        )
        .await
        .unwrap();
    assert_eq!(
        app.clone()
            .oneshot(request(
                &local,
                Some(&delegate),
                Method::GET,
                "/std/sys/listen",
                ""
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    for (method, path, body) in &operations[1..] {
        assert_eq!(
            app.clone()
                .oneshot(request(&local, Some(&delegate), method.clone(), path, body))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN,
            "GET listen must not grant {method} {path}"
        );
    }
    for (method, path) in [
        (Method::PATCH, "/std/sys/listen"),
        (Method::GET, "/std/sys/mount/list"),
        (Method::PUT, "/std/sys/mount"),
        (Method::GET, "/std/sys/pkg/list"),
        (Method::GET, "/std/sys/pkg/echo"),
        (Method::POST, "/std/sys/pkg/install"),
        (Method::DELETE, "/std/sys/pkg/echo"),
        (Method::DELETE, "/std/sys/pkg"),
    ] {
        server
            .access
            .set_rule(
                AccessMethod::Specified(method),
                path,
                Effect::Allow,
                Grantee::One(delegate.name().to_owned()),
            )
            .await
            .unwrap();
    }
    // Exercise the single-package deletion separately, after verifying that the
    // explicitly granted batch deletion still requires the identity owner.
    for (method, path, body) in operations
        .iter()
        .filter(|(method, path, _)| *method != Method::DELETE || *path != "/std/sys/pkg/echo")
    {
        let expected = if path.starts_with("/std/sys/listen")
            || path.starts_with("/std/sys/mount")
            || *path == "/std/sys/pkg"
        {
            StatusCode::FORBIDDEN
        } else if *method == Method::POST {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::OK
        };
        assert_eq!(
            app.clone()
                .oneshot(request(&local, Some(&delegate), method.clone(), path, body))
                .await
                .unwrap()
                .status(),
            expected,
            "authorized {method} {path}"
        );
    }
    let config = crate::setup::load_server_config(&server.profile).unwrap();
    assert_ne!(config.listen, "external");
    assert!(config.proxy_locations.is_empty());
    let installed = crate::package::installed_packages(&server.profile, None).unwrap();
    assert_eq!(installed.as_array().unwrap().len(), 1);
    assert_eq!(installed[0]["id"], "alice.dhttp.net/echo");
    for remote in [None, Some(&stranger)] {
        let mut forged = request(&local, remote, Method::GET, "/std/sys/pkg/list", "");
        forged
            .extensions_mut()
            .insert(Visitor::new(local.name(), subject.clone()));
        assert_eq!(
            app.clone().oneshot(forged).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }
    server
        .access
        .set_rule(
            AccessMethod::Specified(Method::GET),
            "/std/sys/listen",
            Effect::Deny,
            Grantee::One(delegate.name().to_owned()),
        )
        .await
        .unwrap();
    assert_eq!(
        app.clone()
            .oneshot(request(
                &local,
                Some(&delegate),
                Method::GET,
                "/std/sys/listen",
                ""
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(request(
                &local,
                Some(&delegate),
                Method::DELETE,
                "/std/sys/pkg/echo",
                ""
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(!server.sandbox.read().unwrap().libs.contains_key("echo"));
    assert_eq!(
        crate::package::installed_packages(&server.profile, None).unwrap(),
        json!([])
    );
}
