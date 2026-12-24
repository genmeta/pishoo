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
    assert!(!server.sandbox.read().unwrap().lib("echo").is_some());
    assert_eq!(
        crate::package::installed_packages(&server.profile, None).unwrap(),
        json!([])
    );
}

#[path = "deploy.rs"]
mod deploy;

#[tokio::test]
async fn api_list_uses_its_own_acl_and_reports_live_routes() {
    const URL: &str = "/std/acl/api/list";
    let root = tempfile::tempdir().unwrap();
    let server = server(root.path()).await;
    let local = server.endpoint.local_authority().unwrap().unwrap();
    let delegate = crate::test_support::identity::endpoint("catalog.reader")
        .local_authority()
        .unwrap()
        .unwrap();
    let get = |who, path| {
        server
            .router
            .clone()
            .oneshot(request(&local, who, Method::GET, path, ""))
    };
    assert_eq!(
        get(None, URL).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(Some(&delegate), URL).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    server
        .access
        .set_subject(delegate.name(), SubjectId::parse(&"a".repeat(64)).unwrap())
        .await
        .unwrap();
    server
        .access
        .set_rule(
            AccessMethod::Specified(Method::GET),
            URL,
            Effect::Allow,
            Grantee::One(delegate.name().into()),
        )
        .await
        .unwrap();
    let response = get(Some(&delegate), URL).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let items = body["items"].as_array().unwrap();
    let path_method = |item: &serde_json::Value| {
        (
            item["path"].as_str().unwrap().to_owned(),
            item["method"].as_str().unwrap().to_owned(),
        )
    };
    assert!(
        items
            .windows(2)
            .all(|w| path_method(&w[0]) < path_method(&w[1]))
    );
    let find = |path: &str, method: &str| {
        items
            .iter()
            .find(|op| op["path"] == path && op["method"] == method)
            .unwrap()
    };
    let deploy = find("/std/sys/deploy", "POST");
    assert_eq!(deploy["source"], "native");
    assert_eq!(deploy["package"], "pishoo");
    assert_eq!(deploy["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(deploy["authorization"], "named");
    let undeploy = find("/std/sys/deploy", "DELETE");
    assert_eq!(undeploy["authorization"], "named");
    assert_eq!(undeploy["source"], "native");
    assert_eq!(find(URL, "GET")["authorization"], "acl");
    assert_eq!(find("/std/sys/listen", "PATCH")["authorization"], "owner");
    assert_eq!(find("/std/forward/{*path}", "*")["source"], "native");
    let upload = find("/echo/upload", "POST");
    assert_eq!(upload["source"], "lib");
    assert_eq!(upload["package"], "alice.dhttp.net/echo");
    assert_eq!(upload["version"], "1.0.0");
    assert!(upload["description"].is_string());
    assert!(!items.iter().any(|item| {
        let p = item["path"].as_str().unwrap();
        p.starts_with("/sys/") || p.starts_with("/std/file") || p == "/std/acl/permissions"
    }));
    assert_eq!(
        get(Some(&delegate), "/std/sys/pkg/list")
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(Some(&local), "/std/acl/api/list?details=1")
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let mut stale = request(&local, Some(&local), Method::GET, URL, "");
    stale
        .headers_mut()
        .insert("accept-version", "=99.0.0".parse().unwrap());
    assert_eq!(
        server.router.clone().oneshot(stale).await.unwrap().status(),
        StatusCode::NOT_ACCEPTABLE
    );
    let bad = request(&local, Some(&local), Method::GET, URL, "{}");
    assert_eq!(
        server.router.clone().oneshot(bad).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let old = get(Some(&local), "/std/acl/permission/list?details=1")
        .await
        .unwrap();
    assert_eq!(old.status(), StatusCode::OK);
    let old: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(old.into_body(), 65536).await.unwrap())
            .unwrap();
    assert!(old.get("items").is_none());
}

#[tokio::test]
async fn network_management_requires_a_verified_peer_before_recording_a_proof() {
    let root = tempfile::tempdir().unwrap();
    let server = server_fixture(root.path(), "alice", false).await;
    let local = server.endpoint.local_authority().unwrap().unwrap();
    assert!(crate::package::network_enabled());
    for path in [
        crate::routes::signatures::INSPECT,
        crate::routes::signatures::COMMIT,
    ] {
        let request = crate::routes::signatures::terminal(
            &local,
            path,
            crate::routes::signatures::NETWORK_TAG,
            b"{}",
            None,
        );
        let response = server.router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), 403);
    }
    let db = crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM signed_http_operation", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}
