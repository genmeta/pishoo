use http_body_util::BodyExt;

use super::*;

#[tokio::test]
async fn access_logs_append_per_identity_and_record_all_response_statuses() {
    let root = tempfile::tempdir().unwrap();
    let app = Router::new()
        .route("/ok", any(|| async { (http::StatusCode::OK, "hello") }))
        .route("/denied", any(|| async { http::StatusCode::FORBIDDEN }))
        .route("/failed", any(|| async { http::StatusCode::BAD_GATEWAY }));
    for identity in ["alice", "bob"] {
        let profile = IdentityProfile::try_from(root.path().join(identity)).unwrap();
        std::fs::create_dir_all(profile.join("log")).unwrap();
        let path = profile.join("log/access.log");
        {
            let log = std::sync::Mutex::new(open_access_log(&profile).unwrap());
            let requests = (0..24).map(|index| {
                let app = app.clone();
                let log = &log;
                async move {
                    let (path, status) = match index % 4 {
                        0 => ("/ok?ignored=query", 200),
                        1 => ("/denied", 403),
                        2 => ("/missing", 404),
                        _ => ("/failed", 502),
                    };
                    let request = Request::builder()
                        .uri(path)
                        .version(http::Version::HTTP_3)
                        .header(
                            http::header::REFERER,
                            "https://sky.lee.dhttp.net/app/workspace/?secret=1",
                        )
                        .header(http::header::USER_AGENT, "pishoo-test/1.0")
                        .body(
                            http_body_util::Empty::<bytes::Bytes>::new()
                                .map_err(|never| match never {})
                                .boxed_unsync(),
                        )
                        .unwrap();
                    assert_eq!(
                        serve_request(app, request, identity, log).await.status(),
                        status
                    );
                }
            });
            futures::future::join_all(requests).await;
        }
        // Reopening a listener must preserve all previous requests.
        drop(open_access_log(&profile).unwrap());
        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.lines().count(), 24);
        assert!(!contents.contains("ignored=query"));
        assert!(!contents.contains("secret=1"));
        for line in contents.lines() {
            assert!(line.starts_with("- - ["), "unexpected line: {line}");
            assert!(
                line.contains("\"GET /ok HTTP/3.0\" 200 5 ")
                    || line.contains("\"GET /denied HTTP/3.0\" 403 0 ")
                    || line.contains("\"GET /missing HTTP/3.0\" 404 0 ")
                    || line.contains("\"GET /failed HTTP/3.0\" 502 0 "),
                "unexpected request line: {line}"
            );
            assert!(
                line.contains("\"https://sky.lee.dhttp.net/app/workspace/\" \"pishoo-test/1.0\" ")
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}

#[tokio::test]
async fn access_log_marks_streaming_bodies_and_rotates_on_size() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("sky.lee")).unwrap();
    std::fs::create_dir_all(profile.join("log")).unwrap();
    let log = std::sync::Mutex::new(
        crate::log::RotatingFile::open(&profile.join("log"), "access.log", 200, 2, None).unwrap(),
    );
    let app = Router::new().route(
        "/stream",
        any(|| async {
            let stream = futures::stream::iter([Ok::<_, std::io::Error>(
                bytes::Bytes::from_static(b"chunk"),
            )]);
            AxumBody::from_stream(stream)
        }),
    );

    for _ in 0..5 {
        let request = Request::builder()
            .uri("/stream?cursor=99")
            .version(http::Version::HTTP_3)
            .header(http::header::USER_AGENT, "genmeta/0.9")
            .body(
                http_body_util::Empty::<bytes::Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
            .unwrap();
        assert_eq!(
            serve_request(app.clone(), request, "sky.lee.dhttp.net", &log)
                .await
                .status(),
            http::StatusCode::OK
        );
    }

    let dir = profile.join("log");
    assert!(dir.join("access.log").is_file());
    assert!(dir.join("access.log.1").is_file());
    assert!(dir.join("access.log.2").is_file());
    assert!(!dir.join("access.log.3").exists());
    let contents = std::fs::read_to_string(dir.join("access.log")).unwrap();
    for line in contents.lines() {
        assert!(line.starts_with("- - ["), "line: {line}");
        assert!(
            line.contains("\"GET /stream HTTP/3.0\" 200 - \"-\" \"genmeta/0.9\" "),
            "line: {line}"
        );
        assert!(!line.contains("cursor=99"));
    }
}

#[test]
fn access_log_open_failure_reports_the_identity_path() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    std::fs::create_dir_all(profile.join("log/access.log")).unwrap();
    let error = open_access_log(&profile).unwrap_err();
    assert!(
        error
            .to_string()
            .contains(profile.join("log/access.log").to_str().unwrap())
    );
}

#[tokio::test]
async fn server_errors_and_access_log_write_failures_are_tracing_errors() {
    use tracing::instrument::WithSubscriber;

    let root = tempfile::tempdir().unwrap();
    let error_path = root.path().join("error.log");
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .event_format(crate::log::NginxErrorFormat)
        .with_max_level(tracing::Level::ERROR)
        .with_writer(std::sync::Mutex::new(
            std::fs::File::create(&error_path).unwrap(),
        ))
        .finish();
    let access_path = root.path().join("access.log");
    std::fs::write(&access_path, "existing\n").unwrap();
    let log = std::sync::Mutex::new(std::fs::File::open(&access_path).unwrap());
    let app = Router::new().fallback(|| async { http::StatusCode::INTERNAL_SERVER_ERROR });
    let request = Request::builder()
        .uri("/failed")
        .body(
            http_body_util::Empty::<bytes::Bytes>::new()
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap();
    let response = serve_request(app, request, "alice", &log)
        .with_subscriber(subscriber)
        .await;
    assert_eq!(response.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(std::fs::read_to_string(access_path).unwrap(), "existing\n");
    let errors = std::fs::read_to_string(error_path).unwrap();
    assert!(errors.contains(" [error] "));
    assert!(errors.contains("request failed"));
    assert!(errors.contains("peer: -"));
    assert!(errors.contains("request: \"GET /failed HTTP/1.1\""));
    assert!(errors.contains("status: 500"));
    assert!(errors.contains("cannot write access.log"));
    assert_eq!(errors.matches("server: alice").count(), 2);
}

#[tokio::test]
async fn forwarded_504_is_access_logged_without_a_second_host_failure() {
    use tracing::instrument::WithSubscriber;
    let dir = tempfile::tempdir().unwrap();
    let error_log = dir.path().join("error.log");
    let access_log = std::sync::Mutex::new(Vec::new());
    let app = Router::new().fallback(|| async {
        http::Response::builder()
            .status(504)
            .extension(crate::routes::Upstream)
            .body(AxumBody::from("upstream response"))
            .unwrap()
    });
    let request = Request::get("/query?token=secret-test")
        .body(Body::default())
        .unwrap();
    let response = serve_request(app, request, "alice", &access_log)
        .with_subscriber(crate::test_support::diagnostics(&error_log))
        .await;
    assert_eq!(response.status(), 504);
    let access = String::from_utf8(access_log.into_inner().unwrap()).unwrap();
    assert!(access.contains(" 504 ") && !access.contains("secret-test"));
    let errors = std::fs::read_to_string(error_log).unwrap();
    assert!(!errors.contains("request failed") && !errors.contains("secret-test"));
}

#[tokio::test]
async fn mount_acl_denial_omits_the_path_ticket_and_referer_before_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let server = server_fixture(dir.path(), "alice", false).await;
    let local = server.endpoint.local_authority().unwrap().unwrap();
    server
        .access
        .set_rule(
            access_control::Method::Unspecified,
            "/query",
            access_control::Effect::Deny,
            access_control::Grantee::Anony,
        )
        .await
        .unwrap();
    for (location, expected) in [("/query/", "/query/"), ("= /query/secret-path", "/[exact]")] {
        *server.proxy_locations.write().unwrap() = vec![ProxyLocation {
            location: location.into(),
            proxy_pass: "http://127.0.0.1:18084"
                .parse::<http::Uri>()
                .unwrap()
                .into_parts(),
        }];
        let log = std::sync::Mutex::new(Vec::new());
        let request = Request::get(format!("https://{}/query/secret-path", local.name()))
            .header(http::header::REFERER, "https://example.org/secret-referrer")
            .extension(dhttp::HandshakeSummary {
                alpn: None,
                local: Some(local.clone()),
                remote: None,
            })
            .body(Body::default())
            .unwrap();
        let response = serve_request(server.router.clone(), request, "alice", &log).await;
        assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
        let line = String::from_utf8(log.into_inner().unwrap()).unwrap();
        assert!(line.contains(&format!("GET {expected} HTTP/1.1")));
        assert!(!line.contains("secret-"));
    }
}

#[tokio::test]
async fn mount_logs_use_only_the_matched_prefix_even_for_a_local_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tracing::instrument::WithSubscriber;
    let dir = tempfile::tempdir().unwrap();
    for (location, expected, upstream) in [
        ("/query/", "/query/", false),
        ("/query/", "/query/", true),
        ("= /query/secret-path", "/[exact]", true),
    ] {
        let log = dir.path().join("trace.log");
        let access = std::sync::Mutex::new(Vec::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let route = ProxyLocation {
            location: location.into(),
            proxy_pass: format!("http://{addr}")
                .parse::<http::Uri>()
                .unwrap()
                .into_parts(),
        };
        let app = Router::new().fallback(move |request: Request<AxumBody>| {
            crate::routes::proxy_pass(vec![route.clone()], request)
        });
        let request = Request::get("/query/secret-path?ticket=secret-query")
            .header("authorization", "Bearer secret-header")
            .header("referer", "https://example.org/query/secret-referer")
            .body(Body::default())
            .unwrap();
        let peer = async {
            let mut sock = listener.accept().await.unwrap().0;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(sock.read_u8().await.unwrap());
            }
            assert!(String::from_utf8(head).unwrap().contains("secret-query"));
            if upstream {
                sock.write_all(b"HTTP/1.1 504 Timeout\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            } else {
                tokio::time::pause();
                tokio::time::advance(std::time::Duration::from_secs(301)).await;
                tokio::time::resume();
                assert_eq!(sock.read(&mut [0]).await.unwrap(), 0);
            }
        };
        let (response, ()) = tokio::join!(
            serve_request(app, request, "alice", &access)
                .with_subscriber(crate::test_support::diagnostics(&log)),
            peer
        );
        assert_eq!(response.status(), 504);
        let access = String::from_utf8(access.into_inner().unwrap()).unwrap();
        let errors = std::fs::read_to_string(log).unwrap();
        assert!(access.contains(&format!("GET {expected} HTTP/1.1")));
        assert!(errors.contains(&format!("mount: {expected}")));
        assert!(!errors.contains("secret-") && !access.contains("secret-"));
        assert_eq!(errors.contains("request failed"), !upstream);
    }
}
