use super::*;

fn test_router(
    _endpoint: dhttp::Endpoint,
    access: Arc<AccessService>,
    config: &ServerConfig,
    _profile: &crate::identity::IdentityProfile,
) -> Router {
    let proxies = config.proxy_locations.clone();
    Router::new()
        .merge(access_router(&mut Default::default(), access.clone()))
        .fallback(axum::routing::any(move |request: Request<AxumBody>| {
            proxy_pass(proxies.clone(), request)
        }))
        .layer(axum::middleware::from_fn_with_state(access, authorize))
}

#[test]
fn proxy_preserves_absent_path_and_replaces_explicit_path() {
    let uri = "https://alice.dhttp.net/prefix/path?x=1".parse().unwrap();
    let mut parts = "http://127.0.0.1:8080"
        .parse::<http::Uri>()
        .unwrap()
        .into_parts();
    parts.path_and_query = None;
    let mut route = ProxyLocation {
        location: "/prefix/".into(),
        proxy_pass: parts,
    };
    assert_eq!(
        proxy_uri(&route, &uri).unwrap(),
        "http://127.0.0.1:8080/prefix/path?x=1"
    );
    route.proxy_pass.path_and_query = Some("/".parse().unwrap());
    assert_eq!(
        proxy_uri(&route, &uri).unwrap(),
        "http://127.0.0.1:8080/path?x=1"
    );
    route.proxy_pass.path_and_query = Some("/up".parse().unwrap());
    assert_eq!(
        proxy_uri(&route, &uri).unwrap(),
        "http://127.0.0.1:8080/uppath?x=1"
    );
}

#[tokio::test]
async fn proxy_forwards_request_and_response_through_local_http_tcp() {
    use std::convert::Infallible;

    use futures::{StreamExt, TryStreamExt};
    use http_body::Frame;
    use http_body_util::{Full, StreamBody};
    use hyper::{body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;
    use tokio_util::io::ReaderStream;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let service = service_fn(move |request: Request<Incoming>| async move {
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.uri(), "/api/echo?x=1");
            assert_eq!(request.headers()["x-custom"], "hello");
            assert!(!request.headers().contains_key("x-drop"));
            let headers = request.headers();
            assert_eq!(headers[header::HOST], "owner.dhttp.net");
            assert_eq!(headers.get_all(header::HOST).iter().count(), 1);
            assert_eq!(headers["x-forwarded-host"], "owner.dhttp.net:0");
            assert_eq!(headers["x-forwarded-proto"], "https");
            assert_eq!(headers.get_all("x-forwarded-host").iter().count(), 1);
            assert_eq!(headers.get_all("x-forwarded-proto").iter().count(), 1);
            for name in [
                "forwarded",
                "x-forwarded-for",
                "x-forwarded-prefix",
                "x_forwarded_host",
                "x-forwarded_proto",
            ] {
                assert!(!headers.contains_key(name), "{name}");
            }
            assert_eq!(headers[header::TRAILER], "x-checksum");
            let received = request.into_body().collect().await.unwrap();
            let trailers = received.trailers().unwrap();
            assert_eq!(trailers.len(), 1);
            assert_eq!(trailers["x-checksum"], "test");
            let body = received.to_bytes();
            let mut response = http::Response::builder()
                .header("connection", "x-response-drop")
                .header("x-response-drop", "hidden")
                .body(Full::new(body))
                .unwrap();
            response
                .headers_mut()
                .append("set-cookie", "a=1".parse().unwrap());
            response
                .headers_mut()
                .append("set-cookie", "b=2".parse().unwrap());
            Ok::<_, Infallible>(response)
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(socket), service)
            .await
            .unwrap();
    });
    let route = ProxyLocation {
        location: "/relay/".into(),
        proxy_pass: format!("http://{address}/api/")
            .parse::<http::Uri>()
            .unwrap()
            .into_parts(),
    };
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("payload.bin");
    let payload = (0..=255u8).cycle().take(128 * 1024 + 1).collect::<Vec<_>>();
    std::fs::write(&path, &payload).unwrap();
    let file = tokio::fs::File::open(path).await.unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", "test".parse().unwrap());
    for name in [
        "forwarded",
        "x-forwarded-host",
        "x_forwarded_proto",
        "x-drop",
        "upgrade",
    ] {
        trailers.insert(name, "forged".parse().unwrap());
    }
    let upload = ReaderStream::new(file)
        .map_ok(Frame::data)
        .map_err(|e| Box::new(e) as dhttp::BoxError)
        .chain(futures::stream::iter([Ok(Frame::trailers(trailers))]));
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://OWNER.DHTTP.NET.:0/relay/echo?x=1")
        .extension(dhttp::HandshakeSummary {
            alpn: None,
            local: crate::test_support::identity::endpoint("owner")
                .local_authority()
                .unwrap(),
            remote: None,
        })
        .header(header::HOST, "forged.example")
        .header(header::HOST, "second.example")
        .header("connection", "x-drop, X-Forwarded-Proto")
        .header("forwarded", "host=forged.example;proto=http")
        .header("X-Forwarded-Host", "forged.example")
        .header("x-forwarded-host", "second.example")
        .header("x-forwarded-proto", "http")
        .header("x-forwarded-for", "127.0.0.1")
        .header("x_forwarded_host", "forged.example")
        .header("x-forwarded_proto", "http")
        .header("X-Forwarded-Prefix", "/forged")
        .header("trailer", "Forwarded, X-Forwarded-Host, X-Checksum")
        .header("trailer", "x_forwarded_proto, x-drop, upgrade")
        .header("x-drop", "hidden")
        .header("x-custom", "hello")
        .body(StreamBody::new(upload).boxed_unsync())
        .unwrap();
    let response = proxy(route, request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key("connection"));
    assert!(!response.headers().contains_key("x-response-drop"));
    assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        payload
    );
    server.abort();
}

#[tokio::test]
async fn proxy_rejects_authorities_that_do_not_match_the_handshake_before_dialing() {
    let route = ProxyLocation {
        location: "/".into(),
        proxy_pass: "http://127.0.0.1:1"
            .parse::<http::Uri>()
            .unwrap()
            .into_parts(),
    };
    let local = crate::test_support::identity::endpoint("owner")
        .local_authority()
        .unwrap();
    for uri in [
        "/",
        "http://owner.dhttp.net/",
        "https://other.dhttp.net/",
        "https://name@owner.dhttp.net/",
        "https://owner.dhttp.net../",
        "https://OWNER.DHTTP.NET.:00/",
        "https://owner.dhttp.net:1/",
        "https://owner.dhttp.net:65536/",
        "https://owner.dhttp.net:bad/",
    ] {
        for mut request in [
            Request::get(uri).body(crate::Body::default()).unwrap(),
            websocket::ha_request(uri, crate::Body::default()),
        ] {
            request
                .headers_mut()
                .insert(header::HOST, "owner.dhttp.net".parse().unwrap());
            request.extensions_mut().insert(dhttp::HandshakeSummary {
                alpn: None,
                local: local.clone(),
                remote: None,
            });
            assert!(
                matches!(
                    proxy(route.clone(), request).await,
                    Err(Error::IdentityMismatch)
                ),
                "{uri}"
            );
        }
    }
}

#[tokio::test]
async fn proxy_response_timeout_covers_upload_and_headers_but_keeps_websocket_handshake_bounded() {
    use std::time::Duration;

    use futures::TryStreamExt;
    use http_body::Frame;
    use http_body_util::StreamBody;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::io::ReaderStream;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route = ProxyLocation {
        location: "/".into(),
        proxy_pass: format!("http://{}", listener.local_addr().unwrap())
            .parse::<http::Uri>()
            .unwrap()
            .into_parts(),
    };
    let uri = "https://receiver.dhttp.net/slow";
    for (websocket, seconds) in [(false, 30), (false, 120), (true, 120)] {
        let (mut writer, upload) = tokio::io::duplex(16);
        let upload = ReaderStream::new(upload)
            .map_ok(Frame::data)
            .map_err(|e| Box::new(e) as dhttp::BoxError);
        let body = StreamBody::new(upload).boxed_unsync();
        let request = if websocket {
            websocket::ha_request(uri, body)
        } else {
            Request::post(uri)
                .header(header::CONTENT_LENGTH, 1)
                .body(body)
                .unwrap()
        };
        let pending = tokio::spawn(proxy::proxy_with_timeout(
            route.clone(),
            request,
            Duration::from_secs(seconds),
        ));
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        // Start the simulated delay only after send_request is in flight.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::resume();
        if websocket || seconds == 30 {
            let error = tokio::time::timeout(Duration::from_secs(2), pending)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(matches!(error, Error::Deadline));
            assert_eq!(error.status(), StatusCode::GATEWAY_TIMEOUT);
            continue;
        }
        writer.write_all(b"x").await.unwrap();
        assert_eq!(socket.read_u8().await.unwrap(), b'x');
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::resume();
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        let response = pending.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
}

#[tokio::test]
async fn proxy_streams_response_chunks_before_upload_finishes() {
    use std::{convert::Infallible, time::Duration};

    use bytes::Bytes;
    use http_body::Frame;
    use http_body_util::StreamBody;
    use hyper::{body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let service = service_fn(move |request: Request<Incoming>| async move {
            assert_eq!(request.headers()[header::HOST], address.to_string());
            assert!(!request.headers().contains_key("forwarded"));
            assert!(!request.headers().contains_key("x-forwarded-host"));
            assert!(!request.headers().contains_key("x-forwarded-proto"));
            let (reply_tx, reply_rx) = tokio::sync::mpsc::channel(2);
            tokio::spawn(async move {
                let mut upload = request.into_body();
                while let Some(frame) = upload.frame().await {
                    let frame = frame.unwrap();
                    if let Ok(bytes) = frame.into_data()
                        && reply_tx
                            .send(Ok::<_, Infallible>(Frame::data(bytes)))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            });
            let replies = futures::stream::unfold(reply_rx, |mut rx| async move {
                rx.recv().await.map(|frame| (frame, rx))
            });
            Ok::<_, Infallible>(http::Response::new(StreamBody::new(replies)))
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(socket), service)
            .await
            .unwrap();
    });
    let route = ProxyLocation {
        location: "/stream".into(),
        proxy_pass: format!("http://{address}")
            .parse::<http::Uri>()
            .unwrap()
            .into_parts(),
    };
    let (upload_tx, upload_rx) = tokio::sync::mpsc::channel(2);
    let upload = futures::stream::unfold(upload_rx, |mut rx| async move {
        rx.recv().await.map(|frame| (frame, rx))
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://owner.dhttp.net/stream")
        .header(header::HOST, "forged.example")
        .header("forwarded", "proto=https")
        .header("x-forwarded-host", "forged.example")
        .header("x-forwarded-proto", "https")
        .body(StreamBody::new(upload).boxed_unsync())
        .unwrap();
    let mut response = tokio::time::timeout(Duration::from_secs(5), proxy(route, request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    for chunk in ["first\n", "second\n"] {
        upload_tx
            .send(Ok::<_, dhttp::BoxError>(Frame::data(
                Bytes::copy_from_slice(chunk.as_bytes()),
            )))
            .await
            .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(5), response.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(frame.into_data().unwrap(), chunk);
        if chunk == "first\n" {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(31)).await;
            tokio::time::resume();
        }
    }
    drop(upload_tx);
    tokio::time::timeout(Duration::from_secs(5), response.into_body().collect())
        .await
        .unwrap()
        .unwrap();
    server.abort();
}

#[test]
fn forwarding_keeps_repeated_values_and_removes_connection_tokens() {
    let mut headers = http::HeaderMap::new();
    headers.insert("connection", "x-private".parse().unwrap());
    headers.insert("x-private", "hidden".parse().unwrap());
    headers.insert("x-custom", "ordinary-value".parse().unwrap());
    headers.append("set-cookie", "a=1".parse().unwrap());
    headers.append("set-cookie", "b=2".parse().unwrap());
    clean_hop_headers(&mut headers);
    assert!(!headers.contains_key("connection") && !headers.contains_key("x-private"));
    assert_eq!(headers["x-custom"], "ordinary-value");
    assert_eq!(headers.get_all("set-cookie").iter().count(), 2);
}

#[tokio::test]
async fn trailing_slash_redirect_precedes_the_root_proxy() {
    use tower::ServiceExt;
    let (access, _) = authorization_app(access_control::Effect::Allow).await;
    access
        .set_rule(
            access_control::Method::Unspecified,
            "/docs",
            access_control::Effect::Allow,
            access_control::Grantee::Anony,
        )
        .await
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let home = crate::identity::IdentityHome::new(directory.path().to_path_buf());
    let profile = home.identity_profile("owner").unwrap();
    let app = test_router(
        crate::test_support::identity::endpoint("owner"),
        access,
        &ServerConfig {
            listen: "off".into(),
            proxy_locations: ["/", "/docs/"]
                .into_iter()
                .map(|location| ProxyLocation {
                    location: location.into(),
                    proxy_pass: "http://127.0.0.1:8080/"
                        .parse::<http::Uri>()
                        .unwrap()
                        .into_parts(),
                })
                .collect(),
        },
        &profile,
    );
    let mut request = anonymous_request();
    *request.uri_mut() = "https://owner.dhttp.net/docs?x=1".parse().unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(response.headers()[header::LOCATION], "/docs/?x=1");
}

#[tokio::test]
async fn removed_file_routes_stay_closed_even_with_acl_and_root_proxy() {
    use tower::ServiceExt;

    let (access, _) = authorization_app(access_control::Effect::Allow).await;
    for path in [
        "/std/file",
        "/std/file/",
        "/std/file/hello.txt",
        "/hello.txt",
    ] {
        access
            .set_rule(
                access_control::Method::Unspecified,
                path,
                access_control::Effect::Allow,
                access_control::Grantee::Anony,
            )
            .await
            .unwrap();
    }
    let directory = tempfile::tempdir().unwrap();
    let home = crate::identity::IdentityHome::new(directory.path().to_path_buf());
    let profile = home.identity_profile("owner").unwrap();
    std::fs::create_dir_all(profile.join("file")).unwrap();
    std::fs::write(profile.join("file/hello.txt"), "hello").unwrap();
    let endpoint = crate::test_support::identity::endpoint("owner");
    let app = test_router(
        endpoint.clone(),
        access.clone(),
        &ServerConfig {
            listen: "off".into(),
            proxy_locations: Vec::new(),
        },
        &profile,
    );
    for (path, expected) in [
        ("/std/file", StatusCode::NOT_FOUND),
        ("/std/file/", StatusCode::NOT_FOUND),
        ("/hello.txt", StatusCode::NOT_FOUND),
        ("/std/file/hello.txt", StatusCode::NOT_FOUND),
    ] {
        let mut request = anonymous_request();
        *request.uri_mut() = format!("https://owner.dhttp.net{path}").parse().unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected, "{path}");
        if expected == StatusCode::OK {
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "hello"
            );
        }
    }
    let root_proxy = test_router(
        endpoint,
        access,
        &ServerConfig {
            listen: "off".into(),
            proxy_locations: vec![ProxyLocation {
                location: "/".into(),
                proxy_pass: "http://127.0.0.1:8080/"
                    .parse::<http::Uri>()
                    .unwrap()
                    .into_parts(),
            }],
        },
        &profile,
    );
    let mut request = anonymous_request();
    *request.uri_mut() = "https://owner.dhttp.net/std/file/hello.txt"
        .parse()
        .unwrap();
    let response = root_proxy.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        std::fs::read(profile.join("file/hello.txt")).unwrap(),
        b"hello"
    );
}

#[tokio::test]
async fn proxy_prefix_matches_path_segments_only() {
    use tower::ServiceExt;

    let (access, _) = authorization_app(access_control::Effect::Allow).await;
    for path in ["/docs", "/docs2"] {
        access
            .set_rule(
                access_control::Method::Unspecified,
                path,
                access_control::Effect::Allow,
                access_control::Grantee::Anony,
            )
            .await
            .unwrap();
    }
    let directory = tempfile::tempdir().unwrap();
    let home = crate::identity::IdentityHome::new(directory.path().to_path_buf());
    let profile = home.identity_profile("owner").unwrap();
    let app = test_router(
        crate::test_support::identity::endpoint("owner"),
        access,
        &ServerConfig {
            listen: "off".into(),
            proxy_locations: vec![ProxyLocation {
                location: "/docs/".into(),
                proxy_pass: "http://127.0.0.1:8080/"
                    .parse::<http::Uri>()
                    .unwrap()
                    .into_parts(),
            }],
        },
        &profile,
    );
    let mut request = anonymous_request();
    *request.uri_mut() = "https://owner.dhttp.net/docs".parse().unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::MOVED_PERMANENTLY
    );
    let mut request = anonymous_request();
    *request.uri_mut() = "https://owner.dhttp.net/docs2".parse().unwrap();
    assert_eq!(
        app.oneshot(request).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn unowned_api_paths_use_configured_proxy_and_never_static_files() {
    use std::convert::Infallible;

    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;
    use tower::ServiceExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    assert!(request.uri().path().starts_with("/api"));
                    assert_eq!(request.headers()[header::HOST], "owner.dhttp.net");
                    Ok::<_, Infallible>(
                        http::Response::builder()
                            .header("x-proxied", "yes")
                            .body(Full::new(Bytes::from_static(b"upstream")))
                            .unwrap(),
                    )
                });
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), service)
                    .await
                    .unwrap();
            });
        }
    });
    let _upstream = scopeguard::guard(task, |task| task.abort());
    let (access, _) = authorization_app(access_control::Effect::Allow).await;
    for path in ["/api", "/api/", "/api/missing"] {
        access
            .set_rule(
                access_control::Method::Unspecified,
                path,
                access_control::Effect::Allow,
                access_control::Grantee::Anony,
            )
            .await
            .unwrap();
    }
    let directory = tempfile::tempdir().unwrap();
    let home = crate::identity::IdentityHome::new(directory.path().to_path_buf());
    let profile = home.identity_profile("owner").unwrap();
    let api_directory = profile.join("file/api");
    std::fs::create_dir_all(&api_directory).unwrap();
    std::fs::write(api_directory.join("index.html"), "private static content").unwrap();
    std::fs::write(api_directory.join("missing"), "private static content").unwrap();
    let endpoint = crate::test_support::identity::endpoint("owner");
    for proxy_locations in [
        Vec::new(),
        vec![ProxyLocation {
            location: "/".into(),
            proxy_pass: format!("http://{address}/")
                .parse::<http::Uri>()
                .unwrap()
                .into_parts(),
        }],
    ] {
        let expected = if proxy_locations.is_empty() {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::OK
        };
        let app = test_router(
            endpoint.clone(),
            access.clone(),
            &ServerConfig {
                listen: "off".into(),
                proxy_locations,
            },
            &profile,
        );
        for path in ["/api", "/api/", "/api/missing"] {
            for method in [Method::GET, Method::HEAD, Method::POST, Method::OPTIONS] {
                let mut request = anonymous_request();
                *request.uri_mut() = format!("https://owner.dhttp.net{path}").parse().unwrap();
                *request.method_mut() = method;
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), expected, "{path}");
                if expected == StatusCode::OK {
                    assert_eq!(response.headers()["x-proxied"], "yes");
                }
            }
        }
    }
}
