//! Run against the freshly built SDK, never a released or cached WAZ.
use super::*;
use serde_json::{Value, json};
use std::path::PathBuf;

fn probe() -> Vec<u8> {
    let path = std::env::var_os("PISHOO_LIB_HTTP_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
                "tests/fixtures/lib-http-probe/target/wasm32-wasip2/release/lib_http_probe.wasm",
            )
        });
    std::fs::read(path).expect("build tests/fixtures/lib-http-probe first")
}

async fn sdk(declaration: Option<&str>, cert_name: &str) -> HostTest {
    HostTest::with_probe(b"h2", |_| {}, &probe(), declaration, cert_name).await
}

async fn call(host: &HostTest, path: &str) -> Value {
    let result = host.call(path).await;
    serde_json::from_slice(&result).unwrap()
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn sdk_denied_before_dial_and_tls_mismatch_have_no_status() {
    let host = sdk(None, HOST).await;
    tokio::select! {
        _ = host.listener.accept() => panic!("dialed with empty network.domains"),
        result = timeout(LIMIT, call(&host, "/sdk/post")) => {
            assert_eq!(result.unwrap(), json!({"error":"Denied","status":null}));
        }
    }
    host.released(0).await;
    let host = sdk(Some(HOST), "other.example.com").await;
    let peer = async {
        let socket = host.listener.accept().await.unwrap().0;
        assert!(host.tls.accept(socket).await.is_err());
    };
    timeout(LIMIT, async {
        let (result, ()) = tokio::join!(call(&host, "/sdk/post"), peer);
        assert_eq!(result, json!({"error":"Tls","status":null}));
    })
    .await
    .unwrap();
    host.released(0).await;
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn sdk_post_preserves_json_repeated_headers_and_encoded_url() {
    let host = sdk(Some(HOST), HOST).await;
    let peer = async {
        let mut conn = host.server().await;
        let (mut req, mut respond) = conn.accept().await.unwrap().unwrap();
        assert_eq!(req.method(), Method::POST);
        assert_eq!(
            req.uri().path_and_query().unwrap(),
            "/exchange/a%2Fb?k=1&k=2"
        );
        assert_eq!(req.headers()["content-type"], "application/json");
        assert_eq!(req.headers()["content-length"], "13");
        assert_eq!(
            req.headers().get_all("x-tag").iter().collect::<Vec<_>>(),
            ["one", "two"]
        );
        let exchange = async {
            let mut bytes = Vec::new();
            while let Some(chunk) = req.body_mut().data().await {
                bytes.extend(chunk.unwrap());
            }
            assert_eq!(bytes, br#"{"test":true}"#);
            let response = Response::builder()
                .header("x-tag", "ok")
                .header("x-tag", &[0xff][..])
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from_static(br#"{"session":1}"#), false)
                .unwrap();
            send.send_trailers(HeaderMap::new()).unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = conn.accept() => panic!("unexpected second request"),
            _ = exchange => unreachable!(),
        }
    };
    tokio::select! {
        _ = peer => unreachable!(),
        result = timeout(LIMIT, call(&host, "/sdk/post")) => {
            assert_eq!(result.unwrap(),json!({"status":200,"tags":[[111,107],[255]],"body":{"session":1}}));
        }
    }
    host.released(0).await;
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn sdk_status_survives_body_limit_and_decode_errors() {
    let host = sdk(Some(HOST), HOST).await;
    let cases = [
        (
            "/sdk/bytes",
            200,
            "1234",
            json!({"status":200,"bytes":[49,50,51,52]}),
        ),
        ("/sdk/get", 204, "", json!({"status":204,"bytes":[]})),
        (
            "/sdk/json",
            200,
            "",
            json!({"status":200,"error":"InvalidResponse"}),
        ),
        (
            "/sdk/json",
            403,
            "no",
            json!({"status":403,"error":"InvalidResponse"}),
        ),
        (
            "/sdk/get",
            403,
            "12345",
            json!({"status":403,"error":"BodyTooLarge"}),
        ),
        ("/sdk/drop", 302, "", json!({"status":302})),
        (
            "/sdk/get",
            200,
            "ok",
            json!({"status":200,"bytes":[111,107]}),
        ),
    ];
    let peer = async {
        let mut conn = host.server().await;
        for &(path, status, data, _) in &cases {
            let (mut req, mut respond) = conn.accept().await.unwrap().unwrap();
            if path == "/sdk/bytes" {
                assert_eq!(req.method(), Method::PUT);
                assert_eq!(req.headers()["content-length"], "2");
                assert!(!req.headers().contains_key("content-type"));
                let mut bytes = Vec::new();
                tokio::select! {
                    _ = conn.accept() => panic!("unexpected request while reading PUT"),
                    _ = async {
                        while let Some(chunk) = req.body_mut().data().await {
                            bytes.extend(chunk.unwrap());
                        }
                    } => assert_eq!(bytes, [0, 255]),
                }
            } else {
                assert_eq!(req.method(), Method::GET);
            }
            let response = Response::builder()
                .status(status)
                .header("location", "/never")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, data.is_empty()).unwrap();
            if !data.is_empty() {
                send.send_data(Bytes::from_static(data.as_bytes()), true)
                    .unwrap();
            }
        }
        let _ = conn.accept().await;
    };
    let client = async {
        for (path, _, _, expected) in &cases {
            eprintln!("SDK round trip {path} expecting {expected}");
            assert_eq!(&call(&host, path).await, expected, "{path}");
            host.released(0).await;
        }
    };
    tokio::select! {
        _ = peer => panic!("unexpected request or connection close"),
        result = timeout(LIMIT, client) => result.unwrap(),
    }
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn sdk_blocked_upload_reads_rejection_without_waiting_for_a_reset() {
    for status in [401, 403, 413] {
        let host = sdk(Some(HOST), HOST).await;
        let peer = async {
            let (mut recv, mut respond, _driver) = accept(&host).await;
            // Keep both flow-control windows exhausted and the upload open.
            let mut received = 0;
            while received < 65535 {
                received += recv.data().await.unwrap().unwrap().len();
            }
            assert_eq!(received, 65535);
            let mut send = respond
                .send_response(Response::builder().status(status).body(()).unwrap(), false)
                .unwrap();
            send.send_data(Bytes::from_static(b"deny"), true).unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = peer => unreachable!(),
            result = timeout(LIMIT, call(&host,"/sdk/early")) => {
                assert_eq!(result.unwrap(), json!({"status":status,"bytes":[100,101,110,121]}));
            }
        }
        host.released(0).await;
    }
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn closed_upload_waits_for_the_early_http_response() {
    for status in [403, 413] {
        let host = sdk(Some(HOST), HOST).await;
        let bytes = streams::reset_after_reply(&host, "/sdk/early", &[42], status, true).await;
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"status":status,"bytes":b"deny"})
        );
        host.released(0).await;
    }
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn sdk_host_timeouts_keep_only_an_observed_status() {
    for headers in [false, true] {
        let host = HostTest::with_probe(
            b"h2",
            |limits| {
                limits.first_byte = Duration::from_millis(500);
                limits.read_idle = Duration::from_millis(150);
            },
            &probe(),
            Some(HOST),
            HOST,
        )
        .await;
        let peer = async {
            let (_recv, mut respond, _driver) = accept(&host).await;
            let _send = headers.then(|| respond.send_response(Response::new(()), false).unwrap());
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = peer => unreachable!(),
            result = timeout(LIMIT, call(&host,"/sdk/get")) => {
                assert_eq!(result.unwrap(), json!({"status":headers.then_some(200),"error":"Timeout"}));
            }
        }
        host.released(0).await;
    }
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn sdk_plain_http_preserves_status_on_an_interrupted_body() {
    // The fixture resolver routes port 443 to a local socket. Only the
    // scheme determines whether the SDK/host should use TLS.
    let host = sdk(Some("http://api.example.com:443"), HOST).await;
    let peer = async {
        let mut socket = host.listener.accept().await.unwrap().0;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"GET / HTTP/1.1\r\n"));
        socket
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nno")
            .await
            .unwrap();
        socket.shutdown().await.unwrap();
    };
    timeout(LIMIT, async {
        let (result, ()) = tokio::join!(call(&host, "/sdk/plain"), peer);
        assert_eq!(result, json!({"status":403,"error":"Transport"}));
    })
    .await
    .unwrap();
    host.released(0).await;
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn sdk_private_configuration_reports_only_the_read_outcome() {
    let host = sdk(None, HOST).await;
    let file = host.profile.join(".volume/test/config.json");
    assert_eq!(
        call(&host, "/sdk/config").await,
        json!({"error":"config_not_found"})
    );
    assert!(!file.exists());
    std::fs::create_dir(&file).unwrap();
    assert_eq!(
        call(&host, "/sdk/config").await,
        json!({"error":"config_read_failed"})
    );
    std::fs::remove_dir(&file).unwrap();
    let valid = r#"{"policy_origin":"http://127.0.0.1:18084"}"#;
    for (content, expected) in [
        (
            "x".repeat(16 * 1024 + 1),
            json!({"error":"config_too_large"}),
        ),
        (
            "{secret-placeholder".to_owned(),
            json!({"error":"config_invalid"}),
        ),
        ("{}".to_owned(), json!({"error":"policy_origin_invalid"})),
        (
            r#"{"policy_origin":"http://secret-placeholder"}"#.to_owned(),
            json!({"error":"policy_origin_invalid"}),
        ),
        (format!("{valid:<16384}"), json!({"configured":true})),
    ] {
        std::fs::write(&file, &content).unwrap();
        assert_eq!(call(&host, "/sdk/config").await, expected);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), content);
    }
    host.released(0).await;
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn sdk_early_headers_keep_the_response_readable_after_upload_unblocks() {
    for status in [413, 200] {
        let host = sdk(Some(HOST), HOST).await;
        let peer = async {
            let (mut recv, mut respond, _driver) = accept(&host).await;
            let mut received = 0;
            while received < 65535 {
                received += recv.data().await.unwrap().unwrap().len();
            }
            let mut send = respond
                .send_response(Response::builder().status(status).body(()).unwrap(), false)
                .unwrap();
            // Deliver headers while the upload is still blocked. Reopen the
            // window before sending any response data to expose premature RST.
            tokio::time::sleep(Duration::from_millis(50)).await;
            recv.flow_control().release_capacity(received).unwrap();
            let drain = async {
                while let Some(chunk) = recv.data().await {
                    let n = chunk.unwrap().len();
                    received += n;
                    recv.flow_control().release_capacity(n).unwrap();
                }
            };
            if status == 200 {
                drain.await;
                assert_eq!(received, 2 * 1024 * 1024);
            } else {
                assert!(timeout(Duration::from_millis(150), drain).await.is_err());
                assert!(received < 2 * 1024 * 1024);
            }
            send.send_data(Bytes::from_static(b"late"), true).unwrap();
            std::future::pending::<()>().await
        };
        tokio::select! {
            _ = peer => unreachable!(),
            result = timeout(LIMIT, call(&host, "/sdk/early")) => {
                assert_eq!(result.unwrap(), json!({"status":status,"bytes":b"late"}));
            }
        }
        host.released(0).await;
    }
}

#[tokio::test]
#[ignore = "build tests/fixtures/lib-http-probe for wasm32-wasip2 first"]
async fn sdk_known_length_over_host_limit_is_rejected_before_dial() {
    let host = HostTest::with_probe(
        b"h2",
        |limits| limits.max_request = 1,
        &probe(),
        Some(HOST),
        HOST,
    )
    .await;
    for path in ["/sdk/post", "/sdk/bytes", "/sdk/early"] {
        tokio::select! {
            _ = host.listener.accept() => panic!("dialed for oversized body: {path}"),
            result = timeout(LIMIT, call(&host, path)) => {
                assert_eq!(result.unwrap(), json!({"error":"BodyTooLarge","status":null}));
            }
        }
        host.released(0).await;
    }
}
