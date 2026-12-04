use super::*;

fn source(
    root: &std::path::Path,
    runtime: Arc<crate::WasmRuntime>,
    id: &str,
) -> Arc<crate::sandbox::Lib> {
    let metadata = wat::parse_str(r#"(component (@custom "pishoo:openapi" "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"Range test\",\"version\":\"1.0.0\"},\"paths\":{}}"))"#).unwrap();
    let mut component =
        include_bytes!("../../fixtures/wasi-http-stream-response-until-cancelled.wasm").to_vec();
    component.extend_from_slice(&metadata[8..]);
    Arc::new(crate::sandbox::Lib::load(runtime, id.to_owned(), &component, root).unwrap())
}

async fn read(
    api: &Router,
    path: &str,
    method: Method,
    source: Option<&Arc<crate::sandbox::Lib>>,
    headers: &[(&str, &str)],
) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        request = request.header(*k, *v);
    }
    let mut request = request.body(Body::empty()).unwrap();
    if let Some(lib) = source {
        request.extensions_mut().insert(lib.clone());
    }
    api.clone().oneshot(request).await.unwrap()
}

#[tokio::test]
async fn only_verified_message_can_read_an_explicit_committed_prefix() {
    let (dir, api) = setup();
    let runtime = Arc::new(crate::WasmRuntime::new().unwrap());
    let msg = source(
        &dir.path().join("message"),
        runtime.clone(),
        "dev.genmeta.tech.dhttp.net/std/comm/message",
    );
    let other = source(
        &dir.path().join("other"),
        runtime.clone(),
        "dev.genmeta.tech.dhttp.net/std/comm/group",
    );
    let impostor = source(
        &dir.path().join("foreign"),
        runtime,
        "dev.example.dhttp.net/std/comm/message",
    );
    let id = make(&api, "committed-prefix", 8).await;
    let path = format!("{FILE}/{id}");
    assert_eq!(put(&api, &id, 0, b"abc").await.status(), 204);
    let headers = [(committed::HEADER, "1"), ("range", "bytes=1-2")];
    for lib in [None, Some(&other), Some(&impostor)] {
        let head = read(&api, &path, Method::HEAD, lib, &[]).await;
        assert_eq!(head.status(), 200);
        assert!(!head.headers().contains_key(committed::HEADER));
        assert_eq!(
            read(&api, &path, Method::GET, lib, &headers).await.status(),
            403
        );
    }
    assert_eq!(
        read(
            &api,
            &path,
            Method::GET,
            None,
            &[
                (committed::HEADER, "1"),
                ("pishoo-source-lib", &msg.id),
                ("range", "bytes=0-0")
            ]
        )
        .await
        .status(),
        403
    );
    let head = read(&api, &path, Method::HEAD, Some(&msg), &[]).await;
    assert_eq!(head.headers()[committed::HEADER], "1");
    assert_eq!(head.headers()["upload-offset"], "3");
    assert_eq!(
        read(
            &api,
            &path,
            Method::GET,
            Some(&msg),
            &[("range", "bytes=1-2")]
        )
        .await
        .status(),
        409
    );

    let response = read(&api, &path, Method::GET, Some(&msg), &headers).await;
    assert_eq!(response.status(), 206);
    assert_eq!(response.headers()["upload-offset"], "3");
    assert_eq!(response.headers()["upload-length"], "8");
    assert_eq!(response.headers()["content-range"], "bytes 1-2/8");
    assert_eq!(response.headers()["content-length"], "2");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(!response.headers().contains_key("etag"));
    assert_eq!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"bc"
    );

    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(stored_file(&dir, &id))
        .unwrap()
        .write_all(b"tail")
        .unwrap();
    for range in ["bytes=2-3", "bytes=3-3", "bytes=3-2", "bytes=0-999"] {
        let response = read(
            &api,
            &path,
            Method::GET,
            Some(&msg),
            &[(committed::HEADER, "1"), ("range", range)],
        )
        .await;
        assert_eq!(response.status(), 416);
        assert_eq!(response.headers()["content-range"], "bytes */8");
        assert_eq!(response.headers()["upload-offset"], "3");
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
    for range in [
        "bytes=0-",
        "bytes=-1",
        "bytes=0-1,2-2",
        "bytes=18446744073709551616-0",
    ] {
        assert_eq!(
            read(
                &api,
                &path,
                Method::GET,
                Some(&msg),
                &[(committed::HEADER, "1"), ("range", range)]
            )
            .await
            .status(),
            400
        );
    }
    assert_eq!(
        read(
            &api,
            &path,
            Method::GET,
            Some(&msg),
            &[(committed::HEADER, "1")]
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        read(
            &api,
            &path,
            Method::GET,
            Some(&msg),
            &[
                (committed::HEADER, "1"),
                ("range", "bytes=1-2"),
                ("if-match", "*")
            ]
        )
        .await
        .status(),
        412
    );

    assert_eq!(put(&api, &id, 3, b"defgh").await.status(), 204);
    let etag = format!("\"blake3-{}\"", blake3::hash(b"abcdefgh"));
    let full = read(&api, &path, Method::GET, None, &[]).await;
    assert_eq!(full.status(), 200);
    assert_eq!(full.headers()["etag"], etag);
    assert_eq!(
        full.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"abcdefgh"
    );
    let opt = read(
        &api,
        &path,
        Method::GET,
        Some(&msg),
        &[
            (committed::HEADER, "1"),
            ("range", "bytes=3-7"),
            ("if-match", &etag),
        ],
    )
    .await;
    assert_eq!(opt.status(), 206);
    assert_eq!(opt.headers()["etag"], etag);
    assert_eq!(opt.headers()["upload-offset"], "8");
    assert_eq!(
        opt.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"defgh"
    );
    assert_eq!(
        read(&api, &path, Method::HEAD, Some(&msg), &[])
            .await
            .headers()[committed::HEADER],
        "1"
    );
}

#[tokio::test]
async fn committed_prefix_pins_the_inode_and_stays_within_the_granted_volume() {
    let (dir, api) = setup();
    let (_otherdir, other_api) = setup();
    let msg = source(
        &dir.path().join("message"),
        Arc::new(crate::WasmRuntime::new().unwrap()),
        "dev.genmeta.tech.dhttp.net/std/comm/message",
    );
    let id = make(&api, "first", 8).await;
    let path = format!("{FILE}/{id}");
    assert_eq!(put(&api, &id, 0, b"abc").await.status(), 204);
    let headers = [(committed::HEADER, "1"), ("range", "bytes=0-2")];
    assert_eq!(
        read(&other_api, &path, Method::GET, Some(&msg), &headers)
            .await
            .status(),
        404
    );
    let pending = read(&api, &path, Method::GET, Some(&msg), &headers).await;
    assert_eq!(pending.status(), 206);
    assert_eq!(put(&api, &id, 3, b"def").await.status(), 204);
    assert_eq!(pending.headers()["upload-offset"], "3");
    assert_eq!(
        call(&api, "DELETE", &path, &[], Body::empty())
            .await
            .status(),
        204
    );
    let newer = make(&api, "second", 8).await;
    assert_eq!(put(&api, &newer, 0, b"XYZ").await.status(), 204);
    assert_eq!(
        pending
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"abc"
    );
    assert_eq!(
        read(&api, &path, Method::GET, Some(&msg), &headers)
            .await
            .status(),
        404
    );
}
