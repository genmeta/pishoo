use ::http::StatusCode;
use axum::{Router, body::Body as AxumBody};
use http::Method;
use tower::ServiceExt;

use super::*;

pub(super) fn load(sandbox: &Sandbox, directory: &Path, paths: &str) -> Arc<Lib> {
    fn leb(mut n: usize, output: &mut Vec<u8>) {
        loop {
            let byte = (n & 127) as u8;
            n >>= 7;
            output.push(byte | if n != 0 { 128 } else { 0 });
            if n == 0 {
                break;
            }
        }
    }
    let manifest = format!(
        r#"{{"openapi":"3.1.0","info":{{"title":"HTTP","version":"1.0.0"}},"paths":{paths}}}"#
    );
    let mut section = Vec::new();
    leb(b"pishoo:openapi".len(), &mut section);
    section.extend_from_slice(b"pishoo:openapi");
    section.extend_from_slice(manifest.as_bytes());
    let mut bytes =
        include_bytes!("../../../fixtures/wasi-http-stream-response-until-cancelled.wasm").to_vec();
    bytes.push(0);
    leb(section.len(), &mut bytes);
    bytes.extend(section);
    let mut lib = Lib::load(
        sandbox.runtime.clone(),
        "test".into(),
        &runtime_fixture(&package_component(&bytes)),
        directory,
    )
    .unwrap();
    // Keep the supplied metadata after production package validation.
    lib.openapi = validate_lib(&bytes).unwrap();
    Arc::new(lib)
}

fn request(method: Method, path: &str) -> Request<AxumBody> {
    Request::builder()
        .method(method)
        .uri(format!("https://alice.dhttp.net{path}"))
        .body(AxumBody::empty())
        .unwrap()
}

async fn status(router: &Router, method: Method, path: &str) -> StatusCode {
    router
        .clone()
        .oneshot(request(method, path))
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn retired_runtime_inspection_routes_are_not_available() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let lib = load(&sandbox, directory.path(), r#"{"/run":{"get":{}}}"#);
    sandbox.insert_lib("demo".into(), lib);
    let router = api_router(&sandbox, crate::test_support::identity::endpoint("alice"));
    for path in [
        "/std/sys/lib/loaded",
        "/std/sys/app/loaded",
        "/std/sys/lib/openapi?name=demo",
        "/std/sys/lib/check",
        "/std/sys/app/check",
    ] {
        for method in [Method::GET, Method::POST] {
            assert_eq!(
                status(&router, method, path).await,
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
    }
    assert!(sandbox.tasks.is_empty());
}

#[tokio::test]
async fn released_profile_gets_select_the_standard_provider_only_with_compat_wire() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let lib = load(
        &sandbox,
        directory.path(),
        r#"{"/profile":{"get":{},"patch":{}}}"#,
    );
    sandbox.insert_lib("dev.genmeta.tech.dhttp.net/std/profile".into(), lib.clone());

    for field in ["nickname", "introduction"] {
        let path = format!("/profile/{field}");
        let target = format!("/std{path}");
        let selected = select_library(&sandbox, &request(Method::GET, &target));
        #[cfg(feature = "compat-wire")]
        {
            let selection = selected.unwrap();
            assert!(Arc::ptr_eq(&selection.lib, &lib));
            assert_eq!(selection.path, path);
        }
        #[cfg(not(feature = "compat-wire"))]
        assert!(matches!(
            selected,
            Err(LibraryRejection::Other(Error::RouteNotFound))
        ));
        assert!(matches!(
            select_library(&sandbox, &request(Method::PATCH, &target)),
            Err(LibraryRejection::Other(Error::RouteNotFound))
        ));
    }
}

#[tokio::test]
async fn lib_dispatch_ignores_manifest_operations_and_namespace_never_falls_through() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let lib = load(
        &sandbox,
        directory.path(),
        r#"{"/run":{"get":{},"post":{}},"/explicit":{"head":{},"options":{}}}"#,
    );
    sandbox.insert_lib("test".into(), lib);
    let router = api_router(&sandbox, crate::test_support::identity::endpoint("alice"));
    for (method, path, expected) in [
        (Method::GET, "/test/run", StatusCode::INTERNAL_SERVER_ERROR),
        (
            Method::PATCH,
            "/test/undeclared/deep?value=a%2Fb",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (Method::GET, "/test", StatusCode::INTERNAL_SERVER_ERROR),
        (Method::GET, "/test/", StatusCode::INTERNAL_SERVER_ERROR),
        (
            Method::POST,
            "/test/run?value=1",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (Method::HEAD, "/test/run", StatusCode::INTERNAL_SERVER_ERROR),
        (
            Method::OPTIONS,
            "/test/run",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            Method::HEAD,
            "/test/explicit",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            Method::OPTIONS,
            "/test/explicit",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ] {
        assert_eq!(status(&router, method, path).await, expected, "{path}");
    }
    for path in ["/std", "/std/missing", "/std/missing/deep"] {
        for method in [Method::GET, Method::POST, Method::HEAD, Method::OPTIONS] {
            assert_eq!(status(&router, method, path).await, StatusCode::NOT_FOUND);
        }
    }
    assert_eq!(
        status(&router, Method::CONNECT, "/test/run").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let router = router.fallback(|| async { StatusCode::IM_A_TEAPOT });
    for path in ["/api/test/run", "/workspace/", "/api/websocket"] {
        assert_eq!(
            status(&router, Method::GET, path).await,
            StatusCode::IM_A_TEAPOT
        );
    }
    assert!(sandbox.tasks.is_empty());
}

#[tokio::test]
async fn lib_paths_are_scoped_to_the_registered_publisher_and_name() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let lib = load(
        &sandbox,
        directory.path(),
        r#"{"/profile":{"get":{},"post":{}},"/workspace/context":{"get":{}}}"#,
    );
    sandbox.insert_lib("publisher.dhttp.net/workspace".into(), lib);
    let router = api_router(&sandbox, crate::test_support::identity::endpoint("alice"));
    for path in [
        "/workspace/profile",
        "/workspace/profile?search=a%2Fb",
        "/workspace/workspace/context",
    ] {
        assert_eq!(
            status(&router, Method::GET, path).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    assert_eq!(
        status(&router, Method::DELETE, "/workspace/profile").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        status(&router, Method::GET, "/std/profile").await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn only_standard_publisher_uses_std_and_other_paths_remain_inside_the_package() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let standard = load(
        &sandbox,
        directory.path(),
        r#"{"/comm/message":{"post":{}}}"#,
    );
    let ordinary = load(
        &sandbox,
        directory.path(),
        r#"{"/std/xxxx":{"post":{}},"/message":{"post":{}}}"#,
    );
    sandbox.insert_lib("std.dhttp.net/message".into(), standard);
    sandbox.insert_lib("alice.dhttp.net/notebook".into(), ordinary);
    let router = api_router(&sandbox, crate::test_support::identity::endpoint("alice"));
    assert_eq!(
        status(&router, Method::POST, "/std/comm/message").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        status(&router, Method::GET, "/std/comm/message").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
    for path in [
        "/notebook/missing",
        "/notebook/message",
        "/notebook/std/xxxx?value=a%2Fb",
    ] {
        assert_eq!(
            status(&router, Method::POST, path).await,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{path}"
        );
        assert_eq!(
            status(&router, Method::GET, path).await,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{path}"
        );
    }
    for path in [
        "/std/message",
        "/std/message/file",
        "/std/comm/message/undeclared",
        "/std/comm/voip",
        "/std/comm/group",
        "/std/xxxx",
        "/std/notebook/std/xxxx",
        "/notebookish/std/xxxx",
        "/message/message",
        "/std/comm/message-other",
        "/std/comm/message-other/deep",
    ] {
        assert_eq!(
            status(&router, Method::POST, path).await,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

#[tokio::test]
async fn standard_lib_selection_uses_declared_paths_and_methods() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let lib = load(
        &sandbox,
        directory.path(),
        r#"{"/comm/group":{"post":{}},"/comm/group/list":{"get":{}}}"#,
    );
    sandbox.insert_lib("dev.genmeta.tech.dhttp.net/conversations".into(), lib);
    let router = api_router(&sandbox, crate::test_support::identity::endpoint("alice"));
    assert_eq!(
        status(&router, Method::POST, "/std/comm/message").await,
        StatusCode::NOT_FOUND
    );
    for (method, path) in [
        (Method::POST, "/std/comm/group?value=a%2Fb"),
        (Method::GET, "/std/comm/group/list"),
    ] {
        assert_eq!(
            status(&router, method, path).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    assert_eq!(
        status(&router, Method::PATCH, "/std/comm/group").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
    for path in [
        "/std/conversations",
        "/std/conversations/comm/group",
        "/std/comm/group/undeclared",
        "/std/comm/group-other",
    ] {
        assert_eq!(
            status(&router, Method::POST, path).await,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

#[tokio::test]
async fn exact_then_narrower_paths_determine_allow_even_when_a_broader_path_accepts_the_method() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let lib = load(
        &sandbox,
        directory.path(),
        r#"{
        "/notes/{section}/{id}":{"patch":{}},
        "/notes/private/{id}":{"get":{}, "put":{}},
        "/notes/private/latest":{"post":{}}
    }"#,
    );
    sandbox.insert_lib("dev.genmeta.tech.dhttp.net/std/notes".into(), lib);
    let router = api_router(&sandbox, crate::test_support::identity::endpoint("alice"));
    for (method, path, allow) in [
        (Method::GET, "/std/notes/private/latest", "POST"),
        (Method::PATCH, "/std/notes/private/one", "GET, PUT"),
        (Method::GET, "/std/notes/all/one", "PATCH"),
    ] {
        let response = router.clone().oneshot(request(method, path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        assert_eq!(response.headers()[http::header::ALLOW], allow);
        assert!(!response.headers().contains_key("version"));
        assert!(!response.headers().contains_key("pishoo-package-version"));
    }
    assert!(sandbox.tasks.is_empty());
}

#[tokio::test]
async fn removed_authorized_provider_cannot_pass_its_decision_to_a_fallback() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let old = load(&sandbox, directory.path(), r#"{"/read":{"get":{}}}"#);
    sandbox.insert_lib("test".into(), old);
    let mut input = request(Method::GET, "/test/read");
    let selected = select_library(&sandbox, &input).unwrap();
    input.extensions_mut().insert(selected);
    sandbox.update_packages(|next| next.remove("test"));
    let response = Sandbox::route_request(
        Arc::new(RwLock::new(sandbox)),
        crate::test_support::identity::endpoint("alice"),
        Router::new(),
        input,
        async |_| panic!("fallback inherited a Lib authorization"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn reviewed_routes_cannot_transfer_access_to_a_replacement() {
    use crate::routes::{ReviewedApp, ReviewedProxy, proxy_pass};

    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let previous = tempfile::tempdir().unwrap();
    let current = tempfile::tempdir().unwrap();
    let mut page = request(Method::GET, "/app/test/");
    page.extensions_mut().insert(ReviewedApp(Arc::new(
        std::fs::File::open(previous.path()).unwrap(),
    )));
    let proxy = |target: &str| crate::setup::ProxyLocation {
        location: "/test/".into(),
        proxy_pass: target.parse::<http::Uri>().unwrap().into_parts(),
    };
    let read = || {
        let mut req = request(Method::GET, "/test/read");
        req.extensions_mut()
            .insert(ReviewedProxy(proxy("http://127.0.0.1:8080")));
        req
    };
    let response = proxy_pass(vec![proxy("http://127.0.0.1:8081")], read()).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    // A deployment can also replace an App directory or shadow a proxy with a Lib.
    let lib = load(&sandbox, current.path(), r#"{"/read":{"get":{}}}"#);
    sandbox.insert_lib("test".into(), lib);
    sandbox.insert_app(
        "test".into(),
        (
            "1.0.0".into(),
            Arc::new(std::fs::File::open(current.path()).unwrap()),
        ),
    );
    let router = api_router(&sandbox, crate::test_support::identity::endpoint("alice"));
    for input in [page, read()] {
        let response = router.clone().oneshot(input).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }
}

#[tokio::test]
async fn standard_routes_follow_replaced_declarations_without_rebuilding_the_router() {
    let sandbox = Arc::new(RwLock::new(Sandbox::new(Arc::new(
        WasmRuntime::new().unwrap(),
    ))));
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = Sandbox::api_router(sandbox.clone(), endpoint.clone(), Router::new());
    let directory = tempfile::tempdir().unwrap();
    let id = "std.dhttp.net/conversations";
    for (path, previous) in [("/rooms/old", "/rooms/new"), ("/rooms/new", "/rooms/old")] {
        let lib = load(
            &sandbox.read().unwrap(),
            directory.path(),
            &format!(r#"{{"{path}":{{"post":{{}}}}}}"#),
        );
        sandbox.write().unwrap().insert_lib(id.into(), lib);
        assert_eq!(
            status(&router, Method::GET, &format!("/std{path}")).await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            status(&router, Method::POST, &format!("/std{previous}")).await,
            StatusCode::NOT_FOUND
        );
    }
    sandbox.write().unwrap().clear_lib();
    assert_eq!(
        status(&router, Method::POST, "/std/rooms/new").await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_loaded_lib_handles_undeclared_operations_without_rebuilding_the_router() {
    let sandbox = Arc::new(RwLock::new(Sandbox::new(Arc::new(
        WasmRuntime::new().unwrap(),
    ))));
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = Sandbox::api_router(sandbox.clone(), endpoint.clone(), Router::new());
    assert_eq!(
        status(&router, Method::PATCH, "/demo/undeclared").await,
        StatusCode::NOT_FOUND
    );
    let directory = tempfile::tempdir().unwrap();
    let lib = load(
        &sandbox.read().unwrap(),
        directory.path(),
        r#"{"/run":{"get":{}}}"#,
    );
    sandbox
        .write()
        .unwrap()
        .insert_lib("publisher.dhttp.net/demo".into(), lib);
    for path in ["/demo", "/demo/", "/demo/undeclared/deep?value=a%2Fb"] {
        let mut request = request(Method::POST, path);
        request.extensions_mut().insert(dhttp::HandshakeSummary {
            alpn: None,
            local: Some(endpoint.local_authority().unwrap().unwrap().clone()),
            remote: None,
        });
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED, "{path}");
        drop(response);
    }
    sandbox.write().unwrap().clear_lib();
    assert_eq!(
        status(&router, Method::PATCH, "/demo/undeclared").await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn routers_keep_their_lib_snapshot() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let old = load(&sandbox, directory.path(), r#"{"/old":{"post":{}}}"#);
    sandbox.insert_lib("test".into(), old);
    let endpoint = crate::test_support::identity::endpoint("alice");
    let old_router = api_router(&sandbox, endpoint.clone());
    let new = load(&sandbox, directory.path(), r#"{"/new":{"post":{}}}"#);
    sandbox.clear_lib();
    sandbox.insert_lib("replacement".into(), new);
    let new_router = api_router(&sandbox, endpoint);
    for (router, present, absent) in [
        (&old_router, "/test/undeclared", "/replacement/undeclared"),
        (&new_router, "/replacement/undeclared", "/test/undeclared"),
    ] {
        assert_eq!(
            status(router, Method::POST, present).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            status(router, Method::POST, absent).await,
            StatusCode::NOT_FOUND
        );
    }
    sandbox.close();
    assert!(sandbox.libs_count() == 0);
}

#[tokio::test]
async fn routed_executions_exceed_four_concurrent_requests_and_reap_after_close() {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let directory = tempfile::tempdir().unwrap();
    let lib = load(&sandbox, directory.path(), r#"{"/run":{"post":{}}}"#);
    sandbox.insert_lib("test".into(), lib);
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = api_router(&sandbox, endpoint.clone());
    assert_eq!(
        status(&router, Method::POST, "/test/run").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(sandbox.tasks.is_empty());
    let local = endpoint.local_authority().unwrap().unwrap();
    let mut responses = Vec::new();
    for index in 0..8 {
        let mut request = request(Method::POST, &format!("/test/run?index={index}"));
        request.extensions_mut().insert(dhttp::HandshakeSummary {
            alpn: None,
            local: Some(local.clone()),
            remote: None,
        });
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        responses.push(response);
    }
    assert_eq!(sandbox.tasks.len(), 8);
    let shutdown = sandbox.close();
    assert_eq!(sandbox.tasks.len(), 8);
    shutdown.wait().await.unwrap();
    assert!(sandbox.tasks.is_empty());
    drop(responses);
}

#[tokio::test]
async fn app_ranges_and_conditions_follow_the_selected_file_including_spa_fallback() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("assets")).unwrap();
    std::fs::write(root.path().join("index.html"), b"0123456789").unwrap();
    std::fs::write(root.path().join("assets/app.js"), b"script").unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.insert_app(
        "alice.dhttp.net/hello".into(),
        (
            "1.0.0".into(),
            Arc::new(std::fs::File::open(root.path()).unwrap()),
        ),
    );
    let router = api_router(
        &sandbox,
        crate::test_support::identity::endpoint("alice.dhttp.net"),
    );
    let initial = router
        .clone()
        .oneshot(request(Method::GET, "/app/hello/"))
        .await
        .unwrap();
    let etag = initial.headers()["etag"].clone();
    for path in [
        "/app/hello/",
        "/app/hello/conversations/bob",
        "/app/hello/groups/sky.lee~%23developer",
        "/app/hello/contacts/zero.ai.dhttp.net",
        "/app/hello/contacts/student%40mit.edu",
        "/app/hello/index.html?view=1",
    ] {
        let mut conditional = request(Method::GET, path);
        conditional
            .headers_mut()
            .insert("if-none-match", etag.clone());
        conditional
            .headers_mut()
            .insert("range", "bytes=99-".parse().unwrap());
        let response = router.clone().oneshot(conditional).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED, "{path}");
        assert_eq!(response.headers()["cache-control"], "private, no-cache");
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        assert!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        let mut ranged = request(Method::GET, path);
        ranged
            .headers_mut()
            .insert("range", "bytes=-3".parse().unwrap());
        let response = router.clone().oneshot(ranged).await.unwrap();
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(response.headers()["content-type"], "text/html");
        assert_eq!(response.headers()["content-range"], "bytes 7-9/10");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "789"
        );
    }
    for (method, path, status) in [
        (Method::GET, "/app/hello", StatusCode::TEMPORARY_REDIRECT),
        (
            Method::GET,
            "/app/hello/assets/missing.js",
            StatusCode::NOT_FOUND,
        ),
        (Method::GET, "/app/hello/missing.js", StatusCode::NOT_FOUND),
        (Method::GET, "/app/hello/missing.css", StatusCode::NOT_FOUND),
        (Method::GET, "/app/hello/missing.png", StatusCode::NOT_FOUND),
        (Method::POST, "/app/hello/", StatusCode::METHOD_NOT_ALLOWED),
        (Method::GET, "/app/absent/", StatusCode::NOT_FOUND),
    ] {
        let mut request = request(method, path);
        request
            .headers_mut()
            .insert("if-none-match", "*".parse().unwrap());
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
}

#[tokio::test]
async fn app_static_gzip_negotiates_a_separate_representation() {
    let root = tempfile::tempdir().unwrap();
    let style = b"body { color: black; }";
    let gzip = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\x4b\xca\x4f\xa9\x54\xa8\x56\x48\xce\xcf\xc9\x2f\xb2\x52\x48\xca\x49\x4c\xce\xb6\x56\xa8\x05\x00\x74\xec\x97\x17\x16\x00\x00\x00";
    for file in ["style.css", "script.js", "module.mjs", "index.html"] {
        std::fs::write(root.path().join(file), style).unwrap();
        std::fs::write(root.path().join(format!("{file}.gz")), gzip).unwrap();
    }
    std::fs::write(root.path().join("standalone.js"), style).unwrap();
    let directory = std::fs::File::open(root.path()).unwrap();
    let serve = |method: Method, file: &str, fields: &[(&str, &str)]| {
        let mut request = request(method, &format!("/app/hello/{file}"));
        for (name, value) in fields {
            request.headers_mut().append(
                http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        app_response(&directory, &format!("/{file}"), &request).unwrap()
    };
    let identity = serve(Method::GET, "style.css", &[]);
    assert_eq!(identity.headers()["vary"], "Accept-Encoding");
    assert!(!identity.headers().contains_key("content-encoding"));
    let identity_tag = identity.headers()["etag"].clone();
    assert_eq!(
        identity.into_body().collect().await.unwrap().to_bytes(),
        &style[..]
    );

    for accept in ["br", "gzip;q=0, *;q=1", "*;q=0", "gzip;q=1.001"] {
        let response = serve(Method::GET, "style.css", &[("accept-encoding", accept)]);
        assert_eq!(response.headers()["vary"], "Accept-Encoding");
        assert!(
            !response.headers().contains_key("content-encoding"),
            "{accept}"
        );
        assert_eq!(response.headers()["etag"], identity_tag);
    }
    for file in ["index.html", "standalone.js"] {
        let response = serve(Method::HEAD, file, &[("accept-encoding", "gzip")]);
        assert!(
            !response.headers().contains_key("content-encoding"),
            "{file}"
        );
        assert!(!response.headers().contains_key("vary"), "{file}");
    }
    for file in ["script.js", "module.mjs"] {
        let response = serve(Method::HEAD, file, &[("accept-encoding", "*;q=0.001")]);
        assert_eq!(response.headers()["content-encoding"], "gzip", "{file}");
        assert_eq!(response.headers()["vary"], "Accept-Encoding", "{file}");
    }

    let compressed = serve(
        Method::GET,
        "style.css",
        &[
            ("accept-encoding", "br, *;q=0"),
            ("accept-encoding", "GZip; Q=0.50"),
        ],
    );
    assert_eq!(compressed.status(), StatusCode::OK);
    assert_eq!(compressed.headers()["content-type"], "text/css");
    assert_eq!(compressed.headers()["content-encoding"], "gzip");
    assert_eq!(compressed.headers()["cache-control"], "private, no-cache");
    let tag = compressed.headers()["etag"].clone();
    assert_ne!(tag, identity_tag);
    assert_eq!(
        compressed.into_body().collect().await.unwrap().to_bytes(),
        &gzip[..]
    );

    let conditional = serve(
        Method::GET,
        "style.css",
        &[
            ("accept-encoding", "gzip"),
            ("if-none-match", tag.to_str().unwrap()),
        ],
    );
    assert_eq!(conditional.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        conditional.headers()["content-length"],
        gzip.len().to_string()
    );
    assert_eq!(conditional.headers()["content-encoding"], "gzip");
    assert_eq!(conditional.headers()["vary"], "Accept-Encoding");
    assert!(
        conditional
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    for (field, value, status, body) in [
        (
            "range",
            "bytes=0-3",
            StatusCode::PARTIAL_CONTENT,
            &style[..4],
        ),
        (
            "if-range",
            tag.to_str().unwrap(),
            StatusCode::OK,
            &style[..],
        ),
    ] {
        let response = serve(
            Method::GET,
            "style.css",
            &[("accept-encoding", "gzip"), (field, value)],
        );
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()["vary"], "Accept-Encoding");
        assert!(!response.headers().contains_key("content-encoding"));
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            body
        );
    }

    let head = serve(
        Method::HEAD,
        "style.css",
        &[("accept-encoding", "gzip"), ("range", "bytes=0-3")],
    );
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()["content-encoding"], "gzip");
    assert_eq!(head.headers()["content-length"], gzip.len().to_string());
    assert!(
        head.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

#[tokio::test]
async fn app_static_files_are_read_on_demand_and_open_responses_survive_replacement() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("assets")).unwrap();
    std::fs::write(directory.path().join("index.html"), b"first page").unwrap();
    std::fs::write(directory.path().join("assets/app.js"), b"first script").unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.insert_app(
        "alice.dhttp.net/hello".into(),
        (
            "1.0.0".into(),
            Arc::new(std::fs::File::open(directory.path()).unwrap()),
        ),
    );
    let router = api_router(
        &sandbox,
        crate::test_support::identity::endpoint("alice.dhttp.net"),
    );
    let old_response = router
        .clone()
        .oneshot(request(Method::GET, "/app/hello/assets/app.js"))
        .await
        .unwrap();
    std::fs::write(directory.path().join("assets/new.js"), b"new script").unwrap();
    std::fs::rename(
        directory.path().join("assets/new.js"),
        directory.path().join("assets/app.js"),
    )
    .unwrap();
    assert_eq!(
        old_response.into_body().collect().await.unwrap().to_bytes(),
        "first script"
    );
    let response = router
        .clone()
        .oneshot(request(Method::GET, "/app/hello/assets/app.js"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "private, no-cache");
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "new script"
    );
    std::fs::write(directory.path().join("index.html"), b"new page").unwrap();
    let response = router
        .clone()
        .oneshot(request(Method::GET, "/app/hello/conversations/bob"))
        .await
        .unwrap();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "new page"
    );
    let response = router
        .clone()
        .oneshot(request(Method::HEAD, "/app/hello/"))
        .await
        .unwrap();
    assert_eq!(response.headers()["content-length"], "8");
    assert!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    let response = router
        .clone()
        .oneshot(request(Method::GET, "/app/hello?tab=1"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(response.headers()["location"], "/app/hello/?tab=1");
    for path in [
        "/app/hello/assets/missing.js",
        "/app/hello/%2e%2e/secret",
        "/app/hello/%252e%252e/secret",
        "/app/unregistered/",
    ] {
        assert_eq!(
            status(&router, Method::GET, path).await,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    assert_eq!(
        status(&router, Method::POST, "/app/hello/").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.js"), b"private").unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret.js"),
        directory.path().join("assets/link.js"),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), directory.path().join("escape")).unwrap();
    for path in ["/app/hello/assets/link.js", "/app/hello/escape/secret.js"] {
        assert_eq!(
            status(&router, Method::GET, path).await,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    std::fs::remove_file(directory.path().join("assets/app.js")).unwrap();
    assert_eq!(
        status(&router, Method::GET, "/app/hello/assets/app.js").await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn hierarchical_app_routes_keep_the_full_name_for_pages_assets_and_redirects() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("assets")).unwrap();
    std::fs::write(root.path().join("index.html"), b"dashboard").unwrap();
    std::fs::write(root.path().join("assets/app.js"), b"script").unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.insert_app(
        "alice.dhttp.net/live/dashboard".into(),
        (
            "1.0.0".into(),
            Arc::new(std::fs::File::open(root.path()).unwrap()),
        ),
    );
    let router = api_router(
        &sandbox,
        crate::test_support::identity::endpoint("alice.dhttp.net"),
    );
    let redirect = router
        .clone()
        .oneshot(request(Method::GET, "/app/live/dashboard?tab=1"))
        .await
        .unwrap();
    assert_eq!(redirect.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(redirect.headers()["location"], "/app/live/dashboard/?tab=1");
    for (path, expected) in [
        ("/app/live/dashboard/", &b"dashboard"[..]),
        ("/app/live/dashboard/settings/profile", &b"dashboard"[..]),
        ("/app/live/dashboard/assets/app.js", &b"script"[..]),
    ] {
        let response = router
            .clone()
            .oneshot(request(Method::GET, path))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            expected
        );
    }
    for path in [
        "/app/live/",
        "/app/live/dashboard-other/",
        "/app/dashboard/",
    ] {
        assert_eq!(
            router
                .clone()
                .oneshot(request(Method::GET, path))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn friend_default_follows_registered_routes_and_current_contact() {
    use crate::routes::{access_router, authorize, normalize_uri};
    use access_control::{AccessService, Effect, Grantee, SubjectId};
    let root = tempfile::tempdir().unwrap();
    let mut routes = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    for (name, paths) in [
        ("calendar", r#"{"/calendar/event/list":{"get":{}}}"#),
        (
            "comm/message",
            r#"{"/comm/message/{conversation}":{"post":{},"get":{}}}"#,
        ),
    ] {
        let id = format!("dev.genmeta.tech.dhttp.net/std/{name}");
        let mut lib = load(&routes, root.path(), paths);
        Arc::get_mut(&mut lib).unwrap().id = id.clone();
        routes.insert_lib(id, lib);
    }
    // No permission groups or application-specific host configuration.
    let third_party = "alice.dhttp.net/suite/notes";
    let mut lib = load(
        &routes,
        root.path(),
        r#"{"/entry/{id}":{"get":{},"delete":{}},"/entry/list":{"get":{}},"/trail/":{"get":{}}}"#,
    );
    Arc::get_mut(&mut lib).unwrap().id = third_party.into();
    routes.insert_lib(third_party.into(), lib);
    routes.insert_app(
        third_party.into(),
        (
            "1.0.0".into(),
            Arc::new(std::fs::File::open(root.path()).unwrap()),
        ),
    );
    let routes = Arc::new(std::sync::RwLock::new(routes));
    let authority = |name: &str| {
        crate::test_support::identity::endpoint(name)
            .local_authority()
            .unwrap()
            .unwrap()
            .clone()
    };
    let owner = authority("usopp.li.dhttp.net");
    let peer = authority("zero.ai.dhttp.net");
    let subject = |identity: &dhttp::LocalAuthority| {
        SubjectId::parse(&crate::routes::agents::subject(identity).unwrap()).unwrap()
    };
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../../../../src/setup/sql/identity.sql"))
        .unwrap();
    let access = Arc::new(
        AccessService::from_connection(db, owner.name(), subject(&owner), Default::default())
            .unwrap(),
    );
    let mut native = crate::routes::api::Catalog::default();
    native.native(
        "/native/{resource}",
        "post",
        crate::routes::api::Authorization::Acl,
        "Submit",
    );
    native.native(
        "/native/config",
        "post",
        crate::routes::api::Authorization::Owner,
        "Configure",
    );
    native.native(
        "/std/forward/{*path}",
        "any",
        crate::routes::api::Authorization::Acl,
        "Forward",
    );
    let proxies = Arc::new(std::sync::RwLock::new(vec![crate::setup::ProxyLocation {
        location: "/demo/".into(),
        proxy_pass: "http://127.0.0.1:8888"
            .parse::<http::Uri>()
            .unwrap()
            .into_parts(),
    }]));
    let router = access_router(&mut native, access.clone())
        .fallback(axum::routing::any(|req: Request<AxumBody>| async move {
            if req.uri().path().starts_with("/app/") {
                assert!(
                    req.extensions()
                        .get::<crate::routes::ReviewedApp>()
                        .is_some()
                );
            } else if req.uri().path().starts_with("/demo/") {
                assert!(
                    req.extensions()
                        .get::<crate::routes::ReviewedProxy>()
                        .is_some()
                );
            } else if !req.uri().path().starts_with("/native/")
                && !req.uri().path().starts_with("/std/forward/")
            {
                assert!(req.extensions().get::<SelectedLibrary>().is_some());
            }
            axum::Json(serde_json::json!({"items":["calendar result"]}))
        }))
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ))
        .layer(axum::Extension(routes.clone()))
        .layer(axum::Extension(crate::routes::HostRoutes {
            native: Arc::new(native),
            proxies: proxies.clone(),
        }))
        .layer(axum::middleware::from_fn(normalize_uri));
    let send = |method: Method, path: &str, version: Option<&str>| {
        let mut req = request(method, path);
        req.extensions_mut().insert(peer.clone());
        if let Some(v) = version {
            req.headers_mut()
                .insert("accept-version", v.parse().unwrap());
        }
        router.clone().oneshot(req)
    };
    let decide = |location: &str| {
        router.clone().oneshot(
            Request::patch(location)
                .extension(owner.clone())
                .header("content-type", "application/json")
                .body(AxumBody::from(r#"{"action":"allow","remember":false}"#))
                .unwrap(),
        )
    };
    let calendar = "/std/calendar/event/list";
    assert_eq!(
        send(Method::GET, calendar, None).await.unwrap().status(),
        403
    );
    for status in ["recipient", "applicant", "expired", "rejected", "active"] {
        access.change_contact(peer.name(), |db| -> std::result::Result<_,access_control::Error>{
            db.execute("INSERT OR REPLACE INTO contact(name,subject_id,status,expired_after,created_at,updated_at)
                VALUES(?1,?2,?3,1,1,1)",[peer.name(),subject(&peer).as_str(),status])?;
            Ok(((),Some(subject(&peer))))
        }).await.unwrap();
        if status != "active" {
            assert_eq!(
                send(Method::GET, calendar, None).await.unwrap().status(),
                403
            );
        }
    }
    for (method, path) in [
        (Method::GET, "/std/calendar/event/123"),
        (Method::PUT, calendar),
        (Method::GET, "/app/suite/missing/"),
        (Method::POST, "/app/suite/notes/"),
        (Method::GET, "/suite/notes/not-declared"),
        (Method::GET, "/suite/notes/trail"),
        (Method::DELETE, "/suite/notes/entry/list"),
        (Method::POST, "/native/config"),
        (Method::GET, "/native/missing"),
        (Method::GET, "/std/acl/review/999"),
    ] {
        assert_eq!(
            send(method, path, None).await.unwrap().status(),
            403,
            "{path}"
        );
    }
    access
        .set_rule(
            access_control::Method::Unspecified,
            "/",
            Effect::Deny,
            Grantee::All,
        )
        .await
        .unwrap();
    assert_eq!(
        send(Method::GET, calendar, Some("=2.0.0"))
            .await
            .unwrap()
            .status(),
        403
    );
    access
        .remove_rule(access_control::Method::Unspecified, "/", Grantee::All)
        .await
        .unwrap();
    assert_eq!(
        send(Method::GET, calendar, Some("=2.0.0"))
            .await
            .unwrap()
            .status(),
        406
    );
    assert!(access.list_pending_reviews().await.unwrap().is_empty());
    // The same decision and consumption path applies to dynamically mounted Apps,
    // custom Lib methods, native ACL operations, forwarding and configured proxies.
    for (method, path) in [
        (Method::GET, "/app/suite/notes/"),
        (Method::DELETE, "/suite/notes/entry/42"),
        (Method::GET, "/suite/notes/trail/"),
        (Method::POST, "/native/record"),
        (Method::GET, "/std/forward/zero.ai/std/calendar/event/list"),
        (Method::POST, "/demo/run"),
        (Method::POST, "/std/comm/message/zero.ai~%23work"),
    ] {
        let response = send(method.clone(), path, None).await.unwrap();
        assert_eq!(response.status(), 202, "{path}");
        let location = &response.headers()["location"];
        if path.starts_with("/app/") {
            let head = send(Method::HEAD, "/app/suite/notes/assets/main.js", None)
                .await
                .unwrap();
            assert_eq!(head.headers()["location"], *location);
            let pending = access.list_pending_reviews().await.unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].api, "/app/suite/notes");
            assert_eq!(pending[0].method, "GET");
        }
        assert_eq!(
            decide(location.to_str().unwrap()).await.unwrap().status(),
            204,
            "{path}"
        );
        assert_eq!(
            send(method, path, None).await.unwrap().status(),
            200,
            "{path}"
        );
    }
    // The approval list itself is ACL-controlled. An explicit deny still wins.
    let inbox = "/std/acl/review/list";
    access
        .set_rule(
            access_control::Method::Unspecified,
            inbox,
            Effect::Deny,
            Grantee::All,
        )
        .await
        .unwrap();
    assert_eq!(send(Method::GET, inbox, None).await.unwrap().status(), 403);
    access
        .remove_rule(access_control::Method::Unspecified, inbox, Grantee::All)
        .await
        .unwrap();
    let approval = send(Method::GET, inbox, None).await.unwrap();
    assert_eq!(approval.status(), 202);
    assert_eq!(
        decide(approval.headers()["location"].to_str().unwrap())
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(send(Method::GET, inbox, None).await.unwrap().status(), 200);
    let first = send(Method::GET, calendar, None).await.unwrap();
    assert_eq!(first.status(), 202);
    let location = first.headers()["location"].to_str().unwrap();
    let again = send(Method::GET, "/std/calendar/event/list?from=1&to=2", None)
        .await
        .unwrap();
    assert_eq!(again.headers()["location"], location);
    let items = access.list_pending_reviews().await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].reason, "friend_default");
    access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/std/acl/review",
            Effect::Review,
            Grantee::Named,
        )
        .await
        .unwrap();
    assert_eq!(
        send(Method::GET, location, None).await.unwrap().status(),
        403
    );
    assert_eq!(access.list_pending_reviews().await.unwrap().len(), 1);
    access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/std/acl/review",
            Effect::Allow,
            Grantee::Named,
        )
        .await
        .unwrap();
    assert_eq!(decide(location).await.unwrap().status(), 204);
    assert_eq!(
        send(Method::GET, location, None).await.unwrap().status(),
        200
    );
    let data = send(Method::GET, calendar, None).await.unwrap();
    assert_eq!(data.status(), 200);
    let bytes = axum::body::to_bytes(data.into_body(), 1024).await.unwrap();
    assert_eq!(&bytes[..], br#"{"items":["calendar result"]}"#);
    assert_eq!(
        send(Method::GET, calendar, None).await.unwrap().status(),
        202
    );
    let dm = send(Method::POST, "/std/comm/message/zero.ai.dhttp.net", None)
        .await
        .unwrap();
    assert_eq!(dm.status(), 202);
    assert!(
        access
            .list_pending_reviews()
            .await
            .unwrap()
            .iter()
            .any(|item| item.api == "/std/comm/message/zero.ai")
    );
    let app = send(Method::GET, "/app/suite/notes/", None).await.unwrap();
    let proxy = send(Method::POST, "/demo/run", None).await.unwrap();
    proxies.write().unwrap().clear();
    routes.write().unwrap().clear_lib();
    for response in [app, proxy] {
        assert_eq!(
            decide(response.headers()["location"].to_str().unwrap())
                .await
                .unwrap()
                .status(),
            409
        );
    }
    assert_eq!(
        decide(dm.headers()["location"].to_str().unwrap())
            .await
            .unwrap()
            .status(),
        409
    );
}
