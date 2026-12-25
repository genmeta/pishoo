//! Real component coverage for WIT 1.0 identity, standard HTTP, and CLI run.
use serde_json::{Value, json};

use super::*;
use crate::test_support::credentials;

fn endpoint() -> dhttp::Endpoint {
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
    dhttp::Endpoint::from(
        qbase::endpoint::Endpoint::new(
            name,
            vec![cert.der().clone()],
            qtls::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            vec![1],
        )
        .unwrap(),
    )
}

pub(super) fn host_lib(directory: &Path) -> Arc<Lib> {
    load(
        include_bytes!("../../../../fixtures/pishoo-host-client.wasm"),
        directory,
    )
}

async fn native(endpoint: &dhttp::Endpoint) -> (Arc<access_control::AccessService>, axum::Router) {
    let access = Arc::new(
        crate::test_support::access(
            "sqlite::memory:",
            endpoint.name().unwrap(),
            &access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
        )
        .await
        .unwrap(),
    );
    let api = axum::Router::new()
        .route(
            "/std/native",
            axum::routing::get(|| async { "native response" }),
        )
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            crate::routes::authorize,
        ));
    (access, api)
}

#[tokio::test]
async fn wasi_outgoing_streams_finite_responses_and_respects_idle_deadlines() {
    use wasmtime_wasi_http::WasiHttpHooks;
    let endpoint = endpoint();
    let (_access, _) = native(&endpoint).await;
    tokio::time::pause();
    for (accept, content_type, large, delay, expected) in [
        ("text/event-stream", "text/event-stream", false, 35, true),
        ("application/json", "application/json", true, 18, true),
        (
            "text/event-stream;q=0",
            "text/event-stream",
            false,
            35,
            false,
        ),
        ("text/event-stream", "application/json", false, 35, false),
    ] {
        let api=axum::Router::new().route("/std/native",axum::routing::get(move || async move {
            let frames=async_stream::stream! {
                if large {
                    for _ in 0..3 {
                        yield Ok::<_,std::io::Error>(http_body::Frame::data(Bytes::from(vec![b'x';8*1024*1024])));
                    }
                } else {
                    yield Ok::<_,std::io::Error>(http_body::Frame::data(Bytes::from_static(b":\n\n")));
                }
                tokio::time::sleep(Duration::from_secs(delay)).await;
                yield Ok(http_body::Frame::data(Bytes::from_static(b"data: done\n\n")));
            };
            http::Response::builder().header(http::header::CONTENT_TYPE,content_type)
                .body(axum::body::Body::new(StreamBody::new(Box::pin(frames)))).unwrap()
        }));
        let mut outgoing = Outgoing::Granted {
            invocation: None,
            profile: None,
            source: None,
            endpoint: endpoint.clone(),

            api,
        };
        let request = Request::get("https://~/std/native")
            .header(http::header::ACCEPT, accept)
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
            .unwrap();
        let (response, _completion) =
            Box::into_pin(outgoing.send_request(request, None, Box::new(async { Ok(()) })))
                .await
                .unwrap();
        let result = response.into_body().collect().await;
        assert_eq!(
            result.is_ok(),
            expected,
            "{accept}, {content_type}, large={large}"
        );
    }
}

#[tokio::test]
async fn local_service_admission_requires_two_standard_libs_and_keeps_version_pins() {
    use tower::ServiceExt;
    let root = tempfile::tempdir().unwrap();
    let endpoint = endpoint();
    let (access, _) = native(&endpoint).await;
    let mut state = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let mut legacy = host_lib(&root.path().join("legacy"));
    Arc::get_mut(&mut legacy).unwrap().id = id.into();
    Arc::get_mut(&mut legacy).unwrap().openapi = serde_json::from_value(json!({
        "openapi":"3.1.0","info":{"title":"Message","version":"2.0.0"},
        "paths":{"/comm/message/list":{"get":{}}},"x-pishoo-service-authorization":true
    }))
    .unwrap();
    let mut current = host_lib(&root.path().join("current"));
    Arc::get_mut(&mut current).unwrap().id = id.into();
    Arc::get_mut(&mut current).unwrap().openapi = serde_json::from_value(json!({
        "openapi":"3.1.0","info":{"title":"Message","version":"3.0.0"},
        "paths":{
            "/comm/message/list":{"get":{}},
            "/comm/message/{topic}/photo":{"get":{},"post":{},"put":{},"patch":{},"delete":{}}
        }
    }))
    .unwrap();
    // A dependency can select a nondefault release. An older provider's
    // service authorization extension must never confer trust on its caller.
    for lib in [&legacy, &current] {
        state.put(
            id,
            &lib.openapi.info.version,
            "2.0.0",
            ReleaseSlot {
                lib: Some(lib.clone()),
                ..Default::default()
            },
        );
    }
    let mut other = host_lib(&root.path().join("other"));
    Arc::get_mut(&mut other).unwrap().id = "dev.example.dhttp.net/example/other".into();
    state.insert_lib(other.id.clone(), other);
    let sandbox = Arc::new(RwLock::new(state));
    let router = axum::Router::new()
        .fallback(axum::routing::any(
            |request: Request<axum::body::Body>| async move {
                assert!(!request.headers().contains_key("pishoo-source-lib"));
                let provider = request.extensions().get::<AuthorizedProvider>().unwrap();
                provider.0.openapi.info.version.clone()
            },
        ))
        .layer(axum::middleware::from_fn_with_state(
            access,
            crate::routes::authorize,
        ));
    let source = |name: &str, package: &str, pin: Option<&str>| {
        let mut lib = host_lib(&root.path().join(name));
        let caller = Arc::get_mut(&mut lib).unwrap();
        caller.id = package.into();
        if let Some(pin) = pin {
            caller
                .dependencies
                .insert("std/comm/message".into(), (id.into(), pin.into()));
        }
        lib
    };
    let group = source(
        "group",
        "dev.genmeta.tech.dhttp.net/std/comm/group",
        Some("=3.0.0"),
    );
    let calendar = source("calendar", "std.dhttp.net/std/calendar", None);
    let ordinary = source("ordinary", "dev.example.dhttp.net/example/source", None);
    let forged = source(
        "forged",
        "dev.example.dhttp.net/std/comm/group",
        Some("=3.0.0"),
    );
    let untrusted_name = source("app", "dev.genmeta.tech.dhttp.net/example", Some("=3.0.0"));
    let list = "/std/comm/message/list?channel=example";
    let photo = "/std/comm/message/genmeta/photo";
    for (caller, method, path, version, expected) in [
        (Some(&calendar), "GET", list, None, 200),
        (Some(&group), "GET", photo, None, 200),
        (Some(&group), "POST", photo, None, 200),
        (Some(&group), "PUT", photo, None, 200),
        (Some(&group), "PATCH", photo, None, 200),
        (Some(&group), "DELETE", photo, None, 200),
        (Some(&calendar), "POST", photo, Some("=3.0.0"), 200),
        (Some(&group), "GET", photo, Some("=2.0.0"), 409),
        (Some(&group), "DELETE", photo, Some("=2.0.0"), 409),
        (Some(&group), "PATCH", photo, Some("bad"), 400),
        (Some(&ordinary), "GET", list, None, 403),
        (Some(&ordinary), "POST", photo, Some("=3.0.0"), 403),
        (Some(&forged), "GET", photo, None, 403),
        (Some(&forged), "POST", photo, None, 403),
        (Some(&untrusted_name), "POST", photo, None, 403),
        (None, "GET", list, None, 403),
        (None, "DELETE", photo, Some("=3.0.0"), 403),
        (Some(&group), "POST", "/example/other/read", None, 403),
        (Some(&group), "POST", crate::package::DEPLOY_PATH, None, 403),
        (
            Some(&calendar),
            "PUT",
            "/std/acl/rule/bob.dhttp.net/GET/std/comm/message/list",
            None,
            403,
        ),
    ] {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("https://alice.dhttp.net{path}"))
            .header("pishoo-source-lib", &group.id)
            .extension(dhttp::HandshakeSummary {
                alpn: None,
                local: Some(endpoint.local_authority().unwrap().unwrap()),
                remote: None,
            })
            .extension(endpoint.clone())
            .extension(sandbox.clone());
        if let Some(version) = version {
            builder = builder.header(crate::test_support::SELECT_VERSION, version);
        }
        if let Some(caller) = caller {
            builder = builder.extension(caller.clone());
        }
        let request = builder.body(axum::body::Body::empty()).unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status().as_u16(),
            expected,
            "{:?} {method} {path} {version:?}",
            caller.map(|c| &c.id)
        );
        if expected == 200 {
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes, if path == list { "2.0.0" } else { "3.0.0" });
        }
    }

    // Access probes check the visitor's ACL even between two trusted Libs.
    let local = || dhttp::HandshakeSummary {
        alpn: None,
        local: Some(endpoint.local_authority().unwrap().unwrap()),
        remote: None,
    };
    let probe = Request::get(list)
        .extension(local())
        .extension(endpoint.clone())
        .extension(sandbox.clone())
        .extension(current)
        .header("pishoo-check-access", "1")
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(router.clone().oneshot(probe).await.unwrap().status(), 403);

    // A delegated call needs a current appointment even on the local hop.
    let profile = crate::identity::IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let delegated = Request::post(photo)
        .extension(local())
        .extension(endpoint)
        .extension(sandbox)
        .extension(group)
        .extension(profile)
        .extension(crate::routes::signatures::Verified(
            json!({"appointment_id":"inactive"}),
        ))
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(router.oneshot(delegated).await.unwrap().status(), 403);
}

#[tokio::test]
async fn host_identity_is_a_real_component_import_and_anonymous_has_no_caller() {
    let root = tempfile::tempdir().unwrap();
    let lib = host_lib(root.path());
    let endpoint = endpoint();
    let tasks = TaskTracker::new();
    let invocation = Invocation::new(
        lib,
        endpoint.clone(),
        &dhttp::HandshakeSummary {
            alpn: None,
            local: Some(endpoint.local_authority().unwrap().unwrap().clone()),
            remote: None,
        },
        tasks.clone(),
        Outgoing::Denied,
    )
    .unwrap();
    let response = invocation
        .execute(request("/identity", empty()))
        .await
        .unwrap();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"local":["alice.dhttp.net","a".repeat(64)],"caller":null,"delegated":false})
    );
    reaped(&tasks).await;
}

#[tokio::test]
async fn local_http_keeps_anonymous_authorization_and_cli_run_uses_native_owner() {
    let root = tempfile::tempdir().unwrap();
    let lib = host_lib(root.path());
    let endpoint = endpoint();
    let (_access, api) = native(&endpoint).await;
    let tasks = TaskTracker::new();
    let invocation = Invocation::new(
        lib.clone(),
        endpoint.clone(),
        &dhttp::HandshakeSummary {
            alpn: None,
            local: Some(endpoint.local_authority().unwrap().unwrap().clone()),
            remote: None,
        },
        tasks.clone(),
        Outgoing::Granted {
            invocation: None,
            profile: None,
            source: None,
            endpoint: endpoint.clone(),

            api: api.clone(),
        },
    )
    .unwrap();
    let response = invocation
        .execute(request("/outgoing", empty()))
        .await
        .unwrap();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"error":"status 403"})
    );
    Invocation::run(
        lib,
        endpoint.clone(),
        tasks.clone(),
        Outgoing::Granted {
            invocation: None,
            profile: None,
            source: None,
            endpoint,

            api,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        rusqlite::Connection::open(root.path().join("database"))
            .unwrap()
            .query_row("SELECT body FROM cli_result", [], |row| row
                .get::<_, Vec<u8>>(0))
            .unwrap(),
        b"native response"
    );
    reaped(&tasks).await;
}

#[tokio::test]
async fn cli_run_without_outgoing_grant_fails_and_leaves_no_work() {
    let root = tempfile::tempdir().unwrap();
    let tasks = TaskTracker::new();
    assert!(
        Invocation::run(
            host_lib(root.path()),
            endpoint(),
            tasks.clone(),
            Outgoing::Denied
        )
        .await
        .is_err()
    );
    assert!(!root.path().join("database").exists());
    reaped(&tasks).await;
}

#[tokio::test]
#[ignore = "run alone: requires OpenSSL/UDP and owns global TLS/DNS/DHTTP_HOME"]
async fn host_client_real_dhttp_transport_uses_endpoint_credentials() {
    use dhttp::resolve::{EndpointAddr, Family, Resolve, ResolveFuture, Source};
    use futures::{FutureExt, StreamExt};
    #[derive(Debug)]
    struct Peer(EndpointAddr);
    impl std::fmt::Display for Peer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("WASI peer")
        }
    }

    impl qdns::Publish for Peer {
        fn publish(&self, _: &mut dyn Iterator<Item = EndpointAddr>) -> qdns::PublishFuture<'_> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    impl Resolve for Peer {
        fn lookup<'a>(&'a self, _: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
            async move { Ok(futures::stream::iter([(Source::System, self.0)]).boxed()) }.boxed()
        }
    }
    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[
            ("alice", "alice.dhttp.net"),
            ("receiver", "receiver.dhttp.net"),
        ],
    );
    let previous = std::env::var_os("DHTTP_HOME");
    unsafe {
        std::env::set_var("DHTTP_HOME", root.path());
    }
    let _environment = scopeguard::guard(previous, |value| unsafe {
        match value {
            Some(value) => std::env::set_var("DHTTP_HOME", value),
            None => std::env::remove_var("DHTTP_HOME"),
        }
    });
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let peer = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(peer.socket().address());

    qdns::NameService::add(Arc::new(Peer(address)));
    let endpoint = crate::test_support::identity::load("alice").await.unwrap();
    let receiver = crate::test_support::identity::load("receiver")
        .await
        .unwrap();
    let local = endpoint.local_authority().unwrap().unwrap();
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
        .unwrap();
    let expected_hash = ski.owner_hash().as_str().to_owned();
    let _access = Arc::new(
        crate::test_support::access(
            "sqlite::memory:",
            endpoint.name().unwrap(),
            &access_control::SubjectId::parse(&expected_hash).unwrap(),
        )
        .await
        .unwrap(),
    );
    let listener = receiver
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(|request: Request<Body>| async move {
                assert_eq!(request.uri().path(), "/std/native");
                let remote = request
                    .extensions()
                    .get::<dhttp::HandshakeSummary>()
                    .unwrap()
                    .remote
                    .as_ref()
                    .unwrap();
                let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(
                    remote.certificates(),
                )
                .unwrap();
                Ok::<_, std::convert::Infallible>(http::Response::new(axum::body::Body::from(
                    json!({"name":remote.name(), "hash":ski.owner_hash().as_str()}).to_string(),
                )))
            }),
        )
        .unwrap();
    let _listener = listener;
    let tasks = TaskTracker::new();
    let lib = host_lib(&root.path().join("component-db"));
    let invocation = Invocation::new(
        lib,
        endpoint.clone(),
        &dhttp::HandshakeSummary {
            alpn: None,
            local: Some(local.clone()),
            remote: None,
        },
        tasks.clone(),
        Outgoing::Granted {
            invocation: None,
            profile: None,
            source: None,
            endpoint: endpoint.clone(),

            api: axum::Router::new(),
        },
    )
    .unwrap();
    let mut request = request("/outgoing", empty());
    request
        .headers_mut()
        .insert("x-target", "receiver.dhttp.net".parse().unwrap());
    let response = invocation.execute(request).await.unwrap();
    let document: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let delivered: Value = serde_json::from_str(document["ok"].as_str().unwrap()).unwrap();
    assert_eq!(
        delivered,
        json!({"name":"alice.dhttp.net","hash":expected_hash})
    );
    reaped(&tasks).await;
}

#[tokio::test]
async fn granted_http_streams_before_upload_eof_and_checks_local_certificate_sequence() {
    use wasmtime_wasi_http::{RequestOptions, WasiHttpHooks};
    let endpoint = endpoint();
    let (_access, _) = native(&endpoint).await;
    let api = axum::Router::new().route(
        "/echo",
        axum::routing::post(|request: axum::extract::Request| async move {
            http::Response::new(request.into_body())
        }),
    );
    let mut outgoing = Outgoing::Granted {
        invocation: None,
        profile: None,
        source: None,
        endpoint,

        api,
    };
    let config = || {
        Some(RequestOptions {
            connect_timeout: Some(Duration::from_secs(5)),
            first_byte_timeout: Some(Duration::from_secs(5)),
            between_bytes_timeout: Some(Duration::from_secs(5)),
        })
    };
    let (sender, body) = upload();
    let request = Request::post("https://~/echo")
        .body(
            body.map_err(|e| wasmtime_wasi_http::Error::InternalError(Some(e.to_string())))
                .boxed_unsync(),
        )
        .unwrap();
    let future = outgoing.send_request(request, config(), Box::new(async { Ok(()) }));
    let (mut response, _completion) =
        tokio::time::timeout(Duration::from_secs(5), Box::into_pin(future))
            .await
            .unwrap()
            .unwrap();
    sender
        .send(Ok(Frame::data(Bytes::from_static(b"first chunk"))))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), response.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap(),
        "first chunk"
    );
    assert!(!sender.is_closed());
    drop(sender);
    assert!(response.body_mut().frame().await.is_none());
    for sequence in [1, 65536, 2147483647] {
        let request = Request::post(format!("https://~:{sequence}/echo"))
            .body(
                http_body_util::Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
            .unwrap();
        assert!(matches!(
            Box::into_pin(outgoing.send_request(request, config(), Box::new(async { Ok(()) })))
                .await,
            Err(wasmtime_wasi_http::Error::TlsCertificateError)
        ));
    }
}

#[tokio::test]
async fn cli_run_deadline_cancels_and_reaps_the_store_task() {
    let root = tempfile::tempdir().unwrap();
    let endpoint = endpoint();
    let (_access, _) = native(&endpoint).await;
    let api = axum::Router::new().route(
        "/std/native",
        axum::routing::get(|| async { std::future::pending::<&'static str>().await }),
    );
    let tasks = TaskTracker::new();
    tokio::time::pause();
    let result = Invocation::run(
        host_lib(root.path()),
        endpoint.clone(),
        tasks.clone(),
        Outgoing::Granted {
            invocation: None,
            profile: None,
            source: None,
            endpoint,

            api,
        },
    )
    .await;
    assert!(matches!(result, Err(Error::Deadline)));
    assert!(tasks.is_empty());
    reaped(&tasks).await;
}

#[tokio::test]
async fn outgoing_respects_review_first_byte_timeout_and_separate_body_idle_timeout() {
    use wasmtime_wasi_http::{Error as HttpError, RequestOptions, WasiHttpHooks};
    let endpoint = endpoint();
    let (_access, _) = native(&endpoint).await;
    // SQLite initializes on worker threads; freeze time only after its pool is ready.
    tokio::time::pause();
    let api = axum::Router::new().route(
        "/wait",
        axum::routing::get(|| async {
            tokio::time::sleep(Duration::from_secs(16)).await;
            let frames =
                futures::stream::pending::<std::result::Result<Frame<Bytes>, std::io::Error>>();
            http::Response::new(axum::body::Body::new(StreamBody::new(frames)))
        }),
    );
    let mut outgoing = Outgoing::Granted {
        invocation: None,
        profile: None,
        source: None,
        endpoint,

        api,
    };
    let request = Request::get("https://~/wait")
        .header("if-reviewed", "waiting")
        .body(
            http_body_util::Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap();
    let options = RequestOptions {
        connect_timeout: None,
        first_byte_timeout: Some(Duration::from_secs(40)),
        between_bytes_timeout: None,
    };
    let started = tokio::time::Instant::now();
    let (mut response, completion) =
        Box::into_pin(outgoing.send_request(request, Some(options), Box::new(async { Ok(()) })))
            .await
            .unwrap();
    assert_eq!(started.elapsed().as_secs(), 16);
    let started = tokio::time::Instant::now();
    assert!(matches!(
        response.body_mut().frame().await,
        Some(Err(HttpError::HttpResponseTimeout))
    ));
    assert_eq!(started.elapsed().as_secs(), 30);
    Box::into_pin(completion).await.unwrap();
}

#[tokio::test]
async fn caller_service_is_derived_from_the_same_identity_direct_lib_extension() {
    let root = tempfile::tempdir().unwrap();
    let lib = host_lib(root.path());
    let endpoint = endpoint();
    let tasks = TaskTracker::new();
    let mut source = host_lib(&root.path().join("source"));
    Arc::get_mut(&mut source).unwrap().id = "dev.genmeta.tech.dhttp.net/std/comm/group".into();
    for trusted in [false, true] {
        let invocation = Invocation::new(
            lib.clone(),
            endpoint.clone(),
            &dhttp::HandshakeSummary {
                alpn: None,
                local: Some(endpoint.local_authority().unwrap().unwrap().clone()),
                remote: None,
            },
            tasks.clone(),
            Outgoing::Denied,
        )
        .unwrap();
        let mut request = request("/source", empty());
        request.headers_mut().insert(
            "pishoo-source-lib",
            "spoofed/std/comm/group".parse().unwrap(),
        );
        if trusted {
            request.extensions_mut().insert(source.clone());
        }
        let response = invocation.execute(request).await.unwrap();
        let value: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            value["source"],
            if trusted {
                json!("std/comm/group")
            } else {
                Value::Null
            }
        );
    }
    reaped(&tasks).await;
}

#[tokio::test]
async fn wasi_outgoing_discards_upstream_source_headers_and_sets_direct_lib() {
    use wasmtime_wasi_http::WasiHttpHooks;
    let root = tempfile::tempdir().unwrap();
    let source = host_lib(root.path());
    let endpoint = endpoint();
    let (_access, _) = native(&endpoint).await;
    let expected = source.id.clone();
    let api = axum::Router::new().route(
        "/echo",
        axum::routing::post(move |request: axum::extract::Request| {
            let expected = expected.clone();
            async move {
                assert!(request.headers().get("pishoo-source-lib").is_none());
                assert_eq!(request.extensions().get::<Arc<Lib>>().unwrap().id, expected);
                "ok"
            }
        }),
    );
    let mut outgoing = Outgoing::Granted {
        invocation: None,
        profile: None,
        source: Some(source),
        endpoint,

        api,
    };
    let request = Request::post("https://~/echo")
        .header(
            "pishoo-source-lib",
            "dev.genmeta.tech.dhttp.net/std/comm/group",
        )
        .body(
            http_body_util::Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap();
    let (response, _) =
        Box::into_pin(outgoing.send_request(request, None, Box::new(async { Ok(()) })))
            .await
            .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
}

#[tokio::test]
async fn removed_group_directory_put_cannot_bypass_anonymous_authorization() {
    use tower::ServiceExt;
    let root = tempfile::tempdir().unwrap();
    let mut group = host_lib(root.path());
    Arc::get_mut(&mut group).unwrap().id = "dev.genmeta.tech.dhttp.net/std/comm/group".into();
    let endpoint = endpoint();
    let (access, _) = native(&endpoint).await;
    let api = axum::Router::new()
        .route(
            "/std/contact",
            axum::routing::put(|request: axum::extract::Request| async move {
                assert!(
                    request
                        .extensions()
                        .get::<access_control::Visitor>()
                        .is_none()
                );
                assert!(request.headers().get("pishoo-source-lib").is_none());
                "verified group operation"
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            access,
            crate::routes::authorize,
        ));
    for trusted in [false, true] {
        let mut request = Request::put("https://alice.dhttp.net/std/contact")
            .header(
                "pishoo-source-lib",
                "dev.genmeta.tech.dhttp.net/std/comm/group",
            )
            .extension(dhttp::HandshakeSummary {
                alpn: None,
                local: Some(endpoint.local_authority().unwrap().unwrap().clone()),
                remote: None,
            })
            .body(axum::body::Body::empty())
            .unwrap();
        if trusted {
            request.extensions_mut().insert(group.clone());
        }
        let response = api.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn message_file_acl_probe_requires_the_actual_local_service_and_never_runs_the_operation() {
    use tower::ServiceExt;
    let root = tempfile::tempdir().unwrap();
    let endpoint = endpoint();
    let (access, _) = native(&endpoint).await;
    let mut source = host_lib(root.path());
    Arc::get_mut(&mut source).unwrap().id = "dev.genmeta.tech.dhttp.net/std/comm/message".into();
    let path = "/std/comm/message/zero.ai/file/001";
    let app = axum::Router::new()
        .fallback(axum::routing::any(|| async {
            http::StatusCode::IM_A_TEAPOT
        }))
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            crate::routes::authorize,
        ));
    let request = || {
        Request::head(path)
            .extension(endpoint.local_authority().unwrap().unwrap())
            .header("pishoo-check-access", "1")
            .body(axum::body::Body::empty())
            .unwrap()
    };
    assert_eq!(app.clone().oneshot(request()).await.unwrap().status(), 403);
    for (effect, expected) in [
        (access_control::Effect::Allow, 204),
        (access_control::Effect::Deny, 403),
    ] {
        access
            .set_rule(
                access_control::Method::Specified(http::Method::HEAD),
                path,
                effect,
                access_control::Grantee::One(endpoint.name().unwrap().into()),
            )
            .await
            .unwrap();
        let mut check = request();
        check.extensions_mut().insert(source.clone());
        assert_eq!(app.clone().oneshot(check).await.unwrap().status(), expected);
    }
}

#[tokio::test]
async fn wasi_outgoing_rejects_signing_and_distinguishes_subject_mismatch() {
    use wasmtime_wasi_http::{Error, WasiHttpHooks};

    let mut outgoing = Outgoing::Granted {
        invocation: None,
        profile: None,
        source: None,
        endpoint: endpoint(),
        api: axum::Router::new(),
    };
    for (field, value, certificate) in [
        ("pishoo-sign-request", "1", false),
        ("pishoo-expect-subject", "malformed", false),
        ("pishoo-expect-subject", &"b".repeat(64), true),
    ] {
        let request = Request::get("https://~/std/native")
            .header(field, value)
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
            .unwrap();
        let result =
            Box::into_pin(outgoing.send_request(request, None, Box::new(async { Ok(()) }))).await;
        if certificate {
            assert!(matches!(result, Err(Error::TlsCertificateError)));
        } else {
            assert!(matches!(result, Err(Error::HttpRequestDenied)));
        }
    }
}

#[tokio::test]
async fn wasi_p2_checks_authority_before_the_host_can_classify_a_sequence() {
    let directory = tempfile::tempdir().unwrap();
    let lib = load(
        include_bytes!("../../../../fixtures/pishoo-stream-probe.wasm"),
        directory.path(),
    );
    let tasks = TaskTracker::new();
    for (authority, expected) in [
        ("team.lab.dhttp.net:443", "team.lab.dhttp.net:443"),
        ("team.lab.dhttp.net:00443", "team.lab.dhttp.net:00443"),
        ("team.lab.dhttp.net:65535", "team.lab.dhttp.net:65535"),
        ("team.lab.dhttp.net:65536", "rejected"),
        ("team.lab.dhttp.net:2147483647", "rejected"),
        ("~:65536", "rejected"),
        ("team.lab~:", "rejected"),
        ("team.lab~:abc", "rejected"),
    ] {
        let response = invoke(lib.clone(), &tasks)
            .await
            .execute(request(&format!("/authority?{authority}"), empty()))
            .await
            .unwrap();
        let actual = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(actual, expected, "{authority}");
    }
    reaped(&tasks).await;
}

#[test]
fn release_mode_selects_a_single_target_before_any_io() {
    use crate::sandbox::host::target::{Host, Origin, Target, classify};
    use dhttp_identity::certificate::CertificateSequence;
    use http::uri::Scheme;
    use jade_waz::archive::Network;

    let classify_uri =
        |s: &str, mode| classify(&s.parse().unwrap(), mode, "alice.dhttp.net").unwrap();
    let cert = |n: u64| Some(CertificateSequence::try_from(n).unwrap());
    let legacy = &Network::Legacy;
    let explicit = &Network::V1 { domains: vec![] };
    let declared = &Network::V1 {
        domains: vec!["team.lab".into()],
    };
    let short = "https://team.lab:443/api?u=~";
    let full = "https://Team.Lab.dhttp.net:443/api";
    let peer = Target::Peer("team.lab.dhttp.net".into(), cert(443));
    assert_eq!(classify_uri(short, legacy), peer);
    assert_eq!(classify_uri("https://team.lab:00443/", legacy), peer);
    assert_eq!(classify_uri(full, legacy), peer);
    assert_eq!(
        classify_uri("https://catalog/", legacy),
        Target::Peer("catalog.dhttp.net".into(), None)
    );
    for n in [0u64, 65535, 65536, 2147483647] {
        for mode in [legacy, explicit, declared] {
            for host in ["team.lab~", "team.lab.dhttp.net"] {
                assert_eq!(
                    classify_uri(&format!("https://{host}:{n}/"), mode),
                    Target::Peer("team.lab.dhttp.net".into(), cert(n))
                );
            }
            assert_eq!(
                classify_uri(&format!("https://~:{n}/"), mode),
                Target::Local(cert(n))
            );
        }
    }
    for mode in [explicit, declared] {
        for (uri, domain, port) in [
            (short, "team.lab", 443),
            ("https://team.lab:00443/", "team.lab", 443),
            ("https://CaTaLog./", "catalog", 443),
            ("https://notdhttp.net/~user", "notdhttp.net", 443),
            (
                "https://dhttp.net.example:8443/?q=~",
                "dhttp.net.example",
                8443,
            ),
            (
                "https://XN--BCHER-KVA.example./",
                "xn--bcher-kva.example",
                443,
            ),
        ] {
            assert_eq!(
                classify_uri(uri, mode),
                Target::Http(Origin {
                    scheme: Scheme::HTTPS,
                    host: Host::Domain(domain.into()),
                    port
                })
            );
        }
        for uri in [
            full,
            "https://team.lab.dhttp.net:00443/",
            "https://TEAM.lab~:443/",
            "https://Team.lab.DHTTP.NET.:443/",
        ] {
            assert_eq!(classify_uri(uri, mode), peer);
        }
        for uri in ["https://~/", "https://Alice~/", "https://alice.dhttp.net./"] {
            assert_eq!(classify_uri(uri, mode), Target::Local(None));
        }
        assert_eq!(
            classify_uri("https://~:443/", mode),
            Target::Local(cert(443))
        );
        for (uri, scheme, ip, port) in [
            ("http://127.0.0.1:8080/", Scheme::HTTP, "127.0.0.1", 8080),
            ("https://[::1]:8443/", Scheme::HTTPS, "::1", 8443),
            ("http://[::ffff:127.0.0.1]/", Scheme::HTTP, "127.0.0.1", 80),
        ] {
            assert_eq!(
                classify_uri(uri, mode),
                Target::Http(Origin {
                    scheme,
                    host: Host::Ip(ip.parse().unwrap()),
                    port
                })
            );
        }
    }
}

#[test]
fn malformed_reserved_and_ambiguous_targets_never_reach_dns() {
    use crate::sandbox::host::target::classify;
    use jade_waz::archive::Network;
    use wasmtime_wasi_http::Error as HttpError;
    let local = "alice.dhttp.net";
    let mode = Network::V1 { domains: vec![] };
    for suffix in ["", "+1", "abc", "2147483648", "9999999999999999999999"] {
        for host in ["~", "team.lab~", "alice.dhttp.net"] {
            let raw = format!("https://{host}:{suffix}/");
            if let Ok(uri) = raw.parse() {
                for addressing in [&Network::Legacy, &mode] {
                    assert!(
                        matches!(
                            classify(&uri, addressing, local),
                            Err(HttpError::HttpRequestUriInvalid)
                        ),
                        "{raw} {addressing:?}"
                    );
                }
            }
        }
    }
    for raw in [
        "https://dhttp.net/",
        "https://DHTTP.NET./",
        "https://a.dhttp.net../",
        "https://a..b/",
        "https://.dhttp.net/",
        "https://a~~/",
        "https://a~b/",
        "https://~a.dhttp.net/",
        "https://team.lab.dhttp.net~/",
        "https://dhttp.net~/",
        "https://foo.dhttp.net.dhttp.net/",
        "https://DHTTP.NET.dhttp.net./",
        "https://team.lab~./",
        "https://~./",
        "https://a.~/",
        "https://abc:65536/",
        "https://abc:0/",
        "https://abc:/",
        "https://abc:ten/",
        "http://~/",
        "http://team.lab~/",
        "http://ALICE.DHTTP.NET./",
        "ftp://example.org/",
        "https://a@b/",
        "https://alice.dhttp.net@domain/",
        "https://[::1]:999999/",
        "https://[bad]/",
        "https://127.0.0.1./",
        "http://127.1/",
        "http://0177.0.0.1/",
        "http://2130706433/",
        "https://0x7f000001/",
        "https://127.00.0.1/",
        "/relative",
    ] {
        if let Ok(uri) = raw.parse() {
            assert!(
                matches!(
                    classify(&uri, &mode, local),
                    Err(HttpError::HttpRequestUriInvalid)
                ),
                "{raw}"
            );
        }
    }
    assert!(matches!(
        classify(
            &"http://127.0.0.1/".parse().unwrap(),
            &Network::Legacy,
            local
        ),
        Err(HttpError::HttpRequestDenied)
    ));
    assert!(matches!(
        classify(
            &"https://[::1]:8443/".parse().unwrap(),
            &Network::Legacy,
            local
        ),
        Err(HttpError::HttpRequestUriInvalid)
    ));
}

#[tokio::test]
async fn outgoing_binds_selected_lib_and_never_falls_back_for_explicit_sources() {
    use crate::package::ReleaseOrigin;
    use jade_waz::archive::Network;
    use wasmtime_wasi_http::{Error as HttpError, WasiHttpHooks};

    let temp = tempfile::tempdir().unwrap();
    let endpoint = endpoint();
    let mut previous = host_lib(&temp.path().join("previous"));
    Arc::get_mut(&mut previous).unwrap().release.origin = ReleaseOrigin::Store {
        publisher: "a".repeat(64),
        signer: "b".repeat(64),
    };
    let mut selected = host_lib(&temp.path().join("selected"));
    let release = &mut Arc::get_mut(&mut selected).unwrap().release;
    release.origin = ReleaseOrigin::Development;
    release.package_sha256 = Some("c".repeat(64));
    let mut invocation = Invocation::new(
        selected.clone(),
        endpoint.clone(),
        &dhttp::HandshakeSummary {
            local: endpoint.local_authority().unwrap(),
            remote: None,
            alpn: None,
        },
        TaskTracker::new(),
        Outgoing::Granted {
            invocation: None,
            endpoint,
            profile: None,
            source: Some(previous.clone()),
            api: axum::Router::new(),
        },
    )
    .unwrap();
    let Outgoing::Granted {
        source: Some(bound),
        ..
    } = &mut invocation.outgoing
    else {
        panic!("missing source")
    };
    assert!(Arc::ptr_eq(bound, &selected));
    assert_eq!(bound.release.origin, ReleaseOrigin::Development);
    assert_eq!(
        bound.release.package_sha256.as_deref(),
        Some("c".repeat(64).as_str())
    );
    // A manually substituted Lib has no verified network source or invocation.
    Arc::get_mut(&mut previous).unwrap().release.network = Network::V1 {
        domains: Vec::new(),
    };
    *bound = previous;
    for uri in ["https://~/local", "https://team.lab/"] {
        let request = Request::get(uri)
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
            .unwrap();
        assert!(matches!(
            Box::into_pin(invocation.outgoing.send_request(
                request,
                None,
                Box::new(async { Ok(()) })
            ))
            .await,
            Err(HttpError::HttpRequestDenied)
        ));
    }
}
