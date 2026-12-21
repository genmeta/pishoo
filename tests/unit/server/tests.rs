use std::collections::BTreeMap;

use super::{
    ocsp::renew_ocsp,
    reconcile::{discover_profiles, parse_account_homes},
    *,
};
use crate::{Error, identity::IdentityHome, setup::load_server_config};

#[path = "../../common/server_reconciliation.rs"]
mod reconciliation;
use reconciliation::{reconcile_profiles, reconcile_profiles_in_homes};

#[tokio::test]
async fn old_static_files_are_not_exposed_and_proxy_paths_stay_separate() {
    use http_body_util::BodyExt;
    use hyper::{body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(socket),
                        service_fn(|request: Request<Incoming>| async move {
                            let mut response = http::Response::new(http_body_util::Full::new(
                                bytes::Bytes::from(format!("upstream {}", request.uri())),
                            ));
                            if request.uri().path() == "/contact" {
                                response
                                    .headers_mut()
                                    .insert("server", "upstream/2.0".parse().unwrap());
                            }
                            Ok::<_, std::convert::Infallible>(response)
                        }),
                    )
                    .await
                    .unwrap();
            });
        }
    });
    let root = tempfile::tempdir().unwrap();
    let server = server(root.path()).await;
    std::fs::create_dir_all(server.profile.join(".volume/sys/file/.file/content")).unwrap();
    for path in ["local.txt", "content/local.txt", "contentish"] {
        std::fs::write(
            server
                .profile
                .join(format!(".volume/sys/file/.file/{path}")),
            "static",
        )
        .unwrap();
    }
    server
        .access
        .set_rule(
            access_control::Method::Unspecified,
            "/",
            access_control::Effect::Allow,
            access_control::Grantee::Anony,
        )
        .await
        .unwrap();
    let local = server.endpoint.local_authority().unwrap().unwrap();
    for (location, path, expected_status, expected) in [
        (
            "/",
            "/std/file/local.txt",
            http::StatusCode::NOT_FOUND,
            "Not Found",
        ),
        (
            "/",
            "/echo/upload",
            // The POST-only fixture receives GET and traps inside the guest.
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
        ),
        (
            "/",
            "/echo/missing",
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
        ),
        (
            "/",
            "/echoish/upload",
            http::StatusCode::OK,
            "upstream /echoish/upload",
        ),
        (
            "/",
            "/file/local.txt",
            http::StatusCode::OK,
            "upstream /file/local.txt",
        ),
        ("= /file", "/file", http::StatusCode::OK, "upstream /file"),
        (
            "= /file/content",
            "/file/content?path=README.md",
            http::StatusCode::OK,
            "upstream /file/content?path=README.md",
        ),
        (
            "= /file/content",
            "/file/content/local.txt",
            http::StatusCode::NOT_FOUND,
            "Not Found",
        ),
        (
            "/file/content",
            "/file/content/local.txt",
            http::StatusCode::OK,
            "upstream /file/content/local.txt",
        ),
        (
            "/file/content",
            "/file/contentish",
            http::StatusCode::NOT_FOUND,
            "Not Found",
        ),
        (
            "/file",
            "/file/local.txt",
            http::StatusCode::OK,
            "upstream /file/local.txt",
        ),
        (
            "/",
            "/std/file/missing",
            http::StatusCode::NOT_FOUND,
            "Not Found",
        ),
        (
            "/",
            "/api/echo/not-declared",
            http::StatusCode::OK,
            "upstream /api/echo/not-declared",
        ),
        (
            "/",
            "/api/echo/upload",
            http::StatusCode::OK,
            "upstream /api/echo/upload",
        ),
        (
            "/",
            "/api/echo-other/upload",
            http::StatusCode::OK,
            "upstream /api/echo-other/upload",
        ),
        (
            "/",
            "/app/unloaded/",
            http::StatusCode::OK,
            "upstream /app/unloaded/",
        ),
        (
            "/",
            "/std/api/echo/upload",
            http::StatusCode::NOT_FOUND,
            "Not Found",
        ),
        ("/", "/std", http::StatusCode::NOT_FOUND, "Not Found"),
        (
            "/",
            "/std/missing",
            http::StatusCode::NOT_FOUND,
            "Not Found",
        ),
        (
            "/",
            "/api/unloaded/run",
            http::StatusCode::OK,
            "upstream /api/unloaded/run",
        ),
        (
            "/",
            "/std-extra",
            http::StatusCode::OK,
            "upstream /std-extra",
        ),
        (
            "/",
            "/api/note/upload",
            http::StatusCode::OK,
            "upstream /api/note/upload",
        ),
        ("/", "/contact", http::StatusCode::OK, "upstream /contact"),
        ("/", "/contacts", http::StatusCode::OK, "upstream /contacts"),
        (
            "/",
            "/acl/access",
            http::StatusCode::OK,
            "upstream /acl/access",
        ),
        (
            "/",
            "/app/workspace/",
            http::StatusCode::OK,
            "upstream /app/workspace/",
        ),
        (
            "/",
            "/workspace-api/context",
            http::StatusCode::OK,
            "upstream /workspace-api/context",
        ),
        (
            "/",
            "/chat-api/context",
            http::StatusCode::OK,
            "upstream /chat-api/context",
        ),
        (
            "/",
            "/pishoo/settings",
            http::StatusCode::OK,
            "upstream /pishoo/settings",
        ),
        (
            "/",
            "/.pishoo/dhttp/target",
            http::StatusCode::OK,
            "upstream /.pishoo/dhttp/target",
        ),
    ] {
        let mut parts = format!("http://{address}")
            .parse::<http::Uri>()
            .unwrap()
            .into_parts();
        parts.path_and_query = None;
        *server.proxy_locations.write().unwrap() = vec![crate::setup::ProxyLocation {
            location: location.into(),
            proxy_pass: parts,
        }];
        let mut request = Request::builder()
            .uri(format!("https://{}{path}", server.endpoint.name().unwrap()))
            .body(AxumBody::empty())
            .unwrap();
        request.extensions_mut().insert(dhttp::HandshakeSummary {
            alpn: None,
            local: Some(local.clone()),
            remote: None,
        });
        let response = server.router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected_status, "{location}: {path}");
        if path == "/contact" {
            assert_eq!(response.headers()["server"], "upstream/2.0");
        } else if expected.starts_with("upstream ") {
            assert!(!response.headers().contains_key("server"), "{path}");
        } else {
            assert_eq!(
                response.headers()["server"],
                concat!("pishoo/", env!("CARGO_PKG_VERSION"))
            );
        }
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        if expected_status.is_client_error() || expected_status.is_server_error() {
            let error: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let reason = expected.to_ascii_lowercase().replace(' ', "_");
            assert_eq!(error["error"], reason, "{location}: {path}");
            assert!(
                error["message"]
                    .as_str()
                    .is_some_and(|message| !message.is_empty()),
                "{location}: {path}"
            );
        } else {
            assert_eq!(bytes, expected, "{location}: {path}");
        }
    }
    for path in [
        "/std/file",
        "/std/file/upload",
        "/std/file/copy",
        "/std/file/library",
        "/std/sys/file",
    ] {
        let request = Request::builder()
            .method(http::Method::POST)
            .uri(path)
            .extension(dhttp::HandshakeSummary {
                alpn: None,
                local: Some(local.clone()),
                remote: None,
            })
            .body(AxumBody::empty())
            .unwrap();
        assert_eq!(
            server
                .router
                .clone()
                .oneshot(request)
                .await
                .unwrap()
                .status(),
            http::StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    assert_eq!(
        std::fs::read(server.profile.join(".volume/sys/file/.file/local.txt")).unwrap(),
        b"static"
    );
    upstream.abort();
}

#[tokio::test]
async fn failed_ocsp_refresh_preserves_loaded_credentials_and_cache() {
    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    let before = server.endpoint.local_authority().unwrap().unwrap();
    std::fs::write(server.profile.ocsp_path(), b"existing cache").unwrap();
    // This fixture has no responder URI; fetching must fail before changing any resource.
    assert!(
        renew_ocsp(
            &server.profile,
            &server.endpoint,
            &server.ocsp_key,
            std::time::SystemTime::now()
        )
        .await
        .is_err()
    );
    assert_eq!(
        server.endpoint.local_authority().unwrap().unwrap().ocsp(),
        before.ocsp()
    );
    assert_eq!(
        std::fs::read(server.profile.ocsp_path()).unwrap(),
        b"existing cache"
    );
    assert!(server.sandbox.read().unwrap().libs_count() != 0);
    server.close().await.unwrap();
}

fn ocsp_test_certificate(uri: &str) -> rcgen::Certificate {
    use der::Encode;
    use x509_cert::ext::pkix::{AccessDescription, AuthorityInfoAccessSyntax, name::GeneralName};

    let aia = AuthorityInfoAccessSyntax(vec![AccessDescription {
        access_method: "1.3.6.1.5.5.7.48.1".parse().unwrap(),
        access_location: GeneralName::UniformResourceIdentifier(
            der::asn1::Ia5String::new(uri).unwrap(),
        ),
    }]);
    let mut params = rcgen::CertificateParams::new(vec!["owner.dhttp.net".into()]).unwrap();
    params.serial_number = Some(42u64.into());
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            aia.to_der().unwrap(),
        ));
    params
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap()
}

#[tokio::test]
async fn startup_ocsp_retry_rescans_only_pending_profiles_and_cancels_disabled_or_removed() {
    use crate::identity::HomeScope;
    use std::time::Duration;

    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().join("home"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let certificate =
        ocsp_test_certificate(&format!("http://{}/ocsp", listener.local_addr().unwrap()));
    let connection_failures = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            drop(socket);
        }
    });
    let _failures = scopeguard::guard(connection_failures, |task| task.abort());
    let configure = |name: &str| {
        let profile = home.identity_profile(name).unwrap();
        std::fs::create_dir_all(profile.ssl_dir()).unwrap();
        std::fs::write(profile.cert_path(), certificate.pem().repeat(2)).unwrap();
        crate::configure(&profile, Some("internal"), true).unwrap();
        profile
    };
    let disabled = configure("owner");
    let removed = configure("removed");
    let (commands, _control) = tokio::sync::mpsc::channel(1);
    let mut host = reconcile::Reconciler::new(
        home.clone(),
        crate::system::open(&home).unwrap(),
        Arc::new(WasmRuntime::new().unwrap()),
        commands,
        Arc::new(Notify::new()),
    );
    host.reconcile(None).await.unwrap();
    assert!(host.servers.is_empty());
    tokio::time::pause();
    tokio::time::timeout(Duration::from_secs(11), host.wait_for_ocsp_retry())
        .await
        .unwrap();
    let moved = root.path().join("moved");
    std::fs::rename(home.as_path(), &moved).unwrap();
    assert!(host.retry_ocsp(HomeScope::User).await.is_err());
    assert!(futures::poll!(std::pin::pin!(host.wait_for_ocsp_retry())).is_pending());
    std::fs::rename(moved, home.as_path()).unwrap();
    crate::configure(&disabled, Some("off"), false).unwrap();
    std::fs::rename(removed.path(), root.path().join("removed")).unwrap();
    // A new configured profile would fail fetching too, but a timer is not a full reload.
    configure("unrelated");
    tokio::time::advance(Duration::from_secs(11)).await;
    host.retry_ocsp(HomeScope::User).await.unwrap();
    assert!(host.servers.is_empty());
    assert!(
        tokio::time::timeout(Duration::from_secs(360), host.wait_for_ocsp_retry())
            .await
            .is_err()
    );
    host.close().await.unwrap();
}

#[tokio::test]
async fn ocsp_fetch_checks_the_request_and_rejects_untrusted_responder_results() {
    use std::{convert::Infallible, time::Duration};

    use bytes::Bytes;
    use der::Decode;
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;

    for (status, body, expected) in [
        (502, b"unavailable".to_vec(), "responder returned 502"),
        (302, Vec::new(), "responder returned 302"),
        (200, vec![0; 64 * 1024 + 1], "response exceeds 64KiB"),
        (200, b"unsigned response".to_vec(), "OCSP:"),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}/ocsp", listener.local_addr().unwrap());
        let certificate = ocsp_test_certificate(&uri);
        let certificates = [certificate.der().clone(), certificate.der().clone()];
        let responder = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let service =
                hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                    let body = body.clone();
                    async move {
                        assert_eq!(request.method(), http::Method::POST);
                        assert_eq!(request.uri().path(), "/ocsp");
                        assert_eq!(
                            request.headers()["content-type"],
                            "application/ocsp-request"
                        );
                        assert_eq!(request.headers()["accept"], "application/ocsp-response");
                        let bytes = request.into_body().collect().await.unwrap().to_bytes();
                        let request = x509_ocsp::OcspRequest::from_der(&bytes).unwrap();
                        assert_eq!(request.tbs_request.request_list.len(), 1);
                        let id = &request.tbs_request.request_list[0].req_cert;
                        assert_eq!(id.serial_number.as_bytes(), &[42]);
                        assert_eq!(id.issuer_name_hash.as_bytes().len(), 20);
                        assert_eq!(id.issuer_key_hash.as_bytes().len(), 20);
                        assert!(request.optional_signature.is_none());
                        Ok::<_, Infallible>(
                            http::Response::builder()
                                .status(status)
                                .header("location", "/must-not-follow")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
            // Oversize rejection may close the client before the response is fully written.
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await;
        });
        let error = tokio::time::timeout(Duration::from_secs(5), fetch_ocsp(&certificates))
            .await
            .unwrap()
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
        tokio::time::timeout(Duration::from_secs(2), responder)
            .await
            .unwrap()
            .unwrap();
    }
}

fn component(version: &str) -> Vec<u8> {
    let mut bytes =
        include_bytes!("../../fixtures/wasi-http-read-request-then-respond.wasm").to_vec();
    fn leb(mut n: usize, out: &mut Vec<u8>) {
        loop {
            let byte = (n & 127) as u8;
            n >>= 7;
            out.push(byte | if n > 0 { 128 } else { 0 });
            if n == 0 {
                break;
            }
        }
    }
    let document = format!(
        r#"{{"openapi":"3.1.0","info":{{"title":"test","version":"{version}"}},"x-pishoo":{{"name":"echo"}},"paths":{{"/upload":{{"post":{{"responses":{{"200":{{"description":"ok"}}}}}}}}}}}}"#
    );
    let mut section = Vec::new();
    leb(14, &mut section);
    section.extend_from_slice(b"pishoo:openapi");
    section.extend(document.as_bytes());
    bytes.push(0);
    leb(section.len(), &mut bytes);
    bytes.extend(section);
    bytes
}
async fn load_profile(
    profile: IdentityProfile,
    runtime: Arc<WasmRuntime>,
) -> Result<Option<Server>> {
    let Some(config) = crate::setup::load_enabled_config(&profile)? else {
        return Ok(None);
    };
    super::reconcile::load_profile(
        profile,
        config,
        runtime,
        Router::new(),
        Arc::new(Notify::new()),
    )
    .await
    .map_err(|error| match error {
        LoadError::Other(error) | LoadError::Ocsp(error) => error,
    })
}

async fn server(root: &std::path::Path) -> Server {
    server_with_name(root, "alice").await
}

async fn server_with_name(root: &std::path::Path, name: &str) -> Server {
    server_fixture(root, name, true).await
}

async fn server_fixture(root: &std::path::Path, name: &str, include_echo: bool) -> Server {
    let profile = IdentityProfile::try_from(root.join(name)).unwrap();
    std::fs::create_dir_all(profile.join(".volume/sys/setting")).unwrap();
    std::fs::create_dir_all(profile.join("ssl")).unwrap();
    std::fs::create_dir_all(profile.join("log")).unwrap();
    initialize_directories(&profile).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute("INSERT INTO setting VALUES('listen','loopback')", [])
        .unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    crate::setup::load_server_config(&profile).unwrap();
    if include_echo {
        std::fs::create_dir_all(profile.join("lib/echo")).unwrap();
        crate::package::install_lib(
            &profile,
            "echo",
            &crate::package::tests::package_component(&component("1")),
            &runtime,
        )
        .unwrap();
    }
    let (endpoint, ocsp_key) = crate::test_support::identity::endpoint_with_key(profile.name());
    let certificates = endpoint.local_authority().unwrap().unwrap();
    let pem = certificates
        .certificates()
        .iter()
        .map(|cert| {
            use base64::Engine as _;
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                base64::engine::general_purpose::STANDARD.encode(cert.as_ref())
            )
        })
        .collect::<String>();
    std::fs::write(profile.cert_path(), pem).unwrap();
    let config = load_server_config(&profile).unwrap();
    let access = Arc::new(
        crate::test_support::access(
            "sqlite::memory:",
            endpoint.name().unwrap(),
            &access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
        )
        .await
        .unwrap(),
    );
    let mut sandbox = Sandbox::new(runtime);
    sandbox.load_libs(&profile).unwrap();
    let mut server = Server {
        profile,
        endpoint,
        ocsp_key: Arc::new(ocsp_key),
        proxy_locations: Arc::new(RwLock::new(config.proxy_locations.clone())),
        config,
        access,
        router: Router::new(),
        sandbox: Arc::new(RwLock::new(sandbox)),
        listener: None,
        publisher: None,
        renewal: None,
    };
    server.router = fixture_router(&server, Router::new());
    server
}

fn fixture_router(server: &Server, system: Router<Router>) -> Router {
    server_router(
        &server.profile,
        &server.endpoint,
        &server.access,
        &server.sandbox,
        server.proxy_locations.clone(),
        system,
        Arc::new(Notify::new()),
    )
}

#[tokio::test]
async fn device_administration_uses_device_authority_through_the_normal_server_router() {
    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    let home = IdentityHome::new(root.path().into());
    let database = crate::system::open(&home).unwrap();
    let (commands, _receiver) = tokio::sync::mpsc::channel(8);
    server.router = fixture_router(
        &server,
        crate::system::router(home, database.clone(), commands, Arc::new(Notify::new())),
    );
    let local = server.endpoint.local_authority().unwrap().unwrap();
    let owner =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
            .unwrap();
    server
        .access
        .set_rule(
            access_control::Method::Unspecified,
            "/",
            access_control::Effect::Allow,
            access_control::Grantee::All,
        )
        .await
        .unwrap();
    let request = || {
        Request::builder()
            .uri("/sys/info")
            .extension(local.clone())
            .body(AxumBody::empty())
            .unwrap()
    };
    assert_eq!(
        server
            .router
            .clone()
            .oneshot(request())
            .await
            .unwrap()
            .status(),
        http::StatusCode::FORBIDDEN
    );
    database
        .lock()
        .await
        .execute(
            "INSERT INTO administrator(name,subject_id) VALUES(?1,?2)",
            rusqlite::params![server.name(), owner.owner_hash().as_str()],
        )
        .unwrap();
    assert_eq!(
        server
            .router
            .clone()
            .oneshot(request())
            .await
            .unwrap()
            .status(),
        http::StatusCode::OK
    );
    let request = Request::builder()
        .method(http::Method::POST)
        .uri("/sys/info")
        .header("x-http-method-override", "GET")
        .extension(local.clone())
        .body(AxumBody::empty())
        .unwrap();
    assert_eq!(
        server
            .router
            .clone()
            .oneshot(request)
            .await
            .unwrap()
            .status(),
        http::StatusCode::METHOD_NOT_ALLOWED
    );
    database
        .lock()
        .await
        .execute("DELETE FROM administrator", [])
        .unwrap();
    let request = Request::builder()
        .uri("/sys/info")
        .extension(local)
        .body(AxumBody::empty())
        .unwrap();
    assert_eq!(
        server
            .router
            .clone()
            .oneshot(request)
            .await
            .unwrap()
            .status(),
        http::StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn dhttp_route_matches_target_root_with_or_without_slash_and_child_paths() {
    let root = tempfile::tempdir().unwrap();
    let server = server(root.path()).await;

    let name = server.name();
    let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    let local = dhttp::LocalAuthority::new(
        &qtls::default_provider(),
        Arc::from(name),
        vec![cert.cert.der().clone()],
        qtls::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap(),
        vec![1],
    )
    .unwrap();

    for path in [
        "/std/forward/bob.dhttp.net",
        "/std/forward/bob.dhttp.net/",
        "/std/forward/bob.dhttp.net/a/b",
    ] {
        server
            .access
            .set_rule(
                access_control::Method::Specified(http::Method::GET),
                path,
                access_control::Effect::Allow,
                access_control::Grantee::Anony,
            )
            .await
            .unwrap();
        let mut request = Request::builder()
            .uri(path)
            .body(AxumBody::empty())
            .unwrap();
        request.extensions_mut().insert(dhttp::HandshakeSummary {
            alpn: None,
            local: Some(local.clone()),
            remote: None,
        });
        let router = server.router.clone();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn lib_routes_use_existing_access_rules() {
    let root = tempfile::tempdir().unwrap();
    let server = server(root.path()).await;
    assert!(
        server
            .access
            .list_rules_for_api("/api/echo/upload")
            .await
            .unwrap()
            .is_empty()
    );
    let headers = access_control::Headers {
        method: http::Method::POST,
        path: "/api/echo/upload".into(),
        fields: http::HeaderMap::new(),
    };
    assert!(matches!(
        server.access.auth(headers.clone(), None).await.unwrap(),
        access_control::AuthResult::Denied
    ));
    let owner = access_control::SubjectId::parse(&"a".repeat(64)).unwrap();
    assert!(matches!(
        server
            .access
            .auth(
                headers,
                Some(&access_control::Visitor::new(
                    server.endpoint.name().unwrap(),
                    owner
                ))
            )
            .await
            .unwrap(),
        access_control::AuthResult::Allowed
    ));

    server
        .access
        .set_rule(
            access_control::Method::Specified(http::Method::POST),
            "/api/echo/upload",
            access_control::Effect::Allow,
            access_control::Grantee::Anony,
        )
        .await
        .unwrap();

    let rules = server
        .access
        .list_rules_for_api("/api/echo/upload")
        .await
        .unwrap();
    assert_eq!(rules[0].effect, access_control::Effect::Allow);
    assert_eq!(rules[0].grantee, "?");
}

#[tokio::test]
async fn close_releases_packages_and_execution_resources() {
    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    server.close().await.unwrap();
    let sandbox = server.sandbox.read().unwrap();
    assert!(sandbox.libs_count() == 0);
    assert!(sandbox.apps_count() == 0);
    assert!(sandbox.tasks.is_closed());
    assert!(server.listener.is_none());
    assert!(server.publisher.is_none());
    assert!(server.renewal.is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn lib_root_symlink_does_not_grant_a_foreign_directory() {
    let root = tempfile::tempdir().unwrap();
    let server = server(root.path()).await;
    let path = server.profile.join("lib");
    std::fs::rename(&path, server.profile.join("real-lib")).unwrap();
    std::os::unix::fs::symlink(server.profile.join("real-lib"), &path).unwrap();
    let mut sandbox = server.sandbox.write().unwrap();
    sandbox.load_libs(&server.profile).unwrap();
    assert!(sandbox.libs_count() == 0);
    assert!(sandbox.failed("alice.dhttp.net/echo", "1.0.0"));
}

#[tokio::test]
async fn disabled_listener_is_rejected_before_network_registration() {
    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    server.config.listen = "off".into();
    assert!(matches!(server.listen(), Err(Error::InvalidConfig(_))));
}

#[tokio::test]
async fn disabled_profile_skips_credentials_libs_and_workers() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("disabled")).unwrap();
    std::fs::create_dir_all(profile.join(".volume/sys/setting")).unwrap();
    std::fs::create_dir_all(profile.join("lib/broken")).unwrap();
    std::fs::write(profile.join("lib/broken/.unused-payload"), b"broken").unwrap();
    crate::configure(&profile, None, true).unwrap();
    assert!(
        load_profile(profile.clone(), Arc::new(WasmRuntime::new().unwrap()))
            .await
            .unwrap()
            .is_none()
    );
    for name in ["access.db", "workspace.db", "chat.db"] {
        assert!(!profile.join(".volume/sys/setting").join(name).exists());
    }
}

#[tokio::test]
async fn unchanged_device_scan_keeps_the_published_router() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().into());
    let server = server(root.path()).await;
    let name = server.name().to_owned();
    let runtime = server.sandbox.read().unwrap().runtime.clone();
    let marker = Arc::new(());
    let published = Arc::downgrade(&marker);
    let mut server = server;
    server.router = server.router.layer(axum::Extension(marker));
    let mut servers = BTreeMap::from([(name.clone(), server)]);

    reconcile_profiles(&home, &mut servers, runtime)
        .await
        .unwrap();

    assert!(published.upgrade().is_some());
}

#[tokio::test]
async fn live_scan_updates_proxies_preserves_invalid_config_and_disables_server() {
    let root = tempfile::tempdir().unwrap();
    dhttp::init().await.unwrap();
    let mut server = server(root.path()).await;
    server.listen().unwrap();
    let name = server.name().to_owned();
    let profile = server.profile.clone();
    let sandbox_lib = server
        .sandbox
        .read()
        .unwrap()
        .default_libs()
        .next()
        .unwrap()
        .clone();
    let runtime = server.sandbox.read().unwrap().runtime.clone();
    let old_router = server.router.clone();
    server
        .access
        .set_rule(
            access_control::Method::Unspecified,
            "/live",
            access_control::Effect::Allow,
            access_control::Grantee::Anony,
        )
        .await
        .unwrap();
    let local = server.endpoint.local_authority().unwrap().unwrap();
    let request = || {
        Request::builder()
            .uri("/live")
            .extension(dhttp::HandshakeSummary {
                alpn: None,
                local: Some(local.clone()),
                remote: None,
            })
            .body(AxumBody::empty())
            .unwrap()
    };
    assert_eq!(
        old_router
            .clone()
            .oneshot(request())
            .await
            .unwrap()
            .status(),
        http::StatusCode::NOT_FOUND
    );
    let home = IdentityHome::new(root.path().to_path_buf());
    let mut servers = BTreeMap::from([(name.clone(), server)]);
    crate::setup::config_database(
        &profile,
        &http::Method::PUT,
        &"/std/sys/mount".parse().unwrap(),
        Some(serde_json::json!({"location":"/live/", "proxy_pass":"127.0.0.1:8080"})),
    )
    .unwrap();
    reconcile_profiles(&home, &mut servers, runtime.clone())
        .await
        .unwrap();
    assert_eq!(servers[&name].config.proxy_locations[0].location, "/live/");
    let response = old_router.oneshot(request()).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(response.headers()[http::header::LOCATION], "/live/");
    assert!(Arc::ptr_eq(
        &sandbox_lib,
        servers[&name]
            .sandbox
            .read()
            .unwrap()
            .default_libs()
            .next()
            .unwrap()
    ));
    let server = servers.get_mut(&name).unwrap();
    let previous = server.config.clone();
    let mut invalid = previous.clone();
    invalid.listen = "invalid".into();
    invalid.proxy_locations.clear();
    assert!(super::reconcile::apply_config(server, invalid).is_err());
    assert_eq!(server.config, previous);
    assert_eq!(
        *server.proxy_locations.read().unwrap(),
        previous.proxy_locations
    );
    assert!(server.listener.is_some());
    assert!(server.publisher.is_some());

    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute("UPDATE setting SET value='invalid' WHERE key='listen'", [])
        .unwrap();
    reconcile_profiles(&home, &mut servers, runtime.clone())
        .await
        .unwrap();
    assert_eq!(servers[&name].config.listen, "loopback");
    // Invalid SQL contents keep the loaded configuration on subsequent events.
    db.execute("UPDATE setting SET value='off' WHERE key='listen'", [])
        .unwrap();
    reconcile_profiles(&home, &mut servers, runtime.clone())
        .await
        .unwrap();
    assert!(servers.contains_key(&name));
    assert_ne!(servers[&name].config.listen, "off");
    db.execute("DELETE FROM setting WHERE key='listen'", [])
        .unwrap();
    reconcile_profiles(&home, &mut servers, runtime.clone())
        .await
        .unwrap();
    assert!(servers.is_empty());
    // Subsequent scans keep a disabled profile unloaded, even with unusable credentials.
    reconcile_profiles(&home, &mut servers, runtime)
        .await
        .unwrap();
    assert!(servers.is_empty());
}

#[tokio::test]
async fn discovery_failure_retains_servers_and_deleted_identity_is_removed() {
    let root = tempfile::tempdir().unwrap();
    let server = server(root.path()).await;
    let runtime = server.sandbox.read().unwrap().runtime.clone();
    let mut servers = BTreeMap::from([(server.name().to_owned(), server)]);
    let missing_home = IdentityHome::new(root.path().join("missing"));
    assert!(
        reconcile_profiles(&missing_home, &mut servers, runtime.clone())
            .await
            .is_err()
    );
    assert_eq!(servers.len(), 1);
    std::fs::rename(root.path().join("alice"), root.path().join(".removed")).unwrap();
    reconcile_profiles(
        &IdentityHome::new(root.path().to_path_buf()),
        &mut servers,
        runtime,
    )
    .await
    .unwrap();
    assert!(servers.is_empty());
}

#[tokio::test]
async fn empty_configuration_gets_disabled_defaults_without_loading_credentials() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("empty")).unwrap();
    std::fs::create_dir_all(profile.join(".volume/sys/setting")).unwrap();
    rusqlite::Connection::open(profile.join(crate::setup::LEGACY_SETTING))
        .unwrap()
        .execute_batch(
            "CREATE TABLE setting(key,value); CREATE TABLE proxy_location(location,proxy_pass);",
        )
        .unwrap();
    assert!(
        load_profile(profile.clone(), Arc::new(WasmRuntime::new().unwrap()))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::configure(&profile, None, false).unwrap(),
        serde_json::json!({"listen":"off"})
    );
    assert!(profile.join(crate::setup::IDENTITY_DATABASE).exists());
}

#[tokio::test]
async fn native_capability_catalog_is_installed_business_metadata_and_uses_daccess() {
    use http::{Method, StatusCode};
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    server.access = load_access(
        &server.profile,
        &access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
    )
    .await
    .unwrap();
    server.router = fixture_router(&server, Router::new());
    let doc = json!({"openapi":"3.1.0","info":{"title":"Message","version":"1.0.0","description":"test","license":{"name":"MIT"}},
        "x-pishoo":{"kind":"lib","publisher":"alice.dhttp.net","name":"message","dependencies":[]},
        "x-access-groups":{"message":{"title":"1v1聊天","operations":["receive"]}},
        "paths":{"/message":{"post":{"operationId":"receive","summary":"receive","x-access-group":"message","responses":{"200":{"description":"ok"}}}}}});
    let package = crate::package::tests::package_fixture(
        &doc,
        include_bytes!("../../fixtures/wasi-http-read-request-then-respond.wasm"),
        std::collections::BTreeMap::new(),
        &crate::package::tests::publisher("alice.dhttp.net", 'a'),
    );
    let runtime = server.sandbox.read().unwrap().runtime.clone();
    crate::package::install_lib(
        &server.profile,
        "alice.dhttp.net/message",
        &package,
        &runtime,
    )
    .unwrap();
    server
        .sandbox
        .write()
        .unwrap()
        .load_libs(&server.profile)
        .unwrap();
    let request = |path: &str| {
        let mut request = Request::builder()
            .uri(path)
            .body(AxumBody::empty())
            .unwrap();
        request.extensions_mut().insert(dhttp::HandshakeSummary {
            alpn: None,
            local: Some(server.endpoint.local_authority().unwrap().unwrap()),
            remote: None,
        });
        request
    };
    let router = server.router.clone();
    assert_eq!(
        router
            .oneshot(request("/std/acl/permission/list"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    server
        .access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/std/acl/permission/list",
            access_control::Effect::Deny,
            access_control::Grantee::All,
        )
        .await
        .unwrap();
    let router = server.router.clone();
    assert_eq!(
        router
            .oneshot(request("/std/acl/permission/list"))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    #[cfg(feature = "compat-wire")]
    assert_eq!(
        server
            .router
            .clone()
            .oneshot(request("/std/acl/permissions"))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    server
        .access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/std/acl/permission/list",
            access_control::Effect::Allow,
            access_control::Grantee::All,
        )
        .await
        .unwrap();
    let router = server.router.clone();
    let response = router
        .oneshot(request("/std/acl/permission/list"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[http::header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[http::header::CONTENT_TYPE],
        "application/json"
    );
    let bytes = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    let values: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let native = json!({"pishoo · 应用部署 / Application deployment":{
        "title":{"zh-CN":"应用部署","en":"Application deployment"},
        "endpoints":{"/std/sys/deploy":["POST","DELETE"]}
    }});
    let mut expected = native.clone();
    expected["alice.dhttp.net/message · 1v1聊天"] =
        json!({"title":"1v1聊天","endpoints":{"/message/message":["POST"]}});
    assert_eq!(values, expected);
    #[cfg(feature = "compat-wire")]
    {
        let alias = server
            .router
            .clone()
            .oneshot(request("/std/acl/permissions"))
            .await
            .unwrap();
        assert_eq!(alias.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(alias.into_body(), 65536)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            values
        );
    }
    crate::package::remove_lib(&server.profile, "alice.dhttp.net/message").unwrap();
    server
        .sandbox
        .write()
        .unwrap()
        .load_libs(&server.profile)
        .unwrap();
    let router = server.router.clone();
    let response = router
        .oneshot(request("/std/acl/permission/list"))
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        native
    );
}

#[test]
fn discovery_uses_only_the_selected_home_and_skips_symlinked_profiles() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().join("selected"));
    let outside = root.path().join("outside");
    std::fs::create_dir_all(outside.join("alice/ssl")).unwrap();
    std::fs::create_dir_all(home.join("bob/ssl")).unwrap();
    std::os::unix::fs::symlink(outside.join("alice"), home.join("alice")).unwrap();
    let profiles = discover_profiles(&home, None).unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].path(), home.join("bob"));
}

#[test]
fn discovery_combines_system_and_user_homes_and_rescans_new_users() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().join("etc/.dhttp"));
    let users = root.path().join("home");
    assert!(
        discover_profiles(
            &home,
            Some(&[users.join("alice"), users.join("bob"), users.join("late")])
        )
        .unwrap()
        .is_empty()
    );
    for path in [
        home.join("system/ssl"),
        users.join("alice/.dhttp/alice/ssl"),
        users.join("bob/.dhttp/bob/ssl"),
        users.join("empty"),
    ] {
        std::fs::create_dir_all(path).unwrap();
    }
    let profiles = discover_profiles(
        &home,
        Some(&[users.join("alice"), users.join("bob"), users.join("late")]),
    )
    .unwrap();
    assert_eq!(
        profiles.iter().map(|p| p.name()).collect::<Vec<_>>(),
        ["alice.dhttp.net", "bob.dhttp.net", "system.dhttp.net"]
    );
    assert_eq!(profiles[0].path(), users.join("alice/.dhttp/alice"));
    assert_eq!(profiles[2].path(), home.join("system"));
    std::fs::create_dir_all(users.join("late/.dhttp/late/ssl")).unwrap();
    assert_eq!(
        discover_profiles(
            &home,
            Some(&[users.join("alice"), users.join("bob"), users.join("late")])
        )
        .unwrap()
        .len(),
        4
    );
    std::fs::remove_dir_all(users.join("bob")).unwrap();
    assert_eq!(
        discover_profiles(
            &home,
            Some(&[users.join("alice"), users.join("bob"), users.join("late")])
        )
        .unwrap()
        .len(),
        3
    );
    // Ordinary user runs retain single-home behavior and discovery errors.
    assert_eq!(discover_profiles(&home, None).unwrap().len(), 1);
    assert!(discover_profiles(&IdentityHome::new(root.path().join("missing")), None).is_err());
}

#[test]
fn duplicate_identity_across_homes_reports_both_paths() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().join("etc/.dhttp"));
    let users = root.path().join("home");
    let system = home.join("alice");
    let user = users.join("alice/.dhttp/alice");
    std::fs::create_dir_all(system.join("ssl")).unwrap();
    std::fs::create_dir_all(user.join("ssl")).unwrap();
    let error = discover_profiles(&home, Some(&[users.join("alice")]))
        .unwrap_err()
        .to_string();
    assert!(error.contains("alice.dhttp.net"), "{error}");
    assert!(error.contains(system.to_str().unwrap()), "{error}");
    assert!(error.contains(user.to_str().unwrap()), "{error}");
}

#[cfg(unix)]
#[test]
fn multiuser_discovery_skips_symlinked_homes_and_profiles() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().join("etc/.dhttp"));
    let users = root.path().join("home");
    let outside = root.path().join("outside");
    std::fs::create_dir_all(outside.join(".dhttp/alice/ssl")).unwrap();
    std::fs::create_dir_all(users.join("bob/.dhttp")).unwrap();
    std::fs::create_dir_all(users.join("carol")).unwrap();
    symlink(&outside, users.join("alice")).unwrap();
    symlink(outside.join(".dhttp"), users.join("carol/.dhttp")).unwrap();
    symlink(outside.join(".dhttp/alice"), users.join("bob/.dhttp/alice")).unwrap();
    assert!(
        discover_profiles(
            &home,
            Some(&[users.join("alice"), users.join("bob"), users.join("carol")])
        )
        .unwrap()
        .is_empty()
    );
}

#[tokio::test]
async fn multiuser_discovery_conflict_preserves_running_server() {
    let root = tempfile::tempdir().unwrap();
    let server = server(root.path()).await;
    let runtime = server.sandbox.read().unwrap().runtime.clone();
    let mut servers = BTreeMap::from([(server.name().to_owned(), server)]);
    let users = root.path().join("home");
    std::fs::create_dir_all(users.join("other/.dhttp/alice/ssl")).unwrap();
    assert!(
        reconcile_profiles_in_homes(
            &IdentityHome::new(root.path().to_path_buf()),
            Some(&[users.join("other")]),
            &mut servers,
            runtime
        )
        .await
        .is_err()
    );
    assert_eq!(servers.len(), 1);
    assert_eq!(
        servers["alice.dhttp.net"].profile.path(),
        root.path().join("alice")
    );
    servers
        .get_mut("alice.dhttp.net")
        .unwrap()
        .close()
        .await
        .unwrap();
}

#[test]
fn account_database_uses_actual_homes_across_distributions() {
    let homes = parse_account_homes(
        "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/var/home/bob:/bin/sh\ncustom:x:1002:1002::/srv/users/custom:/bin/sh\nshared:x:1003:1003::/srv/users/custom:/bin/sh\ninvalid:x:1004:1004::relative:/bin/sh\n",
    );
    assert_eq!(
        homes,
        ["/home/alice", "/root", "/srv/users/custom", "/var/home/bob"]
            .map(std::path::PathBuf::from)
    );
}

#[tokio::test]
async fn introduction_static_reads_require_explicit_grant_without_management_access() {
    use std::collections::BTreeMap;

    use http::{Method, StatusCode};
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    server.access = load_access(
        &server.profile,
        &access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
    )
    .await
    .unwrap();
    let document = json!({
        "info":{"title":"Introduction","version":"1.0.0","description":"Public introduction","license":{"name":"MIT"}},
        "x-pishoo":{"kind":"app","publisher":"std.dhttp.net","name":"introduction","entry":"/","dependencies":[]}
    });
    let public = BTreeMap::from([
        ("index.html".into(), b"public introduction".to_vec()),
        ("assets/app.js".into(), b"export {}".to_vec()),
    ]);
    let package = crate::package::tests::package_fixture(
        &document,
        &[],
        public,
        &crate::package::tests::publisher("std.dhttp.net", 'a'),
    );
    crate::package::install_app(&server.profile, "std.dhttp.net/introduction", &package).unwrap();
    server
        .sandbox
        .write()
        .unwrap()
        .load_libs(&server.profile)
        .unwrap();
    server.router = fixture_router(&server, Router::new());
    let request = |method: Method, path: &str| {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .body(AxumBody::empty())
            .unwrap();
        request.extensions_mut().insert(dhttp::HandshakeSummary {
            alpn: None,
            local: Some(server.endpoint.local_authority().unwrap().unwrap()),
            remote: None,
        });
        request
    };
    for method in [Method::GET, Method::HEAD] {
        for path in [
            "/app/introduction/",
            "/app/introduction/assets/app.js",
            "/app/introduction/deep/link?view=card",
        ] {
            let router = server.router.clone();
            let response = router.oneshot(request(method.clone(), path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
        }
    }
    server
        .access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/app/introduction",
            access_control::Effect::Allow,
            access_control::Grantee::All,
        )
        .await
        .unwrap();
    for method in [Method::GET, Method::HEAD] {
        for (path, expected) in [
            ("/app/introduction/", b"public introduction".as_slice()),
            ("/app/introduction/assets/app.js", b"export {}".as_slice()),
            (
                "/app/introduction/deep/link?view=card",
                b"public introduction".as_slice(),
            ),
        ] {
            let router = server.router.clone();
            let response = router.oneshot(request(method.clone(), path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{method} {path}");
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(
                body.as_ref(),
                if method == Method::HEAD {
                    b""
                } else {
                    expected
                }
            );
        }
    }
    for (method, path) in [
        (Method::POST, "/app/introduction/"),
        (Method::GET, "/app/introduction-other/"),
        (Method::GET, "/std/contacts"),
        (Method::GET, "/std/acl/access"),
        (Method::GET, "/std/sys/listen"),
        (Method::PUT, "/std/profile/nickname"),
    ] {
        let router = server.router.clone();
        let response = router.oneshot(request(method, path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
#[ignore = "run alone; requires an internal network interface and local multicast"]
async fn stopping_identity_removes_all_mdns_records_before_waiting_for_tasks() {
    use std::time::Duration;

    use dhttp::resolve::{EndpointAddr, Resolve, Source};
    use futures::StreamExt;
    use tokio::time::timeout;

    dhttp::init().await.unwrap();
    assert!(
        dhttp::active_bindings().unwrap().iter().any(|binding| {
            EndpointAddr::direct(binding.address).scope() == Some(dhttp::Scope::Internal)
        }),
        "mDNS withdrawal requires an active DHTTP binding in the internal scope"
    );
    let scopes = dhttp::Scope::Internal.into();
    let resolver = ddns::Resolver::new(scopes).unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    server.config.listen = "internal".into();
    server.listen().unwrap();
    assert!(server.publisher.is_some());
    let name = server.name().to_owned();
    let kept = crate::test_support::identity::endpoint("kept.dhttp.net");
    let kept_publisher = ddns::Publisher::new(&kept, scopes).unwrap();
    let kept_name = kept.name().unwrap();

    let has_mdns = async |name: &str| {
        let Ok(mut records) = resolver.lookup(name, "443", None).await else {
            return false;
        };
        while let Some((source, _)) = records.next().await {
            if matches!(source, Source::Mdns { .. }) {
                return true;
            }
        }
        false
    };
    for name in [name.as_str(), kept_name] {
        timeout(Duration::from_secs(10), async {
            while !has_mdns(name).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("initial mDNS records");
    }

    let (release, pending) = tokio::sync::oneshot::channel::<()>();
    server.sandbox.read().unwrap().tasks.spawn(async {
        let _ = pending.await;
    });
    {
        let mut close = std::pin::pin!(server.close());
        tokio::select! {
            biased;
            result = &mut close => panic!("cleanup must wait for the guest: {result:?}"),
            result = timeout(Duration::from_secs(10), async {
                assert!(!has_mdns(&name).await, "stopped identity still advertised");
                assert!(has_mdns(kept_name).await, "active identity lost its records");
            }) => result.expect("withdrawal while the guest is blocked"),
        }
        release.send(()).unwrap();
        close.await.unwrap();
    }
    assert!(server.listener.is_none());
    assert!(server.publisher.is_none());
    drop(kept_publisher);
    resolver.shutdown().await.unwrap();
    dhttp::shutdown().await.unwrap();
}

#[tokio::test]
async fn reconciliation_isolates_bad_profiles_and_preserves_current_with_legacy_residue() {
    let root = tempfile::tempdir().unwrap();
    dhttp::init().await.unwrap();
    let mut prepared = server_with_name(root.path(), "current").await;
    let profile = prepared.profile.clone();
    let name = prepared.name().to_owned();
    let runtime = prepared.sandbox.read().unwrap().runtime.clone();
    prepared.listen().unwrap();
    std::fs::create_dir_all(profile.join("db")).unwrap();
    let legacy = profile.join("db/config.db");
    std::fs::write(&legacy, b"old residue").unwrap();
    let old = root.path().join("aaa.old/db");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("config.db"), b"old-only configuration").unwrap();
    let broken = root.path().join("bbb.broken/.volume/sys/setting");
    std::fs::create_dir_all(&broken).unwrap();
    std::fs::write(broken.join("database"), b"broken database").unwrap();
    std::fs::create_dir_all(root.path().join("aaa.old/ssl")).unwrap();
    std::fs::create_dir_all(root.path().join("bbb.broken/ssl")).unwrap();
    let home = IdentityHome::new(root.path().to_path_buf());
    assert_eq!(home.discover_identity_profiles().unwrap().len(), 3);
    let mut servers = BTreeMap::from([(name.clone(), prepared)]);
    reconcile_profiles(&home, &mut servers, runtime.clone())
        .await
        .unwrap();
    assert_eq!(servers.len(), 1);
    assert!(servers[&name].listener.is_some());
    assert!(servers[&name].publisher.is_some());
    reconcile_profiles(&home, &mut servers, runtime)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&legacy).unwrap(), b"old residue");
    assert_eq!(
        std::fs::read(old.join("config.db")).unwrap(),
        b"old-only configuration"
    );
    assert_eq!(
        std::fs::read(broken.join("database")).unwrap(),
        b"broken database"
    );
    assert!(
        root.path()
            .join("aaa.old")
            .join(crate::setup::IDENTITY_DATABASE)
            .is_file()
    );
    servers.get_mut(&name).unwrap().close().await.unwrap();
}

#[path = "tests/administrator_permissions.rs"]
mod administrator_permissions;
#[path = "tests/initialization.rs"]
mod initialization;
#[path = "tests/logging.rs"]
mod logging;
#[path = "tests/management_permissions.rs"]
mod management_permissions;
#[path = "tests/network.rs"]
mod network;

#[tokio::test]
async fn singular_host_resources_route_acl_and_personal_files_through_the_normal_server_router() {
    use http::{Method, StatusCode, header};
    use serde_json::Value;

    let root = tempfile::tempdir().unwrap();
    let mut server = server(root.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let subject = crate::routes::agents::subject(&owner).unwrap();
    server.access = load_access(
        &server.profile,
        &access_control::SubjectId::parse(&subject).unwrap(),
    )
    .await
    .unwrap();
    let app = server.router.clone();
    let call = |method: Method, path: &str, body: &'static str| {
        let app = app.clone();
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(owner.clone())
            .body(AxumBody::from(body))
            .unwrap();
        async move { app.oneshot(request).await.unwrap() }
    };

    for path in [
        "/std/sys/pkg/list",
        "/std/sys/identity/agent/list",
        "/std/sys/listen",
        "/std/sys/mount/list",
        "/std/acl/rule/list",
        "/std/acl/review/list",
        "/std/acl/permission/list",
        "/std/contact/list",
        "/std/sys/file/list",
    ] {
        let response = call(Method::GET, path, "").await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert!(!response.headers().contains_key("pishoo-http-signatures"));
        assert!(!response.headers().contains_key("pishoo-contact-resources"));
    }

    let rule = "/std/acl/rule/bob.dhttp.net/GET/notes/entry/list";
    let created = call(Method::PUT, rule, r#"{"effect":"allow"}"#).await;
    assert_eq!(created.status(), StatusCode::NO_CONTENT);
    let lookup = call(Method::GET, "/std/acl/rule/bob.dhttp.net", "").await;
    let rules: Value = serde_json::from_slice(
        &axum::body::to_bytes(lookup.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rules["items"][0]["path"], "/notes/entry/list");
    assert!(rules["items"][0].get("api").is_none());
    assert_eq!(rules["items"][0]["effect"], "allow");
    for attempt in 1..=2 {
        assert_eq!(
            call(Method::DELETE, rule, "").await.status(),
            StatusCode::NO_CONTENT,
            "DELETE attempt {attempt}"
        );
    }
    assert!(
        server
            .access
            .list_rules_for_grantee("bob.dhttp.net")
            .await
            .unwrap()
            .is_empty()
    );

    let file = "/std/sys/file/fixture.txt";
    assert_eq!(
        call(Method::PUT, file, "personal contents").await.status(),
        StatusCode::NO_CONTENT
    );
    let read = call(Method::GET, file, "").await;
    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(
        axum::body::to_bytes(read.into_body(), 8192).await.unwrap(),
        "personal contents"
    );
    let head = call(Method::HEAD, file, "").await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()[header::CONTENT_LENGTH], "17");
    assert_eq!(
        call(Method::DELETE, file, "").await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(Method::GET, file, "").await.status(),
        StatusCode::NOT_FOUND
    );
}
