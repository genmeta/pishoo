//! Real pinned-store install/update of an App and shared exact dependencies.
use std::collections::BTreeMap;

use dhttp::resolve::{EndpointAddr, Family, Resolve, ResolveFuture, Source};
use futures::{FutureExt, StreamExt};
use serde_json::Value;
use tower::ServiceExt;

use super::*;
use crate::{
    package::{
        STORE_NAME, STORE_OWNER,
        tests::{package_fixture, packages::release_proof, publisher},
    },
    test_support::credentials,
};

#[derive(Debug)]
struct Peer(EndpointAddr);
impl std::fmt::Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("temporary package store")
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone; owns temporary TLS/DNS, needs OpenSSL 3 and loopback UDP"]
async fn store_app_updates_exact_dependencies_through_the_management_api() {
    exercise_store_install(StoreScenario::Update).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone; owns temporary TLS/DNS, needs OpenSSL 3 and loopback UDP"]
async fn store_repairs_failed_cycle_through_the_management_api() {
    exercise_store_install(StoreScenario::RepairCycle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone; owns temporary TLS/DNS, needs OpenSSL 3 and loopback UDP"]
async fn store_rejects_conflicting_versions_from_a_reused_release() {
    exercise_store_install(StoreScenario::ReusedDependencyConflict).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone; owns temporary TLS/DNS, needs OpenSSL 3 and loopback UDP"]
async fn workspace_0_3_17_can_update_one_package_over_h3_after_host_upgrade() {
    exercise_store_install(StoreScenario::LegacyWorkspace { batch: false }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone; owns temporary TLS/DNS, needs OpenSSL 3 and loopback UDP"]
async fn workspace_0_3_17_can_update_all_packages_atomically_over_h3_after_host_upgrade() {
    exercise_store_install(StoreScenario::LegacyWorkspace { batch: true }).await;
}

enum StoreScenario {
    Update,
    LegacyWorkspace { batch: bool },
    RepairCycle,
    ReusedDependencyConflict,
}

async fn exercise_store_install(scenario: StoreScenario) {
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter("warn,pishoo=debug,dhttp=debug")
        .with_test_writer()
        .try_init();
    let root = tempfile::tempdir().unwrap();
    credentials::generate_with_owner(
        root.path(),
        &[("alice", "alice.dhttp.net"), ("store", "store.dhttp.net")],
        Some((STORE_NAME, STORE_OWNER)),
    );
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(socket.socket().address());
    qdns::NameService::add(Arc::new(Peer(address)));
    let client = crate::identity::IdentityProfile::try_from(root.path().join("alice"))
        .unwrap()
        .load_endpoint()
        .await
        .unwrap();
    let store = crate::identity::IdentityProfile::try_from(root.path().join("store"))
        .unwrap()
        .load_endpoint()
        .await
        .unwrap();
    let signer = publisher("alice.dhttp.net", 'a');
    let mut files = BTreeMap::new();
    let versions: &[_] = if matches!(scenario, StoreScenario::LegacyWorkspace { .. }) {
        &["0.3.17", "0.3.18"]
    } else {
        &["1.0.0", "2.0.0", "3.0.0"]
    };
    for &version in versions {
        for (name, frontend, dependencies) in [
            ("profile", false, vec![]),
            ("message", false, vec!["group"]),
            ("group", false, vec!["message"]),
            ("introduction", true, vec!["profile"]),
            (
                "workspace",
                true,
                vec!["introduction", "profile", "message"],
            ),
            ("other", true, vec!["profile"]),
            ("reuse-conflict", true, vec!["group", "workspace"]),
        ] {
            let dependencies = dependencies
                .into_iter()
                .map(|dep| {
                    let version = if name == "reuse-conflict" && dep == "group" {
                        "3.0.0"
                    } else {
                        version
                    };
                    serde_json::json!({
                        "publisher":"alice.dhttp.net","name":dep,"version":version,
                    })
                })
                .collect::<Vec<_>>();
            let document = serde_json::json!({"openapi":"3.1.0","info":{"title":name,"version":version,"description":"Installation acceptance","license":{"name":"MIT"}},
                "x-pishoo":{"kind":if frontend {"app"} else {"lib"},"publisher":"alice.dhttp.net","name":name,"entry":"/","dependencies":dependencies},
                "paths":{"/upload":{"post":{"operationId":"upload","summary":"Upload"}}}});
            let public = if frontend {
                BTreeMap::from([("index.html".parse().unwrap(), version.as_bytes().to_vec())])
            } else {
                std::collections::BTreeMap::new()
            };
            let bytes = package_fixture(
                &document,
                include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
                public,
                &signer,
            );
            let mut proof = release_proof(&bytes);
            let prefix = format!(
                "/store/v1/packages/{}/versions/{version}",
                proof["id"].as_str().unwrap()
            );
            let download = format!("{prefix}/package.waz");
            proof["download_path"] = download.clone().into();
            proof["status"] = "published".into();
            files.insert(prefix, serde_json::to_vec(&proof).unwrap());
            files.insert(download, bytes);
        }
    }
    let files = Arc::new(files);
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = axum::Router::new().fallback({
        let requests = requests.clone();
        let files = files.clone();
        move |req: http::Request<axum::body::Body>| {
            let files = files.clone();
            let requests = requests.clone();
            async move {
                requests.lock().unwrap().push(req.uri().path().to_owned());
                match files.get(req.uri().path()) {
                    Some(bytes) => http::Response::builder()
                        .status(200)
                        .header(
                            "content-type",
                            if req.uri().path().ends_with(".waz") {
                                "application/zip"
                            } else {
                                "application/json"
                            },
                        )
                        .body(axum::body::Body::from(bytes.clone()))
                        .unwrap(),
                    None => http::Response::builder()
                        .status(404)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                }
            }
        }
    });
    let listener = store
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |req: http::Request<crate::Body>| {
                let app = app.clone();
                async move { app.oneshot(req.map(axum::body::Body::new)).await }
            }),
        )
        .unwrap();
    let _listener = listener;
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let sandbox = Arc::new(RwLock::new(Sandbox::new(runtime)));
    let management =
        crate::package::pkg_management_router(profile.clone(), client.clone(), sandbox.clone());
    if let StoreScenario::LegacyWorkspace { batch } = scenario {
        legacy_workspace_upgrade(&profile, &client, &sandbox, management, &files, batch).await;
        return;
    }
    let authority = client.local_authority().unwrap().unwrap();
    let ski =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(authority.certificates())
            .unwrap();
    let owner = access_control::SubjectId::parse(ski.owner_hash().as_str()).unwrap();
    let request = |name: &str, version: &str| {
        let mut request = http::Request::builder()
            .method(http::Method::POST)
            .uri("/std/sys/pkg/install")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({"author":"alice.dhttp.net","name":name,"version":version})
                    .to_string(),
            ))
            .unwrap();
        request
            .extensions_mut()
            .insert(access_control::Visitor::new(
                client.name().unwrap(),
                owner.clone(),
            ));
        request
    };
    if matches!(scenario, StoreScenario::Update) {
        for version in ["1.0.0", "2.0.0"] {
            let response = management
                .clone()
                .oneshot(request("workspace", version))
                .await
                .unwrap();
            let status = response.status();
            assert_eq!(response.headers()["cache-control"], "no-store");
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            assert_eq!(
                status,
                http::StatusCode::OK,
                "{}",
                String::from_utf8_lossy(&body)
            );
            let result: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(result["id"], "alice.dhttp.net/workspace");
            assert_eq!(result["version"], version);
            assert_eq!(result["dependencies"].as_array().unwrap().len(), 3);
            assert_eq!(result["dependencies"][0]["author"], "alice.dhttp.net");
            let loaded = sandbox.read().unwrap();
            assert_eq!(loaded.libs.len(), 3);
            assert_eq!(loaded.apps.len(), 2);
            for name in ["profile", "message", "group"] {
                let lib = &loaded.libs[&format!("alice.dhttp.net/{name}")];
                assert_eq!(lib.openapi.info.version, version);
                assert!(wasmparser::Parser::is_component(
                    &std::fs::read(profile.join(format!("lib/{name}.wasm.{version}"))).unwrap()
                ));
            }
            assert_eq!(
                std::fs::read(profile.join(format!("app/workspace.{version}/index.html"))).unwrap(),
                version.as_bytes()
            );
            assert_eq!(
                requests
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|p| p.ends_with(&format!("/profile/versions/{version}/package.waz")))
                    .count(),
                1,
                "shared direct/transitive dependency must be downloaded only once"
            );
        }
        let previous = sandbox.read().unwrap().libs["alice.dhttp.net/profile"].clone();
        let response = management
            .clone()
            .oneshot(request("workspace", "2.0.0"))
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(Arc::ptr_eq(
            &previous,
            &sandbox.read().unwrap().libs["alice.dhttp.net/profile"]
        ));
        let response = management
            .clone()
            .oneshot(request("other", "2.0.0"))
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let before = crate::package::installed_packages(&profile, None).unwrap();
        let response = management
            .clone()
            .oneshot(request("workspace", "3.0.0"))
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            status,
            http::StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let conflict: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(conflict["error"], "dependency_version_conflict");
        assert!(
            conflict["message"]
                .as_str()
                .is_some_and(|message| !message.is_empty())
        );
        assert_eq!(
            crate::package::installed_packages(&profile, None).unwrap(),
            before
        );
        assert!(Arc::ptr_eq(
            &previous,
            &sandbox.read().unwrap().libs["alice.dhttp.net/profile"]
        ));
        assert_eq!(
            std::fs::read(profile.join("app/workspace.2.0.0/index.html")).unwrap(),
            b"2.0.0"
        );
        let response = management
            .clone()
            .oneshot(request("workspace", "4.0.0"))
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
        assert_eq!(
            crate::package::installed_packages(&profile, None).unwrap(),
            before
        );

        return;
    }

    // Seed a consistent cycle and its two App dependents before exercising the
    // HTTP repair path with the exact Registry releases.
    let existing = [
        "profile",
        "message",
        "group",
        "introduction",
        "workspace",
        "other",
    ]
    .into_iter()
    .map(|name| {
        let id = format!("alice.dhttp.net/{name}");
        let bytes = files[&format!("/store/v1/packages/{id}/versions/2.0.0/package.waz")].clone();
        (id, bytes)
    })
    .collect::<Vec<_>>();
    crate::package::tests::install_fixture_packages(
        &profile,
        &existing,
        &mut sandbox.write().unwrap(),
    )
    .unwrap();

    let broken: &[_] = match scenario {
        StoreScenario::ReusedDependencyConflict => &["group"],
        _ => &["message", "group"],
    };
    for &name in broken {
        std::fs::write(profile.join(format!("lib/{name}.wasm.2.0.0")), b"broken").unwrap();
    }
    Sandbox::refresh_running(&sandbox, &profile, true).unwrap();
    for &name in broken {
        assert!(
            sandbox
                .read()
                .unwrap()
                .failures
                .contains(&format!("alice.dhttp.net/{name}"), "2.0.0")
        );
    }
    let batch = |name: &str, version: &str| {
        let mut req = request(name, version);
        *req.body_mut() = axum::body::Body::from(
            serde_json::json!({
                "packages": [{"author":"alice.dhttp.net","name":name,"version":version}]
            })
            .to_string(),
        );
        management.clone().oneshot(req)
    };
    if matches!(scenario, StoreScenario::ReusedDependencyConflict) {
        assert!(
            sandbox
                .read()
                .unwrap()
                .apps
                .contains_key("alice.dhttp.net/workspace")
        );
        assert!(
            sandbox
                .read()
                .unwrap()
                .libs
                .contains_key("alice.dhttp.net/message")
        );
        requests.lock().unwrap().clear();
        let before = crate::package::installed_packages(&profile, None).unwrap();
        let response = batch("reuse-conflict", "2.0.0").await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            status,
            http::StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let conflict: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(conflict["error"], "dependency_version_conflict");
        assert_eq!(
            crate::package::installed_packages(&profile, None).unwrap(),
            before
        );
        assert!(
            sandbox
                .read()
                .unwrap()
                .failures
                .contains("alice.dhttp.net/group", "2.0.0")
        );
        {
            let requests = requests.lock().unwrap();
            assert!(
                requests
                    .iter()
                    .any(|path| path.ends_with("/reuse-conflict/versions/2.0.0/package.waz"))
            );
            assert!(
                !requests.iter().any(|path| path.contains("/group/versions/")
                    || path.contains("/workspace/versions/")
                    || path.contains("/message/versions/"))
            );
        }

        // The original root still repairs its failed transitive dependency.
        requests.lock().unwrap().clear();
        let response = management
            .oneshot(request("workspace", "2.0.0"))
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(
            !sandbox
                .read()
                .unwrap()
                .failures
                .contains("alice.dhttp.net/group", "2.0.0")
        );
        assert!(
            requests
                .lock()
                .unwrap()
                .iter()
                .any(|path| path.ends_with("/group/versions/2.0.0/package.waz"))
        );
        return;
    }

    requests.lock().unwrap().clear();
    assert_eq!(
        batch("workspace", "3.0.0").await.unwrap().status(),
        http::StatusCode::CONFLICT
    );
    assert!(
        sandbox
            .read()
            .unwrap()
            .failures
            .contains("alice.dhttp.net/group", "2.0.0")
    );
    assert_eq!(
        batch("workspace", "2.0.0").await.unwrap().status(),
        http::StatusCode::OK
    );
    for name in ["message", "group"] {
        let id = format!("alice.dhttp.net/{name}");
        {
            let live = sandbox.read().unwrap();
            assert!(!live.failures.contains(&id, "2.0.0"));
            assert!(live.libs.contains_key(&id));
        }
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|path| path.ends_with(&format!("/{name}/versions/2.0.0/package.waz")))
                .count(),
            1
        );
        let api = super::api_router(&sandbox.read().unwrap(), client.clone());
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-request-trailer", "preserved".parse().unwrap());
        let body = http_body_util::StreamBody::new(futures::stream::iter([
            Ok::<_, std::convert::Infallible>(http_body::Frame::data(Bytes::from_static(
                b"hello-hello-hello-hello-hello-hello-hello-hello",
            ))),
            Ok(http_body::Frame::trailers(trailers)),
        ]));
        let response = api
            .oneshot(
                http::Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("https://alice.dhttp.net/{name}/upload"))
                    .extension(authority.clone())
                    .body(axum::body::Body::new(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::CREATED);
        assert_eq!(response.headers()["pishoo-package-version"], "2.0.0");
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .trailers()
                .unwrap()
                .get_all("x-response-trailer")
                .iter()
                .collect::<Vec<_>>(),
            ["preserved", "also-preserved"]
        );
    }
}

async fn legacy_workspace_upgrade(
    profile: &IdentityProfile,
    client: &dhttp::Endpoint,
    sandbox: &Arc<RwLock<Sandbox>>,
    management: axum::Router,
    files: &BTreeMap<String, Vec<u8>>,
    batch: bool,
) {
    use http::{Method, StatusCode, Version};
    use serde_json::json;

    let author = "alice.dhttp.net";
    let names = ["group", "introduction", "message", "profile", "workspace"];
    let existing = names.map(|name| {
        let id = format!("{author}/{name}");
        let bytes = files[&format!("/store/v1/packages/{id}/versions/0.3.17/package.waz")].clone();
        (id, bytes)
    });
    crate::package::tests::install_fixture_packages(
        profile,
        &existing,
        &mut sandbox.write().unwrap(),
    )
    .unwrap();

    // The upgraded host cannot link the published guest's retired WIT import.
    let legacy = wat::parse_str(
        r#"(component
            (import "pishoo:identity/request-identity@0.2.0" (instance (export "context" (func))))
            (@custom "pishoo:openapi" "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"Legacy fixture\",\"version\":\"0.3.17\"},\"paths\":{\"/upload\":{\"post\":{}}}}")
        )"#,
    )
    .unwrap();
    let failed = ["group", "message", "profile"];
    for name in failed {
        std::fs::write(profile.join(format!("lib/{name}.wasm.0.3.17")), &legacy).unwrap();
    }
    Sandbox::refresh_running(sandbox, profile, true).unwrap();
    let router = management.merge(Sandbox::api_router(
        sandbox.clone(),
        client.clone(),
        axum::Router::new(),
    ));
    let _listener = client
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |req: http::Request<crate::Body>| {
                let router = router.clone();
                async move { router.oneshot(req.map(axum::body::Body::new)).await }
            }),
        )
        .unwrap();
    let call = |method: Method, path: &str, body: Vec<u8>| {
        let uri = format!("https://{author}{path}");
        async move {
            let response = client
                .send(
                    http::Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("content-type", "application/json")
                        .body(http_body_util::Full::new(Bytes::from(body)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.version(), Version::HTTP_3);
            let (parts, body) = response.into_parts();
            let bytes = axum::body::to_bytes(axum::body::Body::new(body), 1024 * 1024)
                .await
                .unwrap();
            (parts, bytes)
        }
    };
    let (app, body) = call(Method::GET, "/app/workspace/", Vec::new()).await;
    assert_eq!(app.status, StatusCode::OK);
    assert_eq!(body, "0.3.17");
    let (list, body) = call(Method::GET, "/std/sys/pkg/list", Vec::new()).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.headers["pishoo-version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(list.headers["supported-versions"], "v1");
    assert_eq!(list.headers["cache-control"], "no-store");
    let before: Vec<Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(before.len(), names.len());
    for item in &before {
        assert_eq!(item["version"], "0.3.17");
        if failed.contains(&item["name"].as_str().unwrap()) {
            assert_eq!(item["load_status"], "failed");
            assert!(
                item["load_errors"]["lib"]
                    .as_str()
                    .is_some_and(|error| error.contains("pishoo:identity/request-identity@0.2.0"))
            );
        } else {
            assert!(item.get("load_status").is_none());
        }
    }

    // The batch and single-root bodies match the respective Workspace 0.3.17 actions.
    let roots = names.map(|name| json!({"author":author,"name":name,"version":"0.3.18"}));
    let path = "/std/sys/pkg/install";
    let input = if batch {
        let mut rejected = roots.clone();
        rejected[4]["version"] = "0.3.17".into();
        let (response, _) = call(
            Method::POST,
            path,
            json!({"packages":rejected}).to_string().into_bytes(),
        )
        .await;
        assert_eq!(response.status, StatusCode::CONFLICT);
        let (_, body) = call(Method::GET, "/std/sys/pkg/list", Vec::new()).await;
        assert_eq!(serde_json::from_slice::<Vec<Value>>(&body).unwrap(), before);
        json!({"packages":roots})
    } else {
        roots[4].clone()
    };
    let (response, body) = call(Method::POST, path, input.to_string().into_bytes()).await;
    assert_eq!(response.status, StatusCode::OK, "{body:?}");
    let result: Value = serde_json::from_slice(&body).unwrap();
    if batch {
        let packages = result["packages"].as_array().unwrap();
        assert_eq!(packages.len(), names.len());
        for (item, name) in packages.iter().zip(names) {
            assert_eq!(item["id"], format!("{author}/{name}"));
            assert_eq!(item["version"], "0.3.18");
        }
    } else {
        assert_eq!(result["id"], format!("{author}/workspace"));
        assert_eq!(result["version"], "0.3.18");
    }
    let (list, body) = call(Method::GET, "/std/sys/pkg/list", Vec::new()).await;
    assert_eq!(list.status, StatusCode::OK);
    let after: Vec<Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(after.len(), names.len());
    for (item, name) in after.iter().zip(names) {
        assert_eq!(item["id"], format!("{author}/{name}"));
        assert_eq!(item["version"], "0.3.18");
        assert!(item.get("load_status").is_none());
        assert!(item.get("load_errors").is_none());
    }
    assert!(sandbox.read().unwrap().failures.is_empty());
    let (app, body) = call(Method::GET, "/app/workspace/", Vec::new()).await;
    assert_eq!(app.status, StatusCode::OK);
    assert_eq!(body, "0.3.18");
}
