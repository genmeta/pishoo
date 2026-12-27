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
        tests::{package_fixture, packages::release_proof, publisher, released},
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

// Drive the store and host on one event loop for this ordered install sequence.
// The transport suite exercises multi-threaded HTTP/3 independently.
#[tokio::test]
#[ignore = "run alone; owns temporary TLS/DNS, needs OpenSSL 3 and loopback UDP"]
async fn store_app_updates_exact_dependencies_through_the_management_api() {
    exercise_store_install(StoreScenario::Update).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone; owns temporary TLS/DNS, needs OpenSSL 3 and loopback UDP"]
async fn store_rejects_a_signed_incompatible_dependency_without_reinstalling_the_app() {
    exercise_store_install(StoreScenario::UnsupportedImport).await;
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

#[test]
#[ignore = "requires the signed Journal archives, isolated TLS and a loopback store"]
fn retired_wit_requires_a_compatible_release_after_host_upgrade() {
    released::run_archive_test(exercise_store_install(StoreScenario::RetiredWit));
}

#[path = "workspace_transition.rs"]
mod workspace_transition;

#[path = "independent_updates.rs"]
mod independent_updates;

#[path = "deploy_dependencies.rs"]
mod deploy_dependencies;

enum StoreScenario {
    Deploy,
    Independent,
    Update,
    UnsupportedImport,
    RetiredWit,
    WorkspaceTransition,
    RepairCycle,
    ReusedDependencyConflict,
}

fn build_store_fixtures(files: &mut BTreeMap<String, Vec<u8>>, scenario: &StoreScenario) {
    let signer = publisher("alice.dhttp.net", 'a');
    let mut histories = BTreeMap::<String, Vec<Value>>::new();
    for version in ["3.0.0", "2.0.0", "1.2.0", "1.0.0"] {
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
            if version == "1.2.0"
                && !(matches!(scenario, StoreScenario::Deploy) && name == "profile")
            {
                continue;
            }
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
            let incompatible;
            let backend: &[u8] = if matches!(scenario, StoreScenario::UnsupportedImport)
                && name == "group"
                && version == "2.0.0"
            {
                incompatible = crate::package::tests::incompatible_db_client();
                &incompatible
            } else {
                include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm")
            };
            let bytes = package_fixture(&document, backend, public, &signer);
            let mut proof = release_proof(&bytes);
            let prefix = format!(
                "/store/v1/packages/{}/versions/{version}",
                proof["id"].as_str().unwrap()
            );
            let download = format!("{prefix}/package.waz");
            proof["download_path"] = download.clone().into();
            proof["status"] = "published".into();
            proof["_requested"] = (name != "workspace").into();
            let metadata = serde_json::to_vec(&proof).unwrap();
            files.insert(
                format!("/store/v1/packages/{name}/versions/{version}"),
                metadata.clone(),
            );
            files.insert(prefix, metadata);
            files.insert(download, bytes);
            histories.entry(name.to_owned()).or_default().push(proof);
        }
    }
    // Bare versions are Cargo ranges. The resolver reads the publisher's
    // release history before requesting a concrete version and its WAZ.
    let mut catalog = Vec::new();
    for (name, versions) in histories {
        catalog.push(versions[0].clone());
        files.insert(
            format!("/store/v1/packages/alice.dhttp.net/{name}/versions"),
            serde_json::to_vec(&serde_json::json!({"versions":versions,"page":1,"page_size":40}))
                .unwrap(),
        );
    }
    files.insert(
        "/store/v1/packages".into(),
        serde_json::to_vec(
            &serde_json::json!({"page":1,"page_size":40,"total":catalog.len(),"packages":catalog}),
        )
        .unwrap(),
    );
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
    let mut files = BTreeMap::new();
    let archives: &[(&str, &str)] = match scenario {
        StoreScenario::RetiredWit => &[("legacy", "journal"), ("old", "journal")],
        StoreScenario::WorkspaceTransition => &[
            ("transition", "workspace"),
            ("new", "workspace"),
            ("new", "introduction"),
            ("new", "message"),
            ("new", "group"),
        ],
        _ => &[],
    };
    if matches!(scenario, StoreScenario::Independent) {
        independent_updates::fixtures(&mut files);
    } else if archives.is_empty() {
        build_store_fixtures(&mut files, &scenario);
    } else {
        files = released::store_files(archives);
    }
    if matches!(scenario, StoreScenario::Deploy) {
        // Preserve the signed metadata, corrupt only the downloaded snapshot.
        files
            .get_mut("/store/v1/packages/alice.dhttp.net/introduction/versions/3.0.0/package.waz")
            .unwrap()[0] ^= 1;
    }
    let files = Arc::new(files);
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = released::store_router(files.clone(), requests.clone());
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
    let management = crate::package::pkg_management_router(
        &mut Default::default(),
        profile.clone(),
        client.clone(),
        sandbox.clone(),
    );
    let authority = client.local_authority().unwrap().unwrap();
    let ski =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(authority.certificates())
            .unwrap();
    let owner = access_control::SubjectId::parse(ski.owner_hash().as_str()).unwrap();
    if matches!(scenario, StoreScenario::WorkspaceTransition) {
        // The HTTP/3 peer must be authenticated before the store checks upgrade ownership.
        let access = crate::server::access_for_system(&profile, &owner)
            .await
            .unwrap();
        let management = management
            .layer(axum::middleware::from_fn_with_state(
                access,
                crate::routes::authorize,
            ))
            .layer(axum::Extension(profile.clone()))
            .layer(axum::Extension(client.clone()));
        workspace_transition::exercise(&profile, &client, &sandbox, management, requests).await;
        return;
    }
    if matches!(scenario, StoreScenario::Deploy) {
        deploy_dependencies::exercise(
            &profile,
            management,
            requests,
            access_control::Visitor::new(client.name().unwrap(), owner),
        )
        .await;
        return;
    }
    if matches!(scenario, StoreScenario::Independent) {
        independent_updates::exercise(
            &profile,
            &sandbox,
            management,
            access_control::Visitor::new(client.name().unwrap(), owner),
            requests,
        )
        .await;
        return;
    }
    if matches!(scenario, StoreScenario::RetiredWit) {
        retired_wit_upgrade(
            &profile,
            &sandbox,
            management,
            access_control::Visitor::new(client.name().unwrap(), owner),
            requests,
        )
        .await;
        return;
    }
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
    if matches!(scenario, StoreScenario::UnsupportedImport) {
        let initial = management
            .clone()
            .oneshot(request("workspace", "1.0.0"))
            .await
            .unwrap();
        assert_eq!(initial.status(), http::StatusCode::OK);
        let old = crate::package::installed_packages(&profile, None).unwrap();
        let active = sandbox
            .read()
            .unwrap()
            .lib("alice.dhttp.net/group")
            .unwrap()
            .clone();
        let path = profile.join(".volume/group/database");
        std::fs::write(&path, b"existing private data").unwrap();
        requests.lock().unwrap().clear();
        let mut batch = request("workspace", "2.0.0");
        *batch.body_mut() = axum::body::Body::from(
            serde_json::json!({"packages":[
                {"author":"alice.dhttp.net","name":"workspace","version":"2.0.0"},
                {"author":"alice.dhttp.net","name":"message","version":"2.0.0"}
            ]})
            .to_string(),
        );
        let response = management.oneshot(batch).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        assert_eq!(status, http::StatusCode::BAD_REQUEST, "{body:?}");
        let error: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "bad_request");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("alice.dhttp.net/group 2.0.0"),
            "{error}"
        );
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("pishoo:host/db@9.0.0"),
            "{error}"
        );
        // V1 pins go directly to the exact metadata, without querying history.
        let mut expected = Vec::new();
        for name in ["workspace", "message", "group", "introduction", "profile"] {
            let prefix = format!("/store/v1/packages/alice.dhttp.net/{name}/versions/2.0.0");
            expected.push(format!("{prefix}/package.waz"));
            expected.push(prefix);
        }
        let mut seen = requests.lock().unwrap().clone();
        seen.sort();
        expected.sort();
        assert_eq!(seen, expected, "unexpected retry or fallback");
        assert_eq!(
            crate::package::installed_packages(&profile, None).unwrap(),
            old
        );
        assert!(Arc::ptr_eq(
            &active,
            sandbox
                .read()
                .unwrap()
                .lib("alice.dhttp.net/group")
                .unwrap()
        ));
        assert!(!active.stream_retired.is_cancelled());
        assert_eq!(
            std::fs::read(profile.join("app/workspace.1.0.0/index.html")).unwrap(),
            b"1.0.0"
        );
        assert!(!profile.join("app/workspace.2.0.0").exists());
        assert!(!profile.join("lib/group.wasm.2.0.0").exists());
        let mut restarted = Sandbox::new(sandbox.read().unwrap().runtime.clone());
        restarted.load_libs(&profile).unwrap();
        assert!(restarted.no_failures());
        assert_eq!(
            restarted.app("alice.dhttp.net/workspace").unwrap().0,
            "1.0.0"
        );
        assert_eq!(
            restarted
                .lib("alice.dhttp.net/group")
                .unwrap()
                .openapi
                .info
                .version,
            "1.0.0"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"existing private data");
        return;
    }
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
            let catalog = crate::package::installed_packages(&profile, None).unwrap();
            for item in catalog.as_array().unwrap() {
                assert_eq!(item["is_root"], item["name"] == "workspace");
            }
            assert_eq!(result["version"], version);
            assert_eq!(result["dependencies"].as_array().unwrap().len(), 3);
            assert_eq!(result["dependencies"][0]["author"], "alice.dhttp.net");
            let loaded = sandbox.read().unwrap();
            assert_eq!(loaded.libs_count(), 3);
            assert_eq!(loaded.apps_count(), 2);
            for name in ["profile", "message", "group"] {
                let id = format!("alice.dhttp.net/{name}");
                assert_eq!(loaded.lib(&id).unwrap().openapi.info.version, "1.0.0");
                assert!(loaded.lib_at(&id, version).is_some());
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
        let previous = sandbox
            .read()
            .unwrap()
            .lib("alice.dhttp.net/profile")
            .unwrap()
            .clone();
        let response = management
            .clone()
            .oneshot(request("workspace", "2.0.0"))
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(Arc::ptr_eq(
            &previous,
            sandbox
                .read()
                .unwrap()
                .lib("alice.dhttp.net/profile")
                .unwrap()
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
            .oneshot(request("workspace", "4.0.0"))
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
        assert_eq!(
            crate::package::installed_packages(&profile, None).unwrap(),
            before
        );
        for names in [["workspace", "group"], ["group", "workspace"]] {
            let mut req = request("workspace", "2.0.0");
            let packages = names.map(|name| {
                serde_json::json!({
                    "author":"alice.dhttp.net", "name":name, "version":"2.0.0"
                })
            });
            *req.body_mut() =
                axum::body::Body::from(serde_json::json!({"packages":packages}).to_string());
            let response = management.clone().oneshot(req).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            assert_eq!(
                status,
                http::StatusCode::OK,
                "install batch {names:?}: {}",
                String::from_utf8_lossy(&bytes)
            );
            let response: Value = serde_json::from_slice(&bytes).unwrap();
            let installed = response["packages"].as_array().unwrap();
            assert_eq!(installed.len(), names.len());
            for (item, name) in installed.iter().zip(names) {
                assert_eq!(item["name"], name);
                assert_eq!(item["version"], "2.0.0");
            }
            let catalog = crate::package::installed_packages(&profile, None).unwrap();
            for item in catalog.as_array().unwrap() {
                let name = item["name"].as_str().unwrap();
                assert_eq!(
                    item["is_root"],
                    matches!(name, "workspace" | "group" | "other")
                );
                let original = before
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["name"] == name)
                    .unwrap();
                if name == "group" {
                    assert_eq!(item["version"], "2.0.0");
                    assert!(
                        sandbox
                            .read()
                            .unwrap()
                            .lib_at("alice.dhttp.net/group", "1.0.0")
                            .is_some()
                    );
                } else {
                    assert_eq!(item["package_sha256"], original["package_sha256"]);
                }
            }
        }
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
                .failed(&format!("alice.dhttp.net/{name}"), "2.0.0")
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
                .app("alice.dhttp.net/workspace")
                .is_some()
        );
        assert!(
            sandbox
                .read()
                .unwrap()
                .lib("alice.dhttp.net/message")
                .is_some()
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
                .failed("alice.dhttp.net/group", "2.0.0")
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
                .failed("alice.dhttp.net/group", "2.0.0")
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
        batch("workspace", "2.0.0").await.unwrap().status(),
        http::StatusCode::OK
    );
    for name in ["message", "group"] {
        let id = format!("alice.dhttp.net/{name}");
        {
            let live = sandbox.read().unwrap();
            assert!(!live.failed(&id, "2.0.0"));
            assert!(live.lib(&id).is_some());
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
        assert_eq!(
            response.headers()[crate::test_support::EXECUTED_VERSION],
            "2.0.0"
        );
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

async fn retired_wit_upgrade(
    profile: &IdentityProfile,
    sandbox: &Arc<RwLock<Sandbox>>,
    management: axum::Router,
    visitor: access_control::Visitor,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
) {
    use http::StatusCode;
    use serde_json::json;

    let dir = std::path::PathBuf::from(std::env::var_os("PISHOO_RELEASE_FIXTURES").unwrap());
    let id = "dev.alice.smith.dhttp.net/journal";
    released::stage_retired_release(
        profile,
        &dir.join("legacy"),
        ("journal", "journal", "0.1.4"),
    );
    let data = profile.join(".volume/journal");
    std::fs::create_dir_all(&data).unwrap();
    let sentinel = data.join("retained");
    std::fs::write(&sentinel, b"keep existing volume").unwrap();
    Sandbox::refresh_running(sandbox, profile, true).unwrap();
    let call = |body: Option<Value>| {
        let management = management.clone();
        let visitor = visitor.clone();
        async move {
            let mut req = if let Some(body) = body {
                Request::post("/std/sys/pkg/install")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap()
            } else {
                Request::get("/std/sys/pkg/list")
                    .body(axum::body::Body::empty())
                    .unwrap()
            };
            req.extensions_mut().insert(visitor);
            let response = management.oneshot(req).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&body).unwrap())
        }
    };
    let (status, before) = call(None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before[0]["id"], id);
    assert_eq!(before[0]["version"], "0.1.4");
    assert_eq!(before[0]["load_status"], "failed");
    let retired = "pishoo:identity/request-identity@0.1.0";
    assert!(
        before[0]["load_errors"]["lib"]
            .as_str()
            .unwrap()
            .contains(retired),
        "{before}"
    );
    let old = json!({"author":"dev.alice.smith.dhttp.net","name":"journal","version":"0.1.4"});
    let (status, failure) = call(Some(old)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{failure}");
    assert!(
        failure["message"]
            .as_str()
            .unwrap()
            .contains("dev.alice.smith.dhttp.net/journal 0.1.4"),
        "{failure}"
    );
    assert!(
        failure["message"].as_str().unwrap().contains(retired),
        "{failure}"
    );
    assert_eq!(call(None).await.1, before);
    assert!(profile.join("lib/journal.wasm.0.1.4").exists());
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep existing volume");
    let pair = |version| {
        let path = format!("/store/v1/packages/{id}/versions/{version}");
        [path.clone(), format!("{path}/package.waz")]
    };
    assert_eq!(*requests.lock().unwrap(), pair("0.1.4"));
    requests.lock().unwrap().clear();

    // A separate explicit choice of a compatible version. The rejected
    // request above is complete and no substitute has been requested.
    let input = json!({"author":"dev.alice.smith.dhttp.net","name":"journal","version":"0.1.6"});
    let (status, result) = call(Some(input.clone())).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["id"], id);
    assert_eq!(result["version"], "0.1.6");
    let (status, after) = call(None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after[0]["version"], "0.1.6");
    assert!(after[0].get("load_status").is_none());
    assert_eq!(
        after[0]["author_owner_hash"],
        before[0]["author_owner_hash"]
    );
    assert_eq!(*requests.lock().unwrap(), pair("0.1.6"));
    let mut cold = Sandbox::new(sandbox.read().unwrap().runtime.clone());
    cold.load_libs(profile).unwrap();
    assert!(cold.failed(id, "0.1.4"));
    assert_eq!(cold.lib(id).unwrap().openapi.info.version, "0.1.6");
    assert_eq!(cold.app(id).unwrap().0, "0.1.6");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep existing volume");
    println!(
        "JOURNAL_REPLAY {}",
        json!({"before":before,"install":input,"response":result,"after":after})
    );
}
