//! Only the TLS endpoint, Registry and identity directory are test fixtures.
use super::*;
use http::{Method, StatusCode};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone; owns temporary TLS/DNS, needs OpenSSL 3 and loopback UDP"]
async fn independent_updates_recompute_after_each_signed_install() {
    exercise_store_install(StoreScenario::Independent).await;
}

pub(super) fn fixtures(files: &mut BTreeMap<String, Vec<u8>>) {
    let signer = publisher("alice.dhttp.net", 'a');
    let mut history = BTreeMap::<String, Vec<Value>>::new();
    for (name, version, dependencies) in [
        ("message", "4.0.0", vec![("group", "3.0.0")]),
        ("message", "3.0.0", vec![("group", "2.0.0")]),
        ("message", "2.0.0", vec![("group", "1.0.0")]),
        ("message", "1.0.0", vec![("group", "1.0.0")]),
        ("group", "3.0.0", vec![("message", "4.0.0")]),
        ("group", "2.0.0", vec![("message", "2.0.0")]),
        ("group", "1.0.0", vec![("message", "1.0.0")]),
        ("workspace", "3.0.0", vec![("message", "4.0.0")]),
        ("workspace", "2.0.0", vec![("message", "2.0.0")]),
        ("workspace", "1.0.0", vec![("message", "1.0.0")]),
        ("standalone", "3.0.0", vec![("group", "3.0.0")]),
        ("standalone", "2.0.0", vec![]),
        ("standalone", "1.0.0", vec![]),
    ] {
        let app = name == "workspace";
        let dependencies = dependencies
            .into_iter()
            .map(|(name, version)| json!({"name":name,"version":version}))
            .collect::<Vec<_>>();
        let doc = json!({"openapi":"3.1.0","info":{"title":name,"version":version,"description":"Step","license":{"name":"MIT"}},
            "x-pishoo":{"kind":if app {"app"} else {"lib"},"publisher":"alice.dhttp.net","name":name,"dependencies":dependencies},
            "paths":{"/read":{"get":{"operationId":"read","summary":"Read","responses":{"200":{"description":"ok"}}}}}});
        let public = if app {
            BTreeMap::from([("index.html".into(), b"hello".to_vec())])
        } else {
            BTreeMap::new()
        };
        let compat: &[&str] = match (name, version) {
            ("message", "4.0.0") => &["=4.0.0"],
            ("group", "3.0.0") => &["=3.0.0"],
            ("standalone", "1.0.0") => &["<=2.0.0"],
            ("standalone", "3.0.0") => &[">=2.0.0"],
            _ => &[],
        };
        let backend = crate::package::tests::packages::database_backend(compat);
        let bytes = package_fixture(&doc, &backend, public, &signer);
        let mut proof = release_proof(&bytes);
        let path = format!("/store/v1/packages/alice.dhttp.net/{name}/versions/{version}");
        let download = format!("{path}/package.waz");
        proof["status"] = "published".into();
        proof["download_path"] = download.clone().into();
        history.entry(name.into()).or_default().push(proof.clone());
        let data = serde_json::to_vec(&proof).unwrap();
        files.insert(
            format!("/store/v1/packages/{name}/versions/{version}"),
            data.clone(),
        );
        files.insert(path, data);
        files.insert(download, bytes);
    }
    for (name, versions) in history {
        files.insert(
            format!("/store/v1/packages/alice.dhttp.net/{name}/versions"),
            serde_json::to_vec(&json!({"versions":versions,"page":1,"page_size":40})).unwrap(),
        );
    }
}

pub(super) async fn exercise(
    profile: &IdentityProfile,
    sandbox: &Arc<RwLock<Sandbox>>,
    management: axum::Router,
    visitor: access_control::Visitor,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
) {
    let call = |path: &'static str, input: Option<Value>, expected| {
        let router = management.clone();
        let visitor = visitor.clone();
        async move {
            let mut request = http::Request::builder()
                .method(if input.is_some() {
                    Method::POST
                } else {
                    Method::GET
                })
                .uri(path)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    input.map_or_else(String::new, |v| v.to_string()),
                ))
                .unwrap();
            request.extensions_mut().insert(visitor);
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            assert_eq!(response.headers()["cache-control"], "no-store");
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            assert_eq!(status, expected, "{path}: {bytes:?}");
            serde_json::from_slice::<Value>(&bytes).unwrap()
        }
    };
    let list = || call("/std/sys/pkg?upgradable=true", None, StatusCode::OK);
    let step = |name: &str, from: &str, version: &str| json!({"author":"alice.dhttp.net","name":name,"from_version":from,"version":version});
    let updates = |rows: &[(&str, &str, &str)]| {
        Value::Array(rows.iter().map(|(name,from,to)|json!({"name":name,"author":"alice.dhttp.net","version":from,"latest_version":to})).collect())
    };
    assert_eq!(list().await, json!([]));
    let initial = ["workspace", "standalone", "message", "group"]
        .map(|name| json!({"name":name,"author":"alice.dhttp.net","version":"1.0.0"}));
    call(
        "/std/sys/pkg",
        Some(json!({"packages":initial})),
        StatusCode::OK,
    )
    .await;
    let before = crate::package::release_snapshot(profile).unwrap();
    requests.lock().unwrap().clear();
    assert_eq!(
        list().await,
        updates(&[
            ("message", "1.0.0", "2.0.0"),
            ("standalone", "1.0.0", "2.0.0")
        ])
    );
    assert_eq!(before, crate::package::release_snapshot(profile).unwrap());
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|path| !path.contains("package.waz"))
    );
    requests.lock().unwrap().clear();
    let blocked = call(
        "/std/sys/pkg",
        Some(step("message", "1.0.0", "3.0.0")),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(blocked["error"], "dependency_version_conflict");
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|s| s.contains("/message/versions/3.0.0"))
    );
    assert_eq!(before, crate::package::release_snapshot(profile).unwrap());
    call(
        "/std/sys/pkg",
        Some(step("message", "1.0.0", "2.0.0")),
        StatusCode::OK,
    )
    .await;
    assert!(
        sandbox
            .read()
            .unwrap()
            .lib_at("alice.dhttp.net/message", "1.0.0")
            .is_some()
    );
    assert_eq!(
        list().await,
        updates(&[
            ("group", "1.0.0", "2.0.0"),
            ("standalone", "1.0.0", "2.0.0"),
            ("workspace", "1.0.0", "2.0.0")
        ])
    );
    let stale = call(
        "/std/sys/pkg",
        Some(step("message", "1.0.0", "3.0.0")),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(stale["error"], "package_version_conflict");
    let data = profile.join(".volume/standalone/keep");
    std::fs::write(&data, "private").unwrap();
    call(
        "/std/sys/pkg",
        Some(
            json!({"packages":[step("group","1.0.0","2.0.0"),step("standalone","1.0.0","2.0.0")]}),
        ),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        list().await,
        updates(&[
            ("message", "2.0.0", "3.0.0"),
            ("workspace", "1.0.0", "2.0.0")
        ])
    );
    assert_eq!(std::fs::read_to_string(&data).unwrap(), "private");
    assert!(profile.join("lib/standalone.wasm.1.0.0").exists());
    let after = crate::package::release_snapshot(profile).unwrap();
    assert_eq!(
        after
            .registrations()
            .filter(|r| r.name == "standalone")
            .count(),
        2
    );
    assert_eq!(
        after.registrations().filter(|r| r.name == "group").count(),
        2
    );
    assert_eq!(after.active("workspace").unwrap().version.as_str(), "1.0.0");

    // Neither upgraded Lib can share a volume with its old readers. An
    // unchanged Workspace still requires the exact first Message release.
    let message = step("message", "2.0.0", "4.0.0");
    let group = step("group", "2.0.0", "3.0.0");
    let blocked = call(
        "/std/sys/pkg",
        Some(json!({"packages":[message,group]})),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(blocked["error"], "package_in_use");
    assert_eq!(after, crate::package::release_snapshot(profile).unwrap());
    let workspace = step("workspace", "1.0.0", "3.0.0");
    let receipt = call(
        "/std/sys/pkg",
        Some(json!({"packages":[message,group,workspace]})),
        StatusCode::OK,
    )
    .await;
    let rows = receipt["packages"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for (row, expected) in rows.iter().zip([message, group, workspace]) {
        assert_eq!(row["name"], expected["name"]);
        assert_eq!(row["version"], expected["version"]);
    }
    assert!(!profile.join("app/workspace.1.0.0").exists());
    assert!(profile.join("app/workspace.3.0.0/index.html").is_file());

    // Discovery still offers the new release despite the retained 1.0.0
    // database ceiling. Only that incompatible release must retire.
    assert_eq!(list().await, updates(&[("standalone", "2.0.0", "3.0.0")]));
    let standalone = step("standalone", "2.0.0", "3.0.0");
    let before = crate::package::release_snapshot(profile).unwrap();
    let held = sandbox
        .read()
        .unwrap()
        .lib_at("alice.dhttp.net/standalone", "1.0.0")
        .unwrap()
        .clone();
    let busy = call(
        "/std/sys/pkg",
        Some(standalone.clone()),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(busy["error"], "package_busy");
    assert_eq!(before, crate::package::release_snapshot(profile).unwrap());
    assert!(!held.stream_retired.is_cancelled());
    drop(held);
    call("/std/sys/pkg", Some(standalone), StatusCode::OK).await;
    assert_eq!(std::fs::read_to_string(data).unwrap(), "private");
    let running = sandbox.read().unwrap();
    let mut cold = Sandbox::new(running.runtime.clone());
    cold.load_libs(profile).unwrap();
    for host in [&*running, &cold] {
        assert!(host.no_failures());
        assert_eq!(host.app("alice.dhttp.net/workspace").unwrap().0, "3.0.0");
        assert!(host.lib_at("alice.dhttp.net/standalone", "1.0.0").is_none());
        assert!(host.lib_at("alice.dhttp.net/standalone", "2.0.0").is_some());
        assert_eq!(
            host.lib("alice.dhttp.net/standalone")
                .unwrap()
                .openapi
                .info
                .version,
            "3.0.0"
        );
        for (name, current) in [("message", "4.0.0"), ("group", "3.0.0")] {
            let id = format!("alice.dhttp.net/{name}");
            assert_eq!(host.lib(&id).unwrap().openapi.info.version, current);
            for old in ["1.0.0", "2.0.0"] {
                assert!(!profile.join(format!("lib/{name}.wasm.{old}")).exists());
                let req = Request::get(format!("/{name}/read"))
                    .header(crate::test_support::SELECT_VERSION, format!("={old}"))
                    .body(axum::body::Body::empty())
                    .unwrap();
                assert!(matches!(
                    select_library(host, &req),
                    Err(LibraryRejection::Unavailable(_))
                ));
            }
        }
    }
}
