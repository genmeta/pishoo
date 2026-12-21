//! Test the real installer against a loopback Registry with signed fixtures.
use super::*;
use http::StatusCode;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone with OpenSSL 3 and loopback UDP; owns global TLS and DNS"]
async fn deploy_fetches_missing_signed_dependencies_once_and_commits_together() {
    exercise_store_install(StoreScenario::Deploy).await;
}

fn app(name: &str, deps: Value, content: &str) -> Vec<u8> {
    let manifest = json!({"format":"waz/2","package":{"name":name,"author":"dev.test.bob","version":"1.0.0",
        "title":"Deploy","description":"Batch fixture","license":"MIT","release-notes":"Initial"},
        "web":"web","dependencies":deps});
    jade_waz::archive::write_v2(&BTreeMap::from([
        (
            "manifest.toml".into(),
            toml::to_string_pretty(&manifest).unwrap().into_bytes(),
        ),
        ("web/index.html".into(), content.as_bytes().to_vec()),
    ]))
    .unwrap()
}

pub(super) async fn exercise(
    profile: &IdentityProfile,
    router: axum::Router,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
    visitor: access_control::Visitor,
) {
    let deploy = |content: &'static str, deps: Value, expected| {
        let router = router.clone();
        let caller = visitor.clone();
        async move {
            let mut bytes = Vec::new();
            let root = app("demo", json!([{"name":"helper","version":"^1"}]), content);
            let helper = app("helper", deps, content);
            for part in [&root, &helper] {
                jade_waz::deploy::append(&mut bytes, part).unwrap();
            }
            let req = http::Request::post(crate::package::DEPLOY_PATH)
                .header("content-type", jade_waz::deploy::BATCH_TYPE)
                .extension(caller)
                .body(axum::body::Body::from(bytes))
                .unwrap();
            let response = router.oneshot(req).await.unwrap();
            let status = response.status();
            let data = axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap();
            assert_eq!(status, expected, "{data:?}");
            serde_json::from_slice::<Value>(&data).unwrap()
        }
    };
    // A WAZ v2 range can select a v1 dependency. Its transitive bare 1.0.0
    // stays exact even though the store also offers profile 1.2.0.
    let deps = json!([{"name":"introduction","version":"^1.0.0"}]);
    deploy("first", deps.clone(), StatusCode::OK).await;
    let requests_so_far = || std::mem::take(&mut *requests.lock().unwrap());
    let paths = requests_so_far();
    assert_eq!(
        paths.iter().filter(|s| s.ends_with("/package.waz")).count(),
        2,
        "{paths:?}"
    );
    for name in ["introduction", "profile"] {
        assert!(paths.contains(&format!(
            "/store/v1/packages/alice.dhttp.net/{name}/versions/1.0.0/package.waz"
        )));
    }
    let rows = crate::package::installed_packages(profile, None).unwrap();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for row in rows {
        assert_eq!(row["is_root"], row["name"] == "demo");
        let signed = row["author"] == "alice.dhttp.net";
        assert!(row["package_sha256"].is_string());
        assert_eq!(row["signer_leaf_fingerprint_sha256"].is_string(), signed);
        assert_eq!(row["author_owner_hash"].is_string(), signed);
        assert_eq!(row["development"] == true, !signed);
    }
    deploy("again", deps, StatusCode::OK).await;
    assert!(requests_so_far().is_empty());
    let before = crate::package::release_snapshot(profile).unwrap();
    let error = deploy(
        "bad",
        json!([{"name":"missing","version":"=1.0.0"}]),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(error["error"], "dependency_unavailable");
    assert_eq!(before, crate::package::release_snapshot(profile).unwrap());
    requests_so_far();
    let invalid = deploy(
        "corrupt",
        json!([
            {"name":"introduction","version":"=3.0.0"},
            {"name":"profile","version":"=2.0.0"}
        ]),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert!(invalid["message"].as_str().unwrap().contains("digest"));
    let downloads = requests_so_far()
        .into_iter()
        .filter(|s| s.ends_with(".waz"))
        .collect::<Vec<_>>();
    assert_eq!(
        downloads,
        [
            "/store/v1/packages/alice.dhttp.net/profile/versions/2.0.0/package.waz",
            "/store/v1/packages/alice.dhttp.net/introduction/versions/3.0.0/package.waz",
        ]
    );
    assert!(!profile.join("lib/profile.wasm.2.0.0").exists());
    assert_eq!(before, crate::package::release_snapshot(profile).unwrap());
    assert_eq!(
        std::fs::read(profile.join("app/helper.1.0.0/index.html")).unwrap(),
        b"again"
    );
    assert_eq!(
        std::fs::read(profile.join("app/demo.1.0.0/index.html")).unwrap(),
        b"again"
    );
    deploy(
        "range",
        json!([{"name":"profile","version":"^2"}]),
        StatusCode::OK,
    )
    .await;
    assert!(
        requests_so_far().contains(
            &"/store/v1/packages/alice.dhttp.net/profile/versions/2.0.0/package.waz".into()
        )
    );
    drop(router);
    let mut restarted = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    restarted.load_libs(profile).unwrap();
    assert!(
        restarted
            .lib_at("alice.dhttp.net/profile", "2.0.0")
            .is_some()
    );
    assert!(restarted.mounted_app("demo/").is_some());
}
