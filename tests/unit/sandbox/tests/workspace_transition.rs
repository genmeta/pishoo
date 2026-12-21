//! Offline replay of a published App-only upgrade with retained Lib versions.
use super::*;
use http::{Method, StatusCode};
use serde_json::json;

#[test]
#[ignore = "requires signed Workspace 0.4.0, 0.4.1 and 0.4.2, isolated TLS and UDP"]
fn signed_workspace_only_update() {
    released::run_archive_test(exercise_store_install(StoreScenario::WorkspaceTransition));
}

async fn call(
    client: &dhttp::Endpoint,
    path: &str,
    pin: Option<&str>,
    body: Option<&Value>,
    expected: StatusCode,
) -> Bytes {
    let mut req = Request::builder()
        .method(if body.is_some() {
            Method::POST
        } else {
            Method::GET
        })
        .uri(format!("https://alice.dhttp.net{path}"));
    let (select, executed) = if cfg!(feature = "compat-wire") {
        ("pishoo-package-version", "pishoo-package-version")
    } else {
        (
            crate::test_support::SELECT_VERSION,
            crate::test_support::EXECUTED_VERSION,
        )
    };
    if let Some(version) = pin {
        req = if cfg!(feature = "compat-wire") {
            req.header(select, version)
        } else {
            req.header(select, format!("={version}"))
        };
    }
    if body.is_some() {
        req = req.header("content-type", "application/json");
    }
    let data = body.map(|v| v.to_string()).unwrap_or_default();
    let (parts, bytes) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let response = client
            .send(
                req.body(http_body_util::Full::new(Bytes::from(data)))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        (parts, body.collect().await.unwrap().to_bytes())
    })
    .await
    .unwrap_or_else(|_| panic!("Workspace transition timed out at {path}, pin {pin:?}"));
    assert_eq!(parts.version, http::Version::HTTP_3);
    assert_eq!(parts.status, expected, "{path}: {bytes:?}");
    if let Some(version) = pin {
        if expected.is_success() {
            assert_eq!(parts.headers[executed], version);
            assert!(parts.headers.get_all("vary").iter().any(|h| {
                h.to_str()
                    .unwrap()
                    .split(',')
                    .any(|name| name.trim().eq_ignore_ascii_case(select))
            }));
        } else {
            assert!(!parts.headers.contains_key(executed));
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
                "package_version_unavailable"
            );
        }
    }
    bytes
}

async fn read_lists(client: &dhttp::Endpoint, versions: [&str; 2], status: StatusCode) -> Value {
    let mut lists = json!({});
    for (path, version) in ["/std/comm/message/list", "/std/comm/group/list?ended=1"]
        .into_iter()
        .zip(versions)
    {
        let bytes = call(client, path, Some(version), None, status).await;
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        if status.is_success() {
            assert_eq!(value["items"], json!([]), "{path}: {value}");
        }
        lists[path] = value;
    }
    lists
}

async fn packages(client: &dhttp::Endpoint) -> Value {
    let bytes = call(client, "/std/sys/pkg/list", None, None, StatusCode::OK).await;
    serde_json::from_slice(&bytes).unwrap()
}

async fn check_web(client: &dhttp::Endpoint, files: &crate::package::PackageFiles) {
    use sha2::{Digest, Sha256};
    for (path, bytes) in files {
        if let Some(asset) = path.strip_prefix("web/").filter(|s| !s.ends_with(".gz")) {
            let url = format!("/app/workspace/{asset}");
            let served = call(client, &url, None, None, StatusCode::OK).await;
            assert_eq!(Sha256::digest(served), Sha256::digest(bytes), "{asset}");
        }
    }
}

pub(super) async fn exercise(
    profile: &IdentityProfile,
    client: &dhttp::Endpoint,
    sandbox: &Arc<RwLock<Sandbox>>,
    management: axum::Router,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
) {
    const OLD: [&str; 2] = ["0.3.8", "0.1.5"];
    let dir = std::path::PathBuf::from(std::env::var_os("PISHOO_RELEASE_FIXTURES").unwrap());
    let detail: Value =
        serde_json::from_slice(&std::fs::read(dir.join("transition/workspace.json")).unwrap())
            .unwrap();
    let original = {
        let mut live = sandbox.write().unwrap();
        released::install_archives(profile, &mut live, &dir.join("old"), released::ORIGINAL)
            .unwrap();
        live.libs_snapshot()
    };
    let router = management.merge(Sandbox::api_router(
        sandbox.clone(),
        client.clone(),
        axum::Router::new(),
    ));
    let _listener = client
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |req: Request<crate::Body>| {
                let router = router.clone();
                released::with_archive_receipts(router.oneshot(req.map(axum::body::Body::new)))
            }),
        )
        .unwrap();

    let old = released::workspace_files(&dir.join("old"), "0.4.0");
    let transition = released::workspace_files(&dir.join("transition"), "0.4.1");
    check_web(client, &old).await;
    call(
        client,
        "/std/sys/package/list",
        None,
        None,
        StatusCode::NOT_FOUND,
    )
    .await;
    let before = packages(client).await;
    let registered = crate::package::installed_packages(profile, None).unwrap();
    let old_index = call(client, "/app/workspace/", None, None, StatusCode::OK).await;
    let lists = read_lists(client, OLD, StatusCode::OK).await;
    let install =
        json!({"author": "dev.genmeta.tech.dhttp.net", "name":"workspace", "version":"0.4.1"});
    let data = call(
        client,
        "/std/sys/pkg/install",
        None,
        Some(&install),
        StatusCode::OK,
    )
    .await;
    let response: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(response["version"], "0.4.1");
    assert_eq!(response["id"], detail["id"]);
    let committed = crate::package::installed_packages(profile, None).unwrap();
    let after = packages(client).await;
    let download = detail["download_path"].as_str().unwrap();
    assert_eq!(
        *requests.lock().unwrap(),
        [download.strip_suffix("/package.waz").unwrap(), download]
    );
    for row in registered.as_array().unwrap() {
        if row["name"] == "workspace" {
            assert_eq!(row["version"], "0.4.0");
            let installed =
                crate::package::installed_packages(profile, Some(row["id"].as_str().unwrap()))
                    .unwrap();
            assert_eq!(installed["package_sha256"], detail["package_sha256"]);
        } else {
            assert!(
                committed.as_array().unwrap().contains(row),
                "changed dependency: {}",
                row["id"]
            );
        }
    }
    assert_eq!(
        before.as_array().unwrap().len(),
        after.as_array().unwrap().len()
    );
    {
        let live = sandbox.read().unwrap();
        for (id, lib) in &original {
            assert!(Arc::ptr_eq(lib, live.lib(id).unwrap()));
            assert!(!lib.stream_retired.is_cancelled());
        }
    }
    let index = call(client, "/app/workspace/", None, None, StatusCode::OK).await;
    assert_ne!(index, old_index);
    check_web(client, &transition).await;
    let stale_script = old
        .keys()
        .find(|name| {
            name.starts_with("web/assets/")
                && name.ends_with(".js")
                && !transition.contains_key(*name)
        })
        .unwrap();
    let path = format!(
        "/app/workspace/{}",
        stale_script.strip_prefix("web/").unwrap()
    );
    call(client, &path, None, None, StatusCode::NOT_FOUND).await;
    assert_eq!(lists, read_lists(client, OLD, StatusCode::OK).await);
    {
        let mut live = sandbox.write().unwrap();
        let mut cold = Sandbox::new(live.runtime.clone());
        cold.load_libs(profile).unwrap();
        assert!(cold.no_failures());
        assert_eq!(
            cold.app("dev.genmeta.tech.dhttp.net/workspace").unwrap().0,
            "0.4.1"
        );
        *live = cold;
    }
    assert_eq!(after, packages(client).await);
    assert_eq!(
        committed,
        crate::package::installed_packages(profile, None).unwrap()
    );
    assert_eq!(
        index,
        call(client, "/app/workspace/", None, None, StatusCode::OK).await
    );
    assert_eq!(lists, read_lists(client, OLD, StatusCode::OK).await);

    // Check the explicit target set here. The published store installer can also
    // resolve transitive packages, so selecting just the App in the UI needs a guard.
    let next = dir.join("new");
    assert!(matches!(
        released::install_archives(
            profile,
            &mut sandbox.write().unwrap(),
            &next,
            &released::UPDATE[..1]
        ),
        Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            ..
        })
    ));
    assert_eq!(after, packages(client).await);
    assert_eq!(lists, read_lists(client, OLD, StatusCode::OK).await);
    let targets = released::UPDATE.iter().map(|(_, name, version)| {
        json!({"author": install["author"], "name": name, "version": version})
    }).collect::<Vec<_>>();
    let batch = json!({"packages": targets});
    let data = call(
        client,
        "/std/sys/pkg/install",
        None,
        Some(&batch),
        StatusCode::OK,
    )
    .await;
    let receipt: Value = serde_json::from_slice(&data).unwrap();
    let rows = receipt["packages"].as_array().unwrap();
    assert_eq!(rows.len(), targets.len());
    for (row, target) in rows.iter().zip(&targets) {
        for field in ["author", "name", "version"] {
            assert_eq!(row[field], target[field]);
        }
    }
    check_web(client, &released::workspace_files(&next, "0.4.2")).await;
    let retained = read_lists(client, OLD, StatusCode::OK).await;
    assert_eq!(retained, lists);
    let unavailable = read_lists(client, ["0.0.1"; 2], StatusCode::NOT_ACCEPTABLE).await;
    let updated = read_lists(client, ["0.3.9", "0.1.6"], StatusCode::OK).await;
    let final_rows = packages(client).await;
    println!(
        "WORKSPACE_REPLAY {}",
        json!({
            "before":before, "install":install, "response":response, "after":after,
            "lists":lists, "retained":retained, "unavailable":unavailable, "updated":updated, "final":final_rows,
            "batch": batch, "receipt": receipt
        })
    );
}
