use std::{collections::BTreeMap, sync::Arc};

use serde_json::{Value, json};

use super::*;
pub(crate) fn install_packages(
    profile: &IdentityProfile,
    packages: &[(String, Vec<u8>)],
    sandbox: &mut Sandbox,
) -> crate::Result<()> {
    let verified = packages
        .iter()
        .cloned()
        .map(super::packages::with_proof)
        .collect::<Vec<_>>();
    crate::package::install::install_packages(profile, &verified, sandbox)
}

fn release(
    name: &str,
    version: &str,
    frontend: bool,
    dependencies: &[(&str, &str)],
) -> (String, Vec<u8>) {
    let dependencies = dependencies
        .iter()
        .map(|(name, version)| json!({"name":name,"version":version}))
        .collect::<Vec<_>>();
    let document = json!({
        "openapi":"3.1.0", "info":{"title":name,"version":version,"description":"Dependency update fixture","license":{"name":"MIT"}},
        "x-pishoo":{"kind":if frontend {"app"} else {"lib"},"publisher":"alice.dhttp.net","name":name,"dependencies":dependencies},
        "x-access-groups":{"read":{"title":format!("Read {version}"),"operations":["read"]}},
        "paths":{"/read":{"get":{"operationId":"read","summary":"Read","x-access-group":"read","responses":{"200":{"description":"ok"}}}}}
    });
    let files = if frontend {
        BTreeMap::from([("index.html".parse().unwrap(), version.as_bytes().to_vec())])
    } else {
        std::collections::BTreeMap::new()
    };
    (
        format!("alice.dhttp.net/{name}"),
        package_fixture(
            &document,
            include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
            files,
            &publisher("alice.dhttp.net", 'a'),
        ),
    )
}

fn releases(version: &str) -> Vec<(String, Vec<u8>)> {
    vec![
        release("profile", version, false, &[]),
        release("message", version, false, &[]),
        release("introduction", version, true, &[("profile", version)]),
        release(
            "workspace",
            version,
            true,
            &[
                ("introduction", version),
                ("profile", version),
                ("message", version),
            ],
        ),
    ]
}

fn installed(profile: &IdentityProfile) -> Sandbox {
    crate::setup::load_server_config(profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    for (id, bytes) in releases("1.0.0") {
        install_package(profile, &id, &bytes, &runtime).unwrap();
    }
    let mut sandbox = Sandbox::new(runtime);
    sandbox.load_libs(profile).unwrap();
    std::fs::write(profile.join(".volume/profile/database"), b"profile data").unwrap();
    sandbox
}

fn facts(profile: &IdentityProfile) -> Value {
    let db =
        crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let rows = db
        .prepare("SELECT name FROM package ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    rows.iter()
        .map(|name| crate::package::registry::package_document(&db, name).unwrap())
        .collect::<Vec<_>>()
        .into()
}

#[test]
fn dependency_update_switches_direct_and_shared_transitive_dependencies_together() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    let mut sandbox = installed(&profile);
    let previous = sandbox.libs["alice.dhttp.net/profile"].clone();
    let old_page =
        crate::package::app_file(&sandbox.apps["alice.dhttp.net/workspace"].1, "index.html")
            .unwrap();
    let next_releases = releases("2.0.0");
    install_packages(&profile, &next_releases, &mut sandbox).unwrap();
    for name in ["profile", "message"] {
        assert!(profile.join(format!("lib/{name}.wasm.2.0.0")).is_file());
        assert!(!profile.join(format!("lib/{name}.wasm.1.0.0")).exists());
        assert!(!profile.join(format!("lib/{name}.wasm")).exists());
    }
    let catalog = installed_packages(&profile, None).unwrap();
    for package in catalog.as_array().unwrap() {
        assert_eq!(package["version"], "2.0.0");
        for dependency in package["dependencies"].as_array().unwrap() {
            assert_eq!(dependency["version"], "2.0.0");
        }
    }
    assert_eq!(sandbox.libs.len(), 2);
    assert_eq!(sandbox.apps.len(), 2);
    assert_eq!(std::io::read_to_string(old_page).unwrap(), "1.0.0");
    assert_eq!(sandbox.apps["alice.dhttp.net/workspace"].0, "2.0.0");
    assert_eq!(
        std::io::read_to_string(
            crate::package::app_file(&sandbox.apps["alice.dhttp.net/workspace"].1, "index.html")
                .unwrap()
        )
        .unwrap(),
        "2.0.0"
    );
    assert_eq!(
        sandbox.libs["alice.dhttp.net/profile"].openapi.info.version,
        "2.0.0"
    );
    assert_eq!(
        previous.openapi.info.version, "1.0.0",
        "in-flight resources remain valid"
    );
    assert_eq!(
        std::fs::read(profile.join("app/workspace.2.0.0/index.html")).unwrap(),
        b"2.0.0"
    );
    assert_eq!(
        std::fs::read(profile.join(".volume/profile/database")).unwrap(),
        b"profile data"
    );
    let before_restart = facts(&profile);
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(facts(&profile), before_restart);
    assert_eq!(
        sandbox.libs["alice.dhttp.net/message"].openapi.info.version,
        "2.0.0"
    );

    assert!(previous.stream_retired.is_cancelled());
    assert!(matches!(
        remove_package(&profile, "alice.dhttp.net/profile"),
        Err(Error::PackageInUse(dependents)) if dependents.iter().any(|(name, _)| name == "alice.dhttp.net/workspace")
    ));
}

#[test]
fn dependency_update_rolls_back_all_files_registration_capabilities_and_runtime_on_commit_failure()
{
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    let mut sandbox = installed(&profile);
    let before = facts(&profile);
    let previous = sandbox.libs["alice.dhttp.net/profile"].clone();
    let wasm = std::fs::read(profile.join("lib/profile.wasm.1.0.0")).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch("CREATE TABLE fail_commit(name TEXT,version TEXT,FOREIGN KEY(name) REFERENCES package(name) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER reject_update AFTER UPDATE ON package WHEN NEW.name='workspace' AND NEW.version='2.0.0' BEGIN INSERT INTO fail_commit VALUES('missing','0.0.0'); END;").unwrap();
    let mut next = releases("2.0.0");
    next.insert(0, release("extra", "2.0.0", true, &[]));
    assert!(install_packages(&profile, &next, &mut sandbox).is_err());
    for name in ["profile", "message"] {
        assert!(!profile.join(format!("lib/{name}.wasm.2.0.0")).exists());
    }
    assert_eq!(facts(&profile), before);
    assert_eq!(
        std::fs::read(profile.join("lib/profile.wasm.1.0.0")).unwrap(),
        wasm
    );
    for name in ["workspace", "introduction"] {
        assert_eq!(
            std::fs::read(profile.join(format!("app/{name}.1.0.0/index.html"))).unwrap(),
            b"1.0.0"
        );
    }
    assert!(!profile.join("app/extra").exists());
    assert!(!sandbox.apps.contains_key("alice.dhttp.net/extra"));
    assert!(Arc::ptr_eq(
        &previous,
        &sandbox.libs["alice.dhttp.net/profile"]
    ));
    assert_eq!(
        std::fs::read(profile.join(".volume/profile/database")).unwrap(),
        b"profile data"
    );
    assert!(!std::fs::read_dir(profile.path()).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".pishoo-")
    }));
}

#[test]
fn dependency_install_can_fill_missing_packages_and_rejects_inconsistent_graphs() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let mut invalid = releases("2.0.0");
    invalid[3] = release("workspace", "2.0.0", true, &[("profile", "1.0.0")]);
    assert!(install_packages(&profile, &invalid, &mut sandbox).is_err());
    assert_eq!(installed_packages(&profile, None).unwrap(), json!([]));
    assert!(sandbox.libs.is_empty());
    install_packages(&profile, &releases("2.0.0"), &mut sandbox).unwrap();
    assert_eq!(sandbox.libs.len(), 2);
    assert_eq!(sandbox.apps.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn mutual_dependencies_install_reload_route_and_reuse_without_reference_cycles() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let packages = vec![
        release("message", "1.0.0", false, &[("group", "1.0.0")]),
        release("group", "1.0.0", false, &[("message", "1.0.0")]),
    ];
    install_packages(&profile, &packages, &mut sandbox).unwrap();
    for reload in [false, true] {
        if reload {
            sandbox.load_libs(&profile).unwrap();
        }
        let endpoint = crate::test_support::identity::endpoint("alice");
        for (source, target) in [("message", "group"), ("group", "message")] {
            let source_id = format!("alice.dhttp.net/{source}");
            let target_id = format!("alice.dhttp.net/{target}");
            let mut request = http::Request::builder()
                .uri(format!("https://alice.dhttp.net/{target}/read"))
                .body(axum::body::Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(sandbox.libs[&source_id].clone());
            let selected = crate::sandbox::select_library(&sandbox, &endpoint, &request)
                .unwrap()
                .0;
            assert!(Arc::ptr_eq(&selected, &sandbox.libs[&target_id]));
        }
    }
    let weak = Arc::downgrade(&sandbox.libs["alice.dhttp.net/message"]);
    let sandbox = Arc::new(std::sync::RwLock::new(sandbox));
    let endpoint = crate::test_support::identity::endpoint("alice");
    // No store listener exists: a matching installed release must work offline.
    let result =
        crate::package::install_store_package(&profile, &endpoint, "", "group", "1.0.0", &sandbox)
            .await
            .unwrap();
    assert_eq!(result["version"], "1.0.0");
    drop(sandbox);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn batch_removal_of_a_cycle_checks_external_dependents_and_rolls_back_resources() {
    use axum::body::Body;
    use http::{Method, StatusCode};
    use tower::ServiceExt as _;

    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let packages = [
        release("message", "1.0.0", false, &[("chat/group", "1.0.0")]),
        release("chat/group", "1.0.0", false, &[("message", "1.0.0")]),
        release(
            "workspace",
            "1.0.0",
            true,
            &[("message", "1.0.0"), ("chat/group", "1.0.0")],
        ),
    ];
    install_packages(&profile, &packages, &mut sandbox).unwrap();
    let message = sandbox.libs[&packages[0].0].clone();
    let group = sandbox.libs[&packages[1].0].clone();
    let sandbox = Arc::new(std::sync::RwLock::new(sandbox));
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = crate::package::pkg_management_router(profile.clone(), endpoint, sandbox.clone());
    let delete = |suffix: &str, body: Body| {
        let mut request = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/std/sys/package{suffix}"))
            .header("content-type", "application/json")
            .body(body)
            .unwrap();
        let owner = access_control::Visitor::new(
            "alice.dhttp.net",
            access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
        );
        request.extensions_mut().insert(owner);
        router.clone().oneshot(request)
    };
    let batch = || {
        delete(
            "",
            Body::from(json!({"packages":[packages[0].0, packages[1].0]}).to_string()),
        )
    };

    let conflict = batch().await.unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let conflict: Value =
        serde_json::from_slice(&conflict.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(conflict["error"], "package_in_use");
    assert!(
        conflict["message"]
            .as_str()
            .unwrap()
            .contains("alice.dhttp.net/workspace")
    );
    assert_eq!(
        delete("/workspace", Body::empty()).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        delete("/message", Body::empty()).await.unwrap().status(),
        StatusCode::CONFLICT
    );

    let wasm = profile.join("lib/message.wasm.1.0.0");
    let group_parent = profile.join("lib/chat");
    let saved = profile.join("lib/chat-saved");
    std::fs::rename(&group_parent, &saved).unwrap();
    std::fs::write(&group_parent, b"invalid directory").unwrap();
    let bytes = std::fs::read(&wasm).unwrap();
    let before = facts(&profile);
    assert_eq!(batch().await.unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(std::fs::read(&wasm).unwrap(), bytes);
    assert_eq!(facts(&profile), before);
    assert!(!message.stream_retired.is_cancelled());
    assert!(!group.stream_retired.is_cancelled());
    std::fs::remove_file(&group_parent).unwrap();
    std::fs::rename(&saved, &group_parent).unwrap();

    let data = profile.join(".volume/message/database");
    std::fs::write(&data, b"messages").unwrap();
    std::fs::write(&wasm, b"corrupt").unwrap();
    std::fs::remove_file(group_parent.join("group.wasm.1.0.0")).unwrap();
    Sandbox::refresh_running(&sandbox, &profile, true).unwrap();
    {
        let live = sandbox.read().unwrap();
        assert!(live.failures.contains(&packages[0].0, "1.0.0"));
        assert!(live.failures.contains(&packages[1].0, "1.0.0"));
    }
    assert_eq!(
        delete("/message", Body::empty()).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    assert_eq!(batch().await.unwrap().status(), StatusCode::NO_CONTENT);
    {
        let live = sandbox.read().unwrap();
        assert!(!live.failures.contains(&packages[0].0, "1.0.0"));
        assert!(!live.failures.contains(&packages[1].0, "1.0.0"));
    }
    assert_eq!(facts(&profile), json!([]));
    assert!(!wasm.exists());
    assert!(!group_parent.join("group.wasm.1.0.0").exists());
    assert!(sandbox.read().unwrap().libs.is_empty());
    assert!(message.stream_retired.is_cancelled());
    assert!(group.stream_retired.is_cancelled());
    assert_eq!(std::fs::read(data).unwrap(), b"messages");
}
