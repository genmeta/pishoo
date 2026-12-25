use std::{collections::BTreeMap, sync::Arc};

use serde_json::{Value, json};

use super::install_fixture_packages as install_packages;
use super::*;

pub(super) fn release(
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

fn database_release(version: &str, requirements: &[&str]) -> (String, Vec<u8>) {
    let wasm = super::packages::database_backend(requirements);
    let doc = json!({
        "openapi":"3.1.0","info":{"title":"Notes","version":version,"description":"Notes","license":{"name":"MIT"}},
        "x-pishoo":{"publisher":"alice.dhttp.net","name":"notes","dependencies":[]},
        "paths":{}
    });
    (
        "alice.dhttp.net/notes".into(),
        package_fixture(
            &doc,
            &wasm,
            BTreeMap::new(),
            &publisher("alice.dhttp.net", 'a'),
        ),
    )
}

#[test]
fn shared_database_policy_rejects_before_activation_and_survives_restart() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::configure(&profile, None, true).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut sandbox = Sandbox::new(runtime.clone());
    let old = database_release("0.3.1", &[]);
    let id = old.0.clone();
    install_packages(&profile, &[old], &mut sandbox).unwrap();
    let path = lib_data_path(&profile, &id).join("database");
    rusqlite::Connection::open(&path).unwrap().execute_batch(
        "CREATE TABLE note(id INTEGER PRIMARY KEY); INSERT INTO note VALUES(7); PRAGMA user_version=9;"
    ).unwrap();
    let before = installed_packages(&profile, None).unwrap();
    let conflict = database_release("0.3.2", &[">=0.3.2"]);
    let err = install_packages(&profile, &[conflict], &mut sandbox).unwrap_err();
    assert!(matches!(err, Error::DatabaseLibConflict(_)));
    assert_eq!(
        crate::error::respond(err).status(),
        http::StatusCode::CONFLICT
    );
    assert_eq!(before, installed_packages(&profile, None).unwrap());
    assert!(sandbox.lib_at(&id, "0.3.1").is_some());
    assert!(!profile.join("lib/notes.wasm.0.3.2").exists());
    let compatible = database_release("0.3.3", &[">=0.3.1"]);
    install_packages(&profile, &[compatible], &mut sandbox).unwrap();
    let mut restarted = Sandbox::new(runtime);
    restarted.load_libs(&profile).unwrap();
    for version in ["0.3.1", "0.3.3"] {
        assert!(restarted.lib_at(&id, version).is_some());
    }
    let current = installed_packages(&profile, None).unwrap();
    assert_eq!(current[0]["db_lib_versions"], ">=0.3.1");
    let err =
        install_packages(&profile, &[database_release("0.3.0", &[])], &mut restarted).unwrap_err();
    assert!(matches!(err, Error::DatabaseLibConflict(_)));
    assert_eq!(current, installed_packages(&profile, None).unwrap());
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT id FROM note", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        7
    );
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        9
    );
}

#[test]
fn updating_a_caller_first_keeps_it_usable_when_its_obsolete_pin_later_expires() {
    let (_root, profile, mut sandbox) = test_host();
    install_packages(
        &profile,
        &[
            database_release("0.3.1", &["=0.3.1"]),
            release("reader", "1.0.0", true, &[("notes", "0.3.1")]),
        ],
        &mut sandbox,
    )
    .unwrap();

    let (_, bytes, proof) = super::packages::with_proof(database_release("0.3.2", &["=0.3.2"]));
    let verified =
        store::verify_release(&bytes, &proof, "alice.dhttp.net", "notes", "0.3.2").unwrap();
    let mut batch = [store::Release::new(verified, &proof, Some(0))];
    assert!(matches!(
        plan::retirements(
            &release_snapshot(&profile).unwrap(),
            &[batch[0].registration()]
        ),
        Err(Error::PackageInUse(_))
    ));

    // The update of the reader does not itself discard a compatible version.
    install_packages(
        &profile,
        &[release("reader", "1.1.0", true, &[])],
        &mut sandbox,
    )
    .unwrap();
    let mut baseline = plan::Baseline::read(&profile).unwrap();
    baseline.retired = plan::retirements(&baseline.installed, &[batch[0].registration()]).unwrap();
    assert_eq!(
        baseline.retired,
        std::collections::BTreeSet::from([
            ("reader".into(), "1.0.0".into()),
            ("notes".into(), "0.3.1".into())
        ])
    );
    baseline.validate(&batch).unwrap();
    let prepared = install::compile_releases(&sandbox.runtime, &profile, &mut batch).unwrap();
    install::install_precompiled(&profile, &batch, prepared, &mut sandbox, &baseline).unwrap();
    let mut cold = Sandbox::new(sandbox.runtime.clone());
    cold.load_libs(&profile).unwrap();
    assert!(cold.no_failures());
    assert_eq!(cold.app("alice.dhttp.net/reader").unwrap().0, "1.1.0");
    assert!(!profile.join("app/reader.1.0.0").exists());
    assert!(cold.lib_at("alice.dhttp.net/notes", "0.3.2").is_some());
    assert!(cold.lib_at("alice.dhttp.net/notes", "0.3.1").is_none());
}

#[test]
fn in_place_upgrade_preserves_volume_and_acl_and_rolls_back_a_failed_commit() {
    let (_root, profile, mut sandbox) = test_host();
    let old = database_release("0.3.1", &["=0.3.1"]);
    let id = old.0.clone();
    install_packages(&profile, &[old], &mut sandbox).unwrap();
    let old_file = profile.join("lib/notes.wasm.0.3.1");
    let new_file = profile.join("lib/notes.wasm.0.3.2");
    let original = std::fs::read(&old_file).unwrap();
    let volume = lib_data_path(&profile, &id);
    let data = volume.join("database");
    rusqlite::Connection::open(&data).unwrap().execute_batch(
        "CREATE TABLE note(id INTEGER PRIMARY KEY); INSERT INTO note VALUES(7); PRAGMA user_version=9;"
    ).unwrap();
    let attachment = volume.join("attachment");
    std::fs::write(&attachment, b"retained").unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch(
        "INSERT INTO access_rule(grantee,method,api,effect,created_at,updated_at)
            VALUES('*?', 'GET', '/notes', 'allow', 1, 1);
         CREATE TABLE fail_commit(name TEXT REFERENCES package(name) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER reject_retirement AFTER DELETE ON package_release WHEN OLD.name='notes'
            BEGIN INSERT INTO fail_commit VALUES('missing'); END;",
    )
    .unwrap();
    let before = release_snapshot(&profile).unwrap();
    let (_, bytes, proof) = super::packages::with_proof(database_release("0.3.2", &["=0.3.2"]));
    let attempt = |sandbox: &mut Sandbox| {
        let verified = store::verify_release(&bytes, &proof, "alice.dhttp.net", "notes", "0.3.2")?;
        let mut batch = [store::Release::new(verified, &proof, Some(0))];
        let mut baseline = plan::Baseline::read(&profile)?;
        baseline.retired = plan::retirements(&baseline.installed, &[batch[0].registration()])?;
        assert!(baseline.retired.contains(&("notes".into(), "0.3.1".into())));
        baseline.validate(&batch)?;
        let prepared = install::compile_releases(&sandbox.runtime, &profile, &mut batch)?;
        install::install_precompiled(&profile, &batch, prepared, sandbox, &baseline)
    };
    let held = sandbox.lib(&id).unwrap().clone();
    let retired = held.stream_retired.clone();
    assert_policy(attempt(&mut sandbox).unwrap_err(), "package_busy");
    assert_eq!(release_snapshot(&profile).unwrap(), before);
    drop(held);

    // Fail at SQLite commit, after the old files have been moved into staging.
    assert!(matches!(
        attempt(&mut sandbox),
        Err(Error::ConfigDatabase(_))
    ));
    assert_eq!(release_snapshot(&profile).unwrap(), before);
    assert_eq!(std::fs::read(&old_file).unwrap(), original);
    assert!(!new_file.exists());
    assert!(!retired.is_cancelled());
    assert!(sandbox.lib_at(&id, "0.3.1").is_some());

    db.execute_batch("DROP TRIGGER reject_retirement").unwrap();
    attempt(&mut sandbox).unwrap();
    assert!(retired.is_cancelled());
    assert!(!old_file.exists());
    assert!(new_file.is_file());
    let mut cold = Sandbox::new(sandbox.runtime.clone());
    cold.load_libs(&profile).unwrap();
    for host in [&sandbox, &cold] {
        assert!(host.no_failures());
        assert!(host.lib_at(&id, "0.3.1").is_none());
        assert_eq!(host.lib(&id).unwrap().openapi.info.version, "0.3.2");
    }
    let notes = rusqlite::Connection::open(&data).unwrap();
    assert_eq!(
        notes
            .query_row("SELECT id FROM note", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        7
    );
    assert_eq!(
        notes
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        9
    );
    assert_eq!(std::fs::read(attachment).unwrap(), b"retained");
    assert_eq!(
        db.query_row(
            "SELECT effect FROM access_rule WHERE grantee='*?' AND method='GET' AND api='/notes'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "allow"
    );
}

#[test]
fn signed_database_declaration_must_be_unique_valid_and_include_the_release() {
    for invalid in [&[""][..], &["bad"], &[">=0.3.3"], &["=0.3.2", "=0.3.2"]] {
        let bytes = database_release("0.3.2", invalid).1;
        assert!(read_package(&bytes).is_err(), "{invalid:?}");
    }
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
        .map(|name| {
            crate::package::registry::active_release(&db, name)
                .unwrap()
                .document()
        })
        .collect::<Vec<_>>()
        .into()
}

#[test]
fn dependency_update_switches_direct_and_shared_transitive_dependencies_together() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    let mut sandbox = installed(&profile);
    let previous = sandbox.lib("alice.dhttp.net/profile").unwrap().clone();
    let old_page = crate::package::app_file(
        sandbox.app("alice.dhttp.net/workspace").unwrap().1,
        "index.html",
    )
    .unwrap();
    let next_releases = releases("2.0.0");
    install_packages(&profile, &next_releases, &mut sandbox).unwrap();
    for name in ["profile", "message"] {
        assert!(profile.join(format!("lib/{name}.wasm.2.0.0")).is_file());
        assert!(profile.join(format!("lib/{name}.wasm.1.0.0")).is_file());
        assert!(!profile.join(format!("lib/{name}.wasm")).exists());
    }
    let catalog = installed_packages(&profile, None).unwrap();
    for package in catalog.as_array().unwrap() {
        assert_eq!(package["version"], "2.0.0");
        for dependency in package["dependencies"].as_array().unwrap() {
            assert_eq!(dependency["version"], "=2.0.0");
        }
    }
    assert_eq!(sandbox.libs_count(), 2);
    assert_eq!(sandbox.apps_count(), 2);
    assert_eq!(std::io::read_to_string(old_page).unwrap(), "1.0.0");
    assert_eq!(sandbox.app("alice.dhttp.net/workspace").unwrap().0, "2.0.0");
    assert_eq!(
        std::io::read_to_string(
            crate::package::app_file(
                sandbox.app("alice.dhttp.net/workspace").unwrap().1,
                "index.html"
            )
            .unwrap()
        )
        .unwrap(),
        "2.0.0"
    );
    assert_eq!(
        sandbox
            .lib("alice.dhttp.net/profile")
            .unwrap()
            .openapi
            .info
            .version,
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
        sandbox
            .lib("alice.dhttp.net/message")
            .unwrap()
            .openapi
            .info
            .version,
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
    let previous = sandbox.lib("alice.dhttp.net/profile").unwrap().clone();
    let wasm = std::fs::read(profile.join("lib/profile.wasm.1.0.0")).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch("CREATE TABLE fail_commit(name TEXT,version TEXT,FOREIGN KEY(name) REFERENCES package(name) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER reject_update AFTER UPDATE ON package WHEN NEW.name='workspace' AND NEW.default_version='2.0.0' BEGIN INSERT INTO fail_commit VALUES('missing','0.0.0'); END;").unwrap();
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
    assert!(!sandbox.app("alice.dhttp.net/extra").is_some());
    assert!(Arc::ptr_eq(
        &previous,
        sandbox.lib("alice.dhttp.net/profile").unwrap()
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
    assert!(sandbox.libs_count() == 0);
    install_packages(&profile, &releases("2.0.0"), &mut sandbox).unwrap();
    assert_eq!(sandbox.libs_count(), 2);
    assert_eq!(sandbox.apps_count(), 2);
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
        for (source, target) in [("message", "group"), ("group", "message")] {
            let source_id = format!("alice.dhttp.net/{source}");
            let target_id = format!("alice.dhttp.net/{target}");
            let mut request = http::Request::builder()
                .uri(format!("https://alice.dhttp.net/{target}/read"))
                .body(axum::body::Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(sandbox.lib(&source_id).unwrap().clone());
            let selected = crate::sandbox::select_library(&sandbox, &request)
                .unwrap()
                .lib;
            assert!(Arc::ptr_eq(&selected, sandbox.lib(&target_id).unwrap()));
        }
    }
    let weak = Arc::downgrade(sandbox.lib("alice.dhttp.net/message").unwrap());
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
    let message = sandbox.lib(&packages[0].0).unwrap().stream_retired.clone();
    let group = sandbox.lib(&packages[1].0).unwrap().stream_retired.clone();
    let sandbox = Arc::new(std::sync::RwLock::new(sandbox));
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = crate::package::pkg_management_router(
        &mut Default::default(),
        profile.clone(),
        endpoint,
        sandbox.clone(),
    );
    let delete = |suffix: &str, body: Body| {
        let mut request = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/std/sys/pkg{suffix}"))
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
    assert!(!message.is_cancelled());
    assert!(!group.is_cancelled());
    std::fs::remove_file(&group_parent).unwrap();
    std::fs::rename(&saved, &group_parent).unwrap();

    let data = profile.join(".volume/message/database");
    std::fs::write(&data, b"messages").unwrap();
    std::fs::write(&wasm, b"corrupt").unwrap();
    std::fs::remove_file(group_parent.join("group.wasm.1.0.0")).unwrap();
    Sandbox::refresh_running(&sandbox, &profile, true).unwrap();
    {
        let live = sandbox.read().unwrap();
        assert!(live.failed(&packages[0].0, "1.0.0"));
        assert!(live.failed(&packages[1].0, "1.0.0"));
    }
    assert_eq!(
        delete("/message", Body::empty()).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    assert_eq!(batch().await.unwrap().status(), StatusCode::NO_CONTENT);
    {
        let live = sandbox.read().unwrap();
        assert!(!live.failed(&packages[0].0, "1.0.0"));
        assert!(!live.failed(&packages[1].0, "1.0.0"));
    }
    assert_eq!(facts(&profile), json!([]));
    assert!(!wasm.exists());
    assert!(!group_parent.join("group.wasm.1.0.0").exists());
    assert!(sandbox.read().unwrap().libs_count() == 0);
    assert!(message.is_cancelled());
    assert!(group.is_cancelled());
    assert_eq!(std::fs::read(data).unwrap(), b"messages");
}

#[tokio::test]
async fn same_version_does_not_promote_a_root_with_a_changed_dependency() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    let sandbox = Arc::new(std::sync::RwLock::new(installed(&profile)));
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    // Change a transitive edge after the snapshot was published.
    db.execute_batch(
        "UPDATE package SET is_root=0 WHERE name='workspace';
        UPDATE package_dependency SET version='9.9.9' WHERE package_name='introduction';",
    )
    .unwrap();
    let endpoint = crate::test_support::identity::endpoint("alice");
    assert!(matches!(
        crate::package::install_store_package(
            &profile,
            &endpoint,
            "",
            "workspace",
            "1.0.0",
            &sandbox
        )
        .await,
        Err(crate::Error::PackagePolicy {
            code: "dependency_version_conflict",
            ..
        })
    ));
    assert!(
        !db.query_row(
            "SELECT is_root FROM package WHERE name='workspace'",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
}

#[tokio::test]
async fn same_version_promotes_only_after_a_confirmed_write_and_skips_repeated_writes() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    let sandbox = Arc::new(std::sync::RwLock::new(installed(&profile)));
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch(
        "UPDATE package SET is_root=0 WHERE name='workspace';
         CREATE TRIGGER ignore_promotion BEFORE UPDATE OF is_root ON package
         BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    let endpoint = crate::test_support::identity::endpoint("alice");
    let request = || {
        crate::package::install_store_package(
            &profile,
            &endpoint,
            "",
            "workspace",
            "1.0.0",
            &sandbox,
        )
    };
    let before = facts(&profile);
    assert!(matches!(request().await, Err(Error::InvalidConfig(_))));
    assert_eq!(facts(&profile), before);
    db.execute_batch("DROP TRIGGER ignore_promotion;").unwrap();
    let promoted = request().await.unwrap();
    assert_eq!(promoted["is_root"], true);
    assert!(registry::active_release(&db, "workspace").unwrap().is_root);
    db.execute_batch(
        "CREATE TRIGGER forbid_update BEFORE UPDATE ON package
         BEGIN SELECT RAISE(ABORT, 'already promoted'); END;",
    )
    .unwrap();
    assert_eq!(request().await.unwrap(), promoted);
    let single =
        [
            releases::InstallTarget::parse(&json!({"name":"workspace","version":"1.0.0"}), false)
                .unwrap(),
        ];
    let batch = store::install_store_packages(
        &profile,
        &endpoint,
        &single,
        store::Intent::Legacy(None),
        &sandbox,
    )
    .await
    .unwrap();
    assert_eq!(batch, json!([promoted]));
}

fn prepared_release(name: &str, version: &str, deps: &[(&str, &str)]) -> store::Release {
    let (_, bytes, proof) = super::packages::with_proof(release(name, version, true, deps));
    let package = store::verify_release(&bytes, &proof, "alice.dhttp.net", name, version).unwrap();
    store::Release::new(package, &proof, Some(0))
}

#[test]
fn late_download_cannot_restore_a_removed_package_or_overwrite_a_newer_install() {
    for remove in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
        let mut sandbox = installed(&profile);
        let baseline = plan::Baseline::read(&profile).unwrap();
        let mut pending = [prepared_release("workspace", "2.0.0", &[])];
        let compiled = install::compile_releases(&sandbox.runtime, &profile, &mut pending).unwrap();
        let id = "alice.dhttp.net/workspace";
        if remove {
            remove_package(&profile, id).unwrap();
            sandbox.update_packages(|next| next.remove(id));
        } else {
            install_packages(
                &profile,
                &[release("workspace", "3.0.0", true, &[])],
                &mut sandbox,
            )
            .unwrap();
        }
        let committed = facts(&profile);
        let before = sandbox
            .app(id)
            .map(|(version, dir)| (version.to_owned(), dir.clone()));
        let error =
            install::install_precompiled(&profile, &pending, compiled, &mut sandbox, &baseline)
                .unwrap_err();
        assert_policy(error, "package_version_conflict");
        assert_eq!(facts(&profile), committed);
        assert!(!profile.join("app/workspace.2.0.0").exists());
        match before {
            Some((version, dir)) => {
                assert_eq!(version, "3.0.0");
                assert!(Arc::ptr_eq(&dir, sandbox.app(id).unwrap().1));
                assert_eq!(
                    std::fs::read(profile.join("app/workspace.3.0.0/index.html")).unwrap(),
                    b"3.0.0"
                );
            }
            None => assert!(sandbox.app(id).is_none()),
        }
    }
}

#[test]
fn reused_dependency_must_still_match_registration_and_runtime_at_commit() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    let mut sandbox = installed(&profile);
    let mut baseline = plan::Baseline::read(&profile).unwrap();
    baseline.reused.insert(("profile".into(), "1.0.0".into()));
    let mut pending = [prepared_release("next", "1.0.0", &[("profile", "1.0.0")])];
    let compiled = install::compile_releases(&sandbox.runtime, &profile, &mut pending).unwrap();
    let current = facts(&profile);
    // Change the on-disk artifact without running the refresh loop.
    std::fs::write(profile.join("lib/profile.wasm.1.0.0"), b"broken").unwrap();
    let error = install::install_precompiled(&profile, &pending, compiled, &mut sandbox, &baseline)
        .unwrap_err();
    assert_policy(error, "package_load_failed");
    assert_eq!(facts(&profile), current);
    assert!(!profile.join("app/next.1.0.0").exists());
    assert!(sandbox.app("alice.dhttp.net/next").is_none());
}

fn managed_release(name: &str, version: &str) -> store::Release {
    managed_release_with_backend(
        name,
        version,
        include_bytes!("../../../fixtures/pishoo-host-client.wasm"),
    )
}

fn managed_release_with_backend(name: &str, version: &str, backend: &[u8]) -> store::Release {
    let doc = json!({
        "openapi":"3.1.0", "info":{"title":name,"version":version,"description":"Database preflight","license":{"name":"MIT"}},
        "x-pishoo":{"kind":"lib","publisher":"alice.dhttp.net","name":name,"dependencies":[]},
        "paths":{"/read":{"get":{"operationId":"read","summary":"read","responses":{"200":{"description":"ok"}}}}}
    });
    let id = format!("alice.dhttp.net/{name}");
    let bytes = package_fixture(
        &doc,
        backend,
        BTreeMap::new(),
        &publisher("alice.dhttp.net", 'a'),
    );
    let (_, bytes, proof) = super::packages::with_proof((id, bytes));
    let package = store::verify_release(&bytes, &proof, "alice.dhttp.net", name, version).unwrap();
    store::Release::new(package, &proof, Some(0))
}

fn unsigned_candidate(candidate: &store::Release) -> store::Release {
    let release = candidate.registration();
    let path = format!("wasm/{}.wasm", release.name);
    let metadata = json!({
        "format":"waz/2", "dependencies":[], "wasm":path,
        "package":{"name":release.name, "author":"alice", "version":release.version.as_str(),
           "title":"Notes","description":"Database preflight","license":"MIT","release-notes":"Candidate"}
    });
    let files = BTreeMap::from([
        (
            "manifest.toml".into(),
            toml::to_string(&metadata).unwrap().into_bytes(),
        ),
        (
            path,
            format::waz_backend(&candidate.files).unwrap().to_vec(),
        ),
    ]);
    let (manifest, openapi) = format::validate_contents(&files, true).unwrap();
    store::Release::development(files, manifest, openapi, true)
}

#[test]
fn unsupported_wit_import_prevents_store_and_development_updates_before_any_migration() {
    let (_root, profile, mut sandbox) = test_host();
    let baseline = plan::Baseline::read(&profile).unwrap();
    let mut original = [managed_release("notes", "1.0.0")];
    let compiled = install::compile_releases(&sandbox.runtime, &profile, &mut original).unwrap();
    install::install_precompiled(&profile, &original, compiled, &mut sandbox, &baseline).unwrap();
    let id = "alice.dhttp.net/notes";
    let active = sandbox.lib(id).unwrap().clone();
    let before = facts(&profile);
    let old_file = profile.join("lib/notes.wasm.1.0.0");
    let bytes = std::fs::read(&old_file).unwrap();
    let db = profile.join(".volume/notes/database");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TABLE note(value); INSERT INTO note VALUES(37); PRAGMA user_version=1;",
        )
        .unwrap();
    let data = std::fs::read(&db).unwrap();
    let mut next = [managed_release_with_backend(
        "notes",
        "2.0.0",
        &incompatible_db_client(),
    )];
    let mut deployment = [unsigned_candidate(&next[0])];
    let store_error = install::compile_releases(&sandbox.runtime, &profile, &mut next)
        .err()
        .unwrap();
    let dev_error = install::compile_releases(&sandbox.runtime, &profile, &mut deployment)
        .err()
        .unwrap();
    for err in [store_error, dev_error] {
        assert!(
            err.to_string().contains("alice.dhttp.net/notes 2.0.0"),
            "{err}"
        );
        assert!(
            matches!(&err, Error::InvalidComponent(reason) if reason.contains("pishoo:host/db@9.0.0")),
            "{err}"
        );
    }
    assert_eq!(facts(&profile), before);
    assert_eq!(std::fs::read(&db).unwrap(), data);
    assert_eq!(std::fs::read(old_file).unwrap(), bytes);
    assert!(!profile.join("lib/notes.wasm.2.0.0").exists());
    assert!(Arc::ptr_eq(&active, sandbox.lib(id).unwrap()));
    assert!(!active.stream_retired.is_cancelled());
    let mut cold = Sandbox::new(sandbox.runtime.clone());
    cold.load_libs(&profile).unwrap();
    assert_eq!(cold.lib(id).unwrap().openapi.info.version, "1.0.0");
    assert!(cold.no_failures());
    assert_eq!(std::fs::read(&db).unwrap(), data);
}

#[test]
fn managed_preflight_observes_schema_without_creating_a_volume_or_running_the_guest() {
    let (_root, profile, mut sandbox) = test_host();
    let mut pending = [managed_release("notes", "1.0.0")];
    let volume = profile.join(".volume/notes");
    let baseline = plan::Baseline::read(&profile).unwrap();
    let compiled = install::compile_releases(&sandbox.runtime, &profile, &mut pending).unwrap();
    assert!(!volume.exists());
    std::fs::create_dir(&volume).unwrap();
    let path = volume.join("database");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE kept(v); INSERT INTO kept VALUES(4); PRAGMA user_version=1;")
        .unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    let error = install::install_precompiled(&profile, &pending, compiled, &mut sandbox, &baseline)
        .unwrap_err();
    assert!(error.to_string().contains("source changed"), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(sandbox.libs_count() == 0);
    assert!(facts(&profile).as_array().unwrap().is_empty());
    assert!(!profile.join("lib/notes.wasm.1.0.0").exists());
}

#[test]
fn a_moved_live_database_cannot_be_mistaken_for_an_empty_first_install() {
    let (_root, profile, mut sandbox) = test_host();
    let mut batch = [managed_release("notes", "1.0.0")];
    let baseline = plan::Baseline::read(&profile).unwrap();
    let first = install::compile_releases(&sandbox.runtime, &profile, &mut batch).unwrap();
    install::install_precompiled(&profile, &batch, first, &mut sandbox, &baseline).unwrap();
    let volume = profile.join(".volume/notes");
    let backup = profile.join(".volume/moved");
    rusqlite::Connection::open(volume.join("database"))
        .unwrap()
        .execute_batch("CREATE TABLE note(v); INSERT INTO note VALUES(7)")
        .unwrap();
    let old = facts(&profile);
    std::fs::rename(&volume, &backup).unwrap();
    let mut next = [managed_release("notes", "2.0.0")];
    assert!(install::compile_releases(&sandbox.runtime, &profile, &mut next).is_err());
    assert!(!volume.exists());
    assert_eq!(facts(&profile), old);
    assert_eq!(
        sandbox
            .lib("alice.dhttp.net/notes")
            .unwrap()
            .openapi
            .info
            .version,
        "1.0.0"
    );
    std::fs::rename(&backup, &volume).unwrap();
    let mut next = [managed_release("notes", "2.0.0")];
    let compiled = install::compile_releases(&sandbox.runtime, &profile, &mut next).unwrap();
    let baseline = plan::Baseline::read(&profile).unwrap();
    install::install_precompiled(&profile, &next, compiled, &mut sandbox, &baseline).unwrap();
    let db = rusqlite::Connection::open(volume.join("database")).unwrap();
    assert_eq!(
        db.query_row("SELECT v FROM note", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        7
    );
}

#[test]
fn managed_preflight_rechecks_schema_and_file_identity_but_tolerates_row_writes() {
    let (_root, profile, mut sandbox) = test_host();
    let volume = profile.join(".volume/notes");
    std::fs::create_dir(&volume).unwrap();
    let path = volume.join("database");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE kept(v); INSERT INTO kept VALUES(4); PRAGMA user_version=1;")
        .unwrap();
    for action in ["version", "schema", "replace", "row"] {
        let baseline = plan::Baseline::read(&profile).unwrap();
        let mut pending = [managed_release("notes", "1.0.0")];
        let compiled = install::compile_releases(&sandbox.runtime, &profile, &mut pending).unwrap();
        let execute = |sql| {
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute_batch(sql)
                .unwrap()
        };
        match action {
            "version" => execute("PRAGMA user_version=2;"),
            "schema" => execute("ALTER TABLE kept ADD COLUMN extra TEXT;"),
            "replace" => {
                let new = volume.join("copy");
                std::fs::copy(&path, &new).unwrap();
                std::fs::rename(new, &path).unwrap();
            }
            _ => execute("INSERT INTO kept(v) VALUES(5);"),
        }
        let actual = std::fs::read(&path).unwrap();
        let result =
            install::install_precompiled(&profile, &pending, compiled, &mut sandbox, &baseline);
        if action == "row" {
            result.unwrap();
            assert!(sandbox.lib("alice.dhttp.net/notes").is_some());
        } else {
            let error = result.unwrap_err();
            assert!(
                error.to_string().contains("changed since preflight"),
                "{action}: {error}"
            );
            assert!(sandbox.libs_count() == 0);
            assert!(facts(&profile).as_array().unwrap().is_empty());
            assert!(!profile.join("lib/notes.wasm.1.0.0").exists());
        }
        assert_eq!(std::fs::read(&path).unwrap(), actual, "{action}");
    }
}

#[test]
fn corrupt_managed_volume_blocks_both_store_and_development_installation() {
    let (_root, profile, sandbox) = test_host();
    let volume = profile.join(".volume/notes");
    std::fs::create_dir(&volume).unwrap();
    let path = volume.join("database");
    std::fs::write(&path, b"not a SQLite database").unwrap();
    let mut pending = [managed_release("notes", "1.0.0")];
    let mut deployment = [unsigned_candidate(&pending[0])];
    for releases in [&mut pending, &mut deployment] {
        assert!(matches!(
            install::compile_releases(&sandbox.runtime, &profile, releases),
            Err(Error::ConfigDatabase(_))
        ));
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"not a SQLite database");
    assert!(facts(&profile).as_array().unwrap().is_empty());
    assert!(!profile.join("lib/notes.wasm.1.0.0").exists());
}

#[test]
fn signed_v1_dependency_stays_exact_after_install_restart_and_removal_attempt() {
    let (root, profile, mut sandbox) = test_host();
    let consumer = release("reader", "1.0.0", true, &[("provider", "1.0.0")]);
    let files = crate::package::read_package(&consumer.1).unwrap();
    let manifest: Value = serde_json::from_slice(&files["manifest.json"]).unwrap();
    assert_eq!(manifest["format"], "waz/1");
    assert_eq!(manifest["dependencies"][0]["version"], "1.0.0");
    install_packages(
        &profile,
        &[release("provider", "1.0.0", false, &[]), consumer],
        &mut sandbox,
    )
    .unwrap();
    install_packages(
        &profile,
        &[release("provider", "1.2.0", false, &[])],
        &mut sandbox,
    )
    .unwrap();
    let snapshot = crate::package::release_snapshot(&profile).unwrap();
    let graph = crate::package::ReleaseGraph::installed(snapshot.registrations());
    let edge = &snapshot.active("reader").unwrap().dependencies[0];
    let selected = graph.provider(edge).unwrap().version.as_str();
    assert_eq!(edge.version(), "=1.0.0");
    assert_eq!(selected, "1.0.0");
    let mut cold = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    cold.load_libs(&profile).unwrap();
    assert!(cold.no_failures());
    let remove = releases::Removal::Scoped(vec![releases::Target {
        id: "alice.dhttp.net/provider".into(),
        version: Some("1.0.0".into()),
    }]);
    assert!(matches!(
        install::remove_targets(&profile, remove, &mut cold),
        Err(Error::PackageInUse(_))
    ));
    assert_eq!(
        crate::package::release_snapshot(&profile).unwrap(),
        snapshot
    );

    let empty = IdentityProfile::try_from(root.path().join("other")).unwrap();
    crate::setup::initialize_config(&empty).unwrap();
    let mut host = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    install_packages(
        &empty,
        &[release("provider", "1.2.0", false, &[])],
        &mut host,
    )
    .unwrap();
    let consumer = release("reader", "1.0.0", true, &[("provider", "1.0.0")]);
    assert!(matches!(
        install_packages(&empty, &[consumer], &mut host),
        Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            ..
        })
    ));
    assert!(host.app("alice.dhttp.net/reader").is_none());
}
