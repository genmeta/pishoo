use super::*;
use rusqlite::{Connection, OpenFlags};
use std::{fs, sync::Arc};
use tower::ServiceExt;

const NAME: &str = "std/version-probe";
const ID: &str = "dev.genmeta.tech.dhttp.net/std/version-probe";

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for item in fs::read_dir(src).unwrap() {
        let f = item.unwrap();
        let target = dst.join(f.file_name());
        if f.file_type().unwrap().is_dir() {
            copy_dir(&f.path(), &target);
        } else {
            assert!(f.file_type().unwrap().is_file());
            fs::copy(f.path(), target).unwrap();
        }
    }
}

#[test]
fn v4_queries_preserve_the_database_and_activation_rolls_back_invalid_input() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    let db = crate::test_support::v4_database(&profile);
    let schema = || {
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(
        crate::configure(&profile, None, true).unwrap()["listen"],
        "off"
    );
    assert_eq!(
        crate::configure(&profile, None, false).unwrap()["listen"],
        "off"
    );
    assert!(
        crate::setup::load_enabled_config(&profile)
            .unwrap()
            .is_none()
    );
    assert_eq!(schema(), 4);
    db.execute_batch("CREATE VIEW extra AS SELECT * FROM package;")
        .unwrap();
    assert!(crate::setup::initialize_config(&profile).is_err());
    db.execute_batch(
        "DROP VIEW extra;
         INSERT INTO package(name,version,has_lib,has_app,installed_at,updated_at)
         VALUES ('client','1.0.0',1,0,1,2),('lib','1.2.3',1,0,3,4);
         INSERT INTO package_dependency VALUES ('client','lib','1.2.4',NULL);",
    )
    .unwrap();
    assert!(crate::setup::initialize_config(&profile).is_err());
    assert_eq!(schema(), 4);
    for selector in ["^1.2.0", "=1.2.3", "*"] {
        db.execute("UPDATE package_dependency SET version=?1", [selector])
            .unwrap();
        assert!(matches!(
            crate::setup::initialize_config(&profile),
            Err(Error::PackagePolicy {
                code: "dependency_version_conflict",
                ..
            })
        ));
        assert_eq!(schema(), 4);
        assert_eq!(
            db.query_row("SELECT version FROM package_dependency", [], |row| row
                .get::<_, String>(
                0
            ))
            .unwrap(),
            selector
        );
    }
    db.execute_batch("UPDATE package_dependency SET version='1.2.3'")
        .unwrap();
    db.execute("INSERT INTO setting VALUES ('listen','all')", [])
        .unwrap();
    assert_eq!(
        crate::configure(&profile, None, true).unwrap()["listen"],
        "all"
    );
    assert_eq!(schema(), 4);
    assert!(
        crate::setup::load_enabled_config(&profile)
            .unwrap()
            .is_some()
    );
    assert_eq!(schema(), 5);
    assert_eq!(
        db.query_row(
            "SELECT package_version,version FROM package_dependency",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        )
        .unwrap(),
        ("1.0.0".into(), "=1.2.3".into())
    );
    assert!(
        db.execute("DELETE FROM package_release WHERE name='lib'", [])
            .is_err()
    );
    crate::configure(&profile, None, true).unwrap();
}

#[test]
fn upgrades_keep_every_series_and_patch_until_explicit_removal() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::configure(&profile, None, true).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "alice.dhttp.net/provider";
    let versions = [
        "0.3.8", "0.3.9", "0.3.10", "0.4.0", "0.5.0", "0.6.0", "0.7.0",
    ];
    for version in versions {
        let release = updates::release("provider", version, false, &[]);
        updates::install_packages(&profile, &[release], &mut sandbox).unwrap();
    }

    // No session or dependent pins the oldest versions.
    let check = |sandbox: &Sandbox, removed: Option<&str>| {
        let detail = releases::detail(&profile, "provider", sandbox).unwrap();
        assert_eq!(detail["default_version"], "0.7.0");
        let installed = detail["versions"].as_array().unwrap();
        assert_eq!(
            installed.len(),
            versions.len() - usize::from(removed.is_some())
        );
        for version in versions {
            let kept = Some(version) != removed;
            assert_eq!(installed.iter().any(|r| r["version"] == version), kept);
            assert_eq!(sandbox.lib_at(id, version).is_some(), kept);
            assert_eq!(
                profile
                    .join(format!("lib/provider.wasm.{version}"))
                    .is_file(),
                kept
            );
        }
    };
    check(&sandbox, None);
    sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(&profile).unwrap();
    check(&sandbox, None);
    let target = releases::Target {
        id: id.into(),
        version: Some("0.3.9".into()),
    };
    install::remove_targets(
        &profile,
        releases::Removal::Scoped(vec![target]),
        &mut sandbox,
    )
    .unwrap();
    sandbox.load_libs(&profile).unwrap();
    check(&sandbox, Some("0.3.9"));
}

#[test]
fn removing_default_uses_highest_survivor_and_removing_last_clears_registration() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    crate::configure(&profile, None, true).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "alice.dhttp.net/calendar";
    let target = |v: &str| releases::Target {
        id: id.into(),
        version: Some(v.into()),
    };
    for version in ["1.0.9", "1.0.10", "1.1.0", "1.0.1"] {
        updates::install_packages(
            &profile,
            &[updates::release("calendar", version, true, &[])],
            &mut sandbox,
        )
        .unwrap();
    }
    let busy = sandbox.app(id).unwrap().1.clone();
    assert!(matches!(
        install::remove_targets(
            &profile,
            releases::Removal::Scoped(vec![target("1.0.1")]),
            &mut sandbox
        ),
        Err(Error::PackagePolicy {
            code: "package_busy",
            ..
        })
    ));
    drop(busy);
    assert_eq!(
        installed_packages(&profile, Some(id)).unwrap()["version"],
        "1.0.1"
    );

    // Exclude all targeted releases before selecting a new default, regardless of order.
    install::remove_targets(
        &profile,
        releases::Removal::Scoped(vec![target("1.0.1"), target("1.1.0")]),
        &mut sandbox,
    )
    .unwrap();
    assert_eq!(
        installed_packages(&profile, Some(id)).unwrap()["version"],
        "1.0.10"
    );
    assert_eq!(
        std::io::read_to_string(app_file(sandbox.app(id).unwrap().1, "index.html").unwrap())
            .unwrap(),
        "1.0.10"
    );
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.app(id).unwrap().0, "1.0.10");
    assert!(!profile.join("app/calendar.1.0.1").exists());
    assert!(profile.join("app/calendar.1.0.9/index.html").is_file());
    install::remove_targets(
        &profile,
        releases::Removal::Scoped(vec![target("1.0.9")]),
        &mut sandbox,
    )
    .unwrap();
    assert_eq!(sandbox.app(id).unwrap().0, "1.0.10");
    install::remove_targets(
        &profile,
        releases::Removal::Scoped(vec![target("1.0.10")]),
        &mut sandbox,
    )
    .unwrap();
    assert!(!sandbox.app(id).is_some());
    assert_eq!(
        installed_packages(&profile, None).unwrap(),
        serde_json::json!([])
    );
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.apps_count() == 0);
}

#[test]
fn removing_required_default_preserves_every_release_until_the_caller_is_removed() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    crate::configure(&profile, None, true).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "alice.dhttp.net/provider";
    updates::install_packages(
        &profile,
        &[updates::release("provider", "1.0.0", false, &[])],
        &mut sandbox,
    )
    .unwrap();
    updates::install_packages(
        &profile,
        &[
            updates::release("provider", "2.0.0", false, &[]),
            updates::release("client", "1.0.0", true, &[("provider", "2.0.0")]),
        ],
        &mut sandbox,
    )
    .unwrap();
    let provider = releases::Target {
        id: id.into(),
        version: Some("2.0.0".into()),
    };
    let client = releases::Target {
        id: "alice.dhttp.net/client".into(),
        version: Some("1.0.0".into()),
    };
    let before = release_snapshot(&profile).unwrap();
    assert!(matches!(
        install::remove_targets(
            &profile,
            releases::Removal::Scoped(vec![provider.clone()]),
            &mut sandbox
        ),
        Err(Error::PackageInUse(_))
    ));
    assert_eq!(release_snapshot(&profile).unwrap(), before);
    assert_eq!(sandbox.lib(id).unwrap().openapi.info.version, "2.0.0");
    let retained = sandbox.lib_at(id, "1.0.0").unwrap().clone();
    install::remove_targets(
        &profile,
        releases::Removal::Scoped(vec![provider, client]),
        &mut sandbox,
    )
    .unwrap();
    assert!(Arc::ptr_eq(&retained, sandbox.lib(id).unwrap()));
    assert!(sandbox.lib_at(id, "2.0.0").is_none());
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.lib(id).unwrap().openapi.info.version, "1.0.0");
}

async fn exercise(sandbox: &Sandbox) {
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = api_router(sandbox, endpoint.clone());
    for (accept, pin, code, expected) in [
        ("", "", 200, "0.9.0"),
        ("0.7", "", 200, "0.7.0"),
        ("0.8.0", "", 200, "0.8.0"),
        ("0.9, 0.7", "", 406, ""),
        (">=0.7, <0.9", "", 200, "0.8.0"),
        ("", "0.7.0", 200, "0.7.0"),
        (">=0.8, <0.9", "0.8.0", 200, "0.8.0"),
        ("0.8", "0.9.0", 409, ""),
        ("0.6", "", 406, ""),
        ("0.7.1", "", 406, ""),
        ("0.7,,0.8", "", 400, ""),
        ("0.8;q=1", "", 400, ""),
        ("*", "", 200, "0.9.0"),
        ("0.7 || 0.8", "", 400, ""),
        ("0.8", "", 422, "0.8.0"),
        ("0.7", "", 405, ""),
    ] {
        let (code, expected) = if !cfg!(feature = "compat-wire") && !pin.is_empty() {
            (400, "")
        } else {
            (code, expected)
        };
        let path = if code == 422 {
            "/std/version-probe/reject"
        } else {
            "/std/version-probe"
        };
        let mut builder = Request::builder()
            .uri(format!("https://alice.dhttp.net{path}"))
            .method(if code == 405 { "POST" } else { "GET" });
        if !accept.is_empty() {
            builder = builder.header("Accept-Version", accept);
        }
        if !pin.is_empty() {
            builder = builder.header("Pishoo-Package-Version", pin);
        }
        let mut request = builder.body(axum::body::Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(endpoint.local_authority().unwrap().unwrap());
        let response = router.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        assert_eq!(parts.status.as_u16(), code, "{accept} {pin} {bytes:?}");
        assert_eq!(
            parts
                .headers
                .get("supported-version")
                .map(|v| v.to_str().unwrap()),
            (code == 406).then_some("0.9.0, 0.8.0, 0.7.0")
        );
        for key in ["version", "pishoo-package-version"] {
            assert_eq!(
                parts
                    .headers
                    .get(key)
                    .map(|v| v.to_str().unwrap())
                    .unwrap_or(""),
                if key == "version" || cfg!(feature = "compat-wire") {
                    expected
                } else {
                    ""
                }
            );
        }
        if !expected.is_empty() {
            let vary = parts
                .headers
                .get_all("vary")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect::<Vec<_>>()
                .join(",")
                .to_lowercase();
            for field in ["origin", "accept-version", "pishoo-package-version"] {
                assert_eq!(
                    vary.contains(field),
                    field != "pishoo-package-version" || cfg!(feature = "compat-wire")
                );
            }
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["wasm"], expected);
            assert_eq!(value["path"], path.strip_prefix("/std").unwrap());
        }
        println!("probe Accept-Version={accept:?} pin={pin:?} status={code} Wasm={expected}");
    }
}

#[tokio::test]
#[ignore = "requires v4 program and registration snapshot and three signed local store WAZs"]
async fn v5_real_signed_routes_and_cold_restart() {
    let input = std::path::PathBuf::from(std::env::var_os("PISHOO_PROBE_DIR").unwrap());
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("sky.lee")).unwrap();
    let snapshot = input.join("sky.lee");
    for kind in ["app", "lib"] {
        copy_dir(&snapshot.join(kind), &profile.join(kind));
    }
    fs::create_dir_all(profile.join(".volume/sys")).unwrap();
    let database = profile.join(".volume/sys/database");
    fs::copy(snapshot.join(".volume/sys/database"), &database).unwrap();
    let previous =
        Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let old_versions = previous
        .prepare("SELECT name, version FROM package ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    drop(previous);
    crate::setup::initialize_config(&profile).unwrap();
    let old = installed_packages(&profile, None).unwrap();
    assert_eq!(old.as_array().unwrap().len(), old_versions.len());
    for (row, (name, version)) in old.as_array().unwrap().iter().zip(old_versions) {
        assert_eq!(row["name"], name);
        assert_eq!(row["version"], version);
    }
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(&profile).unwrap();
    for version in ["0.7.0", "0.8.0", "0.9.0"] {
        released::install_archives(&profile, &mut sandbox, &input, &[(version, NAME, version)])
            .unwrap();
        assert_eq!(
            installed_packages(&profile, Some(ID)).unwrap()["version"],
            version
        );
    }
    exercise(&sandbox).await;
    drop(sandbox);
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(&profile).unwrap();
    let db = Connection::open(&database).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM package_release WHERE name=?1",
            [NAME],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        3
    );
    assert_eq!(
        db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    assert!(
        !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
    exercise(&sandbox).await;
    use serde_json::json;
    let endpoint = crate::test_support::identity::endpoint("alice");
    let shared = Arc::new(std::sync::RwLock::new(sandbox));
    let router = pkg_management_router(
        &mut Default::default(),
        profile.clone(),
        endpoint.clone(),
        shared.clone(),
    );
    let query = |method: &str, path: &str, body: String| {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        req.extensions_mut().insert(access_control::Visitor::new(
            "alice.dhttp.net",
            access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
        ));
        router.clone().oneshot(req)
    };
    let detail = "/std/sys/pkg/std/version-probe?versions=all";
    let response = query("GET", detail, String::new()).await.unwrap();
    assert_eq!(response.status(), 200);
    let data: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(data["id"], ID);
    assert_eq!(data["default_version"], "0.9.0");
    for (n, version) in ["0.9.0", "0.8.0", "0.7.0"].iter().enumerate() {
        assert_eq!(data["versions"][n]["version"], *version);
        assert_eq!(data["versions"][n]["openapi"]["info"]["version"], *version);
    }
    let delete = |targets: serde_json::Value| {
        query(
            "DELETE",
            "/std/sys/pkg",
            json!({"packages":targets}).to_string(),
        )
    };
    let target = json!({"id":ID,"version":"0.8.0"});
    for (targets, code) in [
        (json!([{"id":ID,"version":null}]), 400),
        (json!([{"id":ID,"version":"^0.8.0"}]), 400),
        (json!([{"id":ID,"version":"0.8.0","extra":1}]), 400),
        (json!([ID, target]), 400),
        (json!([target, target]), 400),
        (json!([{"id":ID},target]), 400),
        (json!([target,{"id":ID,"version":"0.6.0"}]), 404),
        (
            json!([{"id":"other.dhttp.net/std/version-probe","version":"0.8.0"}]),
            409,
        ),
        (json!([{"id":ID,"version":"0.6.0"}]), 404),
    ] {
        assert_eq!(delete(targets).await.unwrap().status(), code);
    }
    let busy = shared.read().unwrap().lib_at(ID, "0.8.0").unwrap().clone();
    assert_eq!(delete(json!([target])).await.unwrap().status(), 409);
    drop(busy);
    db.execute(
        "INSERT INTO package_dependency VALUES('local-store-demo','1.0.1',?1,'0.8.0',NULL)",
        [NAME],
    )
    .unwrap();
    assert_eq!(delete(json!([target])).await.unwrap().status(), 409);
    db.execute(
        "DELETE FROM package_dependency WHERE dependency_name=?1",
        [NAME],
    )
    .unwrap();
    assert_eq!(delete(json!([target])).await.unwrap().status(), 204);
    assert!(!profile.join("lib/std/version-probe.wasm.0.8.0").exists());
    let sandbox = shared.read().unwrap().clone();
    assert!(sandbox.lib_at(ID, "0.8.0").is_none());
    assert!(sandbox.lib_at(ID, "0.7.0").is_some());
    let mut query = Request::builder()
        .uri("https://alice.dhttp.net/std/version-probe")
        .header("accept-version", "0.8")
        .body(axum::body::Body::empty())
        .unwrap();
    query
        .extensions_mut()
        .insert(endpoint.local_authority().unwrap().unwrap());
    let response = api_router(&sandbox, endpoint).oneshot(query).await.unwrap();
    assert_eq!(response.status(), 406);
    assert_eq!(response.headers()["supported-version"], "0.9.0, 0.7.0");
    assert_eq!(
        delete(json!([{"id":ID,"version":"0.9.0"}]))
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        shared.read().unwrap().lib(ID).unwrap().openapi.info.version,
        "0.7.0"
    );
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.lib(ID).unwrap().openapi.info.version, "0.7.0");
    assert!(sandbox.lib_at(ID, "0.8.0").is_none());
    released::install_archives(&profile, &mut sandbox, &input, &[("0.8.0", NAME, "0.8.0")])
        .unwrap();
    assert_eq!(
        installed_packages(&profile, Some(ID)).unwrap()["version"],
        "0.8.0"
    );
    assert!(sandbox.lib_at(ID, "0.7.0").is_some());
    install::remove_targets(
        &profile,
        releases::Removal::Whole(vec![releases::Target {
            id: ID.into(),
            version: None,
        }]),
        &mut sandbox,
    )
    .unwrap();
    assert_eq!(installed_packages(&profile, None).unwrap(), old);
}

#[test]
fn automatic_dependency_keeps_the_persisted_default_and_its_own_edges() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::configure(&profile, None, true).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "alice.dhttp.net/provider";
    updates::install_packages(
        &profile,
        &[updates::release("provider", "2.0.0", false, &[])],
        &mut sandbox,
    )
    .unwrap();
    let old = sandbox.lib(id).unwrap().clone();
    let baseline = plan::Baseline::read(&profile).unwrap();
    let prepare = |name, deps: &[(&str, &str)], requested: bool| {
        let (_, bytes, proof) = packages::with_proof(updates::release(name, "1.0.0", false, deps));
        let package =
            store::verify_release(&bytes, &proof, "alice.dhttp.net", name, "1.0.0").unwrap();
        store::Release::new(package, &proof, requested.then_some(0))
    };
    let mut batch = [
        prepare("client", &[("provider", "1.0.0")], true),
        prepare("provider", &[("leaf", "1.0.0")], false),
        prepare("leaf", &[], false),
    ];
    let prepared = install::compile_releases(&sandbox.runtime, &profile, &mut batch).unwrap();
    install::install_precompiled(&profile, &batch, prepared, &mut sandbox, &baseline).unwrap();
    assert!(Arc::ptr_eq(sandbox.lib(id).unwrap(), &old));
    let db = crate::setup::open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch(
        "UPDATE package SET installed_at=12 WHERE name='provider';
        UPDATE package_release SET installed_at=34 WHERE name='provider' AND version='2.0.0';",
    )
    .unwrap();
    for restart in [false, true] {
        if restart {
            sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
            sandbox.load_libs(&profile).unwrap();
        }
        let active = installed_packages(&profile, Some(id)).unwrap();
        assert_eq!(active["version"], "2.0.0");
        assert_eq!(active["installed_at"], 12);
        let detail = releases::detail(&profile, "provider", &sandbox).unwrap();
        assert_eq!(detail["versions"][0]["installed_at"], 34);
        assert_eq!(sandbox.lib(id).unwrap().openapi.info.version, "2.0.0");
        assert!(sandbox.lib(id).unwrap().dependencies.is_empty());
        assert_eq!(
            sandbox.lib_at(id, "1.0.0").unwrap().dependencies["leaf"].1,
            "=1.0.0"
        );
        assert_eq!(
            sandbox
                .lib("alice.dhttp.net/leaf")
                .unwrap()
                .openapi
                .info
                .version,
            "1.0.0"
        );
    }
}

#[test]
fn removal_rejects_a_broken_successor_but_allows_removing_the_broken_release() {
    for change_default in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
        crate::configure(&profile, None, true).unwrap();
        let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
        let id = "alice.dhttp.net/provider";
        let target = |v: &str| releases::Target {
            id: id.into(),
            version: Some(v.into()),
        };
        for version in ["1.0.0", "1.0.1"] {
            updates::install_packages(
                &profile,
                &[updates::release("provider", version, false, &[])],
                &mut sandbox,
            )
            .unwrap();
        }
        if !change_default {
            updates::install_packages(
                &profile,
                &[updates::release("provider", "2.0.0", false, &[])],
                &mut sandbox,
            )
            .unwrap();
        }
        updates::install_packages(
            &profile,
            &[updates::release(
                "client",
                "1.0.0",
                true,
                &[("provider", "1.0.1")],
            )],
            &mut sandbox,
        )
        .unwrap();
        // The fixture writer emits exact-only WAZ v1. Exercise a v5 range
        // edge in the temporary catalog without changing the signed archive.
        crate::setup::open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap()
            .execute(
                "UPDATE package_dependency SET version='^1.0.0' WHERE package_name='client'",
                [],
            )
            .unwrap();
        sandbox.load_libs(&profile).unwrap();
        fs::remove_file(profile.join("lib/provider.wasm.1.0.0")).unwrap();
        for reload in [false, true] {
            if reload {
                sandbox.load_libs(&profile).unwrap();
            }
            let before = release_snapshot(&profile).unwrap();
            let bytes = fs::read(profile.join("lib/provider.wasm.1.0.1")).unwrap();
            assert!(matches!(
                install::remove_targets(
                    &profile,
                    releases::Removal::Scoped(vec![target("1.0.1")]),
                    &mut sandbox
                ),
                Err(Error::PackagePolicy {
                    code: "package_load_failed",
                    ..
                })
            ));
            assert_eq!(release_snapshot(&profile).unwrap(), before);
            assert_eq!(
                fs::read(profile.join("lib/provider.wasm.1.0.1")).unwrap(),
                bytes
            );
            assert!(sandbox.lib_at(id, "1.0.1").is_some());
        }
        install::remove_targets(
            &profile,
            releases::Removal::Scoped(vec![target("1.0.0")]),
            &mut sandbox,
        )
        .unwrap();
        sandbox.load_libs(&profile).unwrap();
        assert!(sandbox.lib_at(id, "1.0.1").is_some());
    }
}

#[tokio::test]
async fn every_whole_package_delete_checks_retained_handles() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::configure(&profile, None, true).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "alice.dhttp.net/calendar";
    for v in ["1.0.0", "1.1.0"] {
        updates::install_packages(
            &profile,
            &[updates::release("calendar", v, true, &[])],
            &mut sandbox,
        )
        .unwrap();
    }
    let held = sandbox.app(id).unwrap().1.clone();
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = pkg_management_router(
        &mut Default::default(),
        profile.clone(),
        endpoint,
        Arc::new(RwLock::new(sandbox)),
    );
    let before = release_snapshot(&profile).unwrap();
    for (path, body) in [
        ("/std/sys/pkg/calendar", String::new()),
        (
            "/std/sys/pkg",
            serde_json::json!({"packages":[id]}).to_string(),
        ),
        (
            "/std/sys/pkg",
            serde_json::json!({"packages":[{"id":id}]}).to_string(),
        ),
    ] {
        let req = Request::builder()
            .method("DELETE")
            .uri(path)
            .header("content-type", "application/json")
            .extension(access_control::Visitor::new(
                "alice.dhttp.net",
                access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
            ))
            .body(axum::body::Body::from(body))
            .unwrap();
        let response = router.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), 409, "{path}");
        let json: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(json["error"], "package_busy");
        assert_eq!(release_snapshot(&profile).unwrap(), before);
    }
    drop(held);
}

#[test]
fn retained_app_directory_cannot_be_replaced_by_a_different_package() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::configure(&profile, None, true).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let signer = publisher("std.dhttp.net", 'b');
    let id = "std.dhttp.net/std/notes";
    for (version, kind) in [("1.0.0", "app"), ("2.0.0", "lib")] {
        let spec = serde_json::json!({
            "openapi":"3.1.0",
            "info":{"title":"Notes","version":version,"description":"Notes","license":{"name":"MIT"}},
            "x-pishoo":{"publisher":signer.name(),"name":"std/notes","kind":kind},
            "paths":{"/notes":{"get":{"operationId":"read","summary":"Read"}}}
        });
        let public = if kind == "app" {
            std::collections::BTreeMap::from([("index.html".into(), b"original".to_vec())])
        } else {
            Default::default()
        };
        let bytes = package_fixture(
            &spec,
            include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
            public,
            &signer,
        );
        updates::install_packages(&profile, &[(id.into(), bytes)], &mut sandbox).unwrap();
    }
    assert!(sandbox.app(id).is_none());
    let before = registry::release_snapshot(&profile).unwrap();
    let error = updates::install_packages(
        &profile,
        &[updates::release("notes", "1.0.0", true, &[])],
        &mut sandbox,
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            Error::PackagePolicy {
                code: "app_mount_conflict",
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(registry::release_snapshot(&profile).unwrap(), before);
    assert_eq!(
        fs::read(profile.join("app/notes.1.0.0/index.html")).unwrap(),
        b"original"
    );
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.no_failures());
}

#[test]
fn reinstalling_a_retained_release_retires_only_its_obsolete_resources() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::configure(&profile, None, true).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let lib = updates::release("provider", "1.0.0", false, &[]);
    let deploy = |sb: &mut Sandbox, r| updates::install_packages(&profile, &[r], sb).unwrap();
    deploy(&mut sandbox, lib.clone());
    deploy(
        &mut sandbox,
        updates::release("provider", "2.0.0", true, &[]),
    );
    // Simulate a stale registration. Keep both the signed bytes and their digest.
    let db = crate::setup::open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute(
        "UPDATE package_release SET has_app=1 WHERE name='provider' AND version='1.0.0'",
        [],
    )
    .unwrap();
    let old = profile.join("app/provider.1.0.0");
    fs::create_dir(&old).unwrap();
    fs::write(old.join("index.html"), "stale").unwrap();
    sandbox.load_libs(&profile).unwrap();
    deploy(&mut sandbox, lib);
    assert!(!old.exists());
    assert_eq!(
        fs::read_to_string(profile.join("app/provider.2.0.0/index.html")).unwrap(),
        "2.0.0"
    );
    sandbox.load_libs(&profile).unwrap();
    assert!(
        sandbox
            .lib_at("alice.dhttp.net/provider", "1.0.0")
            .is_some()
    );
}

#[test]
fn recovery_of_two_failed_releases_requires_an_explicit_removal_set() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::configure(&profile, None, true).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "alice.dhttp.net/provider";
    for v in ["1.0.0", "1.1.0", "1.2.0"] {
        updates::install_packages(
            &profile,
            &[updates::release("provider", v, false, &[])],
            &mut sandbox,
        )
        .unwrap();
    }
    for v in ["1.1.0", "1.2.0"] {
        fs::remove_file(profile.join(format!("lib/provider.wasm.{v}"))).unwrap();
    }
    sandbox.load_libs(&profile).unwrap();
    let target = |v: &str| releases::Target {
        id: id.into(),
        version: Some(v.into()),
    };
    let targets = ["1.2.0", "1.1.0"].map(target);
    let before = release_snapshot(&profile).unwrap();
    let err = install::remove_targets(
        &profile,
        releases::Removal::Scoped(vec![target("1.2.0")]),
        &mut sandbox,
    )
    .unwrap_err();
    assert_eq!(err.status(), 503);
    assert_eq!(release_snapshot(&profile).unwrap(), before);
    install::remove_targets(
        &profile,
        releases::Removal::Scoped(targets.into()),
        &mut sandbox,
    )
    .unwrap();
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.lib(id).unwrap().openapi.info.version, "1.0.0");
}
