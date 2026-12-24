use super::install_fixture_packages as install;
use super::updates::release;
use super::*;
use rusqlite::OpenFlags;
use std::{fs, sync::Arc};
use tower::ServiceExt;

fn target(id: &str, version: &str) -> releases::Target {
    releases::Target {
        id: id.into(),
        version: Some(version.into()),
    }
}

fn remove(
    profile: &IdentityProfile,
    sandbox: &mut Sandbox,
    targets: Vec<releases::Target>,
) -> crate::Result<()> {
    install::remove_targets(profile, releases::Removal::Scoped(targets), sandbox)
}

fn install_versions(
    profile: &IdentityProfile,
    sandbox: &mut Sandbox,
    name: &str,
    app: bool,
    versions: &[&str],
) {
    for version in versions {
        install(profile, &[release(name, version, app, &[])], sandbox).unwrap();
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
    for read_only in [true, false] {
        let config = crate::configure(&profile, None, read_only).unwrap();
        assert_eq!(config["listen"], "off");
    }
    let enabled = || {
        crate::setup::load_enabled_config(&profile)
            .unwrap()
            .is_some()
    };
    assert!(!enabled());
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
        let sql = "SELECT version FROM package_dependency";
        let stored: String = db.query_row(sql, [], |row| row.get(0)).unwrap();
        assert_eq!(stored, selector);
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
    assert!(enabled());
    assert_eq!(schema(), 6);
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
    let (_root, profile, mut sandbox) = test_host();
    crate::configure(&profile, None, true).unwrap();
    let id = "alice.dhttp.net/provider";
    let versions = [
        "0.3.8", "0.3.9", "0.3.10", "0.4.0", "0.5.0", "0.6.0", "0.7.0",
    ];
    install_versions(&profile, &mut sandbox, "provider", false, &versions);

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
    let target = target(id, "0.3.9");
    remove(&profile, &mut sandbox, vec![target]).unwrap();
    sandbox.load_libs(&profile).unwrap();
    check(&sandbox, Some("0.3.9"));
}

#[test]
fn removing_default_uses_highest_survivor_and_removing_last_clears_registration() {
    let (_root, profile, mut sandbox) = test_host();
    crate::configure(&profile, None, true).unwrap();
    let id = "alice.dhttp.net/calendar";
    let target = |v| target(id, v);
    install_versions(
        &profile,
        &mut sandbox,
        "calendar",
        true,
        &["1.0.9", "1.0.10", "1.1.0", "1.0.1"],
    );
    let busy = sandbox.app(id).unwrap().1.clone();
    assert!(matches!(
        remove(&profile, &mut sandbox, vec![target("1.0.1")]),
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
    remove(
        &profile,
        &mut sandbox,
        vec![target("1.0.1"), target("1.1.0")],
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
    remove(&profile, &mut sandbox, vec![target("1.0.9")]).unwrap();
    assert_eq!(sandbox.app(id).unwrap().0, "1.0.10");
    remove(&profile, &mut sandbox, vec![target("1.0.10")]).unwrap();
    assert!(sandbox.app(id).is_none());
    assert_eq!(
        installed_packages(&profile, None).unwrap(),
        serde_json::json!([])
    );
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.apps_count() == 0);
}

#[test]
fn removing_required_default_preserves_every_release_until_the_caller_is_removed() {
    let (_root, profile, mut sandbox) = test_host();
    crate::configure(&profile, None, true).unwrap();
    let id = "alice.dhttp.net/provider";
    install(
        &profile,
        &[release("provider", "1.0.0", false, &[])],
        &mut sandbox,
    )
    .unwrap();
    install(
        &profile,
        &[
            release("provider", "2.0.0", false, &[]),
            release("client", "1.0.0", true, &[("provider", "2.0.0")]),
        ],
        &mut sandbox,
    )
    .unwrap();
    let provider = target(id, "2.0.0");
    let client = target("alice.dhttp.net/client", "1.0.0");
    let before = release_snapshot(&profile).unwrap();
    assert!(matches!(
        remove(&profile, &mut sandbox, vec![provider.clone()]),
        Err(Error::PackageInUse(_))
    ));
    assert_eq!(release_snapshot(&profile).unwrap(), before);
    assert_eq!(sandbox.lib(id).unwrap().openapi.info.version, "2.0.0");
    let retained = sandbox.lib_at(id, "1.0.0").unwrap().clone();
    remove(&profile, &mut sandbox, vec![provider, client]).unwrap();
    assert!(Arc::ptr_eq(&retained, sandbox.lib(id).unwrap()));
    assert!(sandbox.lib_at(id, "2.0.0").is_none());
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.lib(id).unwrap().openapi.info.version, "1.0.0");
}

#[test]
fn scoped_removal_rejects_malformed_or_ambiguous_targets() {
    use serde_json::json;
    let id = "alice.dhttp.net/provider";
    let target = json!({"id":id,"version":"0.8.0"});
    for items in [
        json!([{"id":id,"version":null}]),
        json!([{"id":id,"version":"^0.8.0"}]),
        json!([{"id":id,"version":"0.8.0","extra":1}]),
        json!([id, target]),
        json!([target, target]),
        json!([{"id":id},target]),
    ] {
        let bytes = serde_json::to_vec(&json!({"packages":items})).unwrap();
        assert!(
            matches!(releases::parse(&bytes), Err(Error::BadRequest(_))),
            "{items}"
        );
    }
}

#[test]
fn automatic_dependency_keeps_the_persisted_default_and_its_own_edges() {
    let (_root, profile, mut sandbox) = test_host();
    crate::configure(&profile, None, true).unwrap();
    let id = "alice.dhttp.net/provider";
    install(
        &profile,
        &[release("provider", "2.0.0", false, &[])],
        &mut sandbox,
    )
    .unwrap();
    let old = sandbox.lib(id).unwrap().clone();
    let baseline = plan::Baseline::read(&profile).unwrap();
    let prepare = |name, deps: &[(&str, &str)], requested: bool| {
        let (_, bytes, proof) = packages::with_proof(release(name, "1.0.0", false, deps));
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
        let (_root, profile, mut sandbox) = test_host();
        crate::configure(&profile, None, true).unwrap();
        let id = "alice.dhttp.net/provider";
        let target = |v| target(id, v);
        install_versions(
            &profile,
            &mut sandbox,
            "provider",
            false,
            &["1.0.0", "1.0.1"],
        );
        if !change_default {
            install(
                &profile,
                &[release("provider", "2.0.0", false, &[])],
                &mut sandbox,
            )
            .unwrap();
        }
        install(
            &profile,
            &[release("client", "1.0.0", true, &[("provider", "1.0.1")])],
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
                remove(&profile, &mut sandbox, vec![target("1.0.1")]),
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
        remove(&profile, &mut sandbox, vec![target("1.0.0")]).unwrap();
        sandbox.load_libs(&profile).unwrap();
        assert!(sandbox.lib_at(id, "1.0.1").is_some());
    }
}

#[tokio::test]
async fn every_whole_package_delete_checks_retained_handles() {
    let (_root, profile, mut sandbox) = test_host();
    crate::configure(&profile, None, true).unwrap();
    let id = "alice.dhttp.net/calendar";
    install_versions(
        &profile,
        &mut sandbox,
        "calendar",
        true,
        &["1.0.0", "1.1.0"],
    );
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
        let req = management::request(http::Method::DELETE, path, body.into());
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
    let (_root, profile, mut sandbox) = test_host();
    crate::configure(&profile, None, true).unwrap();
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
        install(&profile, &[(id.into(), bytes)], &mut sandbox).unwrap();
    }
    assert!(sandbox.app(id).is_none());
    let before = registry::release_snapshot(&profile).unwrap();
    let error = install(
        &profile,
        &[release("notes", "1.0.0", true, &[])],
        &mut sandbox,
    )
    .unwrap_err();
    assert_policy(error, "app_mount_conflict");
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
    let (_root, profile, mut sandbox) = test_host();
    crate::configure(&profile, None, true).unwrap();
    let lib = release("provider", "1.0.0", false, &[]);
    let deploy = |sb: &mut Sandbox, r| install(&profile, &[r], sb).unwrap();
    deploy(&mut sandbox, lib.clone());
    deploy(&mut sandbox, release("provider", "2.0.0", true, &[]));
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
    let (_root, profile, mut sandbox) = test_host();
    crate::configure(&profile, None, true).unwrap();
    let id = "alice.dhttp.net/provider";
    install_versions(
        &profile,
        &mut sandbox,
        "provider",
        false,
        &["1.0.0", "1.1.0", "1.2.0"],
    );
    for v in ["1.1.0", "1.2.0"] {
        fs::remove_file(profile.join(format!("lib/provider.wasm.{v}"))).unwrap();
    }
    sandbox.load_libs(&profile).unwrap();
    let target = |v| target(id, v);
    let targets = ["1.2.0", "1.1.0"].map(target);
    let before = release_snapshot(&profile).unwrap();
    let err = remove(&profile, &mut sandbox, vec![target("1.2.0")]).unwrap_err();
    assert_eq!(err.status(), 503);
    assert_eq!(release_snapshot(&profile).unwrap(), before);
    remove(&profile, &mut sandbox, targets.into()).unwrap();
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.lib(id).unwrap().openapi.info.version, "1.0.0");
}
