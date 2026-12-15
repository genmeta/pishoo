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
fn v5_upgrade_is_explicit_and_rolls_back_invalid_input() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let db = crate::setup::open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch("CREATE VIEW extra AS SELECT * FROM package;")
        .unwrap();
    assert!(crate::configure(&profile, None, true).is_err());
    db.execute_batch(
        "DROP VIEW extra;
         INSERT INTO package(name,version,has_lib,has_app,installed_at,updated_at)
         VALUES ('client','1.0.0',1,0,1,2),('lib','1.2.3',1,0,3,4);
         INSERT INTO package_dependency VALUES ('client','lib','1.2.4',NULL);",
    )
    .unwrap();
    assert!(crate::configure(&profile, None, true).is_err());
    assert!(!crate::setup::multi_version(&db).unwrap());
    db.execute_batch("UPDATE package_dependency SET version='^1.2.0'")
        .unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    assert!(!crate::setup::multi_version(&db).unwrap());
    crate::configure(&profile, None, true).unwrap();
    assert!(crate::setup::multi_version(&db).unwrap());
    assert_eq!(
        db.query_row(
            "SELECT package_version,version FROM package_dependency",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        )
        .unwrap(),
        ("1.0.0".into(), "^1.2.0".into())
    );
    assert!(
        db.execute("DELETE FROM package_release WHERE name='lib'", [])
            .is_err()
    );
    crate::configure(&profile, None, true).unwrap();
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
    let busy = sandbox.apps[id].1.clone();
    assert!(matches!(
        install::remove_targets(&profile, &[target("1.0.1")], &mut sandbox),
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
    install::remove_targets(&profile, &[target("1.0.1"), target("1.1.0")], &mut sandbox).unwrap();
    assert_eq!(
        installed_packages(&profile, Some(id)).unwrap()["version"],
        "1.0.10"
    );
    assert_eq!(
        std::io::read_to_string(app_file(&sandbox.apps[id].1, "index.html").unwrap()).unwrap(),
        "1.0.10"
    );
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.apps[id].0, "1.0.10");
    assert!(!profile.join("app/calendar.1.0.1").exists());
    assert!(profile.join("app/calendar.1.0.9/index.html").is_file());
    install::remove_targets(&profile, &[target("1.0.9")], &mut sandbox).unwrap();
    assert_eq!(sandbox.apps[id].0, "1.0.10");
    install::remove_targets(&profile, &[target("1.0.10")], &mut sandbox).unwrap();
    assert!(!sandbox.apps.contains_key(id));
    assert_eq!(
        installed_packages(&profile, None).unwrap(),
        serde_json::json!([])
    );
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.apps.is_empty());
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
        install::remove_targets(&profile, std::slice::from_ref(&provider), &mut sandbox),
        Err(Error::PackageInUse(_))
    ));
    assert_eq!(release_snapshot(&profile).unwrap(), before);
    assert_eq!(sandbox.libs[id].openapi.info.version, "2.0.0");
    let retained = sandbox.lib_at(id, "1.0.0").unwrap().clone();
    install::remove_targets(&profile, &[provider, client], &mut sandbox).unwrap();
    assert!(Arc::ptr_eq(&retained, &sandbox.libs[id]));
    assert!(sandbox.lib_at(id, "2.0.0").is_none());
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.libs[id].openapi.info.version, "1.0.0");
}

async fn exercise(sandbox: &Sandbox) {
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = api_router(sandbox, endpoint.clone());
    for (accept, pin, code, expected) in [
        ("", "", 200, "0.9.0"),
        ("0.7", "", 200, "0.7.0"),
        ("0.8.0", "", 200, "0.8.0"),
        ("0.9, 0.7", "", 200, "0.9.0"),
        ("0.7, 0.8", "", 200, "0.8.0"),
        ("", "0.7.0", 200, "0.7.0"),
        ("0.8, 0.9", "0.8.0", 200, "0.8.0"),
        ("0.8", "0.9.0", 409, ""),
        ("0.6", "", 406, ""),
        ("0.7.1", "", 406, ""),
        ("0.7,,0.8", "", 400, ""),
        ("0.8;q=1", "", 400, ""),
        ("*", "", 400, ""),
        ("0.8", "", 422, "0.8.0"),
        ("0.7", "", 405, ""),
    ] {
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
        for key in ["version", "pishoo-package-version"] {
            assert_eq!(
                parts
                    .headers
                    .get(key)
                    .map(|v| v.to_str().unwrap())
                    .unwrap_or(""),
                expected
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
                assert!(vary.contains(field));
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
    let old = installed_packages(&profile, None).unwrap();
    crate::configure(&profile, None, true).unwrap();
    assert_eq!(old, installed_packages(&profile, None).unwrap());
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
    let router = pkg_management_router(profile.clone(), endpoint.clone(), shared.clone());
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
    assert_eq!(
        api_router(&sandbox, endpoint)
            .oneshot(query)
            .await
            .unwrap()
            .status(),
        406
    );
    assert_eq!(
        delete(json!([{"id":ID,"version":"0.9.0"}]))
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        shared.read().unwrap().libs[ID].openapi.info.version,
        "0.7.0"
    );
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.libs[ID].openapi.info.version, "0.7.0");
    assert!(sandbox.lib_at(ID, "0.8.0").is_none());
    released::install_archives(&profile, &mut sandbox, &input, &[("0.8.0", NAME, "0.8.0")])
        .unwrap();
    assert_eq!(
        installed_packages(&profile, Some(ID)).unwrap()["version"],
        "0.8.0"
    );
    assert!(sandbox.lib_at(ID, "0.7.0").is_some());
    install::remove_package(&profile, ID).unwrap();
    assert_eq!(installed_packages(&profile, None).unwrap(), old);
}
