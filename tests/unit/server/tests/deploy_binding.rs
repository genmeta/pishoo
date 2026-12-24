use super::*;
use crate::sandbox::{LibraryRejection, select_library};
use jade_waz::archive::Network;

const ID: &str = "alice.dhttp.net/notes";

fn select(
    sandbox: &Sandbox,
    version: Option<&str>,
) -> std::result::Result<Arc<crate::sandbox::Lib>, LibraryRejection> {
    let mut req = Request::get("/notes/read");
    if let Some(v) = version {
        req = req.header("accept-version", v);
    }
    select_library(sandbox, &req.body(AxumBody::empty()).unwrap()).map(|s| s.lib)
}

#[tokio::test]
async fn selected_release_keeps_its_own_build_across_replacement_and_restart() {
    let (_root, server, owner) = fixture().await;
    store_notes(&server, "1.0.0", None).unwrap();
    let saved = select(&server.sandbox.read().unwrap(), None).unwrap();
    assert!(
        matches!(&saved.release.origin, ReleaseOrigin::Store {publisher, ..} if publisher == &"a".repeat(64))
    );
    let deploy = |text| check(&server, upload(&owner, notes("1.1.0", text)), 200);
    let first = deploy("first").await;
    let old = select(&server.sandbox.read().unwrap(), None).unwrap();
    let second = deploy("second").await;
    assert_ne!(first["package_sha256"], second["package_sha256"]);
    assert!(old.stream_retired.is_cancelled());
    assert_eq!(
        old.release.package_sha256.as_deref(),
        first["package_sha256"].as_str()
    );
    assert!(!saved.stream_retired.is_cancelled());
    let check_sources = |s: &Sandbox| {
        let dev = select(s, None).unwrap();
        assert_eq!(dev.id, ID);
        assert_eq!(dev.openapi.info.version, "1.1.0");
        assert_eq!(dev.release.origin, ReleaseOrigin::Development);
        assert_eq!(dev.release.network, Network::Legacy);
        assert_eq!(
            dev.release.package_sha256.as_deref(),
            second["package_sha256"].as_str()
        );
        assert_eq!(dev.release.component_sha256, old.release.component_sha256);
        let actual = fs::read(server.profile.join("lib/notes.wasm.1.1.0")).unwrap();
        assert_eq!(
            dev.release.component_sha256,
            Some(format!("{:x}", Sha256::digest(actual)))
        );
        let store = select(s, Some("=1.0.0")).unwrap();
        assert_eq!(store.release, saved.release);
        assert_ne!(store.release.package_sha256, dev.release.package_sha256);
        assert!(Arc::ptr_eq(&select(s, Some("=1.1.0")).unwrap(), &dev));
    };
    check_sources(&server.sandbox.read().unwrap());
    let mut cold = reload(&server.profile);
    check_sources(&cold);
    // A change to the archive alone invalidates any cached attribution.
    let db =
        crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    let cached = select(&cold, None).unwrap();
    db.execute(
        "UPDATE package_release SET package_sha256=?1 WHERE name='notes' AND version='1.1.0'",
        ["d".repeat(64)],
    )
    .unwrap();
    cold.refresh_packages(&server.profile).unwrap();
    assert!(cached.stream_retired.is_cancelled());
    assert_eq!(
        select(&cold, None).unwrap().release.package_sha256,
        Some("d".repeat(64))
    );
    assert_eq!(
        select(&cold, Some("=1.0.0")).unwrap().release,
        saved.release
    );
}

#[tokio::test]
async fn damaged_explicit_build_is_isolated_before_activation_without_version_fallback() {
    let (_root, server, owner) = fixture().await;
    store_notes(&server, "1.0.0", None).unwrap();
    check(&server, upload(&owner, notes("1.1.0", "local")), 200).await;
    let db =
        crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    let path = server.profile.join("lib/notes.wasm.1.1.0");
    let bytes = fs::read(&path).unwrap();
    let component = format!("{:x}", Sha256::digest(&bytes));
    let archive = db
        .query_row(
            "SELECT package_sha256 FROM package_release WHERE name='notes' AND version='1.1.0'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    let mut cold = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    // Corruption is injected into an isolated v6 DB after a valid deployment.
    db.execute_batch("PRAGMA ignore_check_constraints=ON")
        .unwrap();
    for (change, expected) in [
        ("network_version=1", "package_network_unsupported"),
        ("component_sha256=NULL", "invalid package network digests"),
        ("component_sha256='bad'", "invalid package network digests"),
        (
            "component_sha256=zeroblob(64)",
            "invalid package network digests",
        ),
        (
            "package_sha256=zeroblob(64)",
            "invalid package network digests",
        ),
        ("package_sha256=NULL", "invalid package network digests"),
        ("network_version=77", "unknown package network version"),
        (
            "package_sha256=CAST(x'ff' AS TEXT)",
            "invalid package network digests",
        ),
        (
            "component_sha256=CAST(x'ff' AS TEXT)",
            "invalid package network digests",
        ),
        (
            "component_sha256=printf('%064x',1)",
            "component digest mismatch",
        ),
        (
            "component_sha256=package_sha256",
            "component digest mismatch",
        ),
    ] {
        let tx = db.unchecked_transaction().unwrap();
        tx.execute("UPDATE package_release SET network_version=1,package_sha256=?1,component_sha256=?2,signer_fp=NULL WHERE name='notes' AND version='1.1.0'", [&archive,&component]).unwrap();
        tx.execute(
            &format!("UPDATE package_release SET {change} WHERE name='notes' AND version='1.1.0'"),
            [],
        )
        .unwrap();
        tx.commit().unwrap();
        cold.load_libs(&server.profile).unwrap();
        let errors = cold.load_errors(ID, "1.1.0").unwrap();
        assert_eq!(errors.len(), 2);
        assert!(
            errors.values().all(|e| e.contains(expected)),
            "{change} {errors:?}"
        );
        for version in [Some("=1.1.0"), Some("*")] {
            assert!(matches!(
                select(&cold, version),
                Err(LibraryRejection::Other(crate::Error::PackagePolicy {
                    code: "package_load_failed",
                    ..
                }))
            ));
        }
        assert!(select(&cold, None).is_err(), "{change}");
        assert!(matches!(
            select(&cold, Some("=1.0.0")).unwrap().release.origin,
            ReleaseOrigin::Store { .. }
        ));
    }
    db.execute(
        "UPDATE package_release SET component_sha256=?1 WHERE name='notes' AND version='1.1.0'",
        [component],
    )
    .unwrap();
    fs::write(
        &path,
        fs::read(server.profile.join("lib/notes.wasm.1.0.0")).unwrap(),
    )
    .unwrap();
    cold.refresh_packages(&server.profile).unwrap();
    assert!(cold.load_errors(ID, "1.1.0").unwrap()["lib"].contains("component digest mismatch"));
    fs::write(&path, &bytes).unwrap();
    cold.refresh_packages(&server.profile).unwrap();
    assert_eq!(
        cold.load_errors(ID, "1.1.0").unwrap()["lib"],
        "package_network_unsupported"
    );
    fs::remove_file(&path).unwrap();
    cold.refresh_packages(&server.profile).unwrap();
    assert!(cold.load_errors(ID, "1.1.0").is_some());
    assert!(select(&cold, None).is_err());
}

#[tokio::test]
async fn malformed_store_signer_neither_grants_ownership_nor_breaks_other_releases() {
    let (_root, server, _) = fixture().await;
    store_notes(&server, "1.0.0", None).unwrap();
    store_notes(&server, "1.1.0", None).unwrap();
    let db =
        crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    let mut cold = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    for invalid in ["'bad'", "zeroblob(64)", "CAST(x'ff' AS TEXT)", "NULL"] {
        db.execute(&format!("UPDATE package_release SET network_version=1,signer_fp={invalid} WHERE name='notes' AND version='1.1.0'"), []).unwrap();
        cold.load_libs(&server.profile).unwrap();
        let errors = cold.load_errors(ID, "1.1.0").unwrap();
        assert!(
            errors
                .values()
                .all(|e| e.contains("invalid package network origin")),
            "{invalid} {errors:?}"
        );
        assert!(select(&cold, None).is_err());
        assert!(select(&cold, Some("=1.1.0")).is_err());
        assert!(matches!(
            select(&cold, Some("=1.0.0")).unwrap().release.origin,
            ReleaseOrigin::Store { .. }
        ));
    }
}
