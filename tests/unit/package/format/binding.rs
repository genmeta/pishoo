//! Exercise a real explicit installation followed by atomic registry replacements.
use super::*;
use crate::{
    WasmRuntime,
    identity::IdentityProfile,
    package::{
        ReleaseOrigin, install, registry, store,
        tests::{package_fixture, publisher},
    },
    sandbox::Sandbox,
    setup::{initialize_config, open_config},
};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn candidate(domains: &[&str], wasm: &[u8]) -> store::Release {
    let doc = json!({
        "format":"waz/2","wasm":"wasm/demo.wasm","dependencies":[],
        "package":{"author":"alice","name":"demo","version":"1.0.0","title":"Demo",
            "description":"Test","license":"MIT","release-notes":"Test","pishoo-version":">=0.9.5"},
        "network":{"version":1, "domains":domains}
    });
    let files = PackageFiles::from([
        (
            "manifest.toml".into(),
            toml::to_string(&doc).unwrap().into_bytes(),
        ),
        ("wasm/demo.wasm".into(), wasm.to_vec()),
    ]);
    let bytes = archive::write_v2(&files).unwrap();
    let files = archive::read_v2(&bytes).unwrap();
    let mut manifest = read_manifest(&files, true, &crate::package::NETWORK_HOST_FLOOR).unwrap();
    manifest.release.package_sha256 = Some(format!("{:x}", Sha256::digest(&bytes)));
    let (api, _) =
        crate::package::component_metadata(wasm, crate::package::ComponentSource::Archive).unwrap();
    store::Release::development(files, manifest, Some(api), true)
}

fn counts(db: &Connection) -> [i64; 4] {
    ["domain", "rule", "policy", "material"].map(|name| {
        db.query_row(
            &format!("SELECT count(*) FROM package_network_{name}"),
            [],
            |r| r.get(0),
        )
        .unwrap()
    })
}

#[test]
fn same_version_build_replacement_is_atomic_and_does_not_revive_grants() {
    let dir = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(dir.path().join("alice")).unwrap();
    initialize_config(&profile).unwrap();
    let mut db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        6
    );
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let api = json!({
        "openapi":"3.1.0","info":{"title":"Demo","version":"1.0.0","description":"Test","license":{"name":"MIT"}},
        "x-pishoo":{"publisher":"alice.dhttp.net","name":"demo","dependencies":[]},"paths":{}
    });
    let wasm = runtime_fixture(&package_fixture(
        &api,
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
        PackageFiles::new(),
        &publisher("alice.dhttp.net", 'a'),
    ));
    let mut a = [candidate(&["Z.Example.", "api.example"], &wasm)];
    let mut b = [candidate(&[], &wasm)];
    let prepared = install::compile_releases(&runtime, &profile, &mut a).unwrap();
    install::compile_releases(&runtime, &profile, &mut b).unwrap();
    let mut sandbox = Sandbox::new(runtime);
    let baseline = crate::package::plan::Baseline::read(&profile).unwrap();
    install::install_precompiled(&profile, &a, prepared, &mut sandbox, &baseline).unwrap();
    let live = sandbox.lib_at("alice.dhttp.net/demo", "1.0.0").unwrap();
    // The signed array keeps manifest order. Running and cold releases
    // both use the catalog's canonical domain ordering.
    assert_eq!(
        live.release.package_sha256,
        a[0].registration().package_sha256
    );
    assert_eq!(
        live.release.component_sha256,
        a[0].registration().component_sha256
    );
    assert_eq!(counts(&db), [2, 0, 0, 0]);
    let a = a[0].registration();
    let b = b[0].registration();
    let digest = format!("{:x}", Sha256::digest(&wasm));
    assert_eq!(a.component_sha256.as_deref(), Some(digest.as_str()));
    assert_eq!(a.component_sha256, b.component_sha256);
    assert_ne!(a.package_sha256, b.package_sha256);
    println!(
        "v6 alice demo 1.0.0 WAZ A={} B={} WASM={digest}",
        a.package_sha256.as_ref().unwrap(),
        b.package_sha256.as_ref().unwrap()
    );
    let save = |db: &Connection, entry: &Registration| {
        let tx = db.unchecked_transaction().unwrap();
        registry::save_package(&tx, entry, true).unwrap();
        tx.commit().unwrap();
    };
    let snapshot = registry::catalog(&db).unwrap();
    let persisted = snapshot.active("demo").unwrap().binding().unwrap();
    assert_eq!(live.release, persisted);
    assert_eq!(persisted.origin, ReleaseOrigin::Development);
    assert_eq!(
        persisted.network,
        Network::V1 {
            domains: vec!["api.example".into(), "z.example".into()]
        }
    );
    db.execute_batch(
        "INSERT INTO package_network_rule
           SELECT name,'build',package_sha256,'api.example','allow' FROM package_release;
         INSERT INTO package_network_policy(id,package_name,scope,binding,domain,scheme,port,address_range)
           SELECT 1,name,'build',package_sha256,'api.example','https',443,'public' FROM package_release;
         INSERT INTO package_network_policy(id,package_name,scope,binding,ip,scheme,port,address_range)
           SELECT 2,name,'build',package_sha256,'192.0.2.1','https',443,'192.0.2.1' FROM package_release;
         INSERT INTO package_network_material(policy_id,purpose,material_ref,revision)
           SELECT id,'ca',printf('%064x',id),1 FROM package_network_policy;"
    ).unwrap();
    save(&db, a);
    assert_eq!(counts(&db), [2, 1, 2, 2]);
    let before = registry::catalog(&db).unwrap();
    db.execute_batch(
        "CREATE TABLE fault (name TEXT REFERENCES package(name) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_change AFTER UPDATE ON package_release BEGIN INSERT INTO fault VALUES('absent'); END;"
    ).unwrap();
    let tx = db.transaction().unwrap();
    registry::save_package(&tx, b, true).unwrap();
    assert_eq!(counts(&tx), [0; 4]);
    assert_eq!(registry::catalog(&tx).unwrap().active("demo").unwrap(), b);
    assert!(tx.commit().is_err());
    assert_eq!(registry::catalog(&db).unwrap(), before);
    assert_eq!(counts(&db), [2, 1, 2, 2]);
    db.execute_batch("DROP TRIGGER fail_change").unwrap();
    save(&db, b);
    assert_eq!(counts(&db), [0; 4]);
    assert_eq!(registry::catalog(&db).unwrap().active("demo").unwrap(), b);
    save(&db, a);
    assert_eq!(counts(&db), [2, 0, 0, 0]);
    assert_eq!(
        registry::catalog(&db)
            .unwrap()
            .active("demo")
            .unwrap()
            .binding()
            .unwrap(),
        persisted
    );
    assert!(
        !db.prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
}
