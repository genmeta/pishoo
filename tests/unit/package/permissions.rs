use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn upgrades_preserve_existing_grants_without_creating_reviews() {
    let root = tempfile::tempdir().unwrap();
    let profile = crate::identity::IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    let signer = crate::package::tests::publisher("alice.dhttp.net", 'a');
    let id = "alice.dhttp.net/notes";
    let runtime = std::sync::Arc::new(crate::WasmRuntime::new().unwrap());
    let mut sandbox = crate::sandbox::Sandbox::new(runtime);
    let release = |version: &str, path: &str| {
        let spec = json!({
            "openapi":"3.1.0","info":{"title":"test","version":version,"description":"ACL check","license":{"name":"MIT"}},
            "x-pishoo":{"kind":"lib","publisher":"alice.dhttp.net","name":"notes"},
            "paths":{(path):{"get":{"summary":"Read","operationId":"read","responses":{"200":{"description":"ok"}}}}}
        });
        (
            id.to_owned(),
            crate::package::tests::package_fixture(
                &spec,
                include_bytes!("../../fixtures/wasi-http-read-request-then-respond.wasm"),
                BTreeMap::new(),
                &signer,
            ),
        )
    };
    crate::package::tests::install_fixture_packages(
        &profile,
        &[release("1.0.0", "/list")],
        &mut sandbox,
    )
    .unwrap();
    db.execute_batch("INSERT INTO access_rule(grantee,method,api,effect,created_at,updated_at)
        VALUES('*?', 'GET', '/notes', 'allow', 1, 1), ('*?', 'GET', '/notes/blocked', 'deny', 1, 1)").unwrap();
    let fingerprint = || {
        db.query_row("SELECT json_group_array(json_array(id,grantee,method,api,effect,created_at,updated_at)) FROM (SELECT * FROM access_rule ORDER BY id)",[],|r|r.get::<_,String>(0)).unwrap()
    };
    let original = fingerprint();
    crate::package::tests::install_fixture_packages(
        &profile,
        &[release("2.0.0", "/private")],
        &mut sandbox,
    )
    .unwrap();
    let after = sandbox.lib(id).unwrap();
    assert_eq!(after.openapi.info.version, "2.0.0");
    assert_eq!(fingerprint(), original);
    assert!(
        !db.prepare("SELECT 1 FROM access_review")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

/// Reuse the signed installation fixtures for actual Libs and volume paths.
/// The four v6 network rows below are synthetic. The explicit activation
/// gate remains closed; no component is executed with these test bindings.
pub(crate) fn network_fixture() -> (
    tempfile::TempDir,
    crate::identity::IdentityProfile,
    crate::sandbox::Sandbox,
    rusqlite::Connection,
) {
    let (dir, profile, mut sandbox) = super::test_host();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        6
    );
    for version in ["1.0.0", "1.1.0", "1.2.0", "1.3.0"] {
        let archive = super::updates::release("agent", version, false, &[]);
        super::install_fixture_packages(&profile, &[archive], &mut sandbox).unwrap();
        let lib = sandbox.lib_at("alice.dhttp.net/agent", version).unwrap();
        println!(
            "agent {version} WAZ={} WASM={}",
            lib.release.package_sha256.as_deref().unwrap(),
            lib.release.component_sha256.as_deref().unwrap()
        );
    }
    // Two declaring store versions, an undeclared store version and a
    // coexisting unsigned deployment. Only the deployment is active.
    db.execute_batch(
        "BEGIN;
         UPDATE package SET default_version='1.1.0' WHERE name='agent';
         UPDATE package_release SET network_version=1 WHERE name='agent';
         UPDATE package_release SET signer_fp=NULL WHERE name='agent' AND version='1.3.0';
         INSERT INTO package_network_domain VALUES
            ('agent','1.0.0','api.example'),('agent','1.1.0','api.example'),
            ('agent','1.1.0','files.example'),('agent','1.3.0','api.example');
         COMMIT;",
    )
    .unwrap();
    (dir, profile, sandbox, db)
}

#[test]
fn last_store_declaration_removes_only_its_allow_and_material_even_with_a_declaring_dev() {
    use crate::package::{
        install, registry,
        releases::{Removal, Target},
    };
    let (_root, profile, mut sandbox, db) = network_fixture();
    // Keep the nondeclaring store default and the development build intact.
    db.execute_batch(
        "UPDATE package SET default_version='1.2.0' WHERE name='agent';
         INSERT INTO package_network_rule
           SELECT name,'publisher',author_subject,'api.example','allow' FROM package;
         INSERT INTO package_network_rule
           SELECT name,'publisher',author_subject,'blocked.example','deny' FROM package;
         INSERT INTO package_network_rule
           SELECT name,'build',package_sha256,'api.example','allow'
           FROM package_release WHERE version='1.3.0';
         INSERT INTO package_network_policy(id,package_name,scope,binding,domain,scheme,port,address_range)
           SELECT 1,package_name,scope,binding,domain,'https',443,'public'
           FROM package_network_rule WHERE effect='allow' AND scope='publisher';
         INSERT INTO package_network_material VALUES(1,'ca',NULL,printf('%064x',1),1);"
    ).unwrap();
    let counts = || {
        ["rule", "policy", "material"].map(|suffix| {
            db.query_row(
                &format!("SELECT count(*) FROM package_network_{suffix}"),
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
        })
    };
    let old = registry::catalog(&db)
        .unwrap()
        .get("agent", "1.0.0")
        .unwrap()
        .clone();
    let registration = |tx: &rusqlite::Transaction<'_>| {
        let mut next = old.clone();
        next.version = crate::package::model::ReleaseVersion::new("2.0.0".into());
        next.package_sha256 = Some("c".repeat(64));
        registry::save_package(tx, &next, true).unwrap();
    };
    {
        // Exercise a real registration upsert without activating a candidate.
        let tx = db.unchecked_transaction().unwrap();
        registration(&tx);
        assert_eq!(counts(), [3, 1, 1]);
        tx.rollback().unwrap();
    }
    let mut remove = |version: &str| {
        install::remove_targets(
            &profile,
            Removal::Scoped(vec![Target {
                id: "alice.dhttp.net/agent".into(),
                version: Some(version.into()),
            }]),
            &mut sandbox,
        )
        .unwrap();
    };
    remove("1.0.0");
    assert_eq!(counts(), [3, 1, 1]);
    remove("1.1.0");
    assert_eq!(counts(), [2, 0, 0]);
    let tx = db.unchecked_transaction().unwrap();
    registration(&tx);
    assert_eq!(counts(), [2, 0, 0]);
    assert!(
        !tx.prepare(
            "SELECT 1 FROM package_network_rule WHERE scope='publisher' AND effect='allow'"
        )
        .unwrap()
        .exists([])
        .unwrap()
    );
}
