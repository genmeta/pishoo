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
