use sha2::Digest;

use crate::package::communication_migration::{revision, transition};

/// Exercise the production grant transition for a locally built candidate on
/// an explicitly selected, stopped, isolated copy of a published workspace.
#[test]
#[ignore = "requires a separately prepared released acceptance profile"]
fn migrate_isolated_candidate_grants() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../.runtime/admin-http-20261130")
        .canonicalize()
        .unwrap();
    let path = std::path::PathBuf::from(
        std::env::var_os("PISHOO_ACCEPTANCE_PROFILE").expect("set PISHOO_ACCEPTANCE_PROFILE"),
    )
    .canonicalize()
    .unwrap();
    assert!(
        path.starts_with(&root) && path != root,
        "expected the independent acceptance profile"
    );
    let profile = dhttp_home::identity::IdentityProfile::try_from(path).unwrap();
    let dir = std::fs::File::open(profile.path()).unwrap();
    rustix::fs::flock(&dir, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let mut db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    let artifacts = std::env::var_os("PISHOO_ACCEPTANCE_COMPONENTS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root.join("browser-components/candidate"));
    let plan = revision(&db).unwrap();
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    for (name, from, to) in [
        ("std/comm/message", "0.3.7", "0.3.8"),
        ("std/comm/group", "0.1.4", "0.1.5"),
    ] {
        let (author,active,digest):(String,String,String)=tx.query_row("SELECT p.author,a.version,p.package_sha256 FROM pkg_registry.package_active a JOIN pkg_registry.package p ON p.name=a.name AND p.version=a.version WHERE a.name=?",[name],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(author, "dev.genmeta.tech.dhttp.net");
        assert_eq!(active, from);
        assert_eq!(digest.len(), 64);
        transition(&tx, &format!("{author}/{name}"), from, to, Some(&plan)).unwrap();
        println!(
            "{} {name} {from} -> {to} released_waz_sha256={digest}",
            profile.name()
        );
    }
    for (directory, name) in [
        ("profile", "std/profile"),
        ("message", "std/comm/message"),
        ("group", "std/comm/group"),
    ] {
        let wasm = std::fs::read(artifacts.join(directory).join("component.wasm")).unwrap();
        let openapi = crate::package::validate_lib(&wasm).unwrap();
        let sha256 = format!("{:x}", sha2::Sha256::digest(&wasm));
        let files = crate::package::PackageFiles::from([("backend.wasm".into(), wasm)]);
        let mut groups = super::capability_rows(&files).unwrap();
        for (_, _, paths) in &mut groups {
            for (_, path) in paths {
                *path = format!("/std{path}");
            }
        }
        crate::routes::permissions(&tx, name, &groups).unwrap();
        println!(
            "{} {name} {} candidate_wasm_sha256={sha256} active_capability_groups={}",
            profile.name(),
            openapi.info.version,
            groups.len()
        );
    }
    let count: i64 = tx
        .query_row("SELECT count(*) FROM acl.communication_grant", [], |r| {
            r.get(0)
        })
        .unwrap();
    tx.commit().unwrap();
    println!("{} acl_revision={plan} grants={count}", profile.name());
}
