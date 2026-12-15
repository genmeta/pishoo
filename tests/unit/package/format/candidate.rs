use std::{path::Path, sync::Arc};

use http::{Method, Request, StatusCode};
use rusqlite::OpenFlags;
use tower::ServiceExt as _;

use super::*;
use crate::{
    WasmRuntime,
    identity::IdentityProfile,
    package::{install::install_packages, pkg_management_router, tests::packages},
    sandbox::Sandbox,
    setup::{load_server_config, open_config},
};

const AUTHOR: &str = "dev.genmeta.tech.dhttp.net";
const MESSAGE: &str = "std/comm/message";
const GROUP: &str = "std/comm/group";
const PROFILE: &str = "std/profile";

fn candidate(root: &Path, slug: &str, name: &str, version: &str) -> PackageFiles {
    let path = root.join(format!("{slug}.waz"));
    let files = waz_read(&std::fs::read(&path).unwrap()).unwrap();
    let (meta, _) =
        validate_contents(&files).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    assert_eq!(waz_manifest(&files).unwrap()["format"], "waz/2");
    assert_eq!(meta["name"], name);
    assert_eq!(meta["version"], version);
    println!(
        "{slug}.waz: {} {version} {}",
        meta["name"],
        if meta["has_lib"] == true {
            "validate_declarations passed"
        } else {
            "frontend-only WAZ validated"
        }
    );
    files
}

#[tokio::test]
#[ignore = "requires the seven unsigned release candidates via PISHOO_CANDIDATE_WAZ_DIR"]
async fn phase_c_candidates_validate_and_communication_cycle_upgrades_atomically() {
    let root = std::path::PathBuf::from(std::env::var_os("PISHOO_CANDIDATE_WAZ_DIR").unwrap());
    let profile_files = candidate(&root, "profile", PROFILE, "0.3.4");
    candidate(&root, "calendar", "std/calendar", "0.1.5");
    candidate(&root, "journal", "journal", "0.1.5");
    let group_files = candidate(&root, "group", GROUP, "0.1.5");
    let message_files = candidate(&root, "message", MESSAGE, "0.3.8");
    candidate(&root, "introduction", "introduction", "0.1.6");
    candidate(&root, "workspace", "workspace", "0.3.18");

    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    load_server_config(&profile).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let authority = packages::publisher(AUTHOR, 'a');
    let proof = |name, archive| {
        let release = packages::with_proof((format!("{AUTHOR}/{name}"), archive));
        assert!(
            release.2.is_object(),
            "{name}: test signing or release proof failed"
        );
        release
    };
    let upgraded = [
        proof(MESSAGE, signed_by(message_files, &authority)),
        proof(GROUP, signed_by(group_files, &authority)),
    ];
    let prerequisite = proof(PROFILE, signed_by(profile_files, &authority));
    let prior = |name, version, peer, peer_version| {
        let document = json!({
            "openapi":"3.1.0", "info":{"title":name,"version":version,"description":"Prior package registry fixture","license":{"name":"MIT"}},
            "x-pishoo":{"publisher":AUTHOR,"name":name,"dependencies":[{"name":peer,"version":peer_version}]},
            "paths":{}
        });
        proof(
            name,
            packages::package_fixture(
                &document,
                include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
                PackageFiles::new(),
                &authority,
            ),
        )
    };
    let previous = [
        prior(MESSAGE, "0.3.7", GROUP, "0.1.4"),
        prior(GROUP, "0.1.4", MESSAGE, "0.3.7"),
    ];
    let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    let versions = |sandbox: &Sandbox| {
        [MESSAGE, GROUP].map(|name| {
            sandbox
                .lib(&format!("{AUTHOR}/{name}"))
                .unwrap()
                .openapi
                .info
                .version
                .clone()
        })
    };
    let installed = || {
        [MESSAGE, GROUP].map(|name| {
            db.query_row("SELECT version FROM package WHERE name=?1", [name], |row| {
                row.get::<_, String>(0)
            })
            .ok()
        })
    };
    let files = |versions: [&str; 2]| {
        [MESSAGE, GROUP]
            .into_iter()
            .zip(versions)
            .map(|(name, version)| profile.join(format!("lib/{name}.wasm.{version}")))
            .collect::<Vec<_>>()
    };
    let old_files = files(["0.3.7", "0.1.4"]);
    let new_files = files(["0.3.8", "0.1.5"]);
    db.execute_batch("CREATE TABLE phase_c_failure (name TEXT REFERENCES package(name) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER phase_c_insert AFTER INSERT ON package WHEN new.name='std/comm/group' BEGIN INSERT INTO phase_c_failure VALUES ('missing'); END;").unwrap();
    assert!(install_packages(&profile, &previous, &mut sandbox).is_err());
    assert_eq!(installed(), [None, None]);
    assert!(sandbox.libs_count() == 0);
    assert!(old_files.iter().all(|path| !path.exists()));
    db.execute_batch("DROP TRIGGER phase_c_insert;").unwrap();
    assert!(install_packages(&profile, &previous[..1], &mut sandbox).is_err());
    install_packages(&profile, &previous, &mut sandbox).unwrap();
    assert_eq!(versions(&sandbox), ["0.3.7", "0.1.4"]);
    assert!(old_files.iter().all(|path| path.is_file()));
    println!(
        "cycle install: partial and failed commits preserved an empty catalog; the full pair became active"
    );

    install_packages(&profile, &[prerequisite], &mut sandbox).unwrap();
    let before = installed();
    assert!(install_packages(&profile, &upgraded[..1], &mut sandbox).is_err());
    db.execute_batch("CREATE TRIGGER phase_c_update AFTER UPDATE ON package WHEN new.name='std/comm/group' BEGIN INSERT INTO phase_c_failure VALUES ('missing'); END;").unwrap();
    assert!(install_packages(&profile, &upgraded, &mut sandbox).is_err());
    assert_eq!(versions(&sandbox), ["0.3.7", "0.1.4"]);
    assert_eq!(installed(), before);
    assert!(old_files.iter().all(|path| path.is_file()));
    assert!(new_files.iter().all(|path| !path.exists()));
    db.execute_batch("DROP TRIGGER phase_c_update;").unwrap();
    install_packages(&profile, &upgraded, &mut sandbox).unwrap();
    assert_eq!(versions(&sandbox), ["0.3.8", "0.1.5"]);
    assert!(old_files.iter().all(|path| !path.exists()));
    assert!(new_files.iter().all(|path| path.is_file()));
    println!(
        "cycle upgrade: rejected partial and failed commits; both actual candidate backends activated together"
    );

    let sandbox = Arc::new(std::sync::RwLock::new(sandbox));
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = pkg_management_router(profile.clone(), endpoint, sandbox.clone());
    let remove = |names: &[&str]| {
        let ids = names
            .iter()
            .map(|name| format!("{AUTHOR}/{name}"))
            .collect::<Vec<_>>();
        let mut request = Request::builder()
            .method(Method::DELETE)
            .uri("/std/sys/pkg")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(json!({"packages":ids}).to_string()))
            .unwrap();
        request
            .extensions_mut()
            .insert(access_control::Visitor::new(
                "alice.dhttp.net",
                access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
            ));
        router.clone().oneshot(request)
    };
    assert_eq!(
        remove(&[MESSAGE]).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    db.execute_batch("CREATE TRIGGER phase_c_delete AFTER DELETE ON package WHEN old.name='std/comm/group' BEGIN INSERT INTO phase_c_failure VALUES ('missing'); END;").unwrap();
    assert!(
        !remove(&[MESSAGE, GROUP])
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert_eq!(versions(&sandbox.read().unwrap()), ["0.3.8", "0.1.5"]);
    assert!(new_files.iter().all(|path| path.is_file()));
    db.execute_batch("DROP TRIGGER phase_c_delete;").unwrap();
    assert_eq!(
        remove(&[MESSAGE, GROUP]).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(installed(), [None, None]);
    assert_eq!(sandbox.read().unwrap().libs_count(), 1);
    assert!(new_files.iter().all(|path| !path.exists()));
    println!(
        "cycle removal: rejected the individual package and rolled back the failed batch; full removal kept Profile active"
    );
    let mut sandbox = sandbox.write().unwrap();
    assert!(install_packages(&profile, &upgraded[..1], &mut sandbox).is_err());
    assert_eq!(installed(), [None, None]);
    install_packages(&profile, &upgraded, &mut sandbox).unwrap();
    assert_eq!(versions(&sandbox), ["0.3.8", "0.1.5"]);
    println!("candidate cycle fresh install: both actual backends became active together");
}
