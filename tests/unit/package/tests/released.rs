//! Offline upgrade of unmodified WAZs with their original Registry receipts.
//! Only temporary identities are written. No online revocation check or upload.
use super::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc};

const AUTHOR: &str = "dev.genmeta.tech.dhttp.net";

type Archive = (&'static str, &'static str, &'static str);

pub(crate) const ORIGINAL: &[Archive] = &[
    ("profile", "std/profile", "0.3.4"),
    ("group", "std/comm/group", "0.1.5"),
    ("message", "std/comm/message", "0.3.8"),
    ("introduction", "introduction", "0.1.6"),
    ("workspace", "workspace", "0.4.0"),
];

pub(crate) const UPDATE: &[Archive] = &[
    ("workspace", "workspace", "0.4.2"),
    ("introduction", "introduction", "0.1.7"),
    ("message", "std/comm/message", "0.3.9"),
    ("group", "std/comm/group", "0.1.6"),
];

pub(crate) const OTHER: &[Archive] = &[
    ("calendar", "std/calendar", "0.1.5"),
    ("journal", "journal", "0.1.6"),
    ("medical", "std/medical", "0.1.4"),
    ("checkup", "std/checkup", "0.1.4"),
];

// The management router polls the store verifier on the calling task.
// Select the pinned production anchor for this isolated archive test only.
pub(crate) fn run_archive_test(test: impl std::future::Future<Output = ()>) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    signing::test_support::archive(|| runtime.block_on(test));
}

// A loopback request can resume on a different worker. Restore the test trust
// roots whenever the router yields, including on cancellation.
pub(crate) async fn with_archive_receipts<T>(request: impl std::future::Future<Output = T>) -> T {
    let mut request = std::pin::pin!(request);
    std::future::poll_fn(|cx| signing::test_support::archive(|| request.as_mut().poll(cx))).await
}

// Reconstruct a previously committed release. A fresh install would fail
// because the current host no longer provides the old identity interface.
pub(crate) fn stage_retired_release(profile: &IdentityProfile, dir: &Path, archive: Archive) {
    let old = verified(dir, archive);
    let metadata = old.registration();
    let root = std::fs::File::open(profile.path()).unwrap();
    let lib = files::runtime_parent(&root, &metadata.id, "lib", true).unwrap();
    let wasm = files::versioned_wasm_name(&metadata.id, metadata.version.as_str()).unwrap();
    files::write_expanded(&lib, &old.files, &wasm, "lib").unwrap();
    let app = files::runtime_parent(&root, &metadata.id, "app", true).unwrap();
    let name = files::versioned_app_name(&metadata.id, metadata.version.as_str()).unwrap();
    let dir = resource_directory(&app, &name, true).unwrap();
    files::write_expanded(&dir, &old.files, &name, "app").unwrap();
    let db =
        crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    assert!(metadata.dependencies.is_empty());
    let tx = db.unchecked_transaction().unwrap();
    registry::save_package(&tx, metadata, true).unwrap();
    tx.commit().unwrap();
}

fn verified(dir: &Path, (file, name, version): (&str, &str, &str)) -> store::Release {
    let bytes = std::fs::read(dir.join(format!("{file}.waz"))).unwrap();
    let proof: Value =
        serde_json::from_slice(&std::fs::read(dir.join(format!("{file}.json"))).unwrap()).unwrap();
    let publisher = if name == "journal" {
        "dev.alice.smith.dhttp.net"
    } else {
        AUTHOR
    };
    assert_eq!(proof["status"], "published");
    let package = signing::test_support::archive(|| {
        store::verify_release(&bytes, &proof, publisher, name, version)
    })
    .unwrap_or_else(|error| panic!("{name} {version}: {error}"));
    let id = format!("{publisher}/{name}");
    println!("verified {id} {version} sha256={}", proof["package_sha256"]);
    assert_eq!(package.manifest.release.id, id);
    assert_eq!(
        proof["package_sha256"],
        package.manifest.release.package_sha256.as_deref().unwrap()
    );
    store::Release::new(package, &proof, Some(0))
}

pub(crate) fn store_router(
    files: Arc<std::collections::BTreeMap<String, Vec<u8>>>,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
) -> axum::Router {
    axum::Router::new().fallback(move |req: http::Request<axum::body::Body>| {
        let path = req.uri().path();
        requests.lock().unwrap().push(path.to_owned());
        let mime = if path.ends_with(".waz") {
            "application/zip"
        } else {
            "application/json"
        };
        let data = files.get(path).cloned();
        async move {
            data.map(|bytes| ([(http::header::CONTENT_TYPE, mime)], bytes))
                .ok_or(http::StatusCode::NOT_FOUND)
        }
    })
}

pub(crate) fn store_files(
    archives: &[(&str, &str)],
) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let root = std::path::PathBuf::from(std::env::var_os("PISHOO_RELEASE_FIXTURES").unwrap());
    for (group, name) in archives {
        let dir = root.join(group);
        let data = std::fs::read(dir.join(format!("{name}.json"))).unwrap();
        let details: Value = serde_json::from_slice(&data).unwrap();
        let download = details["download_path"].as_str().unwrap();
        // The released manifests omit dependency authors. Mirror the
        // Registry's exact named-version lookup for the replacement set.
        if *group == "new" {
            let name = details["name"].as_str().unwrap();
            let version = details["version"].as_str().unwrap();
            files.insert(
                format!("/store/v1/packages/{name}/versions/{version}"),
                data.clone(),
            );
        }
        files.insert(
            download.strip_suffix("/package.waz").unwrap().to_string(),
            data,
        );
        files.insert(
            download.to_string(),
            std::fs::read(dir.join(format!("{name}.waz"))).unwrap(),
        );
    }
    files
}

pub(crate) fn communication_files(
    dir: &Path,
) -> impl Iterator<Item = (&'static str, PackageFiles)> {
    UPDATE
        .iter()
        .copied()
        .filter(|(_, name, _)| name.starts_with("std/comm/"))
        .map(|archive| (archive.1, verified(dir, archive).files))
}

pub(crate) fn workspace_files(dir: &Path, version: &'static str) -> PackageFiles {
    verified(dir, ("workspace", "workspace", version)).files
}

pub(crate) fn install_archives(
    profile: &IdentityProfile,
    sandbox: &mut Sandbox,
    dir: &Path,
    batch: &[Archive],
) -> Result<()> {
    let mut baseline = plan::Baseline::read(profile)?;
    let mut releases = batch
        .iter()
        .map(|entry| verified(dir, *entry))
        .collect::<Vec<_>>();
    baseline.validate(&releases)?;
    for release in &releases {
        for edge in &release.registration().dependencies {
            if !releases.iter().any(|r| r.registration().name == edge.name) {
                let name = edge.name.as_str();
                let graph = ReleaseGraph::installed(baseline.installed.registrations());
                let version = graph
                    .matching(name, edge.requirement().unwrap())
                    .unwrap()
                    .version
                    .as_str();
                baseline.reused.insert((name.into(), version.into()));
            }
        }
    }
    let compiled = install::compile_releases(&sandbox.runtime, profile, &mut releases)?;
    install::install_precompiled(profile, &releases, compiled, sandbox, &baseline)?;
    check_installed(profile, sandbox, releases)
}

pub(crate) fn check_archives(
    profile: &IdentityProfile,
    sandbox: &Sandbox,
    dir: &Path,
    batch: &[Archive],
) -> Result<()> {
    check_installed(
        profile,
        sandbox,
        batch.iter().map(|entry| verified(dir, *entry)),
    )
}

fn check_installed(
    profile: &IdentityProfile,
    sandbox: &Sandbox,
    releases: impl IntoIterator<Item = store::Release>,
) -> Result<()> {
    for release in releases {
        let actual = installed_packages(profile, Some(&release.registration().id))?;
        assert_eq!(actual["version"], release.registration().version.as_str());
        assert_eq!(
            actual["package_sha256"],
            release.registration().package_sha256.as_deref().unwrap()
        );
        if let Some(expected) = format::waz_backend(&release.files) {
            let root = lib_root(profile)?;
            assert_eq!(
                Sha256::digest(expected),
                Sha256::digest(disk_bytes(profile, &root, &release.registration().id)?)
            );
            assert_eq!(
                sandbox
                    .lib(&release.registration().id)
                    .unwrap()
                    .openapi
                    .info
                    .version,
                actual["version"]
            );
        }
        if actual["has_app"] == true {
            let (version, dir) = sandbox.app(&release.registration().id).unwrap();
            assert_eq!(actual["version"], version);
            for (key, expected) in &release.files {
                if let Some(relative) = key.strip_prefix("web/") {
                    use std::io::Read;
                    let mut bytes = Vec::new();
                    app_file(dir, relative)?.read_to_end(&mut bytes)?;
                    assert_eq!(Sha256::digest(expected), Sha256::digest(&bytes), "{key}");
                }
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires N01 Profile 0.3.4 and its original publication receipt"]
fn legacy_profile_preserves_its_archive_identity_on_cold_start() {
    let root = std::path::PathBuf::from(std::env::var_os("PISHOO_RELEASE_ARTIFACTS").unwrap())
        .join("2026-12-10/release-and-cloud-upgrade");
    let bytes = std::fs::read(root.join("waz/signed/profile-0.3.4.waz")).unwrap();
    let record: Value = serde_json::from_slice(
        &std::fs::read(root.join("logs/profile-waz-published.json")).unwrap(),
    )
    .unwrap();
    let proof = record["metadata"].clone();
    let id = format!("{AUTHOR}/std/profile");
    assert_eq!(proof["status"], "published");
    assert_eq!(proof["id"], id);
    assert_eq!(proof["version"], "0.3.4");
    let digest = format!("{:x}", Sha256::digest(&bytes));
    assert_eq!(proof["package_sha256"], digest);
    let files = jade_waz::archive::waz_read(&bytes).unwrap();
    let (_temp, profile, mut sandbox) = test_host();
    signing::test_support::archive(|| {
        install::install_packages(&profile, &[(id.clone(), bytes, proof)], &mut sandbox)
    })
    .unwrap();
    assert!(sandbox.lib_at(&id, "0.3.4").is_some());
    drop(sandbox);
    let mut cold = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    cold.load_libs(&profile).unwrap();
    assert!(cold.no_failures());
    assert!(cold.lib_at(&id, "0.3.4").is_some());
    let snapshot = release_snapshot(&profile).unwrap();
    let release = snapshot.active("std/profile").unwrap();
    assert_eq!(
        release.network().unwrap(),
        &jade_waz::archive::Network::Legacy
    );
    let binding = release.binding().unwrap();
    assert!(matches!(binding.origin, ReleaseOrigin::Store { .. }));
    assert_eq!(cold.lib_at(&id, "0.3.4").unwrap().release, binding);
    let component = format!("{:x}", Sha256::digest(format::waz_backend(&files).unwrap()));
    assert_eq!(
        binding.component_sha256.as_deref(),
        Some(component.as_str())
    );
    println!("Profile 0.3.4 WAZ={digest} WASM={component}");
    assert_eq!(release.package_sha256.as_deref(), Some(digest.as_str()));
    assert!(release.has_bound_publisher());
    assert_eq!(
        disk_bytes(&profile, &lib_root(&profile).unwrap(), &id).unwrap(),
        *format::waz_backend(&files).unwrap()
    );
}

#[test]
#[ignore = "set PISHOO_RELEASE_FIXTURES to the isolated old/new WAZ and receipt folders"]
fn signed_release_sets_survive_a_rejected_partial_update_and_restart() {
    let dir = std::path::PathBuf::from(std::env::var_os("PISHOO_RELEASE_FIXTURES").unwrap());
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut sandbox = Sandbox::new(runtime.clone());
    let old = dir.join("old");
    let next = dir.join("new");
    install_archives(&profile, &mut sandbox, &old, ORIGINAL).unwrap();
    install_archives(&profile, &mut sandbox, &old, OTHER).unwrap();
    let initial = installed_packages(&profile, None).unwrap();
    let profile_id = format!("{AUTHOR}/std/profile");
    let message_id = format!("{AUTHOR}/std/comm/message");
    let original_profile = sandbox.lib(&profile_id).unwrap().clone();
    let original_message = sandbox.lib(&message_id).unwrap().clone();
    assert!(matches!(
        install_archives(&profile, &mut sandbox, &next, &UPDATE[2..3]),
        Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            ..
        })
    ));
    assert_eq!(installed_packages(&profile, None).unwrap(), initial);
    assert!(Arc::ptr_eq(
        &original_message,
        sandbox.lib(&message_id).unwrap()
    ));
    assert!(!original_message.stream_retired.is_cancelled());
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch("CREATE TABLE fault (name TEXT REFERENCES package(name) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER fail_upgrade AFTER UPDATE ON package WHEN new.name='std/comm/group' BEGIN INSERT INTO fault VALUES('absent'); END;").unwrap();
    assert!(matches!(
        install_archives(&profile, &mut sandbox, &next, UPDATE),
        Err(Error::ConfigDatabase(_))
    ));
    assert_eq!(installed_packages(&profile, None).unwrap(), initial);
    assert!(Arc::ptr_eq(
        &original_message,
        sandbox.lib(&message_id).unwrap()
    ));
    assert!(!original_message.stream_retired.is_cancelled());
    assert_eq!(
        std::fs::read(profile.join("lib/std/comm/message.wasm.0.3.8")).unwrap(),
        *format::waz_backend(&verified(&old, ORIGINAL[2]).files).unwrap()
    );
    assert!(!profile.join("lib/std/comm/message.wasm.0.3.9").exists());
    db.execute_batch("DROP TRIGGER fail_upgrade; DROP TABLE fault;")
        .unwrap();
    drop(db);
    install_archives(&profile, &mut sandbox, &next, UPDATE).unwrap();
    assert!(Arc::ptr_eq(
        &original_profile,
        sandbox.lib(&profile_id).unwrap()
    ));
    assert!(!original_message.stream_retired.is_cancelled());
    assert!(Arc::ptr_eq(
        &original_message,
        sandbox.lib_at(&message_id, "0.3.8").unwrap()
    ));
    let final_rows = installed_packages(&profile, None).unwrap();
    for row in initial.as_array().unwrap() {
        if !UPDATE.iter().any(|(_, name, _)| row["name"] == *name) {
            assert_eq!(
                row,
                &installed_packages(&profile, Some(row["id"].as_str().unwrap())).unwrap()
            );
        }
    }
    drop(sandbox);
    let mut restarted = Sandbox::new(runtime);
    restarted.load_libs(&profile).unwrap();
    assert!(restarted.no_failures());
    assert!(restarted.lib_at(&message_id, "0.3.8").is_some());
    assert_eq!(
        restarted.lib(&message_id).unwrap().openapi.info.version,
        "0.3.9"
    );
    assert_eq!(
        restarted.app(&format!("{AUTHOR}/workspace")).unwrap().0,
        "0.4.2"
    );
    assert_eq!(installed_packages(&profile, None).unwrap(), final_rows);
}

#[test]
#[ignore = "set PISHOO_RELEASE_FIXTURES to the isolated old/new WAZ and receipt folders"]
fn signed_v2_bare_versions_use_cargo_ranges_even_for_archived_workspace() {
    let archives = std::path::PathBuf::from(std::env::var_os("PISHOO_RELEASE_FIXTURES").unwrap());
    let temp = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(temp.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut sandbox = Sandbox::new(runtime.clone());
    install_archives(&profile, &mut sandbox, &archives.join("old"), ORIGINAL).unwrap();
    let assert_choice = |version: &str| {
        let snapshot = release_snapshot(&profile).unwrap();
        let workspace = snapshot.active("workspace").unwrap();
        assert_eq!(workspace.version.as_str(), "0.4.0");
        let edge = workspace
            .dependencies
            .iter()
            .find(|e| e.name == "std/comm/message")
            .unwrap();
        assert_eq!(edge.version(), "0.3.8");
        let graph = ReleaseGraph::installed(snapshot.registrations());
        assert_eq!(graph.provider(edge).unwrap().version.as_str(), version);
    };
    assert_choice("0.3.8");
    install_archives(&profile, &mut sandbox, &archives.join("new"), &UPDATE[2..]).unwrap();
    assert_choice("0.3.9");
    drop(sandbox);
    let mut restarted = Sandbox::new(runtime);
    restarted.load_libs(&profile).unwrap();
    assert!(restarted.no_failures());
    assert_choice("0.3.9");
}
