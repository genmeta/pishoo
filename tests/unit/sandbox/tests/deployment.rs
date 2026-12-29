use serde_json::json;

use super::*;
use crate::package::{
    lib_root,
    tests::{
        package_fixture,
        packages::{frontend_document, frontend_files},
        publisher,
    },
};

fn component(id: &str, version: &str) -> Vec<u8> {
    let mut bytes =
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm").to_vec();
    fn leb(mut n: usize, output: &mut Vec<u8>) {
        loop {
            let byte = (n & 127) as u8;
            n >>= 7;
            output.push(byte | if n == 0 { 0 } else { 128 });
            if n == 0 {
                break;
            }
        }
    }
    let document = serde_json::json!({
        "openapi": "3.1.0", "info": { "title": "test", "version": version },
        "x-pishoo":{"name":id},
        "paths": { format!("/{id}/upload"): { "post": { "responses": { "200": {"description": "ok"} } } } }
    })
    .to_string();
    let mut section = Vec::new();
    leb(14, &mut section);
    section.extend_from_slice(b"pishoo:openapi");
    section.extend_from_slice(document.as_bytes());
    bytes.push(0);
    leb(section.len(), &mut bytes);
    bytes.extend(section);
    package_component(&bytes)
}

fn profile(root: &Path) -> IdentityProfile {
    let profile = IdentityProfile::try_from(root.join("alice")).unwrap();
    std::fs::create_dir_all(profile.join("lib")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = WasmRuntime::new().unwrap();
    for id in ["alpha", "beta"] {
        install_lib(&profile, id, &component(id, "1"), &runtime).unwrap();
    }
    profile
}

#[test]
fn successful_load_replaces_libs_and_removes_missing_versions() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(directory.path());
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut sandbox = Sandbox::new(runtime.clone());
    sandbox.load_libs(&profile).unwrap();
    let alpha = sandbox.lib("alice.dhttp.net/alpha").unwrap().clone();
    let task = sandbox.tasks.token();

    remove_lib(&profile, "beta").unwrap();
    install_lib(&profile, "alpha", &component("alpha", "2"), &runtime).unwrap();
    sandbox.load_libs(&profile).unwrap();
    let replacement = sandbox.lib("alice.dhttp.net/alpha").unwrap().clone();
    assert!(!Arc::ptr_eq(&alpha, &replacement));
    assert!(alpha.stream_retired.is_cancelled());
    assert!(!replacement.stream_retired.is_cancelled());
    assert!(!sandbox.lib("alice.dhttp.net/beta").is_some());
    assert!(Arc::ptr_eq(&runtime, &sandbox.runtime));
    assert_eq!(sandbox.tasks.len(), 1);

    sandbox.close();
    sandbox.close();
    assert!(sandbox.libs_count() == 0);
    assert!(sandbox.tasks.is_closed());
    assert_eq!(sandbox.tasks.len(), 1);
    drop(task);
    assert!(sandbox.tasks.is_empty());
}

#[test]
fn startup_reads_raw_components_while_inputs_require_source_signatures() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(directory.path());
    let root = lib_root(&profile).unwrap();
    let bytes = disk_bytes(&profile, &root, "alpha").unwrap();
    assert!(read_package(&bytes).is_err());
    assert!(wasmparser::Parser::is_component(&bytes));
    assert_eq!(
        bytes,
        std::fs::read(profile.join("lib/alpha.wasm.1.0.0")).unwrap()
    );
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    assert!(install_lib(&profile, "alpha", &bytes, &runtime).is_err());
    let mut sandbox = Sandbox::new(runtime);
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.libs_count(), 2);
    assert_eq!(
        sandbox
            .lib("alice.dhttp.net/alpha")
            .unwrap()
            .openapi
            .info
            .version,
        "1.0.0"
    );
    assert!(
        installed_libs(&profile, None)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item.get("error").is_none())
    );
}

#[test]
fn invalid_candidate_is_isolated_and_a_repaired_file_reloads() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(directory.path());
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(&profile).unwrap();
    let original = sandbox.lib("alice.dhttp.net/alpha").unwrap().clone();
    let beta = sandbox.lib("alice.dhttp.net/beta").unwrap().clone();
    let path = profile.join("lib/alpha.wasm.1.0.0");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"invalid wasm").unwrap();
    let sandbox = RwLock::new(sandbox);
    Sandbox::refresh_running(&sandbox, &profile, true).unwrap();
    {
        let live = sandbox.read().unwrap();
        assert!(!live.lib("alice.dhttp.net/alpha").is_some());
        assert!(live.failed("alice.dhttp.net/alpha", "1.0.0"));
        assert!(Arc::ptr_eq(
            &beta,
            live.lib("alice.dhttp.net/beta").unwrap()
        ));
        assert!(original.stream_retired.is_cancelled());
    }
    std::fs::write(path, bytes).unwrap();
    Sandbox::refresh_running(&sandbox, &profile, true).unwrap();
    let live = sandbox.read().unwrap();
    assert!(live.lib("alice.dhttp.net/alpha").is_some());
    assert!(!live.failed("alice.dhttp.net/alpha", "1.0.0"));
    assert!(Arc::ptr_eq(
        &beta,
        live.lib("alice.dhttp.net/beta").unwrap()
    ));
}

#[test]
fn missing_registered_files_are_reported_as_failed() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(directory.path());
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(&profile).unwrap();
    std::fs::remove_dir_all(profile.join("lib")).unwrap();
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.libs_count() == 0);
    assert!(sandbox.failed("alice.dhttp.net/alpha", "1.0.0"));
    assert!(sandbox.failed("alice.dhttp.net/beta", "1.0.0"));
}

#[test]
fn database_registration_selects_the_only_active_filename() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(directory.path());
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut sandbox = Sandbox::new(runtime);
    std::fs::create_dir_all(profile.join("lib/extra")).unwrap();
    std::fs::write(
        profile.join("lib/extra/.unused-payload"),
        component("extra", "1"),
    )
    .unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute("DELETE FROM package WHERE name='beta'", [])
        .unwrap();
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.libs_count(), 1);
    assert!(sandbox.lib("alice.dhttp.net/alpha").is_some());
    assert!(profile.join("lib/beta.wasm.1.0.0").is_file());
    db.execute_batch(
        "BEGIN; INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at)
        VALUES ('alpha','2.0.0',1,0,1,1);
        UPDATE package SET default_version='2.0.0' WHERE name='alpha'; COMMIT;",
    )
    .unwrap();
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.failed("alice.dhttp.net/alpha", "2.0.0"));
    std::fs::rename(
        profile.join("lib/alpha.wasm.1.0.0"),
        profile.join("lib/alpha.wasm"),
    )
    .unwrap();
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.failed("alice.dhttp.net/alpha", "2.0.0"));
    db.execute(
        "UPDATE package SET default_version='1.0.0' WHERE name='alpha'",
        [],
    )
    .unwrap();
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.failed("alice.dhttp.net/alpha", "1.0.0"));
    std::fs::rename(
        profile.join("lib/alpha.wasm"),
        profile.join("lib/alpha.wasm.1.0.0"),
    )
    .unwrap();
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(
        sandbox
            .lib("alice.dhttp.net/alpha")
            .unwrap()
            .openapi
            .info
            .version,
        "1.0.0"
    );
    assert_eq!(
        db.query_row(
            "SELECT default_version FROM package WHERE name='alpha'",
            [],
            |r| { r.get::<_, String>(0) }
        )
        .unwrap(),
        "1.0.0"
    );
}
#[test]
fn startup_uses_current_runtime_files_without_integrity_comparison_or_repair() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut document = frontend_document("1.0.0");
    document["x-pishoo"]["kind"] = "lib".into();
    document["x-pishoo"]
        .as_object_mut()
        .unwrap()
        .remove("entry");
    document["paths"] = json!({"/hello":{"post":{"operationId":"hello","summary":"Hello"}}});
    let id = "alice.dhttp.net/hello";
    crate::package::install_package(
        &profile,
        id,
        &package_fixture(
            &document,
            include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
            frontend_files("original"),
            &publisher("alice.dhttp.net", 'a'),
        ),
        &runtime,
    )
    .unwrap();
    let wasm = profile.join("lib/hello.wasm.1.0.0");
    let mut changed = std::fs::read(&wasm).unwrap();
    let name = b"local-note";
    let mut payload = vec![name.len() as u8];
    payload.extend_from_slice(name);
    payload.extend_from_slice(b"edited after installation");
    changed.push(0);
    let mut size = payload.len();
    while size >= 0x80 {
        changed.push((size as u8 & 0x7f) | 0x80);
        size >>= 7;
    }
    changed.push(size as u8);
    changed.extend_from_slice(&payload);
    std::fs::write(&wasm, &changed).unwrap();
    let page = profile.join("app/hello.1.0.0/index.html");
    std::fs::write(&page, b"locally edited page").unwrap();
    let mut sandbox = Sandbox::new(runtime);
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(std::fs::read(&wasm).unwrap(), changed);
    let lib = sandbox.lib(id).unwrap().clone();
    assert_eq!(
        lib.release.origin,
        crate::package::ReleaseOrigin::Unverified
    );
    assert_eq!(
        lib.release.component_sha256,
        Some(crate::sandbox::runtime::component_digest(&changed))
    );
    sandbox.refresh_packages(&profile).unwrap();
    assert!(Arc::ptr_eq(&lib, sandbox.lib(id).unwrap()));
    assert_eq!(
        disk_bytes(&profile, &lib_root(&profile).unwrap(), id).unwrap(),
        changed
    );
    assert_eq!(std::fs::read(&page).unwrap(), b"locally edited page");
    assert_eq!(
        std::io::read_to_string(app_file(sandbox.app(id).unwrap().1, "index.html").unwrap())
            .unwrap(),
        "locally edited page"
    );
    assert!(profile.join(".volume/hello").is_dir());
    assert!(!profile.join("db/alice.dhttp.net").exists());
    assert!(!profile.join("lib/alice.dhttp.net").exists());
    assert!(!profile.join("app/alice.dhttp.net").exists());
}

#[test]
fn raw_component_loading_rejects_missing_duplicate_and_oversized_metadata() {
    fn append(bytes: &mut Vec<u8>, data: &[u8]) {
        let name = b"pishoo:openapi";
        let mut section = vec![name.len() as u8];
        section.extend_from_slice(name);
        section.extend_from_slice(data);
        bytes.push(0);
        let mut length = section.len();
        while length >= 128 {
            bytes.push((length as u8 & 127) | 128);
            length >>= 7;
        }
        bytes.push(length as u8);
        bytes.extend(section);
    }
    let root = tempfile::tempdir().unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let original = include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm");
    assert!(
        Lib::load(
            runtime.clone(),
            "raw".into(),
            original,
            &root.path().join("missing")
        )
        .is_err()
    );
    let document =
        br#"{"openapi":"3.1.0","info":{"title":"Raw component","version":"1.0.0"},"paths":{}}"#;
    let mut bytes = original.to_vec();
    append(&mut bytes, document);
    assert_eq!(
        Lib::load(
            runtime.clone(),
            "raw".into(),
            &bytes,
            &root.path().join("valid")
        )
        .unwrap()
        .openapi
        .info
        .version,
        "1.0.0"
    );
    append(&mut bytes, document);
    assert!(
        Lib::load(
            runtime.clone(),
            "raw".into(),
            &bytes,
            &root.path().join("duplicate")
        )
        .is_err()
    );
    let mut bytes = original.to_vec();
    append(&mut bytes, &vec![b' '; 1024 * 1024 + 1]);
    assert!(
        Lib::load(
            runtime,
            "raw".into(),
            &bytes,
            &root.path().join("oversized")
        )
        .is_err()
    );
    assert!(!root.path().join("duplicate").exists());
    assert!(!root.path().join("oversized").exists());
}

#[test]
fn stale_refresh_cannot_republish_after_install_removal_or_close() {
    let root = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let first = sandbox.packages.clone();
    let lib = super::api::load(&sandbox, root.path(), r#"{"/read":{"get":{}}}"#);
    sandbox.update_packages(|next| {
        next.insert_lib("demo".into(), lib.clone());
    });
    sandbox.publish_refresh(&first, RuntimePackages::default());
    assert!(Arc::ptr_eq(sandbox.lib("demo").unwrap(), &lib));
    assert!(!lib.stream_retired.is_cancelled());
    let installed = sandbox.packages.clone();
    sandbox.update_packages(|next| next.remove("demo"));
    assert!(lib.stream_retired.is_cancelled());
    sandbox.publish_refresh(&installed, (*installed).clone());
    sandbox.publish_refresh(&first, (*installed).clone());
    assert!(sandbox.libs_count() == 0);
    sandbox.close();
    let closed = sandbox.packages.clone();
    sandbox.publish_refresh(&closed, (*installed).clone());
    assert!(sandbox.libs_count() == 0);
}

#[test]
fn replacing_the_authorized_instance_rejects_dispatch_even_at_the_same_version() {
    let root = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let load =
        |sandbox: &Sandbox| super::api::load(sandbox, root.path(), r#"{"/read":{"get":{}}}"#);
    let old = load(&sandbox);
    let replacement = load(&sandbox);
    let mut request = Request::get("/test/read")
        .body(axum::body::Body::empty())
        .unwrap();
    sandbox.update_packages(|next| {
        next.insert_lib("test".into(), old);
    });
    let selected = select_library(&sandbox, &request).unwrap();
    request.extensions_mut().insert(selected);
    assert!(select_library(&sandbox, &request).is_ok());
    // An unrelated publication must revalidate the pin, but keep this provider.
    sandbox.update_packages(|next| next.remove("other"));
    assert!(select_library(&sandbox, &request).is_ok());
    sandbox.update_packages(|next| {
        next.insert_lib("test".into(), replacement);
    });
    assert!(matches!(
        select_library(&sandbox, &request),
        Err(LibraryRejection::Other(crate::Error::PackagePolicy {
            code: "package_changed_during_authorization",
            ..
        }))
    ));
    sandbox.update_packages(|next| next.remove("test"));
    assert!(matches!(
        select_library(&sandbox, &request),
        Err(LibraryRejection::Other(crate::Error::PackagePolicy {
            code: "package_changed_during_authorization",
            ..
        }))
    ));
}

#[test]
fn legacy_profile_move_waits_for_every_instance_of_the_same_volume() {
    let dir = tempfile::tempdir().unwrap();
    let volume = dir.path().canonicalize().unwrap();
    let previous = volume.join("profile.db");
    let current = volume.join("database");
    let db = rusqlite::Connection::open(&previous).unwrap();
    db.execute_batch("CREATE TABLE retained(id INTEGER PRIMARY KEY); INSERT INTO retained VALUES (8); PRAGMA user_version=2;").unwrap();
    drop(db);
    let before = std::fs::read(&previous).unwrap();
    let runtime = WasmRuntime::new().unwrap();
    let old = runtime.volumes.get(&volume).unwrap();
    let active = old.admit(&TaskTracker::new()).unwrap();
    drop(old);
    let new = runtime.volumes.get(&volume).unwrap();
    assert!(runtime::migrate_profile_database(&volume, &new).is_err());
    assert_eq!(std::fs::read(&previous).unwrap(), before);
    assert!(!current.exists());
    drop(active);
    runtime::migrate_profile_database(&volume, &new).unwrap();
    assert!(!previous.exists());
    assert_eq!(std::fs::read(&current).unwrap(), before);
    drop(new);
    drop(runtime);
    let restarted = WasmRuntime::new().unwrap();
    let pool = restarted.volumes.get(&volume).unwrap();
    runtime::migrate_profile_database(&volume, &pool).unwrap();
    let db =
        rusqlite::Connection::open_with_flags(&current, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    assert_eq!(
        db.query_row("SELECT id FROM retained", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        8
    );
}
