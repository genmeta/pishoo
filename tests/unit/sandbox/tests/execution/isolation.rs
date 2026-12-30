use super::*;

#[tokio::test]
async fn filesystem_grants_are_private_writable_and_hold_the_open_directory() {
    use wasmtime::component::Resource;
    use wasmtime_wasi::{
        filesystem::WasiFilesystemCtxView,
        p2::bindings::filesystem::{
            preopens::Host,
            types::{DescriptorFlags, HostDescriptor, OpenFlags, PathFlags},
        },
    };
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("first")).unwrap();
    std::fs::create_dir(root.path().join("second")).unwrap();
    std::fs::write(root.path().join("first/value"), "first").unwrap();
    std::fs::write(root.path().join("second/value"), "secret sibling").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        root.path().join("second/value"),
        root.path().join("first/link"),
    )
    .unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let lib = Lib::load(
        runtime,
        "test".into(),
        &component(READ),
        &root.path().join("first"),
    )
    .unwrap();
    assert!(
        !root.path().join("first/.file").exists(),
        "loading a Lib does not create guest directories"
    );
    std::fs::rename(root.path().join("first"), root.path().join("saved")).unwrap();
    std::fs::create_dir(root.path().join("first")).unwrap();
    std::fs::write(root.path().join("first/value"), "replacement").unwrap();
    let mut table = ResourceTable::new();
    let mut filesystem = lib.filesystem.clone();
    let mut view = WasiFilesystemCtxView {
        ctx: &mut filesystem,
        table: &mut table,
    };
    let dirs = Host::get_directories(&mut view).unwrap();
    assert_eq!(dirs.len(), 1);
    assert_eq!(dirs[0].1, "/db");
    let descriptor = dirs[0].0.rep();
    let file = view
        .open_at(
            Resource::new_borrow(descriptor),
            PathFlags::empty(),
            "value".into(),
            OpenFlags::empty(),
            DescriptorFlags::READ,
        )
        .await
        .unwrap();
    assert_eq!(view.read(file, 100, 0).await.unwrap().0, b"first");
    assert!(
        view.open_at(
            Resource::new_borrow(descriptor),
            PathFlags::empty(),
            "value".into(),
            OpenFlags::empty(),
            DescriptorFlags::WRITE
        )
        .await
        .is_ok()
    );
    view.create_directory_at(Resource::new_borrow(descriptor), ".file".into())
        .await
        .unwrap();
    assert!(root.path().join("saved/.file").is_dir());
    assert!(!root.path().join("first/.file").exists());
    let created = view
        .open_at(
            Resource::new_borrow(descriptor),
            PathFlags::empty(),
            ".file/created".into(),
            OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
            DescriptorFlags::WRITE,
        )
        .await
        .unwrap();
    view.write(
        Resource::new_borrow(created.rep()),
        b"through preopened handle".to_vec(),
        0,
    )
    .await
    .unwrap();
    HostDescriptor::drop(&mut view, created).unwrap();
    assert_eq!(
        std::fs::read(root.path().join("saved/.file/created")).unwrap(),
        b"through preopened handle"
    );
    assert!(!root.path().join("first/.file/created").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = root.path().join("saved").metadata().unwrap();
        let file = root.path().join("saved/.file/created").metadata().unwrap();
        assert_eq!((file.uid(), file.gid()), (owner.uid(), owner.gid()));
    }
    for path in ["../second/value", "/second/value", "link"] {
        assert!(
            view.open_at(
                Resource::new_borrow(descriptor),
                PathFlags::SYMLINK_FOLLOW,
                path.into(),
                OpenFlags::empty(),
                DescriptorFlags::READ
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test]
async fn identity_import_keeps_the_wasi_database_preopen() {
    use wasmtime_wasi::{
        filesystem::WasiFilesystemCtxView,
        p2::bindings::filesystem::{
            preopens::Host,
            types::{DescriptorFlags, HostDescriptor, OpenFlags, PathFlags},
        },
    };

    let directory = tempfile::tempdir().unwrap();
    let profile =
        crate::identity::IdentityProfile::try_from(directory.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let volume = profile.join(".volume/test");
    std::fs::create_dir_all(&volume).unwrap();
    let file = volume.join("config.json");
    let config = br#"{"policy_origin":"private-config-placeholder"}"#;
    std::fs::write(&file, config).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    // Return to the first component to verify that loss of access was temporary.
    for (db, fs) in [
        (false, false),
        (true, false),
        (false, true),
        (true, true),
        (false, false),
    ] {
        let db_import = if db {
            r#"(import "pishoo:host/db@1.0.0" (instance))"#
        } else {
            ""
        };
        let fs_import = if fs {
            r#"(import "pishoo:host/fs@1.0.0" (instance))"#
        } else {
            ""
        };
        let wasm = wat::parse_str(format!(
            r#"
        (component
            {db_import} {fs_import}
            (import "pishoo:host/identity@1.0.0" (instance))
            (import "wasi:http/types@0.2.12" (instance $types
                (export "incoming-request" (type (sub resource)))
                (export "response-outparam" (type (sub resource)))
            ))
            (alias export $types "incoming-request" (type $request))
            (alias export $types "response-outparam" (type $response))
            (core module $guest (func (export "handle") (param i32 i32)))
            (core instance $guest (instantiate $guest))
            (func $handle
                (param "request" (own $request))
                (param "response-out" (own $response))
                (canon lift (core func $guest "handle")))
            (instance $handler (export "handle" (func $handle)))
            (export "wasi:http/incoming-handler@0.2.12" (instance $handler))
        )
    "#,
        ))
        .unwrap();
        let log = directory.path().join("storage.log");
        let bytes = component(&wasm);
        let lib = tracing::subscriber::with_default(crate::test_support::diagnostics(&log), || {
            Lib::load(runtime.clone(), "test".into(), &bytes, &volume).unwrap()
        });
        let preopened = !db && !fs;
        let events = std::fs::read_to_string(&log).unwrap();
        let event = events
            .lines()
            .find(|line| line.contains("stage: lib_storage"))
            .unwrap();
        assert!(event.contains("package: test"), "{event}");
        assert!(event.contains(&format!("version: {}", lib.openapi.info.version)));
        assert!(event.contains(&format!("host_db: {db}")));
        assert!(event.contains(&format!("host_fs: {fs}")));
        assert!(event.contains(&format!("db_preopened: {preopened}")));
        assert!(!event.contains("private-config-placeholder") && !event.contains(".volume"));
        assert_eq!(lib.files.is_some(), fs);

        let mut table = ResourceTable::new();
        let mut filesystem = lib.filesystem.clone();
        let mut view = WasiFilesystemCtxView {
            ctx: &mut filesystem,
            table: &mut table,
        };
        let directories = Host::get_directories(&mut view).unwrap();
        assert_eq!(directories.len(), usize::from(preopened));
        if let Some((descriptor, mount)) = directories.into_iter().next() {
            assert_eq!(mount, "/db");
            let handle = view
                .open_at(
                    descriptor,
                    PathFlags::empty(),
                    "config.json".into(),
                    OpenFlags::empty(),
                    DescriptorFlags::READ,
                )
                .await
                .unwrap();
            assert_eq!(view.read(handle, 100, 0).await.unwrap().0, config);
        }
        assert_eq!(std::fs::read(&file).unwrap(), config);
    }
}

#[test]
fn profile_database_rename_preserves_committed_wal_rows() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("live");
    let live = rusqlite::Connection::open(&source).unwrap();
    live.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
         CREATE TABLE retained(value); INSERT INTO retained VALUES ('from WAL');",
    )
    .unwrap();
    let profile = crate::identity::IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let volume = profile.join(".volume/std/profile");
    std::fs::create_dir_all(&volume).unwrap();
    std::fs::copy(&source, volume.join("profile.db")).unwrap();
    std::fs::copy(root.path().join("live-wal"), volume.join("profile.db-wal")).unwrap();

    Lib::load(
        Arc::new(WasmRuntime::new().unwrap()),
        "std.dhttp.net/std/profile".into(),
        &component(include_bytes!(
            "../../../../fixtures/pishoo-host-client.wasm"
        )),
        &volume,
    )
    .unwrap();
    assert!(!volume.join("profile.db").exists());
    let database = rusqlite::Connection::open(volume.join("database")).unwrap();
    let retained: String = database
        .query_row("SELECT value FROM retained", [], |row| row.get(0))
        .unwrap();
    assert_eq!(retained, "from WAL");
}

#[test]
fn lib_ids_follow_the_deployment_grammar() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    for id in [
        "",
        "Upper",
        "with_underscore",
        "1number",
        "../other",
        &"a".repeat(64),
    ] {
        let error = Lib::load(runtime.clone(), id.into(), &[], directory.path())
            .err()
            .unwrap();
        assert!(matches!(error, Error::InvalidComponent(message) if message == "invalid Lib id"));
    }
}

#[cfg(unix)]
#[test]
fn data_directory_symlinks_cannot_grant_sibling_or_identity_files() {
    let root = tempfile::tempdir().unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let bytes = component(READ);
    for target in ["ssl", "db", "sibling"] {
        let target = root.path().join(target);
        std::fs::create_dir(&target).unwrap();
        let data = root.path().join("data");
        std::os::unix::fs::symlink(&target, &data).unwrap();
        let error = Lib::load(runtime.clone(), "test".into(), &bytes, &data)
            .err()
            .unwrap();
        assert!(matches!(error, Error::InvalidComponent(_)));
        std::fs::remove_file(data).unwrap();
    }
}

#[tokio::test]
#[ignore = "requires root; run in an isolated filesystem"]
async fn root_guest_error_and_cancellation_repair_actual_preopened_directory() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use wasmtime::component::Resource;
    use wasmtime_wasi::{
        filesystem::WasiFilesystemCtxView,
        p2::bindings::filesystem::{
            preopens::Host,
            types::{DescriptorFlags, HostDescriptor, OpenFlags, PathFlags},
        },
    };
    assert!(rustix::process::geteuid().is_root());
    for cancelled in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("db");
        let data = database.join("test");
        std::fs::create_dir_all(&data).unwrap();
        rustix::fs::fchown(
            std::fs::File::open(&database).unwrap(),
            Some(rustix::fs::Uid::from_raw(10001)),
            Some(rustix::fs::Gid::from_raw(10002)),
        )
        .unwrap();
        let lib = load(if cancelled { STREAM } else { OUTGOING }, &data);
        let mut filesystem = lib.filesystem.clone();
        let mut table = ResourceTable::new();
        let mut view = WasiFilesystemCtxView {
            ctx: &mut filesystem,
            table: &mut table,
        };
        let directories = Host::get_directories(&mut view).unwrap();
        assert_eq!(directories.len(), 1);
        let (directory, mount) = directories.into_iter().next().unwrap();
        assert_eq!(mount, "/db");
        let file = view
            .open_at(
                directory,
                PathFlags::empty(),
                "created".into(),
                OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                DescriptorFlags::WRITE,
            )
            .await
            .unwrap();
        view.write(
            Resource::new_borrow(file.rep()),
            b"guest-owned bytes".to_vec(),
            0,
        )
        .await
        .unwrap();
        HostDescriptor::drop(&mut view, file).unwrap();
        assert_eq!(data.join("created").metadata().unwrap().uid(), 0);
        let saved = database.join("saved");
        std::fs::rename(&data, &saved).unwrap();
        std::fs::create_dir(&data).unwrap();
        let outside = root.path().join("outside");
        std::fs::write(&outside, b"external bytes").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o640)).unwrap();
        let original = outside.metadata().unwrap();
        symlink(&outside, saved.join("symlink")).unwrap();
        std::fs::hard_link(&outside, saved.join("hardlink")).unwrap();
        let tasks = TaskTracker::new();
        let invocation = invoke(lib, &tasks).await;
        if cancelled {
            let mut response = invocation
                .execute(request("/cancel", empty()))
                .await
                .unwrap();
            assert!(
                response
                    .body_mut()
                    .frame()
                    .await
                    .unwrap()
                    .unwrap()
                    .is_data()
            );
            assert_eq!(tasks.len(), 1);
            drop(response);
        } else {
            let result = invocation
                .execute(request("/absent/small/normal?probe=1", empty()))
                .await;
            assert!(result.is_err());
        }
        reaped(&tasks).await;
        let file = saved.join("created").metadata().unwrap();
        assert_eq!((file.uid(), file.gid()), (10001, 10002));
        assert_eq!(
            std::fs::read(saved.join("created")).unwrap(),
            b"guest-owned bytes"
        );
        assert_eq!(
            data.metadata().unwrap().uid(),
            0,
            "replacement path must remain untouched"
        );
        let metadata = outside.metadata().unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid(), metadata.mode()),
            (original.uid(), original.gid(), original.mode())
        );
        assert_eq!(std::fs::read(&outside).unwrap(), b"external bytes");
    }
}

#[path = "isolation/transport.rs"]
mod transport;
