use access_control::SubjectId;

use super::*;

#[test]
#[ignore = "requires root; run in an isolated filesystem"]
fn root_initialization_repairs_identity_directories_and_existing_packages() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    assert!(rustix::process::geteuid().is_root());
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    std::fs::create_dir_all(profile.join("app/hello")).unwrap();
    std::fs::create_dir_all(profile.join("lib/std/hello")).unwrap();
    let index = profile.join("app/hello/index.html");
    std::fs::write(&index, b"page").unwrap();
    std::fs::set_permissions(&index, std::fs::Permissions::from_mode(0o600)).unwrap();
    let outside = root.path().join("outside");
    std::fs::write(&outside, b"untouched").unwrap();
    symlink(&outside, profile.join("app/symlink")).unwrap();
    std::fs::hard_link(&outside, profile.join("lib/hardlink")).unwrap();
    let identity = std::fs::File::open(profile.path()).unwrap();
    rustix::fs::fchown(
        &identity,
        Some(rustix::fs::Uid::from_raw(10001)),
        Some(rustix::fs::Gid::from_raw(10002)),
    )
    .unwrap();

    for _ in 0..2 {
        initialize_directories(&profile).unwrap();
        for name in [
            "",
            ".volume",
            ".volume/sys",
            ".volume/std",
            "file",
            "lib",
            "lib/std",
            "lib/std/hello",
            "app",
            "app/hello",
            "app/hello/index.html",
            "log",
        ] {
            let metadata = profile.join(name).metadata().unwrap();
            assert_eq!((metadata.uid(), metadata.gid()), (10001, 10002), "{name}");
        }
        assert_eq!(
            profile
                .join("app/hello/index.html")
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::read(profile.join("app/hello/index.html")).unwrap(),
            b"page"
        );
        assert_eq!(outside.metadata().unwrap().uid(), 0);
        assert_eq!(
            std::fs::read_link(profile.join("app/symlink")).unwrap(),
            outside
        );
        assert_eq!(
            profile.join("lib/hardlink").metadata().unwrap().ino(),
            outside.metadata().unwrap().ino()
        );
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched");
    }
}

fn profile(root: &std::path::Path, name: &str) -> IdentityProfile {
    let profile = IdentityProfile::try_from(root.join(name)).unwrap();
    std::fs::create_dir_all(profile.path()).unwrap();
    initialize_directories(&profile).unwrap();
    assert!(profile.join("file").is_dir());
    assert_eq!(std::fs::read_dir(profile.join("file")).unwrap().count(), 0);
    profile
}

#[test]
fn initialized_identity_contains_only_current_resources_and_private_log() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path(), "alice");
    load_server_config(&profile).unwrap();
    let log = open_access_log(&profile).unwrap();
    assert_eq!(log.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let database = profile.join(".volume/sys/database");
    assert_eq!(
        database.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    for obsolete in [
        ".volume/sys/identity.db",
        "repo",
        "trust",
        "settings.toml",
        "lib/hello.preview",
    ] {
        assert!(!profile.join(obsolete).exists(), "{obsolete}");
        let path = profile.join(obsolete);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"preserved").unwrap();
    }
    initialize_directories(&profile).unwrap();
    load_server_config(&profile).unwrap();
    for obsolete in [
        ".volume/sys/identity.db",
        "repo",
        "trust",
        "settings.toml",
        "lib/hello.preview",
    ] {
        assert_eq!(std::fs::read(profile.join(obsolete)).unwrap(), b"preserved");
    }
}

#[tokio::test]
async fn native_resource_handles_keep_the_personal_account_owner() {
    use std::{io::Write, os::unix::fs::MetadataExt};
    let root = tempfile::tempdir().unwrap();
    let account = root.path().join("account");
    let profile = IdentityProfile::try_from(account.join(".dhttp/alice")).unwrap();
    std::fs::create_dir_all(profile.ssl_dir()).unwrap();
    initialize_directories(&profile).unwrap();
    load_server_config(&profile).unwrap();
    let access = load_access(&profile, &SubjectId::parse(&"a".repeat(64)).unwrap())
        .await
        .unwrap();
    let mut log = open_access_log(&profile).unwrap();
    writeln!(log, "owned access log").unwrap();
    cache_ocsp(&profile, b"cached response").unwrap();
    let owner = account.metadata().unwrap();
    for path in [
        profile.path().to_path_buf(),
        profile.join(crate::setup::IDENTITY_DATABASE),
        profile.join("log/access.log"),
        profile.ocsp_path(),
    ] {
        let metadata = path.metadata().unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (owner.uid(), owner.gid()),
            "{}",
            path.display()
        );
    }
    drop((access, log));
}

#[tokio::test]
#[ignore = "requires root; run in an isolated filesystem"]
async fn root_personal_home_repairs_initially_root_owned_native_resources() {
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    };
    assert!(rustix::process::geteuid().is_root());
    let root = tempfile::tempdir().unwrap();
    let account = root.path().join("account");
    let profile = IdentityProfile::try_from(account.join(".dhttp/alice")).unwrap();
    std::fs::create_dir_all(profile.ssl_dir()).unwrap();
    for directory in ["log", "cache", "browser-only/ssl"] {
        std::fs::create_dir_all(account.join(".dhttp").join(directory)).unwrap();
    }
    for relative in [
        "log/error.log",
        "cache/catalogue",
        "browser-only/ssl/fullchain.crt",
        "browser-only/ssl/privkey.pem",
    ] {
        std::fs::write(
            account.join(".dhttp").join(relative),
            b"retained account data",
        )
        .unwrap();
    }
    std::fs::set_permissions(
        account.join(".dhttp/browser-only/ssl/privkey.pem"),
        std::fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    std::fs::write(
        profile.ssl_dir().join("fullchain.crt"),
        b"retained credentials",
    )
    .unwrap();
    let outside = root.path().join("outside");
    std::fs::write(&outside, b"untouched").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::create_dir_all(profile.join("file")).unwrap();
    symlink(&outside, profile.join("file/symlink")).unwrap();
    std::fs::hard_link(&outside, profile.join("file/hardlink")).unwrap();
    let outside_owner = outside.metadata().unwrap();
    let account_file = std::fs::File::open(&account).unwrap();
    rustix::fs::fchown(
        &account_file,
        Some(rustix::fs::Uid::from_raw(10001)),
        Some(rustix::fs::Gid::from_raw(10002)),
    )
    .unwrap();
    assert_eq!(profile.path().metadata().unwrap().uid(), 0);
    initialize_directories(&profile).unwrap();
    load_server_config(&profile).unwrap();
    let config =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    config.pragma_update(None, "journal_mode", "WAL").unwrap();
    crate::setup::config_database(
        &profile,
        &http::Method::PATCH,
        &http::Uri::from_static("/std/sys/listen"),
        Some(serde_json::json!({"listen":"external"})),
    )
    .unwrap();
    let access = load_access(&profile, &SubjectId::parse(&"a".repeat(64)).unwrap())
        .await
        .unwrap();
    let mut log = open_access_log(&profile).unwrap();
    writeln!(log, "owned access log").unwrap();
    cache_ocsp(&profile, b"owned cached response").unwrap();
    for relative in [
        "",
        ".volume",
        ".volume/sys",
        "file",
        "ssl",
        "ssl/fullchain.crt",
        crate::setup::IDENTITY_DATABASE,
        "log/access.log",
    ] {
        let metadata = profile.join(relative).metadata().unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (10001, 10002),
            "{relative}"
        );
    }
    for service in ["setting", "pkg", "access", "contact"] {
        for name in ["database-wal", "database-shm", "database-journal"] {
            let path = profile.join(format!(".volume/sys/{service}/{name}"));
            if let Ok(metadata) = path.metadata() {
                assert_eq!(
                    (metadata.uid(), metadata.gid()),
                    (10001, 10002),
                    "{}",
                    path.display()
                );
            }
        }
    }
    for relative in [
        "log",
        "cache",
        "browser-only",
        "browser-only/ssl",
        "log/error.log",
        "cache/catalogue",
        "browser-only/ssl/fullchain.crt",
        "browser-only/ssl/privkey.pem",
    ] {
        let path = account.join(".dhttp").join(relative);
        let metadata = path.metadata().unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (10001, 10002),
            "{relative}"
        );
        if metadata.is_file() {
            assert_eq!(std::fs::read(path).unwrap(), b"retained account data");
        }
    }
    assert_eq!(
        account
            .join(".dhttp/browser-only/ssl/privkey.pem")
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o400
    );
    let metadata = profile.ocsp_path().metadata().unwrap();
    assert_eq!((metadata.uid(), metadata.gid()), (10001, 10002));
    let metadata = account.join(".dhttp").metadata().unwrap();
    assert_eq!((metadata.uid(), metadata.gid()), (10001, 10002));
    let metadata = outside.metadata().unwrap();
    assert_eq!(
        (metadata.uid(), metadata.gid()),
        (outside_owner.uid(), outside_owner.gid())
    );
    assert_eq!(metadata.permissions().mode() & 0o777, 0o640);
    assert_eq!(std::fs::read(outside).unwrap(), b"untouched");
    drop((config, access, log));
}

#[test]
fn obsolete_directories_and_public_files_are_left_in_place() {
    let root = tempfile::tempdir().unwrap();
    for legacy in ["libs", "apps", "logs"] {
        let profile = IdentityProfile::try_from(root.path().join(legacy)).unwrap();
        let current = match legacy {
            "libs" => "lib",
            "apps" => "app",
            _ => "log",
        };
        std::fs::create_dir_all(profile.join(legacy)).unwrap();
        std::fs::create_dir(profile.join(current)).unwrap();
        std::fs::write(profile.join(legacy).join("old"), b"old resource").unwrap();
        std::fs::write(profile.join(current).join("new"), b"new resource").unwrap();
        initialize_directories(&profile).unwrap();
        assert_eq!(
            std::fs::read(profile.join(legacy).join("old")).unwrap(),
            b"old resource"
        );
        assert_eq!(
            std::fs::read(profile.join(current).join("new")).unwrap(),
            b"new resource"
        );
    }
    let profile = profile(root.path(), "public-conflict");
    std::fs::create_dir_all(profile.join("app/notes/public")).unwrap();
    std::fs::write(profile.join("app/notes/public/index.html"), b"legacy page").unwrap();
    std::fs::write(profile.join("app/notes/index.html"), b"installed page").unwrap();
    initialize_directories(&profile).unwrap();
    assert_eq!(
        std::fs::read(profile.join("app/notes/public/index.html")).unwrap(),
        b"legacy page"
    );
    assert_eq!(
        std::fs::read(profile.join("app/notes/index.html")).unwrap(),
        b"installed page"
    );
}

#[cfg(unix)]
#[test]
fn ownership_traversal_preserves_permissions_and_skips_links_outside_the_identity() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path(), "owner");
    std::fs::create_dir_all(profile.join("app/notes/assets")).unwrap();
    std::fs::write(profile.join("app/notes/assets/app.js"), b"static asset").unwrap();
    std::fs::write(profile.join("lib/std/notes.wasm"), b"component").unwrap();
    std::fs::set_permissions(
        profile.join("lib/std/notes.wasm"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let external = root.path().join("external");
    std::fs::write(&external, b"outside identity").unwrap();
    std::fs::hard_link(&external, profile.join("app/linked-file")).unwrap();
    symlink(&external, profile.join("app/external-link")).unwrap();
    symlink(
        root.path().join("absent-directory"),
        profile.join("lib/dangling-link"),
    )
    .unwrap();
    let before = external.metadata().unwrap();
    let identity = std::fs::File::open(profile.path()).unwrap();
    let owner = identity.metadata().unwrap();
    for _ in 0..2 {
        crate::fs::repair_ownership(&identity, &owner).unwrap();
        let component = profile.join("lib/std/notes.wasm").metadata().unwrap();
        assert_eq!(
            (component.uid(), component.gid()),
            (owner.uid(), owner.gid())
        );
        assert_eq!(component.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::read(profile.join("app/notes/assets/app.js")).unwrap(),
            b"static asset"
        );
        assert!(
            profile
                .join("lib/dangling-link")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let after = external.metadata().unwrap();
        assert_eq!(
            (
                after.ino(),
                after.nlink(),
                after.uid(),
                after.gid(),
                after.mode()
            ),
            (
                before.ino(),
                before.nlink(),
                before.uid(),
                before.gid(),
                before.mode()
            )
        );
        assert_eq!(std::fs::read(&external).unwrap(), b"outside identity");
    }
}

#[cfg(unix)]
#[test]
fn ownership_traversal_preserves_another_identity_sqlite_lock() {
    use rusqlite::{Connection, Error, ErrorCode, OpenFlags};

    const PROBE: &str = "PISHOO_TEST_OWNERSHIP_LOCK_DATABASE";
    if let Some(path) = std::env::var_os(PROBE) {
        let connection =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        connection.busy_timeout(std::time::Duration::ZERO).unwrap();
        assert!(matches!(
            connection.execute_batch("BEGIN IMMEDIATE"),
            Err(Error::SqliteFailure(error, _)) if error.code == ErrorCode::DatabaseBusy
        ));
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("bob/.volume/std/sample");
    std::fs::create_dir_all(&data).unwrap();
    let path = data.join("database");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE retained(value);
             BEGIN IMMEDIATE;
             INSERT INTO retained VALUES ('retained');",
        )
        .unwrap();
    let assert_locked = || {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "server::tests::initialization::ownership_traversal_preserves_another_identity_sqlite_lock",
            ])
            .env(PROBE, &path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
    };
    assert_locked();
    let home = std::fs::File::open(root.path()).unwrap();
    crate::fs::repair_ownership(&home, &home.metadata().unwrap()).unwrap();
    assert_locked();
    connection.execute_batch("COMMIT").unwrap();
    let retained: String = connection
        .query_row("SELECT value FROM retained", [], |row| row.get(0))
        .unwrap();
    assert_eq!(retained, "retained");
}
