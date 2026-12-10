use access_control::SubjectId;

use super::*;

#[test]
#[ignore = "requires root; run in an isolated filesystem"]
fn root_initialization_repairs_identity_directories_and_existing_packages() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    assert!(rustix::process::geteuid().is_root());
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join(".dhttp");
    let profile = IdentityProfile::try_from(home.join("alice")).unwrap();
    std::fs::create_dir_all(profile.path()).unwrap();
    let sibling = home.join("bob");
    std::fs::create_dir(&sibling).unwrap();
    let root = std::fs::File::open(profile.path()).unwrap();
    rustix::fs::fchown(
        &root,
        Some(rustix::fs::Uid::from_raw(10001)),
        Some(rustix::fs::Gid::from_raw(10002)),
    )
    .unwrap();

    let outside = temp.path().join("outside");
    std::fs::write(&outside, b"untouched").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o640)).unwrap();
    initialize_directories(&profile).unwrap();
    let installed = profile.join("app/index.html");
    std::fs::write(&installed, b"installed page").unwrap();
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::hard_link(&outside, profile.join("lib/hardlink")).unwrap();
    symlink(&outside, profile.join("app/symlink")).unwrap();

    for directory in [
        "",
        ".volume",
        ".volume/sys",
        ".volume/std",
        "file",
        "lib",
        "lib/std",
        "app",
        "log",
    ] {
        let metadata = profile.join(directory).metadata().unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (10001, 10002),
            "{directory}"
        );
    }
    initialize_directories(&profile).unwrap();
    assert_eq!(installed.metadata().unwrap().uid(), 0);
    assert_eq!(
        installed.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::read(installed).unwrap(), b"installed page");
    assert_eq!(
        std::fs::read_link(profile.join("app/symlink")).unwrap(),
        outside
    );
    assert_eq!(
        profile.join("lib/hardlink").metadata().unwrap().ino(),
        outside.metadata().unwrap().ino()
    );
    assert_eq!(outside.metadata().unwrap().uid(), 0);
    assert_eq!(
        outside.metadata().unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(std::fs::read(outside).unwrap(), b"untouched");
    assert_eq!(home.metadata().unwrap().uid(), 0);
    assert_eq!(sibling.metadata().unwrap().uid(), 0);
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
