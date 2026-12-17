use std::{
    fs::{DirBuilder, File},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use rustix::fs::{FlockOperation, Mode, OFlags};

use crate::{Error, Result, identity::IdentityProfile};

mod migration;
mod releases;
mod runtime;

pub(crate) const IDENTITY_DATABASE: &str = ".volume/sys/database";
pub(crate) const LEGACY_SETTING: &str = ".volume/sys/setting/database";
const SCHEMA_VERSION: i64 = 5;
const V2_PERMISSION_CATALOG: &str = include_str!("sql/migrations/v2_permission_catalog.sql");
const V3_CONTACT_APPLICATION_STATUS: &str =
    include_str!("sql/migrations/v3_contact_application_status.sql");
const V4_CONTACT_WITHOUT_APPLICATION_ID: &str =
    include_str!("sql/migrations/v4_contact_without_application_id.sql");

pub(super) fn has_host_config(profile: &IdentityProfile) -> Result<bool> {
    // The old config.db marker enables initialization of a disabled database.
    // Its contents are left on disk, outside the released settings migration.
    Ok(profile.join(IDENTITY_DATABASE).try_exists()?
        || profile.join(LEGACY_SETTING).try_exists()?
        || profile.join("db/config.db").try_exists()?)
}

pub(crate) fn initialize_config(profile: &IdentityProfile) -> Result<()> {
    let database = profile.join(IDENTITY_DATABASE);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(profile.path())?;
    let root = real_directory(profile.path())?;
    rustix::fs::flock(&root, FlockOperation::LockExclusive).map_err(std::io::Error::from)?;
    if database.try_exists()? {
        let conn = connect_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        // The read-only probe avoids taking a write lock on normal startup.
        // Choose migrations from the version in the write transaction.
        if schema_version(&conn)? != SCHEMA_VERSION {
            drop(conn);
            let mut conn = connect_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            match schema_version(&tx)? {
                version @ 1..=4 => {
                    if version == 1 {
                        tx.execute_batch(V2_PERMISSION_CATALOG)?;
                    }
                    if version <= 2 {
                        tx.execute_batch(V3_CONTACT_APPLICATION_STATUS)?;
                    }
                    if version <= 3 {
                        tx.execute_batch(V4_CONTACT_WITHOUT_APPLICATION_ID)?;
                    }
                    releases::upgrade(&tx)?;
                }
                version => require_version(version)?,
            }
            tx.commit()?;
        }
        return finish_legacy_migration(profile, &root, database.parent().unwrap());
    }

    for name in [".volume", ".volume/sys"] {
        let path = profile.join(name);
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => crate::fs::inherit_owner(&real_directory(&path)?, &root.metadata()?)?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                real_directory(&path)?;
            }
            Err(error) => return Err(error.into()),
        }
    }

    let sys = database.parent().unwrap();
    let legacy = profile.join(LEGACY_SETTING).try_exists()?;
    if !legacy && !migration::legacy_directories(sys)?.is_empty() {
        return Err(Error::InvalidConfig(
            "missing legacy settings database".into(),
        ));
    }
    let staged = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o600))
        .tempfile_in(sys)?;
    let mut conn = connect(staged.path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    let tx = conn.transaction()?;
    access_control::init_schema(&tx)?;
    tx.execute_batch(include_str!("sql/identity.sql"))?;
    tx.execute_batch(include_str!("sql/package.sql"))?;
    if legacy {
        migration::import(sys, profile.name(), &tx)?;
        tx.execute_batch(V2_PERMISSION_CATALOG)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    } else {
        tx.execute_batch(
            "INSERT INTO access_rule (grantee,method,api,effect,created_at,updated_at) VALUES
             ('**','POST','/std/contact','allow',unixepoch(),unixepoch()),
             ('**','GET','/std/acl/review','allow',unixepoch(),unixepoch()),
             ('*?','GET','/std/acl/permission/list','allow',unixepoch(),unixepoch()),
             ('*?','GET','/std/profile','allow',unixepoch(),unixepoch());
             INSERT INTO access_rule (grantee,method,api,effect,created_at,updated_at)
             VALUES ('*?','GET','/std/acl/review/list','deny',unixepoch(),unixepoch());",
        )?;
        tx.execute(
            "INSERT INTO access_rule (grantee,method,api,effect,created_at,updated_at)
             VALUES (?1,'GET','/std/acl/review/list','allow',unixepoch(),unixepoch())",
            [profile.name()],
        )?;
    }
    tx.commit()?;
    conn.close().map_err(|(_, error)| error)?;
    crate::fs::inherit_owner(staged.as_file(), &root.metadata()?)?;
    staged.as_file().sync_all()?;

    staged
        .persist_noclobber(&database)
        .map_err(|error| error.error)?;
    real_directory(sys)?.sync_all()?;

    finish_legacy_migration(profile, &root, sys)
}

fn finish_legacy_migration(profile: &IdentityProfile, root: &File, sys: &Path) -> Result<()> {
    let directories = migration::legacy_directories(sys)?;
    if directories.is_empty() {
        return Ok(());
    }
    let archive = sys.join(".legacy-backup-identity-v1");
    match DirBuilder::new().mode(0o700).create(&archive) {
        Ok(()) => real_directory(sys)?.sync_all()?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let folder = real_directory(&archive)?;
    crate::fs::inherit_owner(&folder, &root.metadata()?)?;
    // Keep the legacy package catalog in place until every runtime move is
    // complete. On restart the planner sees only the remaining source files.
    let moves = runtime::package_moves(profile.path(), sys, &archive)?
        .into_iter()
        .chain(
            directories
                .into_iter()
                .map(|name| (sys.join(name), archive.join(name))),
        );
    for (from, to) in moves {
        crate::package::move_identity_resource(
            root,
            from.strip_prefix(profile.path())
                .expect("migration source is inside its identity"),
            to.strip_prefix(profile.path())
                .expect("migration target is inside its identity"),
        )?;
    }
    folder.sync_all()?;
    real_directory(sys)?.sync_all()?;
    Ok(())
}

pub(crate) fn open_config(profile: &IdentityProfile, flags: OpenFlags) -> Result<Connection> {
    let conn = connect_config(profile, flags)?;
    require_version(schema_version(&conn)?)?;
    Ok(conn)
}

fn connect_config(profile: &IdentityProfile, flags: OpenFlags) -> Result<Connection> {
    for relative in [".volume", ".volume/sys"] {
        real_directory(&profile.join(relative))?;
    }
    let sys = real_directory(&profile.join(".volume/sys"))?;
    crate::fs::secure_database_files(&sys)?;
    let conn = connect(&profile.join(IDENTITY_DATABASE), flags)?;
    crate::fs::secure_database_files(&sys)?;
    Ok(conn)
}

fn schema_version(conn: &Connection) -> Result<i64> {
    Ok(conn.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

// Older gmutils also sends --init when reading listen state. A query or
// discovery of a disabled v4 profile must not upgrade its package catalog.
pub(crate) fn legacy_listen(profile: &IdentityProfile) -> Result<Option<String>> {
    if !profile.join(IDENTITY_DATABASE).try_exists()? {
        return Ok(None);
    }
    let mut db = connect_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    if schema_version(&tx)? == 4 {
        return super::read_listen(&tx).map(Some);
    }
    Ok(None)
}

fn require_version(version: i64) -> Result<()> {
    if version != SCHEMA_VERSION {
        return Err(Error::InvalidConfig(format!(
            "unsupported identity database schema {version}"
        )));
    }
    Ok(())
}

fn connect(path: &Path, flags: OpenFlags) -> Result<Connection> {
    if !path.symlink_metadata()?.file_type().is_file() {
        return Err(Error::InvalidConfig(format!(
            "{} must be a regular file",
            path.display()
        )));
    }
    let parent = path.parent().unwrap().canonicalize()?;
    let conn = Connection::open_with_flags(
        parent.join(path.file_name().unwrap()),
        flags | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(Duration::from_millis(3000))?;
    conn.pragma_update(None, "foreign_keys", true)?;
    Ok(conn)
}

fn real_directory(path: &Path) -> Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    Ok(File::from(fd))
}

#[cfg(test)]
#[path = "../../tests/unit/setup/identity.rs"]
mod tests;
