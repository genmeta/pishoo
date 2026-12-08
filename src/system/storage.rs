//! Device-wide authority. Certificate owner hashes bind names to their owners.
use std::{path::Path, sync::Arc};

use access_control::Visitor;
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::Mutex;

use crate::{Error, Result, identity::IdentityHome};

pub(crate) fn open(home: &IdentityHome) -> Result<Arc<Mutex<Connection>>> {
    private_directory(&home.join(".system"))?;
    use std::os::unix::fs::OpenOptionsExt;

    let path = home.join(".system").canonicalize()?.join("database");
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    crate::fs::secure_database_files(&std::fs::File::open(path.parent().unwrap())?)?;
    let mut db = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version == 0 {
        let objects: i64 = tx.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
        if objects != 0 {
            return Err(Error::InvalidConfig("unrecognized system database".into()));
        }
        tx.execute_batch(include_str!("schema.sql"))?;
    } else {
        if version == 1 {
            tx.execute_batch(include_str!("migrations/v2_unify_administrators.sql"))?;
        }
        if matches!(version, 1 | 2) {
            tx.execute_batch(include_str!("migrations/v3_text_subject_id.sql"))?;
        } else if version != 3 {
            return Err(Error::InvalidConfig(format!(
                "unsupported system database version {version}"
            )));
        }
    }
    tx.prepare("SELECT name,subject_id FROM administrator LIMIT 0")?;
    tx.prepare("SELECT name,subject_id,phase FROM managed_user LIMIT 0")?;
    tx.prepare("SELECT id,first_administrator FROM device LIMIT 0")?;
    let integrity: String = tx.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if integrity != "ok" {
        return Err(Error::InvalidConfig(integrity));
    }
    tx.commit()?;
    crate::fs::secure_database_files(&std::fs::File::open(home.join(".system"))?)?;
    Ok(Arc::new(Mutex::new(db)))
}

pub(super) fn private_directory(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    if !path.symlink_metadata()?.file_type().is_dir() {
        return Err(Error::InvalidConfig(
            "system directory must be a real directory".into(),
        ));
    }
    Ok(())
}

pub(super) fn conflict(code: &'static str) -> Error {
    Error::PackagePolicy {
        code,
        status: http::StatusCode::CONFLICT,
    }
}

pub(super) fn canonical(name: &str) -> Result<String> {
    crate::identity::normalize_name(name)
        .ok_or_else(|| Error::BadRequest("invalid identity name".into()))
}

/// Callers commit the insertion and binding check in their write transaction.
pub(super) fn put_admin(db: &Connection, name: &str, subject: &str) -> Result<()> {
    db.execute(
        "INSERT INTO administrator(name,subject_id) VALUES(?1,?2) ON CONFLICT(name) DO NOTHING",
        params![name, subject],
    )?;
    let bound: String = db.query_row(
        "SELECT subject_id FROM administrator WHERE name=?1",
        [name],
        |row| row.get(0),
    )?;
    if bound != subject {
        return Err(conflict("administrator_owner_changed"));
    }
    Ok(())
}

pub(super) fn device_initialized(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM device WHERE id=1)",
        [],
        |row| row.get(0),
    )?)
}

/// The durable first registration prevents a revoked administrator from being re-enrolled.
pub(super) fn register_first_administrator(db: &Connection, owner: &Visitor) -> Result<()> {
    if device_initialized(db)? {
        return Ok(());
    }
    let existing: Option<String> = db
        .query_row(
            "SELECT name FROM administrator ORDER BY name LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let first = if let Some(name) = existing {
        name
    } else {
        put_admin(db, owner.name(), owner.subject_id().as_str())?;
        owner.name().to_owned()
    };
    db.execute(
        "INSERT INTO device(id,first_administrator) VALUES(1,?1)",
        [first],
    )?;
    Ok(())
}

pub(super) fn administrator(db: &Connection, visitor: &Visitor) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM administrator WHERE name=?1 AND subject_id=?2)",
        params![visitor.name(), visitor.subject_id().as_str()],
        |r| r.get(0),
    )?)
}

/// The target is the verified local endpoint serving the request.
pub(super) fn authorize(db: &Connection, target: &Visitor, visitor: &Visitor) -> Result<()> {
    if !administrator(db, target)? || !administrator(db, visitor)? {
        return Err(Error::Denied);
    }
    Ok(())
}
