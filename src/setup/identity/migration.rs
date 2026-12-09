//! Import released host data through independent SQLite connections.
use std::{io::ErrorKind, path::Path};

use rusqlite::{Connection, OpenFlags, params_from_iter, types::Value};

use super::{connect, real_directory};
use crate::Result;

const DIRECTORIES: [&str; 4] = ["setting", "pkg", "access", "contact"];

pub(super) fn legacy_directories(sys: &Path) -> Result<Vec<&'static str>> {
    let mut directories = Vec::new();
    for directory in DIRECTORIES {
        let path = sys.join(directory);
        let database =
            real_directory(&path).and_then(|_| Ok(path.join("database").symlink_metadata()?));
        match database {
            Ok(metadata) if metadata.is_file() => directories.push(directory),
            Ok(_) => {
                return Err(crate::Error::InvalidConfig(format!(
                    "legacy {directory} database must be a regular file"
                )));
            }
            Err(crate::Error::Io(error)) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(directories)
}

pub(super) fn import(sys: &Path, destination: &Connection) -> Result<()> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY;
    let settings = connect(&sys.join("setting/database"), flags)?;
    copy(
        &settings,
        destination,
        "SELECT key,value FROM setting",
        "INSERT INTO setting VALUES (?1,?2)",
    )?;
    copy(
        &settings,
        destination,
        "SELECT location,proxy_pass FROM proxy_location",
        "INSERT INTO proxy_location VALUES (?1,?2)",
    )?;
    if let Some(source) = open_optional(&sys.join("pkg/database"))? {
        import_packages(&source, destination)?;
    }
    if let Some(source) = open_optional(&sys.join("access/database"))? {
        import_access(&source, destination)?;
    }
    if let Some(source) = open_optional(&sys.join("contact/database"))?
        && source.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='contact_entries')",
            [], |row| row.get::<_, bool>(0),
        )?
    {
        copy(
            &source,
            destination,
            "SELECT name,lower(bound_subject),alias,'','active','{}','{}',NULL,created_at,updated_at FROM contact_entries",
            "INSERT INTO contact (name,subject_id,alias,description,status,requests_json,offers_json,expired_after,created_at,updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(name) DO NOTHING",
        )?;
    }
    Ok(())
}

fn import_packages(source: &Connection, destination: &Connection) -> Result<()> {
    copy(
        source, destination,
        "SELECT p.name,p.author,p.version,p.has_lib,p.has_app,
          EXISTS(SELECT 1 FROM package_root r WHERE r.name=p.name AND r.version=p.version),
          json_object('title',p.title,'description',p.description,'license',p.license,'repository',p.repository),
          p.author_owner_hash,p.package_sha256,p.signer_leaf_fingerprint_sha256,
          coalesce(p.installed_at,0),coalesce(p.upgraded_at,p.installed_at,0)
          FROM package p JOIN package_active a ON a.name=p.name AND a.version=p.version",
        "INSERT INTO package VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
    )?;
    copy(
        source, destination,
        "SELECT d.package_name,d.dependency_name,d.version,d.expected_author FROM package_dependency d
         JOIN package_active a ON a.name=d.package_name AND a.version=d.package_version",
        "INSERT INTO package_dependency VALUES (?1,?2,?3,?4)",
    )?;
    let incompatible: bool = destination.query_row(
        "SELECT EXISTS(SELECT 1 FROM package_dependency d JOIN package p ON p.name=d.dependency_name
         WHERE p.version<>d.version OR (d.expected_author IS NOT NULL AND p.author IS NOT d.expected_author))",
        [], |row| row.get(0),
    )?;
    if incompatible {
        return Err(crate::Error::InvalidConfig(
            "legacy active packages require conflicting versions or publishers".into(),
        ));
    }
    Ok(())
}

fn import_access(source: &Connection, destination: &Connection) -> Result<()> {
    copy(source, destination,
        "SELECT name,CASE WHEN length(subject_id)=32 THEN lower(hex(subject_id)) ELSE lower(CAST(subject_id AS TEXT)) END,
         alias,coalesce(description,''),CASE status WHEN 0 THEN 'applicant' WHEN 2 THEN 'active' WHEN 5 THEN 'rejected' ELSE 'expired' END,
         coalesce(requests,'{}'),coalesce(offers,'{}'),expired_after,created_at,updated_at FROM contacts",
        "INSERT INTO contact (name,subject_id,alias,description,status,requests_json,offers_json,expired_after,created_at,updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")?;
    copy(
        source,
        destination,
        "SELECT id,grantee,method,CASE WHEN api='/' THEN '/' ELSE rtrim(api,'/') END,effect,created_at,updated_at FROM access_rules",
        "INSERT INTO access_rule VALUES (?1,?2,?3,?4,?5,?6,?7)",
    )?;
    copy(source, destination,
        "SELECT id,visitor,
         CASE WHEN length(visitor_sid)=32 THEN lower(hex(visitor_sid)) ELSE lower(CAST(visitor_sid AS TEXT)) END,
         method,CASE WHEN api='/' THEN '/' ELSE rtrim(api,'/') END,
         CASE stage WHEN 0 THEN 'pending' WHEN 1 THEN 'allowed' WHEN 2 THEN 'denied' ELSE 'expired' END,
         remember,decided_at,grant_expires_at,consumed_at,invalidated_at,reason,expired_after,created_at,updated_at FROM access_reviews",
        "INSERT INTO access_review (id,visitor,visitor_sid,method,api,stage,remember,
         decided_at,grant_expires_at,consumed_at,invalidated_at,reason,expired_after,created_at,updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)")?;
    let has_sequence = source.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='sqlite_sequence')",
        [],
        |row| row.get::<_, bool>(0),
    )?;
    if has_sequence {
        let sequence = source.query_row(
            "SELECT coalesce(max(seq),0) FROM sqlite_sequence WHERE name='access_reviews'",
            [],
            |row| row.get::<_, i64>(0),
        )?;
        destination.execute(
            "UPDATE sqlite_sequence SET seq=max(seq,?1) WHERE name='access_review'",
            [sequence],
        )?;
        destination.execute("INSERT INTO sqlite_sequence(name,seq) SELECT 'access_review',?1 WHERE ?1>0 AND NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='access_review')", [sequence])?;
    }
    Ok(())
}

pub(super) fn open_optional(path: &Path) -> Result<Option<Connection>> {
    match connect(path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(connection) => Ok(Some(connection)),
        Err(crate::Error::Io(error)) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn copy(source: &Connection, destination: &Connection, select: &str, insert: &str) -> Result<()> {
    let mut read = source.prepare(select)?;
    let mut write = destination.prepare(insert)?;
    let columns = read.column_count();
    let mut rows = read.query([])?;
    while let Some(row) = rows.next()? {
        let values = (0..columns)
            .map(|index| row.get::<_, Value>(index))
            .collect::<rusqlite::Result<Vec<_>>>()?;
        write.execute(params_from_iter(values))?;
    }
    Ok(())
}
