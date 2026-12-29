//! v4 -> v5 -> v6. The caller holds the identity lock and a single write transaction.
use super::{Connection, Error, Result};
use crate::package;
use rusqlite::Transaction;

pub(super) const NETWORK_SCHEMA: &str = include_str!("../sql/migrations/v6_package_network.sql");

fn invalid() -> Error {
    Error::InvalidConfig("unrecognized or inconsistent package schema".into())
}

fn objects(db: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut query = db.prepare(
        "SELECT type,name,tbl_name FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name",
    )?;
    Ok(query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

// 0.9.4 imported only the active release, even when a caller pinned a
// historical one. Preserve that exact pin. The loader isolates the caller
// until its provider is installed. New installs still check the full graph.
fn migrate_pins_and_check_catalog(db: &Connection) -> Result<()> {
    let catalog = package::catalog(db)?;
    let conflict = || package::conflict("dependency_version_conflict");
    for caller in catalog.registrations() {
        if !package::release_version(caller.version.as_str()) {
            return Err(conflict());
        }
        for (name, (id, requirement)) in caller.runtime_dependencies() {
            let provider = catalog
                .active(&name)
                .ok_or_else(|| package::conflict("dependency_unavailable"))?;
            // 0.9.3 and 0.9.4 stored only concrete dependency versions.
            if provider.id != id
                || !package::release_version(&requirement)
                || (provider.version.as_str() != requirement && !provider.has_bound_publisher())
            {
                return Err(conflict());
            }
        }
    }
    db.execute("UPDATE package_dependency SET version='='||version", [])?;
    Ok(())
}

fn check_source(db: &Connection, version: i64) -> Result<()> {
    let expected = Connection::open_in_memory()?;
    // Validate the source against the ACL objects shipped with v4/v5.
    expected.execute_batch(include_str!("../sql/migrations/v4_access.sql"))?;
    expected.execute_batch(include_str!("../sql/identity.sql"))?;
    let tables: &[&str] = match version {
        4 => {
            expected.execute_batch(include_str!("../sql/migrations/v4_package.sql"))?;
            &["package", "package_dependency"]
        }
        5 => {
            expected.execute_batch(include_str!("../sql/package.sql"))?;
            &["package", "package_dependency", "package_release"]
        }
        _ => return Err(invalid()),
    };
    // The caller owns a fresh connection with foreign keys enabled. Reject
    // unknown objects and references that could cascade when dropping v4.
    if objects(db)? != objects(&expected)?
        || version == 4
            && db
                .prepare(
                    r#"SELECT 1 FROM sqlite_schema s, pragma_foreign_key_list(s.name) fk
               WHERE s.type='table' AND s.name!='package_dependency'
               AND fk."table" IN ('package','package_dependency')"#,
                )?
                .exists([])?
    {
        return Err(invalid());
    }
    for table in tables {
        let ddl = |db: &Connection| {
            db.query_row(
                "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?1",
                [table],
                |r| r.get::<_, String>(0),
            )
        };
        if ddl(db)?
            .split_whitespace()
            .ne(ddl(&expected)?.split_whitespace())
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn split_releases(db: &Transaction<'_>) -> Result<()> {
    db.execute_batch(
        "ALTER TABLE package RENAME TO old_package;
         ALTER TABLE package_dependency RENAME TO old_dependency;",
    )?;
    db.execute_batch(include_str!("../sql/package.sql"))?;
    db.execute_batch(include_str!("../sql/migrations/v5_package_releases.sql"))?;
    // Primary keys make both projections unique. Equal counts and no
    // missing source row establish equality in both directions.
    for (old, projection) in [
        (
            "old_package",
            "SELECT p.name,p.author,r.version,r.has_lib,r.has_app,p.is_root,r.meta_json,p.author_subject,r.package_sha256,r.signer_fp,p.installed_at,r.updated_at FROM package p JOIN package_release r ON p.name=r.name AND p.default_version=r.version AND p.installed_at=r.installed_at",
        ),
        (
            "old_dependency",
            "SELECT d.package_name,d.dependency_name,d.version,d.expected_author FROM package_dependency d JOIN old_package p ON p.name=d.package_name AND p.version=d.package_version",
        ),
    ] {
        let query = format!(
            "WITH copied AS ({projection}) SELECT
            (SELECT count(*) FROM {old})=(SELECT count(*) FROM copied)
            AND NOT EXISTS(SELECT * FROM {old} EXCEPT SELECT * FROM copied)"
        );
        if !db.query_row(&query, [], |r| r.get::<_, bool>(0))? {
            return Err(invalid());
        }
    }
    db.execute_batch("DROP TABLE old_dependency; DROP TABLE old_package;")?;
    Ok(())
}

pub(super) fn upgrade(db: &Transaction<'_>, version: i64) -> Result<()> {
    check_source(db, version)?;
    access_control::init_schema(db)?;
    if version == 4 {
        split_releases(db)?;
    }
    db.execute_batch(NETWORK_SCHEMA)?;
    if version == 4 {
        migrate_pins_and_check_catalog(db)?;
    }
    if db.prepare("PRAGMA foreign_key_check")?.exists([])?
        || db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? != "ok"
    {
        return Err(invalid());
    }
    Ok(())
}
