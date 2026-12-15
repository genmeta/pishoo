//! v4 -> v5. The caller holds the identity lock and a single write transaction.
use super::{Connection, Error, Result, schema_version};

fn invalid() -> Error {
    Error::InvalidConfig("unrecognized or inconsistent package schema".into())
}

fn objects(db: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut query=db.prepare("SELECT type,name,tbl_name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name")?;
    Ok(query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn upgrade(db: &Connection) -> Result<()> {
    let expected = Connection::open_in_memory()?;
    access_control::init_schema(&expected)?;
    expected.execute_batch(include_str!("../sql/identity.sql"))?;
    if db.is_autocommit() || schema_version(db)?!=4 || objects(db)?!=objects(&expected)?
        || db.query_row("SELECT NOT (SELECT foreign_keys FROM pragma_foreign_keys) OR EXISTS(SELECT 1 FROM pragma_foreign_key_check) OR EXISTS(SELECT 1 FROM sqlite_temp_schema) OR EXISTS(SELECT 1 FROM sqlite_schema, pragma_foreign_key_list(sqlite_schema.name) fk WHERE sqlite_schema.type='table' AND sqlite_schema.name!='package_dependency' AND fk.\"table\" IN ('package','package_dependency'))", [], |r|r.get::<_,bool>(0))? {
        return Err(invalid());
    }
    for table in ["package", "package_dependency"] {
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
    db.execute_batch(include_str!("../sql/migrations/v5_package_releases.sql"))?;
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
            AND NOT EXISTS(SELECT * FROM {old} EXCEPT SELECT * FROM copied)
            AND NOT EXISTS(SELECT * FROM copied EXCEPT SELECT * FROM {old})"
        );
        if !db.query_row(&query, [], |r| r.get::<_, bool>(0))? {
            return Err(invalid());
        }
    }
    db.execute_batch("DROP TABLE old_dependency; DROP TABLE old_package;")?;
    db.pragma_update(None, "user_version", 5)?;
    crate::package::checked_documents(db)?;
    if db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check) OR (SELECT count(*) FROM package)!=(SELECT count(*) FROM package_release)",[],|r|r.get::<_,bool>(0))?
        || db.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0))?!="ok" {
        return Err(invalid());
    }
    Ok(())
}
