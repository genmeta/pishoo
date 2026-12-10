//! The installed package and dependency rows in the identity database.
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};

use super::{files, package_name};
use crate::{Error, Result, identity::IdentityProfile, setup::open_config};

const FULL_ID: &str = "coalesce(author||'/'||name,name)";

pub(super) fn check_dependencies(db: &Connection) -> Result<()> {
    let mismatch = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM package_dependency d
         LEFT JOIN package p ON p.name=d.dependency_name
         WHERE p.name IS NULL OR p.version<>d.version
            OR (d.expected_author IS NOT NULL AND p.author IS NOT d.expected_author))",
        [],
        |row| row.get::<_, bool>(0),
    )?;
    if mismatch {
        return Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            status: http::StatusCode::CONFLICT,
        });
    }
    Ok(())
}

pub(super) fn save_package(
    db: &Connection,
    id: &str,
    metadata: &Value,
    requested: bool,
) -> Result<()> {
    let (author, name) = id.split_once('/').ok_or_else(files::expanded_error)?;
    let version = metadata["version"]
        .as_str()
        .ok_or_else(files::expanded_error)?;
    let display = json!({
        "title":metadata["title"],"description":metadata["description"],
        "license":metadata["license"],"repository":metadata["repository"],
    });
    db.execute(
        "INSERT INTO package (name,author,version,has_lib,has_app,is_root,meta_json,author_subject,package_sha256,signer_fp,installed_at,updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,unixepoch(),unixepoch())
         ON CONFLICT (name) DO UPDATE SET author=excluded.author,version=excluded.version,has_lib=excluded.has_lib,has_app=excluded.has_app,
          is_root=max(package.is_root,excluded.is_root),meta_json=excluded.meta_json,author_subject=excluded.author_subject,
          package_sha256=excluded.package_sha256,signer_fp=excluded.signer_fp,updated_at=excluded.updated_at",
        params![name, author, version, metadata["has_lib"].as_bool(), metadata["has_app"].as_bool(),
            requested, display.to_string(), metadata["author_owner_hash"].as_str(),
            metadata["package_sha256"].as_str(), metadata["signer_leaf_fingerprint_sha256"].as_str()],
    )?;
    Ok(())
}

pub(super) fn save_dependencies(db: &Connection, id: &str, metadata: &Value) -> Result<()> {
    let name = package_name(id);
    db.execute(
        "DELETE FROM package_dependency WHERE package_name=?1",
        [name],
    )?;
    for dependency in metadata["dependencies"].as_array().into_iter().flatten() {
        let target = dependency["name"]
            .as_str()
            .ok_or_else(files::expanded_error)?;
        let version = dependency["version"]
            .as_str()
            .ok_or_else(files::expanded_error)?;
        let author = dependency["author"].as_str();
        // Report an incomplete graph explicitly before the SQL foreign key handles corruption.
        if !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM package WHERE name=?1)",
            [target],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(Error::PackagePolicy {
                code: "dependency_unavailable",
                status: http::StatusCode::CONFLICT,
            });
        }
        db.execute(
            "INSERT INTO package_dependency VALUES (?1,?2,?3,?4)",
            params![name, target, version, author],
        )?;
    }
    Ok(())
}

pub(super) fn package_document(db: &Connection, name: &str) -> Result<Value> {
    let mut value = db
        .query_row(
            "SELECT json_patch(meta_json,json_object('id',coalesce(author||'/'||name,name),
          'name',name,'author',author,'version',version,'author_owner_hash',author_subject,
          'package_sha256',package_sha256,'signer_leaf_fingerprint_sha256',signer_fp,
          'installed_at',installed_at,'upgraded_at',updated_at))
          ,has_lib,has_app,is_root FROM package WHERE name=?1",
            [name],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()?
        .map(|(doc, lib, app, root)| {
            let mut doc: Value =
                serde_json::from_str(&doc).expect("package document is valid JSON");
            if doc["title"].is_null() {
                doc["title"] = name.into();
            }
            doc["endpoints"] = json!([]);
            doc["has_lib"] = lib.into();
            doc["has_app"] = app.into();
            doc["is_root"] = root.into();
            if app {
                doc["entry"] = "/".into();
            }
            doc
        })
        .ok_or(Error::RouteNotFound)?;
    let mut statement = db.prepare(
        "SELECT p.name,coalesce(d.expected_author,p.author),d.version FROM package_dependency d
         JOIN package p ON d.dependency_name=p.name WHERE d.package_name=?1 ORDER BY p.name",
    )?;
    let dependencies = statement.query_map([name], |row| Ok(json!({
        "name":row.get::<_, String>(0)?,"author":row.get::<_,Option<String>>(1)?,"version":row.get::<_,String>(2)?,
    })))?.collect::<rusqlite::Result<Vec<_>>>()?;
    value["dependencies"] = dependencies.into();
    Ok(value)
}

pub(super) fn package_documents(db: &Connection) -> Result<Vec<Value>> {
    let mut statement = db.prepare("SELECT name FROM package ORDER BY name")?;
    let names = statement.query_map([], |row| row.get::<_, String>(0))?;
    names.map(|name| package_document(db, &name?)).collect()
}

pub(crate) fn installed_packages(profile: &IdentityProfile, id: Option<&str>) -> Result<Value> {
    let mut conn = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = conn.transaction()?;
    if let Some(id) = id {
        let doc = package_document(&tx, package_name(id))?;
        if doc["id"] != id {
            return Err(Error::RouteNotFound);
        }
        Ok(doc)
    } else {
        Ok(package_documents(&tx)?.into())
    }
}

pub(super) fn dependents(db: &Connection, name: &str) -> Result<Vec<(String, String)>> {
    let mut statement = db.prepare(&format!(
        "SELECT {FULL_ID},version FROM package WHERE name IN
         (SELECT package_name FROM package_dependency WHERE dependency_name=?1) ORDER BY name"
    ))?;
    Ok(statement
        .query_map([name], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}
