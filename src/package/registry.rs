//! The installed package and dependency rows in the identity database.
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};

use super::{files, package_name};
use crate::{Error, Result, identity::IdentityProfile, setup::open_config};

const FULL_ID: &str = "coalesce(author||'/'||name,name)";

// The transaction must see the same final graph as preflight, including
// reverse edges from packages outside the request.
pub(crate) fn checked_documents(db: &Connection) -> Result<Vec<Value>> {
    let packages = package_documents(db)?;
    if crate::setup::multi_version(db)? {
        super::plan::validate_releases(&release_documents(db)?)?;
    } else {
        super::plan::validate(&packages, std::iter::empty())?;
    }
    Ok(packages)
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
    let mut display = json!({
        "title":metadata["title"],"description":metadata["description"],
        "license":metadata["license"],"repository":metadata["repository"],
    });
    if let Some(floor) = metadata.get("pishoo_version") {
        super::check_host(Some(floor))?;
        display["pishoo_version"] = floor.clone();
    }
    if crate::setup::multi_version(db)? {
        let owner = metadata["author_owner_hash"].as_str();
        let digest = metadata["package_sha256"].as_str();
        let old: Option<(String, Option<String>, Option<String>)> = db
            .query_row(
                "SELECT p.default_version,p.author_subject,p.author FROM package p WHERE name=?1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if let Some((previous, subject, publisher)) = old {
            if publisher.as_deref() != Some(author)
                || subject.as_deref() != owner
                || (previous != version && (owner.is_none() || digest.is_none()))
            {
                return Err(super::signing::policy(
                    "publisher_ownership_conflict",
                    http::StatusCode::CONFLICT,
                ));
            }
            if db.query_row("SELECT EXISTS(SELECT 1 FROM package_release WHERE name=?1 AND version=?2 AND package_sha256 IS NOT ?3)",
                params![name,version,digest],|r|r.get::<_,bool>(0))? {
                return Err(super::signing::policy("package_version_conflict",http::StatusCode::CONFLICT));
            }
        }
        db.execute(
            "INSERT INTO package(name,author,author_subject,is_root,installed_at,default_version)
            VALUES(?1,?2,?3,?4,unixepoch(),?5) ON CONFLICT(name) DO UPDATE SET
            is_root=max(package.is_root,excluded.is_root),default_version=excluded.default_version",
            params![name, author, owner, requested, version],
        )?;
        db.execute("INSERT INTO package_release(name,version,has_lib,has_app,meta_json,package_sha256,signer_fp,installed_at,updated_at)
            VALUES(?1,?2,?3,?4,?5,?6,?7,unixepoch(),unixepoch()) ON CONFLICT(name,version) DO UPDATE SET
            has_lib=excluded.has_lib,has_app=excluded.has_app,meta_json=excluded.meta_json,updated_at=excluded.updated_at",
            params![name,version,metadata["has_lib"].as_bool(),metadata["has_app"].as_bool(),display.to_string(),digest,metadata["signer_leaf_fingerprint_sha256"].as_str()])?;
        return Ok(());
    }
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
    let caller = metadata["version"]
        .as_str()
        .ok_or_else(files::expanded_error)?;
    if crate::setup::multi_version(db)? {
        db.execute(
            "DELETE FROM package_dependency WHERE package_name=?1 AND package_version=?2",
            [name, caller],
        )?;
    } else {
        db.execute(
            "DELETE FROM package_dependency WHERE package_name=?1",
            [name],
        )?;
    }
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
        if crate::setup::multi_version(db)? {
            db.execute(
                "INSERT INTO package_dependency VALUES (?1,?2,?3,?4,?5)",
                params![name, caller, target, version, author],
            )?;
        } else {
            db.execute(
                "INSERT INTO package_dependency VALUES (?1,?2,?3,?4)",
                params![name, target, version, author],
            )?;
        }
    }
    Ok(())
}

pub(super) fn package_document(db: &Connection, name: &str) -> Result<Value> {
    document(db, name, None)
}

fn document(db: &Connection, name: &str, version: Option<&str>) -> Result<Value> {
    let source = if crate::setup::multi_version(db)? {
        "(SELECT p.name,p.author,p.author_subject,p.is_root,r.version,r.has_lib,r.has_app,
                 r.meta_json,r.package_sha256,r.signer_fp,r.installed_at,r.updated_at
          FROM package p JOIN package_release r USING(name)
          WHERE r.version=coalesce(?2,p.default_version))"
    } else {
        "(SELECT * FROM package WHERE ?2 IS NULL)"
    };
    let mut value = db
        .query_row(
            &format!(
                "SELECT json_patch(meta_json,json_object('id',coalesce(author||'/'||name,name),
          'name',name,'author',author,'version',version,'author_owner_hash',author_subject,
          'package_sha256',package_sha256,'signer_leaf_fingerprint_sha256',signer_fp,
          'installed_at',installed_at,'upgraded_at',updated_at))
          ,has_lib,has_app,is_root FROM {source} WHERE name=?1"
            ),
            params![name, version],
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
    let predicate = if crate::setup::multi_version(db)? {
        "d.package_version=?2"
    } else {
        "?2 IS NOT NULL"
    };
    let mut statement = db.prepare(
        &format!("SELECT d.dependency_name,coalesce(d.expected_author,p.author),d.version FROM package_dependency d
         LEFT JOIN package p ON d.dependency_name=p.name WHERE d.package_name=?1 AND {predicate} ORDER BY d.dependency_name"),
    )?;
    let dependencies = statement.query_map(params![name,value["version"].as_str()], |row| Ok(json!({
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

pub(super) fn release_documents(db: &Connection) -> Result<Vec<Value>> {
    if !crate::setup::multi_version(db)? {
        return package_documents(db);
    }
    let mut query = db.prepare(
        "SELECT name, version FROM package_release JOIN package USING(name)
         ORDER BY name,version=default_version DESC,version",
    )?;
    let keys = query.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    keys.map(|key| {
        let (name, v) = key?;
        document(db, &name, Some(&v))
    })
    .collect()
}

pub(crate) fn release_snapshot(profile: &IdentityProfile) -> Result<Vec<Value>> {
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    release_documents(&tx)
}

/// Read package records and their outgoing edges at a single SQLite revision.
pub(super) fn snapshot(profile: &IdentityProfile) -> Result<Vec<Value>> {
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    package_documents(&tx)
}

pub(crate) fn installed_packages(profile: &IdentityProfile, id: Option<&str>) -> Result<Value> {
    if let Some(id) = id {
        let mut conn = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let tx = conn.transaction()?;
        let doc = package_document(&tx, package_name(id))?;
        if doc["id"] != id {
            return Err(Error::RouteNotFound);
        }
        Ok(doc)
    } else {
        Ok(snapshot(profile)?.into())
    }
}

pub(super) fn dependents(db: &Connection, name: &str) -> Result<Vec<(String, String)>> {
    if crate::setup::multi_version(db)? {
        let mut query = db.prepare(
            "SELECT coalesce(p.author||'/'||p.name,p.name),d.package_version
            FROM package_dependency d JOIN package p ON p.name=d.package_name
            WHERE d.dependency_name=?1 ORDER BY p.name,d.package_version",
        )?;
        return Ok(query
            .query_map([name], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?);
    }
    let mut statement = db.prepare(&format!(
        "SELECT {FULL_ID},version FROM package WHERE name IN
         (SELECT package_name FROM package_dependency WHERE dependency_name=?1) ORDER BY name"
    ))?;
    Ok(statement
        .query_map([name], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}
