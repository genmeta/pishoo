//! The installed package and dependency rows in the identity database.
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

use super::{files, package_name};
use crate::{Error, Result, identity::IdentityProfile, setup::open_config};

const FULL_ID: &str = "coalesce(author||'/'||name,name)";

// The transaction must see the same final graph as preflight, including
// reverse edges from packages outside the request.
pub(crate) fn checked_documents(db: &Connection) -> Result<Catalog> {
    let catalog = catalog(db)?;
    super::plan::validate_releases(&catalog.releases)?;
    Ok(catalog)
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
        let conflicts = db
            .query_row(
                "SELECT p.author IS NOT ?2 OR p.author_subject IS NOT ?3
                    OR (p.default_version<>?4 AND (?3 IS NULL OR ?5 IS NULL)),
                    r.version IS NOT NULL AND r.package_sha256 IS NOT ?5
             FROM package p LEFT JOIN package_release r ON r.name=p.name AND r.version=?4
             WHERE p.name=?1",
                params![name, author, owner, version, digest],
                |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?)),
            )
            .optional()?;
        match conflicts {
            Some((true, _)) => return Err(super::conflict("publisher_ownership_conflict")),
            Some((_, true)) => return Err(super::conflict("package_version_conflict")),
            _ => {}
        }
        db.execute(
            "INSERT INTO package(name,author,author_subject,is_root,installed_at,default_version)
            VALUES(?1,?2,?3,?4,unixepoch(),?5) ON CONFLICT(name) DO UPDATE SET
            is_root=max(package.is_root,excluded.is_root),
            default_version=CASE WHEN excluded.is_root THEN excluded.default_version ELSE package.default_version END",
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
    let multi = crate::setup::multi_version(db)?;
    let caller = metadata["version"]
        .as_str()
        .ok_or_else(files::expanded_error)?;
    let (delete, insert) = if multi {
        (
            "DELETE FROM package_dependency WHERE package_name=?1 AND package_version=?2",
            "INSERT INTO package_dependency SELECT ?1,?2,name,?4,?5 FROM package WHERE name=?3",
        )
    } else {
        (
            "DELETE FROM package_dependency WHERE package_name=?1 AND ?2 IS NOT NULL",
            "INSERT INTO package_dependency SELECT ?1,name,?4,?5 FROM package WHERE name=?3",
        )
    };
    db.execute(delete, [name, caller])?;
    let mut statement = db.prepare(insert)?;
    for edge in metadata["dependencies"].as_array().into_iter().flatten() {
        let target = edge["name"].as_str().ok_or_else(files::expanded_error)?;
        let version = edge["version"].as_str().ok_or_else(files::expanded_error)?;
        if statement.execute(params![
            name,
            caller,
            target,
            version,
            edge["author"].as_str()
        ])? != 1
        {
            return Err(super::conflict("dependency_unavailable"));
        }
    }
    Ok(())
}

/// Keep the persisted pointer separate from display order and wire metadata.
#[derive(Debug, PartialEq)]
pub(crate) struct Catalog {
    pub(crate) releases: Vec<Value>,
    pub(crate) defaults: BTreeMap<String, String>,
}

impl Catalog {
    // Documents are ordered by package name and raw version, independently of
    // the persisted default. A lookup only scans this package's releases.
    pub(super) fn versions(&self, name: &str) -> &[Value] {
        let rows = &self.releases;
        let start = rows.partition_point(|p| p["name"].as_str().unwrap() < name);
        let end = rows.partition_point(|p| p["name"].as_str().unwrap() <= name);
        &rows[start..end]
    }

    pub(super) fn active(&self, name: &str) -> Option<&Value> {
        self.get(name, self.defaults.get(name)?)
    }

    pub(super) fn get(&self, name: &str, version: &str) -> Option<&Value> {
        let rows = self.versions(name);
        let i = rows
            .binary_search_by(|p| p["version"].as_str().unwrap().cmp(version))
            .ok()?;
        Some(&rows[i])
    }

    pub(crate) fn check_dependencies(
        &self,
        graph: &super::plan::ReleaseGraph,
        entry: &Value,
    ) -> Result<()> {
        super::check_host(entry.get("pishoo_version"))?;
        let version = entry["version"]
            .as_str()
            .ok_or_else(files::expanded_error)?;
        let id = entry["id"].as_str().ok_or_else(files::expanded_error)?;
        if !super::release_version(version) {
            return Err(Error::InvalidConfig(format!(
                "invalid registered version {version} for {id}"
            )));
        }
        for edge in entry["dependencies"]
            .as_array()
            .ok_or_else(files::expanded_error)?
        {
            if graph.provider(edge).is_none() {
                let name = edge["name"].as_str().unwrap();
                let provider = edge["author"]
                    .as_str()
                    .map_or_else(|| name.to_owned(), |a| format!("{a}/{name}"));
                let actual = self
                    .defaults
                    .get(name)
                    .map(String::as_str)
                    .unwrap_or("<missing>");
                let expected = edge["version"].as_str().unwrap();
                return Err(Error::InvalidConfig(format!(
                    "requires {provider} {expected}; active version is {actual}"
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn is_default(&self, entry: &Value) -> bool {
        entry["name"]
            .as_str()
            .and_then(|name| self.defaults.get(name))
            .is_some_and(|v| entry["version"] == *v)
    }
}

fn documents(db: &Connection, name: Option<&str>, all: bool) -> Result<Catalog> {
    // Read rows and edges in two queries. Only the all-releases view uses
    // per-release installation times. Published list/detail report package age.
    let (source, edges) = if crate::setup::multi_version(db)? {
        ("SELECT p.name,p.author,p.author_subject,p.is_root,p.default_version,r.version,
          r.has_lib,r.has_app,r.meta_json,r.package_sha256,r.signer_fp,r.updated_at,
          CASE WHEN ?2 THEN r.installed_at ELSE p.installed_at END AS installed_at
          FROM package p JOIN package_release r USING(name)
          WHERE (?1 IS NULL OR p.name=?1) AND (?2 OR r.version=p.default_version)",
         "SELECT d.package_name,d.package_version,d.dependency_name,coalesce(d.expected_author,p.author),d.version
          FROM package_dependency d JOIN package c ON c.name=d.package_name
          LEFT JOIN package p ON d.dependency_name=p.name
          WHERE (?1 IS NULL OR d.package_name=?1) AND (?2 OR d.package_version=c.default_version)
          ORDER BY d.dependency_name")
    } else {
        ("SELECT *,version AS default_version FROM package WHERE (?1 IS NULL OR name=?1) AND ?2 IS NOT NULL",
         "SELECT d.package_name,c.version,d.dependency_name,coalesce(d.expected_author,p.author),d.version
          FROM package_dependency d JOIN package c ON c.name=d.package_name
          LEFT JOIN package p ON d.dependency_name=p.name
          WHERE (?1 IS NULL OR d.package_name=?1) AND ?2 IS NOT NULL ORDER BY d.dependency_name")
    };
    let mut outgoing = BTreeMap::<(String, String), Vec<Value>>::new();
    let mut statement = db.prepare(edges)?;
    let mut rows = statement.query(params![name, all])?;
    while let Some(row) = rows.next()? {
        outgoing
            .entry((row.get(0)?, row.get(1)?))
            .or_default()
            .push(json!({
                "name":row.get::<_,String>(2)?, "author":row.get::<_,Option<String>>(3)?,
                "version":row.get::<_,String>(4)?
            }));
    }
    let mut statement = db.prepare(&format!(
        "SELECT json_patch(meta_json,json_object('id',{FULL_ID},
          'name',name,'author',author,'version',version,'author_owner_hash',author_subject,
          'package_sha256',package_sha256,'signer_leaf_fingerprint_sha256',signer_fp,
          'installed_at',installed_at,'upgraded_at',updated_at)),
          has_lib,has_app,is_root,name,version,default_version FROM ({source})
          ORDER BY name,version"
    ))?;
    let mut rows = statement.query(params![name, all])?;
    let mut releases = Vec::new();
    let mut defaults = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let mut doc: Value =
            serde_json::from_str(&row.get::<_, String>(0)?).map_err(|_| files::expanded_error())?;
        let name: String = row.get(4)?;
        let version: String = row.get(5)?;
        if doc["title"].is_null() {
            doc["title"] = name.clone().into();
        }
        doc["endpoints"] = json!([]);
        doc["has_lib"] = row.get::<_, bool>(1)?.into();
        doc["has_app"] = row.get::<_, bool>(2)?.into();
        doc["is_root"] = row.get::<_, bool>(3)?.into();
        if doc["has_app"] == true {
            doc["entry"] = "/".into();
        }
        defaults.insert(name.clone(), row.get(6)?);
        doc["dependencies"] = outgoing.remove(&(name, version)).unwrap_or_default().into();
        releases.push(doc);
    }
    Ok(Catalog { releases, defaults })
}

pub(super) fn package_document(db: &Connection, name: &str) -> Result<Value> {
    documents(db, Some(name), false)?
        .releases
        .pop()
        .ok_or(Error::RouteNotFound)
}

pub(super) fn package_documents(db: &Connection) -> Result<Vec<Value>> {
    Ok(documents(db, None, false)?.releases)
}

pub(super) fn catalog(db: &Connection) -> Result<Catalog> {
    documents(db, None, true)
}

pub(crate) fn release_snapshot(profile: &IdentityProfile) -> Result<Catalog> {
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    catalog(&tx)
}

#[cfg(test)]
pub(crate) fn installed_packages(profile: &IdentityProfile, id: Option<&str>) -> Result<Value> {
    let (doc, _) = super::installed_catalog(profile, id.map(package_name))?;
    if id.is_some_and(|id| doc["id"] != id) {
        return Err(Error::RouteNotFound);
    }
    Ok(doc)
}
