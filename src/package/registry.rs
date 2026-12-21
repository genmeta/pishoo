//! The installed package and dependency rows in the identity database.
use rusqlite::{Connection, OpenFlags, params};
use std::collections::BTreeMap;

use super::{
    files,
    model::{DependencyEdge, InstalledRelease, Registration},
};
use crate::{Error, Result, identity::IdentityProfile, setup::open_config};

// The transaction must see the same final graph as preflight, including
// reverse edges from packages outside the request.
pub(crate) fn checked_documents(db: &Connection) -> Result<Catalog> {
    let catalog = catalog(db)?;
    super::plan::check_set(catalog.registrations())?;
    Ok(catalog)
}

pub(super) fn save_package(
    db: &Connection,
    metadata: &Registration,
    requested: bool,
) -> Result<()> {
    let name = &metadata.name;
    let author = metadata
        .author
        .as_deref()
        .ok_or_else(files::expanded_error)?;
    let version = metadata.version.as_str();
    let owner = metadata.author_owner_hash.as_deref();
    // The package row belongs to the store while releases coexist. A local
    // build cannot change its publisher, root status or saved default.
    if metadata.is_development() {
        if db.execute(
            "INSERT INTO package(name,author,is_root,installed_at,default_version)
             VALUES(?1,?2,?3,unixepoch(),?4) ON CONFLICT(name) DO UPDATE SET
               is_root=CASE WHEN author_subject IS NULL THEN max(is_root,excluded.is_root) ELSE is_root END,
               default_version=CASE WHEN author_subject IS NULL THEN excluded.default_version ELSE default_version END
             WHERE package.author IS excluded.author",
            params![name,author,requested,version],
        )? == 0 {
            return Err(super::conflict("publisher_ownership_conflict"));
        }
    } else if db.execute(
        "INSERT INTO package(name,author,author_subject,is_root,installed_at,default_version)
         VALUES(?1,?2,?3,?4,unixepoch(),?5) ON CONFLICT(name) DO UPDATE SET
           is_root=max(package.is_root,excluded.is_root),
           default_version=CASE WHEN excluded.is_root THEN excluded.default_version ELSE package.default_version END
         WHERE package.author IS excluded.author AND package.author_subject IS excluded.author_subject
           AND (package.default_version=excluded.default_version OR (?3 IS NOT NULL AND ?6 IS NOT NULL))",
        params![name, author, owner, requested, version, metadata.package_sha256],
    )? == 0 {
        return Err(super::conflict("publisher_ownership_conflict"));
    }
    let display = serde_json::to_string(&metadata.display).map_err(|_| files::expanded_error())?;
    if db.execute(
        "INSERT INTO package_release(name,version,has_lib,has_app,meta_json,package_sha256,signer_fp,installed_at,updated_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7,unixepoch(),unixepoch()) ON CONFLICT(name,version) DO UPDATE SET
           has_lib=excluded.has_lib,has_app=excluded.has_app,meta_json=excluded.meta_json,
           package_sha256=excluded.package_sha256,updated_at=excluded.updated_at
         WHERE package_release.signer_fp IS excluded.signer_fp
           AND (?8 OR package_release.package_sha256 IS excluded.package_sha256)",
        params![name, version, metadata.has_lib, metadata.has_app, display, metadata.package_sha256,
            metadata.signer_leaf_fingerprint_sha256,metadata.is_development()],
    )? == 0 {
        return Err(super::conflict("package_version_conflict"));
    }
    Ok(())
}

pub(super) fn save_dependencies(db: &Connection, metadata: &Registration) -> Result<()> {
    let name = metadata.name.as_str();
    let caller = metadata.version.as_str();
    let delete = "DELETE FROM package_dependency WHERE package_name=?1 AND package_version=?2";
    let insert =
        "INSERT INTO package_dependency SELECT ?1,?2,name,?4,?5 FROM package WHERE name=?3";
    db.execute(delete, [name, caller])?;
    let mut statement = db.prepare(insert)?;
    for edge in &metadata.dependencies {
        if statement.execute(params![
            name,
            caller,
            edge.name,
            edge.selector().as_ref(),
            edge.author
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
    pub(super) releases: Vec<InstalledRelease>,
    // Active version and, only for a deployment, the store default to restore.
    pub(super) defaults: BTreeMap<String, (String, Option<String>)>,
}

impl Catalog {
    pub(crate) fn registrations(&self) -> impl Iterator<Item = &Registration> {
        self.releases.iter().map(|row| &row.release)
    }

    // The database orders rows by name and raw version, independently of
    // the persisted default and numeric dependency selection.
    pub(super) fn versions(&self, name: &str) -> &[InstalledRelease] {
        let rows = &self.releases;
        let start = rows.partition_point(|p| p.release.name.as_str() < name);
        let end = rows.partition_point(|p| p.release.name.as_str() <= name);
        &rows[start..end]
    }

    pub(super) fn persisted_default(&self, name: &str) -> Option<&Registration> {
        let (active, saved) = self.defaults.get(name)?;
        self.get(name, saved.as_deref().unwrap_or(active))
    }

    pub(crate) fn default_version(&self, name: &str) -> &str {
        &self.defaults[name].0
    }

    pub(crate) fn active(&self, name: &str) -> Option<&Registration> {
        let (active, _) = self.defaults.get(name)?;
        self.get(name, active)
    }

    pub(super) fn check_deploy(&self, new: &Registration) -> Result<()> {
        for installed in self.versions(&new.name) {
            let old = &installed.release;
            if old.id != new.id || (!old.is_development() && !old.has_bound_publisher()) {
                return Err(super::conflict("publisher_ownership_conflict"));
            }
            if !old.is_development() && old.version == new.version {
                return Err(super::conflict("package_version_conflict"));
            }
        }
        Ok(())
    }

    pub(super) fn get(&self, name: &str, version: &str) -> Option<&Registration> {
        let rows = self.versions(name);
        let i = rows
            .binary_search_by(|p| p.release.version.as_str().cmp(version))
            .ok()?;
        Some(&rows[i].release)
    }

    pub(crate) fn check_dependencies(
        &self,
        graph: &super::plan::ReleaseGraph,
        entry: &Registration,
    ) -> Result<()> {
        super::check_host(entry.display.pishoo_version.as_deref())?;
        graph.check_database(&entry.name)?;
        if entry.version.parsed().is_none() {
            return Err(Error::InvalidConfig(format!(
                "invalid registered version {} for {}",
                entry.version.as_str(),
                entry.id
            )));
        }
        for edge in &entry.dependencies {
            if graph.provider(edge).is_none() {
                let actual = self
                    .active(&edge.name)
                    .map(|entry| entry.version.as_str())
                    .unwrap_or("<missing>");
                return Err(Error::InvalidConfig(format!(
                    "requires {} {}; active version is {actual}",
                    edge.id(),
                    edge.version()
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn is_default(&self, entry: &Registration) -> bool {
        self.defaults
            .get(&entry.name)
            .is_some_and(|(active, _)| active == entry.version.as_str())
    }
}

fn read_catalog(db: &Connection, name: Option<&str>, all: bool) -> Result<Catalog> {
    // Read rows and edges in two queries. Only the all-releases view uses
    // per-release installation times. Published list/detail report package age.
    let source = "SELECT p.name,p.author,p.author_subject,p.is_root,p.default_version,r.version,
          r.has_lib,r.has_app,r.meta_json,r.package_sha256,r.signer_fp,r.updated_at,
          CASE WHEN ?2 THEN r.installed_at ELSE p.installed_at END AS installed_at
          FROM package p JOIN package_release r USING(name)
          WHERE (?1 IS NULL OR p.name=?1) ORDER BY p.name,r.version";
    let edges = "SELECT d.package_name,d.package_version,d.dependency_name,coalesce(d.expected_author,p.author),d.version
          FROM package_dependency d
          LEFT JOIN package p ON d.dependency_name=p.name
          WHERE (?1 IS NULL OR d.package_name=?1)
          ORDER BY d.dependency_name";
    let mut outgoing = BTreeMap::<(String, String), Vec<DependencyEdge>>::new();
    let mut statement = db.prepare(edges)?;
    let mut rows = statement.query([name])?;
    while let Some(row) = rows.next()? {
        outgoing
            .entry((row.get(0)?, row.get(1)?))
            .or_default()
            .push(DependencyEdge::new(row.get(2)?, row.get(3)?, row.get(4)?));
    }
    let mut statement = db.prepare(source)?;
    let mut rows = statement.query(params![name, all])?;
    let mut releases = Vec::new();
    let mut defaults = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let key = (row.get::<_, String>(0)?, row.get::<_, String>(5)?);
        let dependencies = outgoing.remove(&key).unwrap_or_default();
        let (name, version) = key;
        let stored: String = row.get(4)?;
        let is_stored = stored == version;
        let (active, saved) = defaults.entry(name.clone()).or_insert((stored, None));
        let mut release = Registration::new(name, row.get(1)?, version, row.get(6)?, row.get(7)?);
        release.display =
            serde_json::from_str(&row.get::<_, String>(8)?).map_err(|_| files::expanded_error())?;
        release.package_sha256 = row.get(9)?;
        release.signer_leaf_fingerprint_sha256 = row.get(10)?;
        // The stored default belongs to the verified publisher. An unsigned
        // WAZ beside it must never inherit the signed release's owner hash.
        // Historical bound rows with no digest keep their original owner.
        if release.is_deployed_waz() && !is_stored {
            if saved.is_some() {
                return Err(super::conflict("package_version_conflict"));
            }
            *saved = Some(std::mem::replace(
                active,
                release.version.as_str().to_owned(),
            ));
        } else {
            release.author_owner_hash = row.get(2)?;
        }
        release.dependencies = dependencies;
        releases.push(InstalledRelease {
            release,
            is_root: row.get(3)?,
            upgraded_at: row.get(11)?,
            installed_at: row.get(12)?,
        });
    }
    if !all {
        releases.retain(|r| defaults[&r.release.name].0 == r.release.version.as_str());
    }
    Ok(Catalog { releases, defaults })
}

pub(super) fn active_release(db: &Connection, name: &str) -> Result<InstalledRelease> {
    read_catalog(db, Some(name), false)?
        .releases
        .pop()
        .ok_or(Error::RouteNotFound)
}

pub(super) fn active_releases(db: &Connection) -> Result<Vec<InstalledRelease>> {
    Ok(read_catalog(db, None, false)?.releases)
}

pub(crate) fn catalog(db: &Connection) -> Result<Catalog> {
    read_catalog(db, None, true)
}

pub(crate) fn release_snapshot(profile: &IdentityProfile) -> Result<Catalog> {
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    catalog(&tx)
}
