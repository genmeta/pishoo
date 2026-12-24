//! The installed package and dependency rows in the identity database.
use jade_waz::archive::Network;
use rusqlite::{Connection, OpenFlags, Transaction, params};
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
    db: &Transaction<'_>,
    metadata: &Registration,
    requested: bool,
) -> Result<()> {
    let binding = metadata.binding()?;
    let domains = match &binding.network {
        Network::Legacy => None,
        Network::V1 { domains } => Some(domains),
    };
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
    // An in-place UPSERT does not fire ON DELETE CASCADE on the release.
    if domains.is_some() {
        db.execute(
            "DELETE FROM package_network_domain WHERE package_name=?1 AND package_version=?2",
            [name.as_str(), version],
        )?;
    }
    if db.execute(
        "INSERT INTO package_release(name,version,has_lib,has_app,meta_json,package_sha256,signer_fp,
                   installed_at,updated_at,network_version,component_sha256)
         VALUES(?1,?2,?3,?4,?5,?6,?7,unixepoch(),unixepoch(),?9,?10) ON CONFLICT(name,version) DO UPDATE SET
           has_lib=excluded.has_lib,has_app=excluded.has_app,meta_json=excluded.meta_json,
           package_sha256=excluded.package_sha256,updated_at=excluded.updated_at,
           network_version=excluded.network_version,component_sha256=excluded.component_sha256
         WHERE (package_release.network_version=0 OR excluded.network_version=1)
           AND package_release.signer_fp IS excluded.signer_fp
           AND (?8 OR package_release.package_sha256 IS excluded.package_sha256)",
        params![name, version, metadata.has_lib, metadata.has_app, display, metadata.package_sha256,
            metadata.signer_leaf_fingerprint_sha256,metadata.is_development(), domains.is_some(),
            metadata.component_sha256],
    )? == 0 {
        return Err(super::conflict("package_version_conflict"));
    }
    if let Some(domains) = domains {
        let mut insert = db.prepare_cached(
            "INSERT INTO package_network_domain(package_name,package_version,domain) VALUES(?1,?2,?3)",
        )?;
        for domain in domains {
            insert.execute(params![name, version, domain])?;
        }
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
        entry.check_host()?;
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
    // Legacy rows and edges take two queries. Only the all-releases view uses
    // per-release installation times. Published list/detail report package age.
    let source = "SELECT p.name,p.author,p.author_subject,p.is_root,p.default_version,r.version,
          r.has_lib,r.has_app,r.meta_json,r.package_sha256,r.signer_fp,r.updated_at,
          CASE WHEN ?2 THEN r.installed_at ELSE p.installed_at END AS installed_at,
          r.network_version,r.component_sha256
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
        // Distinguish NULL from corrupt storage classes/UTF-8. A bad signer
        // must never classify a signed release as an unsigned deployment.
        let signer = row.get::<_, Option<String>>(10);
        let archive = row.get::<_, Option<String>>(9);
        let component = row.get::<_, Option<String>>(14);
        release.network = match row.get::<_, i64>(13) {
            _ if signer.is_err() => Err("invalid package network origin"),
            _ if archive.is_err() || component.is_err() => Err("invalid package network digests"),
            Ok(0) => Ok(Network::Legacy),
            Ok(1) => {
                let mut query = db.prepare_cached(
                    "SELECT domain FROM package_network_domain
                     WHERE package_name=?1 AND package_version=?2 ORDER BY domain LIMIT 101",
                )?;
                let mut rows = query.query([release.name.as_str(), release.version.as_str()])?;
                let mut domains = Vec::new();
                while let Some(domain) = rows.next()? {
                    domains.push(domain.get::<_, String>(0));
                }
                domains
                    .into_iter()
                    .collect::<rusqlite::Result<_>>()
                    .map(|domains| Network::V1 { domains })
                    .map_err(|_| "invalid package network domains")
            }
            _ => Err("unknown package network version"),
        };
        // The stored default belongs to the verified publisher. An unsigned
        // WAZ beside it must never inherit the signed release's owner hash.
        // Historical bound rows with no digest keep their original owner.
        let unsigned = matches!(signer, Ok(None))
            && (matches!(archive, Ok(Some(_))) || release.network != Ok(Network::Legacy));
        release.package_sha256 = archive.ok().flatten();
        release.component_sha256 = component.ok().flatten();
        release.signer_leaf_fingerprint_sha256 = signer.ok().flatten();
        if !unsigned || is_stored {
            match row.get(2) {
                Ok(owner) => release.author_owner_hash = owner,
                Err(_) => release.network = Err("invalid package network origin"),
            }
        } else {
            if saved.is_some() {
                return Err(super::conflict("package_version_conflict"));
            }
            *saved = Some(std::mem::replace(
                active,
                release.version.as_str().to_owned(),
            ));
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

/// Revalidate just the loaded release and destination, in one SQLite
/// snapshot. A non-default development build beside store releases has
/// no signer and does not inherit the package's store owner.
pub(crate) fn check_network_release(
    db: &Connection,
    id: &str,
    version: &str,
    release: &super::ReleaseBinding,
    domain: &str,
) -> Result<()> {
    let (author, name) = id.split_once('/').ok_or(Error::Denied)?;
    let (publisher, signer) = match &release.origin {
        super::ReleaseOrigin::Store { publisher, signer } => (Some(publisher), Some(signer)),
        super::ReleaseOrigin::Development => (None, None),
        super::ReleaseOrigin::Unverified => return Err(Error::Denied),
    };
    let current = db
        .prepare_cached(
            "SELECT 1 FROM package_release r JOIN package p ON p.name=r.name
         WHERE r.name=?1 AND r.version=?2 AND r.network_version=1 AND r.has_lib=1
           AND p.author=?3 AND r.package_sha256=?4 AND r.component_sha256=?5
           AND r.signer_fp IS ?6
           AND CASE WHEN r.signer_fp IS NOT NULL OR p.default_version=r.version
                    THEN p.author_subject END IS ?7
           AND EXISTS (SELECT 1 FROM package_network_domain
                       WHERE package_name=?1 AND package_version=?2 AND domain=?8)",
        )?
        .exists(params![
            name,
            version,
            author,
            release.package_sha256,
            release.component_sha256,
            signer,
            publisher,
            domain
        ])?;
    if !current {
        return Err(Error::Denied);
    }
    Ok(())
}

pub(crate) fn release_snapshot(profile: &IdentityProfile) -> Result<Catalog> {
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    catalog(&tx)
}
