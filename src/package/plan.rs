//! Check the dependency graph for the installed schema and recheck it at commit.
use std::collections::{BTreeMap, BTreeSet};

use semver::Version;

use super::{
    model::{DependencyEdge, InstalledRelease, Registration},
    registry::Catalog,
    version::Requirement,
};
use crate::{Error, Result};

fn conflict() -> Error {
    super::conflict("dependency_version_conflict")
}

// Retain only local facts from the beginning of the request. In particular,
// a store response cannot claim that another release was installed already.
pub(super) struct Baseline {
    pub(super) installed: Catalog,
    pub(super) reused: BTreeSet<(String, String)>,
}

impl Baseline {
    pub(super) fn read(profile: &crate::identity::IdentityProfile) -> Result<Self> {
        Ok(Self {
            installed: super::registry::release_snapshot(profile)?,
            reused: BTreeSet::new(),
        })
    }

    pub(super) fn validate<'a>(
        &'a self,
        releases: &'a [super::store::Release],
    ) -> Result<ReleaseGraph<'a>> {
        for release in releases {
            let new = release.registration();
            if release.is_development() {
                self.installed.check_deploy(new)?;
            } else if self
                .installed
                .get(&new.name, new.version.as_str())
                .is_some_and(Registration::is_deployed_waz)
            {
                return Err(super::conflict("package_version_conflict"));
            }
        }
        let proven = releases
            .iter()
            .filter_map(super::store::Release::previous)
            .map(|r| (r.name.as_str(), r))
            .collect::<BTreeMap<_, _>>();
        let replaced = releases
            .iter()
            .filter(|r| r.is_development())
            .map(|r| r.registration().name.as_str())
            .collect::<BTreeSet<_>>();
        validate(
            self.installed
                .registrations()
                .filter(|row| !replaced.contains(row.name.as_str()) || !row.is_development())
                .map(|r| proven.get(r.name.as_str()).copied().unwrap_or(r)),
            releases.iter().map(super::store::Release::registration),
        )
    }

    /// Compare the input to the decision, not the requested output. A late
    /// download must not restore a deleted package or overwrite a newer one.
    /// Unrelated changes are allowed and checked by the final graph.
    pub(super) fn recheck<'a>(
        &'a self,
        current: &Catalog,
        changes: impl Iterator<Item = &'a str>,
    ) -> Result<()> {
        let reused = self.reused.iter().map(|(key, _)| key.as_str());
        for key in changes.chain(reused).collect::<BTreeSet<_>>() {
            let before = self.installed.versions(key);
            let after = current.versions(key);
            if let (Some(old), Some(now)) = (before.first(), after.first())
                && (old.release.author != now.release.author
                    || old.release.author_owner_hash != now.release.author_owner_hash)
            {
                return Err(super::conflict("publisher_ownership_conflict"));
            }
            let same = before.len() == after.len()
                && before
                    .iter()
                    .zip(after)
                    .all(|(old, now)| same_registration(old, now));
            if !same && !self.reused.iter().any(|(name, _)| name == key) {
                return Err(super::conflict("package_version_conflict"));
            }
            if !same
                || self.installed.defaults.get(key) != current.defaults.get(key)
                || self.installed.overridden.get(key) != current.overridden.get(key)
            {
                return Err(conflict());
            }
        }
        Ok(())
    }
}

// A concurrent promotion to an explicit root must survive the install.
fn same_registration(a: &InstalledRelease, b: &InstalledRelease) -> bool {
    a.release == b.release && a.installed_at == b.installed_at && a.upgraded_at == b.upgraded_at
}

pub(super) fn validate<'a>(
    installed: impl IntoIterator<Item = &'a Registration>,
    targets: impl IntoIterator<Item = &'a Registration>,
) -> Result<ReleaseGraph<'a>> {
    let key = |row: &'a Registration| (row.name.as_str(), row.version.as_str());
    let mut changes = BTreeMap::new();
    for entry in targets {
        if changes.insert(key(entry), entry).is_some() {
            return Err(Error::BadRequest("duplicate installation root".into()));
        }
    }
    for row in installed {
        changes.entry(key(row)).or_insert(row);
    }
    check_set(changes.into_values())
}

/// Borrow both the registration and its parsed key from this snapshot.
#[derive(Debug, Default)]
pub(crate) struct ReleaseGraph<'a>(BTreeMap<&'a str, BTreeMap<&'a Version, &'a Registration>>);

impl<'a> ReleaseGraph<'a> {
    /// Each declaration constrains all retained Libs on this volume, including
    /// non-default releases. A frontend-only release never opens the database.
    pub(super) fn check_database(&self, name: &str) -> Result<()> {
        let Some(versions) = self.0.get(name) else {
            return Ok(());
        };
        let mut libs = versions.iter().filter(|(_, row)| row.has_lib);
        let Some((oldest, _)) = libs.next() else {
            return Ok(());
        };
        let newest = libs.next_back().map_or(*oldest, |(v, _)| *v);
        for row in versions.values().filter(|row| row.has_lib) {
            let Some(raw) = row.display.db_lib_versions.as_deref() else {
                continue;
            };
            let requirement = Requirement::dependency(raw).ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "invalid database version requirement for {}",
                    row.id
                ))
            })?;
            // Cargo requirements intersect into a single interval of stable releases.
            if let Some(version) = [*oldest, newest]
                .into_iter()
                .find(|v| !requirement.accepts(v))
            {
                return Err(self.database_conflict(row, raw, version));
            }
        }
        Ok(())
    }

    fn database_conflict(&self, row: &Registration, raw: &str, version: &Version) -> Error {
        let mut message = format!(
            "{} {} requires shared database Lib versions {raw}, incompatible with {version}",
            row.id,
            row.version.as_str()
        );
        // Report only callers that would lose their last matching provider.
        let versions = &self.0[row.name.as_str()];
        for caller in self.0.values().flat_map(|group| group.values()) {
            for edge in caller
                .dependencies
                .iter()
                .filter(|edge| edge.name == row.name)
            {
                if let Some(req) = edge.requirement()
                    && (edge.author.is_none() || edge.author == row.author)
                    && req.accepts(version)
                    && !versions.keys().any(|&v| v != version && req.accepts(v))
                {
                    message.push_str(&format!(
                        ", required by {} {} ({})",
                        caller.id,
                        caller.version.as_str(),
                        edge.version()
                    ));
                }
            }
        }
        Error::DatabaseLibConflict(message)
    }

    pub(crate) fn installed(rows: impl IntoIterator<Item = &'a Registration>) -> Self {
        let mut graph = Self::default();
        for row in rows {
            if let Some(v) = row.version.parsed() {
                graph.0.entry(&row.name).or_default().insert(v, row);
            }
        }
        graph
    }

    pub(super) fn without_deployments(&self) -> Self {
        Self::installed(
            self.0
                .values()
                .flat_map(|rows| rows.values().copied())
                .filter(|r| !r.is_development()),
        )
    }

    pub(super) fn highest(&self, name: &str) -> Option<&'a Registration> {
        self.0.get(name)?.last_key_value().map(|(_, row)| *row)
    }

    pub(super) fn highest_store(&self, name: &str) -> Option<&'a Registration> {
        self.0
            .get(name)?
            .values()
            .rev()
            .copied()
            .find(|row| !row.is_development())
    }

    pub(super) fn matching(&self, name: &str, expected: &Requirement) -> Option<&'a Registration> {
        let versions = self.0.get(name)?;
        match expected {
            Requirement::Exact(v) => versions.get(v).copied(),
            Requirement::Range(_) => versions
                .get(expected.select(versions.keys().copied())?)
                .copied(),
        }
    }

    pub(super) fn provider(&self, edge: &DependencyEdge) -> Option<&'a Registration> {
        let row = self.matching(&edge.name, edge.requirement()?)?;
        (row.author == edge.author).then_some(row)
    }

    /// Select before checking readiness. A broken highest match must not
    /// redirect a caller to another release.
    pub(super) fn ready(
        &self,
        roots: impl IntoIterator<Item = &'a Registration>,
        root: &std::fs::File,
        sandbox: &super::Sandbox,
    ) -> Result<bool> {
        let mut pending = roots.into_iter().collect::<Vec<_>>();
        let mut visited = BTreeSet::new();
        let mut ready = true;
        while let Some(row) = pending.pop() {
            if !visited.insert((row.id.as_str(), row.version.as_str())) {
                continue;
            }
            ready &= sandbox.release_ready(root, row)?;
            for edge in &row.dependencies {
                pending.push(self.provider(edge).ok_or_else(conflict)?);
            }
        }
        Ok(ready)
    }
}

// Validate candidates before indexing. Duplicate release keys and changes of
// publisher cannot be hidden by a map insertion.
pub(super) fn check_set<'a>(
    candidates: impl IntoIterator<Item = &'a Registration>,
) -> Result<ReleaseGraph<'a>> {
    let mut graph = ReleaseGraph::default();
    for row in candidates {
        let versions = graph.0.entry(&row.name).or_default();
        let version = row.version.parsed().ok_or_else(conflict)?;
        if let Some((_, previous)) = versions.first_key_value()
            && previous.author != row.author
        {
            return Err(super::conflict("publisher_ownership_conflict"));
        }
        if versions.insert(version, row).is_some() {
            return Err(super::conflict("package_version_conflict"));
        }
    }
    for (name, versions) in &graph.0 {
        if versions.len() > 1 {
            let mut owner = None;
            let mut deployed = false;
            for entry in versions.values() {
                if entry.is_deployed_waz() && !deployed {
                    deployed = true;
                    continue;
                }
                if !entry.has_bound_publisher()
                    || owner.is_some_and(|bound| Some(bound) != entry.author_owner_hash.as_deref())
                {
                    return Err(super::conflict("publisher_ownership_conflict"));
                }
                owner = entry.author_owner_hash.as_deref();
            }
        }
        graph.check_database(name)?;
    }
    for caller in graph.0.values().flat_map(|versions| versions.values()) {
        for edge in &caller.dependencies {
            if !graph.0.contains_key(edge.name.as_str()) {
                return Err(super::conflict("dependency_unavailable"));
            }
            let req = edge.requirement().ok_or_else(conflict)?;
            let row = graph.matching(&edge.name, req).ok_or_else(conflict)?;
            if edge.author.is_some() && row.author != edge.author {
                return Err(conflict());
            }
        }
    }
    Ok(graph)
}

#[cfg(test)]
#[path = "../../tests/unit/package/plan.rs"]
mod tests;
