//! Check the dependency graph for the installed schema and recheck it at commit.
use std::collections::{BTreeMap, BTreeSet};

use semver::Version;
use serde_json::Value;

use super::{
    files::expanded_error,
    registry::Catalog,
    version::{self, Requirement},
};
use crate::{Error, Result};

fn conflict() -> Error {
    super::conflict("dependency_version_conflict")
}

fn name(entry: &Value) -> Result<&str> {
    entry["name"].as_str().ok_or_else(expanded_error)
}

// Retain only local facts from the beginning of the request. In particular,
// a store response cannot claim that another release was installed already.
pub(super) struct Baseline {
    pub(super) installed: Catalog,
    pub(super) multi: bool,
    pub(super) reused: BTreeSet<(String, String)>,
}

impl Baseline {
    pub(super) fn read(profile: &crate::identity::IdentityProfile) -> Result<Self> {
        let mut db =
            crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let tx = db.transaction()?;
        Ok(Self {
            multi: crate::setup::multi_version(&tx)?,
            installed: super::registry::catalog(&tx)?,
            reused: BTreeSet::new(),
        })
    }

    pub(super) fn validate(&self, releases: &[super::store::Release]) -> Result<()> {
        let targets = releases
            .iter()
            .map(|r| {
                let mut row = r.package.manifest.clone();
                row["author_owner_hash"] = r.package.facts["author_owner_hash"].clone();
                row
            })
            .collect::<Vec<_>>();
        validate(&self.installed.releases, &targets, self.multi)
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
        for key in changes.chain(reused.clone()).collect::<BTreeSet<_>>() {
            let before = self.installed.versions(key);
            let after = current.versions(key);
            if let (Some(old), Some(now)) = (before.first(), after.first())
                && (old["author"] != now["author"]
                    || old["author_owner_hash"] != now["author_owner_hash"])
            {
                return Err(super::conflict("publisher_ownership_conflict"));
            }
            let same = before.len() == after.len()
                && before
                    .iter()
                    .zip(after)
                    .all(|(old, now)| same_registration(old, now, self.multi));
            if !same || self.installed.defaults.get(key) != current.defaults.get(key) {
                return Err(if self.multi || reused.clone().any(|name| name == key) {
                    conflict()
                } else {
                    super::conflict("package_version_conflict")
                });
            }
        }
        Ok(())
    }
}

// Do not undo an independent root promotion. Single-version installs also
// ignore changes to display metadata and installation time.
fn same_registration(a: &Value, b: &Value, multi: bool) -> bool {
    const SIGNED: &[&str] = &[
        "version",
        "pishoo_version",
        "package_sha256",
        "signer_leaf_fingerprint_sha256",
        "has_lib",
        "has_app",
        "dependencies",
    ];
    if !multi {
        return SIGNED.iter().all(|k| a.get(*k) == b.get(*k));
    }
    let fields = |v: &Value| v.as_object().unwrap().len() - usize::from(v.get("is_root").is_some());
    fields(a) == fields(b)
        && a.as_object()
            .unwrap()
            .iter()
            .all(|(key, v)| key == "is_root" || b.get(key) == Some(v))
}

// An install replaces a whole name on v4, and only that release on v5.
// Borrow unchanged registrations, including every retained reverse dependency.
pub(super) fn validate<'a>(
    installed: &'a [Value],
    targets: impl IntoIterator<Item = &'a Value>,
    multi: bool,
) -> Result<()> {
    let key = |row: &'a Value| -> Result<_> {
        Ok((
            name(row)?,
            if multi { row["version"].as_str() } else { None },
        ))
    };
    let mut changes = BTreeMap::new();
    for entry in targets {
        if changes.insert(key(entry)?, entry).is_some() {
            return Err(Error::BadRequest("duplicate installation root".into()));
        }
    }
    for row in installed {
        changes.entry(key(row)?).or_insert(row);
    }
    check_set(changes.into_values(), Requirement::dependency)
}

pub(super) fn validate_releases(candidates: &[Value]) -> Result<()> {
    check_set(candidates, Requirement::dependency)
}

/// One index per snapshot, in numeric release order. It only borrows the
/// documents, so removing a candidate does not copy its manifest or proof.
#[derive(Default)]
pub(crate) struct ReleaseGraph<'a>(BTreeMap<&'a str, BTreeMap<Version, &'a Value>>);

impl<'a> ReleaseGraph<'a> {
    // Legacy registrations with malformed versions remain visible as failures
    // in the catalog. They cannot satisfy an edge.
    pub(crate) fn installed(rows: impl IntoIterator<Item = &'a Value>) -> Self {
        let mut graph = Self::default();
        for row in rows {
            if let Some(v) = row["version"].as_str().and_then(version::release) {
                graph
                    .0
                    .entry(row["name"].as_str().unwrap())
                    .or_default()
                    .insert(v, row);
            }
        }
        graph
    }

    pub(super) fn highest(&self, name: &str) -> Option<&'a Value> {
        self.0.get(name)?.last_key_value().map(|(_, row)| *row)
    }

    pub(super) fn matching(&self, name: &str, expected: &Requirement) -> Option<&'a Value> {
        let versions = self.0.get(name)?;
        match expected {
            Requirement::Exact(v) => versions.get(v).copied(),
            Requirement::Range(_) => versions.get(expected.select(versions.keys())?).copied(),
        }
    }

    pub(super) fn provider(&self, edge: &Value) -> Option<&'a Value> {
        let expected = Requirement::dependency(edge["version"].as_str()?)?;
        let row = self.matching(edge["name"].as_str()?, &expected)?;
        (row["author"] == edge["author"]).then_some(row)
    }

    /// Select before checking readiness. A broken highest match must not
    /// redirect a caller to another release.
    pub(super) fn ready(
        &self,
        roots: impl IntoIterator<Item = &'a Value>,
        root: &std::fs::File,
        sandbox: &super::Sandbox,
    ) -> Result<bool> {
        let mut pending = roots.into_iter().collect::<Vec<_>>();
        let mut visited = BTreeSet::new();
        let mut ready = true;
        while let Some(row) = pending.pop() {
            if !visited.insert((row["id"].as_str(), row["version"].as_str())) {
                continue;
            }
            ready &= sandbox.release_ready(root, row)?;
            for edge in row["dependencies"].as_array().ok_or_else(expanded_error)? {
                pending.push(self.provider(edge).ok_or_else(conflict)?);
            }
        }
        Ok(ready)
    }
}

// Validate candidates before indexing. Duplicate release keys and changes of
// publisher cannot be hidden by a map insertion.
fn check_set<'a>(
    candidates: impl IntoIterator<Item = &'a Value>,
    requirement: impl Fn(&str) -> Option<Requirement>,
) -> Result<()> {
    let mut graph = ReleaseGraph::default();
    for row in candidates {
        let versions = graph.0.entry(name(row)?).or_default();
        let version = row["version"]
            .as_str()
            .and_then(version::release)
            .ok_or_else(conflict)?;
        if let Some((_, previous)) = versions.first_key_value()
            && (previous["author"] != row["author"]
                || !row["author"].is_string()
                || row["author_owner_hash"].as_str().is_none_or(|hash| {
                    hash.len() != 64 || !hash.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
                })
                || previous["author_owner_hash"] != row["author_owner_hash"])
        {
            return Err(super::conflict("publisher_ownership_conflict"));
        }
        if versions.insert(version, row).is_some() {
            return Err(super::conflict("package_version_conflict"));
        }
    }
    for caller in graph.0.values().flat_map(|versions| versions.values()) {
        for edge in caller["dependencies"]
            .as_array()
            .ok_or_else(expanded_error)?
        {
            let key = name(edge)?;
            if !graph.0.contains_key(key) {
                return Err(super::conflict("dependency_unavailable"));
            }
            let req = edge["version"]
                .as_str()
                .and_then(&requirement)
                .ok_or_else(conflict)?;
            let row = graph.matching(key, &req).ok_or_else(conflict)?;
            if edge["author"].as_str().is_some_and(|a| row["author"] != a) {
                return Err(conflict());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/package/plan.rs"]
mod tests;
