//! Check the dependency graph for the installed schema and recheck it at commit.
use std::collections::{BTreeMap, BTreeSet};

use semver::Version;
use serde_json::Value;

use super::{
    files::expanded_error,
    version::{self, Requirement},
};
use crate::{Error, Result};

fn conflict() -> Error {
    Error::PackagePolicy {
        code: "dependency_version_conflict",
        status: http::StatusCode::CONFLICT,
    }
}

fn name(entry: &Value) -> Result<&str> {
    entry["name"].as_str().ok_or_else(expanded_error)
}

// Retain only local facts from the beginning of the request. In particular,
// a store response cannot claim that another release was installed already.
pub(super) struct Baseline {
    pub(super) installed: Vec<Value>,
    pub(super) reused: BTreeSet<String>,
    pub(super) multi: bool,
    pub(super) reused_versions: BTreeSet<(String, String)>,
}

impl Baseline {
    pub(super) fn read(profile: &crate::identity::IdentityProfile) -> Result<Self> {
        let mut db =
            crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let tx = db.transaction()?;
        Ok(Self {
            multi: crate::setup::multi_version(&tx)?,
            installed: super::registry::release_documents(&tx)?,
            reused: BTreeSet::new(),
            reused_versions: BTreeSet::new(),
        })
    }

    /// Compare the input to the decision, not the requested output. A late
    /// download must not restore a deleted package or overwrite a newer one.
    /// Unrelated changes are allowed and checked by the final graph.
    pub(super) fn recheck<'a>(
        &'a self,
        current: &[Value],
        changes: impl Iterator<Item = &'a str>,
    ) -> Result<()> {
        if self.multi {
            for key in changes.chain(self.reused.iter().map(String::as_str)) {
                let versions = |entries: &[Value]| {
                    entries
                        .iter()
                        .filter(|p| p["name"] == key)
                        .cloned()
                        .map(|mut p| {
                            p.as_object_mut().unwrap().remove("is_root");
                            p
                        })
                        .collect::<Vec<_>>()
                };
                if versions(&self.installed) != versions(current) {
                    return Err(conflict());
                }
            }
            return Ok(());
        }
        let before = index(&self.installed)?;
        let after = index(current)?;
        for key in changes.chain(self.reused.iter().map(String::as_str)) {
            let (old, now) = (before.get(key), after.get(key));
            if old == now {
                continue;
            }
            if let (Some(old), Some(now)) = (old, now) {
                if old["author"] != now["author"]
                    || old["author_owner_hash"] != now["author_owner_hash"]
                {
                    return Err(super::signing::policy(
                        "publisher_ownership_conflict",
                        http::StatusCode::CONFLICT,
                    ));
                }
                // An independent promotion must remain a root. It neither
                // changes authenticated bytes nor invalidates dependencies.
                if [
                    "version",
                    "pishoo_version",
                    "package_sha256",
                    "signer_leaf_fingerprint_sha256",
                    "has_lib",
                    "has_app",
                    "dependencies",
                ]
                .iter()
                .all(|field| old[*field] == now[*field])
                {
                    continue;
                }
            }
            return Err(if self.reused.contains(key) {
                conflict()
            } else {
                super::signing::policy("package_version_conflict", http::StatusCode::CONFLICT)
            });
        }
        Ok(())
    }
}

fn index(entries: &[Value]) -> Result<BTreeMap<&str, &Value>> {
    entries
        .iter()
        .map(|entry| Ok((name(entry)?, entry)))
        .collect()
}

pub(super) fn validate<'a>(
    installed: &'a [Value],
    targets: impl IntoIterator<Item = &'a Value>,
) -> Result<()> {
    let mut active = index(installed)?;
    let mut changed = BTreeSet::new();
    for entry in targets {
        let key = name(entry)?;
        if !changed.insert(key) {
            return Err(Error::BadRequest("duplicate installation root".into()));
        }
        active.insert(key, entry);
    }
    check_set(active.into_values(), Requirement::dependency)
}

pub(super) fn validate_releases(candidates: &[Value]) -> Result<()> {
    check_set(candidates, Requirement::dependency)
}

type Releases<'a> = BTreeMap<Version, &'a Value>;

// Callers supply a complete candidate set. Check every caller version and
// each of its edges independently; mutual dependencies need no traversal.
fn check_set<'a>(
    candidates: impl IntoIterator<Item = &'a Value>,
    requirement: impl Fn(&str) -> Option<Requirement>,
) -> Result<()> {
    let mut graph = BTreeMap::<&str, Releases>::new();
    for candidate in candidates {
        let versions = graph.entry(name(candidate)?).or_default();
        let version = candidate["version"]
            .as_str()
            .and_then(version::release)
            .ok_or_else(conflict)?;
        if let Some(previous) = versions.values().next()
            && (previous["author"] != candidate["author"]
                || !candidate["author"].is_string()
                || candidate["author_owner_hash"].as_str().is_none_or(|hash| {
                    hash.len() != 64
                        || !hash
                            .bytes()
                            .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
                })
                || previous["author_owner_hash"] != candidate["author_owner_hash"])
        {
            return Err(Error::PackagePolicy {
                code: "publisher_ownership_conflict",
                status: http::StatusCode::CONFLICT,
            });
        }
        if versions.insert(version, candidate).is_some() {
            return Err(Error::PackagePolicy {
                code: "package_version_conflict",
                status: http::StatusCode::CONFLICT,
            });
        }
    }
    for caller in graph.values().flat_map(|versions| versions.values()) {
        for edge in caller["dependencies"]
            .as_array()
            .ok_or_else(expanded_error)?
        {
            let providers = graph.get(name(edge)?).ok_or(Error::PackagePolicy {
                code: "dependency_unavailable",
                status: http::StatusCode::CONFLICT,
            })?;
            let expected = edge["version"]
                .as_str()
                .and_then(&requirement)
                .ok_or_else(conflict)?;
            let selected = expected.select(providers.keys()).ok_or_else(conflict)?;
            if edge["author"]
                .as_str()
                .is_some_and(|author| providers[selected]["author"] != author)
            {
                return Err(conflict());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/package/plan.rs"]
mod tests;
