//! Version-aware operations on one identity. No additional URL paths.
use super::{Sandbox, describe_api, package_name, registry, release_version, satisfies, valid_id};
use crate::{Error, Result, identity::IdentityProfile, setup::open_config};
use rusqlite::OpenFlags;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;

pub(super) fn detail(profile: &IdentityProfile, name: &str, sandbox: &Sandbox) -> Result<Value> {
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    if !crate::setup::multi_version(&tx)? {
        return Err(Error::BadRequest("unexpected package query".into()));
    }
    let active = registry::package_document(&tx, name)?;
    let rows = registry::release_documents(&tx)?;
    let mut versions = Vec::new();
    for entry in rows.iter().filter(|row| row["id"] == active["id"]) {
        let mut release = entry.clone();
        let id = entry["id"].as_str().unwrap();
        let version = entry["version"].as_str().unwrap();
        sandbox.describe_release(&mut release);
        if let Some(lib) = sandbox.lib_at(id, version) {
            describe_api(&mut release, &lib.openapi, true)?;
        }
        let callers = rows
            .iter()
            .filter(|other| {
                other["dependencies"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|edge| {
                        edge["name"] == name
                            && edge["author"] == entry["author"]
                            && satisfies(version, edge["version"].as_str().unwrap())
                    })
            })
            .map(|other| json!({"name":other["name"],"version":other["version"]}))
            .collect::<Vec<_>>();
        release["dependents"] = callers.into();
        versions.push(release);
    }
    versions.sort_by_cached_key(|r| {
        std::cmp::Reverse(super::version::release(r["version"].as_str().unwrap()))
    });
    Ok(json!({"id":active["id"],"default_version":active["version"],"versions":versions}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    packages: Targets,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Targets {
    Whole(Vec<String>),
    Scoped(Vec<Target>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub id: String,
    #[serde(default, deserialize_with = "explicit_version")]
    pub version: Option<String>,
}
fn explicit_version<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

pub(super) fn parse(bytes: &[u8]) -> Result<(Vec<Target>, bool)> {
    let invalid = || Error::BadRequest("invalid package removal targets".into());
    let batch: Batch = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let (targets, scoped) = match batch.packages {
        Targets::Whole(ids) => (
            ids.into_iter()
                .map(|id| Target { id, version: None })
                .collect(),
            false,
        ),
        Targets::Scoped(items) if cfg!(feature = "multi-version") => (items, true),
        _ => return Err(invalid()),
    };
    if !(1..=100).contains(&targets.len()) {
        return Err(invalid());
    }
    let mut seen = HashSet::new();
    for target in &targets {
        valid_id(&target.id)?;
        if (scoped && package_name(&target.id) == target.id)
            || target
                .version
                .as_deref()
                .is_some_and(|v| !release_version(v))
            || !seen.insert((&target.id, &target.version))
            || targets.iter().any(|other| {
                other.id == target.id && other.version.is_none() != target.version.is_none()
            })
        {
            return Err(invalid());
        }
    }
    Ok((targets, scoped))
}
