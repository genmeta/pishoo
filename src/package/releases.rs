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
    let catalog = registry::catalog(&tx)?;
    let rows = &catalog.releases;
    let active = catalog.active(name).ok_or(Error::RouteNotFound)?;
    let mut versions = Vec::new();
    for entry in catalog.versions(name) {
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
                let edges = other["dependencies"].as_array().unwrap();
                edges.iter().any(|edge| {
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

pub(super) fn install_target(value: &Value) -> Result<(String, String, String)> {
    let invalid = || Error::BadRequest("invalid package release fields".into());
    let fields = value.as_object().ok_or_else(invalid)?;
    if fields
        .keys()
        .any(|k| !matches!(k.as_str(), "name" | "author" | "version"))
    {
        return Err(invalid());
    }
    let name = value["name"].as_str().ok_or_else(invalid)?;
    let version = value["version"].as_str().ok_or_else(invalid)?;
    if package_name(name) != name {
        return Err(Error::BadRequest(
            "name must be a local package name".into(),
        ));
    }
    let author = match value.get("author") {
        None => "",
        Some(Value::String(a)) if crate::identity::normalize_name(a).as_ref() == Some(a) => a,
        _ => return Err(Error::BadRequest("invalid author".into())),
    };
    Ok((author.into(), name.into(), version.into()))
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

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub id: String,
    #[serde(default, deserialize_with = "explicit_string")]
    pub version: Option<String>,
}
fn explicit_string<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

pub(super) enum Removal {
    Name(String, Option<http::HeaderValue>),
    Whole(Vec<Target>),
    Scoped(Vec<Target>),
}

pub(super) fn parse(bytes: &[u8]) -> Result<Removal> {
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
    Ok(if scoped {
        Removal::Scoped(targets)
    } else {
        Removal::Whole(targets)
    })
}
