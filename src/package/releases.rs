//! Version-aware operations on one identity. No additional URL paths.
use super::{
    Sandbox, describe_api,
    format::Manifest,
    model::{InstalledRelease, Registration},
    package_name, registry, release_version, valid_id,
};
use crate::{Error, Result, identity::IdentityProfile};
use serde::Deserialize;
use serde_json::{Value, json};

impl Registration {
    // Both responses expose the package fields. Only an installed release
    // exposes local signing facts, timestamps and root status.
    fn document(&self) -> Value {
        let mut value = json!({
            "id":self.id,"name":self.name,"version":self.version.as_str(),
            "title":self.display.title.as_deref().unwrap_or(&self.name),
            "dependencies":self.dependencies,"has_lib":self.has_lib,"has_app":self.has_app,
        });
        for (key, field) in [
            ("author", &self.author),
            ("description", &self.display.description),
            ("license", &self.display.license),
            ("repository", &self.display.repository),
            ("pishoo_version", &self.display.pishoo_version),
            ("db_lib_versions", &self.display.db_lib_versions),
        ] {
            if let Some(text) = field {
                value[key] = text.as_str().into();
            }
        }
        if self.has_app {
            value["entry"] = "/".into();
        }
        value
    }
}

impl Manifest {
    pub(crate) fn document(&self) -> Value {
        let mut value = self.release.document();
        value["changelog"] = self.changelog.as_str().into();
        if let Some(docs) = &self.docs {
            value["docs"] = json!(docs);
        }
        value
    }
}

impl InstalledRelease {
    pub(super) fn network_view(
        &self,
        sandbox: &Sandbox,
        db: &rusqlite::Connection,
        owner: bool,
    ) -> Result<Value> {
        let mut value = self.describe(sandbox);
        match self.release.network() {
            Ok(jade_waz::archive::Network::Legacy) => value["network"] = json!({"version":0}),
            Ok(jade_waz::archive::Network::V1 { domains }) if self.release.binding().is_ok() => {
                value["network"] = json!({"version":1,"domains":domains});
                if owner && let Some(summary) = sandbox.network_summary(db, &self.release)? {
                    value["network"]["owner"] = summary;
                }
            }
            // Keep a quarantined version visible without attesting its facts.
            _ => (),
        }
        Ok(value)
    }

    pub(super) fn describe(&self, sandbox: &Sandbox) -> Value {
        let mut value = self.document();
        if let Some(errors) = sandbox.load_errors(&self.release.id, self.release.version.as_str()) {
            value["load_status"] = "failed".into();
            value["load_errors"] = json!(errors);
        }
        value
    }

    pub(super) fn document(&self) -> Value {
        let mut value = self.release.document();
        for (key, field) in [
            ("author_owner_hash", &self.release.author_owner_hash),
            ("package_sha256", &self.release.package_sha256),
            (
                "signer_leaf_fingerprint_sha256",
                &self.release.signer_leaf_fingerprint_sha256,
            ),
        ] {
            if let Some(text) = field {
                value[key] = text.as_str().into();
            }
        }
        if self.release.is_development() {
            value["development"] = true.into();
        }
        value["is_root"] = self.is_root.into();
        value["installed_at"] = self.installed_at.into();
        value["upgraded_at"] = self.upgraded_at.into();
        value["endpoints"] = json!([]);
        value
    }
}

#[cfg(test)]
pub(super) fn detail(profile: &IdentityProfile, name: &str, sandbox: &Sandbox) -> Result<Value> {
    detail_view(profile, name, sandbox, false)
}

pub(super) fn detail_view(
    profile: &IdentityProfile,
    name: &str,
    sandbox: &Sandbox,
    owner: bool,
) -> Result<Value> {
    let mut db = crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    let catalog = registry::catalog(&tx)?;
    let active = catalog.active(name).ok_or(Error::RouteNotFound)?;
    let mut rows = catalog.versions(name).iter().collect::<Vec<_>>();
    rows.sort_by_key(|row| std::cmp::Reverse(row.release.version.parsed()));
    let mut versions = Vec::with_capacity(rows.len());
    for row in rows {
        let entry = &row.release;
        let mut release = row.network_view(sandbox, &tx, owner)?;
        if let Some(lib) = sandbox.lib_at(&entry.id, entry.version.as_str()) {
            describe_api(&mut release, &lib.openapi, true)?;
        }
        let callers = catalog
            .registrations()
            .filter(|other| {
                other.dependencies.iter().any(|edge| {
                    edge.name == name
                        && edge.author == entry.author
                        && edge
                            .requirement()
                            .zip(entry.version.parsed())
                            .is_some_and(|(req, version)| req.accepts(version))
                })
            })
            .map(|other| json!({"name":other.name,"version":other.version.as_str()}))
            .collect::<Vec<_>>();
        release["dependents"] = callers.into();
        versions.push(release);
    }
    let mut detail =
        json!({"id":active.id,"default_version":active.version.as_str(),"versions":versions});
    if let Some(saved) = catalog.persisted_default(name)
        && saved.version != active.version
    {
        detail["store_default_version"] = saved.version.as_str().into();
    }
    Ok(detail)
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InstallTarget {
    pub name: String,
    pub version: String,
    #[serde(default, deserialize_with = "explicit_string")]
    pub author: Option<String>,
    #[serde(default, deserialize_with = "explicit_string")]
    pub from_version: Option<String>,
}

impl InstallTarget {
    pub(super) fn parse(value: &Value, upgrade: bool) -> Result<Self> {
        let invalid = || Error::BadRequest("invalid package release fields".into());
        value.as_object().ok_or_else(invalid)?;
        let target = Self::deserialize(value).map_err(|_| invalid())?;
        if package_name(&target.name) != target.name {
            return Err(Error::BadRequest(
                "name must be a local package name".into(),
            ));
        }
        if target
            .author
            .as_ref()
            .is_some_and(|a| crate::identity::normalize_name(a).as_ref() != Some(a))
        {
            return Err(Error::BadRequest("invalid author".into()));
        }
        if target.from_version.is_some() != upgrade
            || target
                .from_version
                .as_deref()
                .is_some_and(|v| !release_version(v))
        {
            return Err(Error::BadRequest("invalid or missing from_version".into()));
        }
        Ok(target)
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Batch {
    Whole { packages: Vec<String> },
    Scoped { packages: Vec<Target> },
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
    Development { id: String, version: String },
}

pub(super) fn parse(bytes: &[u8]) -> Result<Removal> {
    let invalid = || Error::BadRequest("invalid package removal targets".into());
    let batch: Batch = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let (targets, scoped) = match batch {
        Batch::Whole { packages } => (
            packages
                .into_iter()
                .map(|id| Target { id, version: None })
                .collect(),
            false,
        ),
        Batch::Scoped { packages } => (packages, true),
    };
    if !(1..=100).contains(&targets.len()) {
        return Err(invalid());
    }
    // At most 100 targets. Whole-package removal overlaps every version of the same ID.
    for (index, target) in targets.iter().enumerate() {
        let id = target.id.as_str();
        valid_id(id)?;
        if (scoped && package_name(id) == id)
            || target
                .version
                .as_deref()
                .is_some_and(|v| !release_version(v))
            || targets[..index].iter().any(|other| {
                other.id == id
                    && (target.version.is_none()
                        || other.version.is_none()
                        || target.version == other.version)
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
