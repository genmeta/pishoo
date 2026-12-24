//! The terminal can echo facts and propose policies. It never supplies a
//! database identity, a policy ID or an authority to grant a release.
use super::change::{Action, material_error};
use super::*;
use crate::sandbox::{
    Sandbox,
    host::credentials::{Failure, Purpose},
};
use rusqlite::{OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

mod policies;
pub(super) use policies::Import;
use policies::PolicySpec;

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Owner {
    pub(crate) name: String,
    pub(crate) subject: String,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
struct Release {
    name: String,
    version: String,
    channel: String,
    package_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    publisher_subject: Option<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(rename_all = "snake_case")]
enum Target {
    Domain(String),
    Ip(String),
}

impl Target {
    fn host(&self) -> Result<Host> {
        match self {
            Self::Domain(name) => Ok(Host::Domain(network_domain(name).map_err(|_| invalid())?)),
            Self::Ip(raw) => {
                let ip = raw
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| invalid())?
                    .to_canonical();
                if ip.to_string() != *raw {
                    return Err(invalid());
                }
                dial::validate_range(raw).map_err(|_| policy_denied())?;
                Ok(Host::Ip(ip))
            }
        }
    }
    fn of(host: &Host) -> Self {
        match host {
            Host::Domain(domain) => Self::Domain(domain.clone()),
            Host::Ip(ip) => Self::Ip(ip.to_string()),
        }
    }
    fn fields(&self) -> (Option<&str>, Option<&str>) {
        match self {
            Self::Domain(d) => (Some(d), None),
            Self::Ip(i) => (None, Some(i)),
        }
    }
}

#[derive(Serialize, Deserialize, Copy, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Intent {
    Allow,
    Deny,
    Revoke,
    ReplacePolicies,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Inspect {
    name: String,
    version: String,
    package_sha256: String,
    target: Target,
    action: Intent,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Decision {
    scope: String,
    binding: String,
    effect: String,
    policies: Vec<PolicySpec>,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    owner: Owner,
    release: Release,
    target: Target,
    action: Intent,
    scope: String,
    affected: Vec<Release>,
    current: Vec<Decision>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    confirmation: Confirmation,
    #[serde(skip_serializing_if = "Option::is_none")]
    policies: Option<Vec<PolicySpec>>,
}

fn invalid() -> Error {
    Error::BadRequest("invalid network operation".into())
}
fn stale() -> Error {
    crate::package::conflict("network_confirmation_stale")
}
fn policy_denied() -> Error {
    Error::PackagePolicy {
        code: "network_policy_denied",
        status: http::StatusCode::FORBIDDEN,
    }
}
fn source_denied() -> Error {
    Error::PackagePolicy {
        code: "network_source_unverified",
        status: http::StatusCode::FORBIDDEN,
    }
}

// Deserialize structs directly to reject duplicates at every depth. The
// shape comparison also rejects explicit nulls and positional struct arrays.
fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let typed = serde_json::from_slice::<T>(bytes).map_err(|_| invalid())?;
    if serde_json::to_value(&typed).map_err(|_| invalid())?
        != serde_json::from_slice::<Value>(bytes).map_err(|_| invalid())?
    {
        return Err(invalid());
    }
    Ok(typed)
}

impl Release {
    fn of(name: &str, version: &str, binding: &ReleaseBinding) -> Result<Self> {
        let publisher_subject = match &binding.origin {
            ReleaseOrigin::Store { publisher, .. } => Some(publisher.clone()),
            ReleaseOrigin::Development => None,
            _ => return Err(source_denied()),
        };
        Ok(Self {
            name: name.into(),
            version: version.into(),
            channel: if publisher_subject.is_some() {
                "store"
            } else {
                "development"
            }
            .into(),
            package_sha256: binding.package_sha256.clone().ok_or_else(source_denied)?,
            publisher_subject,
        })
    }
}

impl Decision {
    fn read(db: &Connection, name: &str, target: &Target, scope: Scope<'_>) -> Result<Self> {
        let policies = policies::read(db, name, target, scope)?;
        let effect = match target {
            Target::Domain(domain) => db.query_row(
                "SELECT effect FROM package_network_rule WHERE package_name=?1 AND scope=?2 AND binding=?3 AND domain=?4",
                params![name,scope.kind,scope.binding,domain], |r| r.get(0)
            ).optional()?.unwrap_or_else(|| "undecided".to_owned()),
            Target::Ip(_) if policies.is_empty() => "undecided".into(),
            Target::Ip(_) => "allow".into(),
        };
        Ok(Self {
            scope: scope.kind.into(),
            binding: scope.binding.into(),
            effect,
            policies,
        })
    }

    fn reread(&self, db: &Connection, package: &str, target: &Target) -> Result<Self> {
        let kind = match self.scope.as_str() {
            "publisher" => "publisher",
            "build" => "build",
            _ => return Err(invalid()),
        };
        Self::read(
            db,
            package,
            target,
            Scope {
                kind,
                binding: &self.binding,
            },
        )
    }

    fn public(&self, target: &Target) -> Value {
        let managed = |purpose: &str| {
            self.policies
                .iter()
                .flat_map(|p| &p.materials)
                .any(|m| m.purpose == purpose)
        };
        json!({"target":target,"scope":self.scope,"effect":self.effect,"restricted":!self.policies.is_empty(),
               "managed":{"private_ca":managed("ca"),"client_certificate":managed("mtls"),"managed_headers":managed("header")}})
    }
}

impl Source {
    fn snapshot(
        &self,
        db: &Connection,
        owner: &Owner,
        host: &Host,
        action: Intent,
    ) -> Result<Confirmation> {
        if owner.name != self.profile.name() || !digest(&owner.subject) {
            return Err(Error::Denied);
        }
        let scope = self.verify(db, host)?;
        let release = Release::of(&self.package, &self.version, &self.release)?;
        let target = Target::of(host);
        let mut current = vec![Decision::read(db, &self.package, &target, scope)?];
        let mut affected = Vec::new();
        let mut add = |kind: &'static str, binding: &str| -> Result<()> {
            if !current
                .iter()
                .any(|d| d.scope == kind && d.binding == binding)
            {
                current.push(Decision::read(
                    db,
                    &self.package,
                    &target,
                    Scope { kind, binding },
                )?);
            }
            Ok(())
        };
        if scope.kind == "publisher" {
            let Host::Domain(domain) = host else {
                return Err(invalid());
            };
            let clears_builds = matches!(action, Intent::Deny | Intent::Revoke);
            for row in crate::package::catalog(db)?
                .registrations()
                .filter(|r| r.name == self.package)
            {
                // Only the selected release can authorize this operation.
                // A quarantined sibling cannot attest a release, but must
                // not prevent the Owner from reducing access.
                let binding = match row.binding() {
                    Ok(binding) => binding,
                    Err(Error::InvalidConfig(_)) if clears_builds => continue,
                    Err(Error::InvalidConfig(_)) => return Err(source_denied()),
                    Err(error) => return Err(error),
                };
                let Network::V1 { domains } = &binding.network else {
                    continue;
                };
                let other = Release::of(&row.name, row.version.as_str(), &binding)?;
                if clears_builds
                    || (other.publisher_subject == release.publisher_subject
                        && domains.contains(domain))
                {
                    add("build", &other.package_sha256)?;
                    affected.push(other);
                }
            }
            if clears_builds {
                // change_domain clears all supplemental allows, including
                // those whose release metadata can no longer be verified.
                // Bind every such decision and its policies to the review.
                let mut stmt = db.prepare(
                    "SELECT binding FROM package_network_rule
                     WHERE package_name=?1 AND domain=?2 AND scope='build'
                       AND effect='allow' ORDER BY binding",
                )?;
                for row in
                    stmt.query_map(params![self.package, domain], |r| r.get::<_, String>(0))?
                {
                    add("build", &row?)?;
                }
            }
        } else {
            if matches!(host, Host::Domain(_))
                && let Some(publisher) = &self.publisher
            {
                add("publisher", publisher)?;
            }
            affected.push(release.clone());
        }
        Ok(Confirmation {
            owner: owner.clone(),
            release,
            target,
            action,
            scope: scope.kind.into(),
            affected,
            current,
        })
    }

    fn summary(&self, db: &Connection) -> Result<Value> {
        let Network::V1 { domains } = &self.release.network else {
            return Err(source_denied());
        };
        let mut names = domains
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        let mut statement = db.prepare("SELECT domain FROM package_network_rule WHERE package_name=?1
          AND ((scope='build' AND binding=?2) OR (scope='publisher' AND binding=?3 AND effect='deny'))")?;
        for item in statement
            .query_map(params![self.package, self.archive, self.publisher], |r| {
                r.get::<_, String>(0)
            })?
        {
            names.insert(item?);
        }
        let mut decisions = Vec::new();
        for name in names {
            let target = Target::Domain(name);
            let host = target.host()?;
            let mut decision = Decision::read(db, &self.package, &target, self.scope(&host))?;
            if let Some(publisher) = &self.publisher {
                let (kind, binding) = if decision.scope == "publisher" {
                    ("build", &self.archive)
                } else {
                    ("publisher", publisher)
                };
                let other = Decision::read(db, &self.package, &target, Scope { kind, binding })?;
                if other.effect == "deny" {
                    decision = other;
                }
            }
            decisions.push(decision.public(&target));
        }
        let mut ips = db.prepare("SELECT DISTINCT ip FROM package_network_policy WHERE package_name=?1 AND ip_build_sha256=?2 ORDER BY ip")?;
        for item in ips.query_map(params![self.package, self.archive], |r| r.get(0))? {
            let target = Target::Ip(item?);
            let current = Decision::read(db, &self.package, &target, self.scope(&target.host()?))?;
            decisions.push(current.public(&target));
        }
        Ok(
            json!({"channel":if self.publisher.is_some() {"store"} else {"development"},
             "decisions":decisions,"recent_denials":self.recent()}),
        )
    }
}

impl Sandbox {
    pub(crate) fn network_summary(
        &self,
        db: &Connection,
        row: &crate::package::Registration,
    ) -> Result<Option<Value>> {
        let Some(source) = self
            .lib_at(&row.id, row.version.as_str())
            .and_then(|lib| lib.network_source.as_ref())
        else {
            return Ok(None);
        };
        if source.retired.is_cancelled() || source.release != row.binding()? {
            return Ok(None);
        }
        source.summary(db).map(Some)
    }

    fn selected(
        &self,
        profile: &IdentityProfile,
        name: &str,
        version: &str,
        archive: &str,
    ) -> Result<&Source> {
        if !digest(archive)
            || !crate::package::release_version(version)
            || package_name(name) != name
        {
            return Err(invalid());
        }
        crate::package::valid_id(name)?;
        let db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let catalog = crate::package::catalog(&db)?;
        let row = catalog
            .registrations()
            .find(|r| r.name == name && r.version.as_str() == version)
            .ok_or(Error::RouteNotFound)?;
        if row
            .binding()
            .map_err(|_| source_denied())?
            .package_sha256
            .as_deref()
            != Some(archive)
        {
            return Err(stale());
        }
        self.lib_at(&row.id, version)
            .and_then(|l| l.network_source.as_deref())
            .filter(|s| s.profile.path() == profile.path() && s.archive == archive)
            .ok_or_else(source_denied)
    }

    pub(crate) fn manage_network(
        &self,
        profile: &IdentityProfile,
        owner: &Owner,
        commit: bool,
        body: &[u8],
        import: Option<&str>,
    ) -> Result<Value> {
        if self.tasks.is_closed() || owner.name != profile.name() {
            return Err(Error::Denied);
        }
        if !commit {
            let input: Inspect = decode(body)?;
            if import.is_some() {
                return Err(invalid());
            }
            let host = input.target.host()?;
            if matches!(host, Host::Ip(_)) && matches!(input.action, Intent::Allow | Intent::Deny) {
                return Err(invalid());
            }
            let source =
                self.selected(profile, &input.name, &input.version, &input.package_sha256)?;
            let _lock = identity_lock(profile, FlockOperation::LockShared)?;
            let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let tx = db.transaction()?;
            let confirmation = source.snapshot(&tx, owner, &host, input.action)?;
            Ok(json!({"confirmation":confirmation}))
        } else {
            let Commit {
                confirmation: expected,
                policies,
            } = decode(body)?;
            let release = &expected.release;
            let host = expected.target.host()?;
            let source = self.selected(
                profile,
                &release.name,
                &release.version,
                &release.package_sha256,
            )?;
            let action = match expected.action {
                Intent::Allow => Action::Allow,
                Intent::Deny => Action::Deny,
                Intent::Revoke => Action::Revoke,
                Intent::ReplacePolicies => Action::ReplacePolicies {
                    subject: &owner.subject,
                },
            };
            if (expected.action == Intent::ReplacePolicies) != policies.is_some()
                || import.is_some() && policies.is_none()
            {
                return Err(invalid());
            }
            self.apply_network(
                source,
                &host,
                action,
                |tx, scope| {
                    let observed = source.snapshot(tx, owner, &host, expected.action)?;
                    if observed != expected || observed.scope != scope.kind {
                        return Err(stale());
                    }
                    let Some(policies) = policies else { return Ok(None) };
                    if let Host::Domain(domain) = &host
                        && source.decision(tx,domain,scope)? != Some(true)
                    {
                        return Err(policy_denied());
                    }
                    if let Some(hash) = import {
                        if policies != observed.current[0].policies {
                            return Err(invalid());
                        }
                        return policies::import(tx,source,&host,scope,&policies,hash).map(Some);
                    }
                    policies::replace(tx, source, &host, scope, &policies)?;
                    Ok(None)
                },
                |db| {
                    let current = expected.current.iter()
                        .map(|d| d.reread(db, &source.package, &expected.target))
                        .collect::<Result<Vec<_>>>()?;
                    Ok(json!({"scope":expected.scope,"affected":expected.affected,"current":current}))
                },
            )
        }
    }
}
