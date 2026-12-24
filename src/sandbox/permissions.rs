//! Ordinary HTTP authority for one installed release. The guest supplies the
//! request, never the release, policy id, publisher, or identity database.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use http::{
    Method,
    uri::{PathAndQuery, Scheme},
};
use jade_waz::archive::{Network, network_domain};
use rusqlite::{Connection, OpenFlags, params};
use rustix::fs::FlockOperation;
use tokio_util::sync::CancellationToken;
use wasmtime_wasi_http::Error as HttpError;

use super::host::{
    credentials::Selection,
    dial::{self, Checked, Policy},
    target::Origin,
};
use crate::{
    Error, Result,
    identity::IdentityProfile,
    package::{
        ReleaseBinding, ReleaseOrigin, digest, identity_lock, network_binding, package_name,
    },
    setup::open_config,
};

pub(crate) mod change;
pub(crate) mod management;
mod prompts;
// Connect, first byte, read and write idle (ms), request/response bytes, concurrency.
pub(crate) const MAX_LIMITS: [i64; 7] = [120_000, 600_000, 600_000, 600_000, 1 << 30, 4 << 30, 128];
pub(crate) use super::host::target::Host;

#[cfg(test)]
#[path = "../../tests/unit/package/permissions/network.rs"]
mod tests;

pub(super) struct Source {
    pub profile: IdentityProfile,
    pub id: String,
    pub package: String,
    pub version: String,
    pub publisher: Option<String>,
    pub archive: String,
    release: ReleaseBinding,
    retired: CancellationToken,
    // Only approved hosts enter this map. Retirement of the Lib cancels its
    // whole subtree, including requests on prior snapshots.
    targets: Mutex<HashMap<Host, CancellationToken>>,
    prompts: Arc<prompts::Prompts>,
}

#[derive(Debug)]
pub(super) enum Denial {
    /// The only case eligible for N16's direct-Owner prompt.
    Missing,
    Error(HttpError),
}

impl From<Denial> for HttpError {
    fn from(value: Denial) -> Self {
        match value {
            Denial::Missing => Self::HttpRequestDenied,
            Denial::Error(error) => error,
        }
    }
}

fn denied<T>(_: T) -> Denial {
    Denial::Error(HttpError::HttpRequestDenied)
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Scope<'a> {
    pub(crate) kind: &'static str,
    pub(crate) binding: &'a str,
}

impl Source {
    pub(super) fn new(
        profile: IdentityProfile,
        id: String,
        version: String,
        release: ReleaseBinding,
        retired: CancellationToken,
    ) -> Result<Arc<Self>> {
        let publisher = match &release.origin {
            ReleaseOrigin::Store { publisher, signer } if digest(publisher) && digest(signer) => {
                Some(publisher.clone())
            }
            ReleaseOrigin::Development => None,
            _ => return Err(Error::Denied),
        };
        let package = package_name(&id);
        if package == id
            || !matches!(release.network, Network::V1 { .. })
            || !release.component_sha256.as_deref().is_some_and(digest)
        {
            return Err(Error::Denied);
        }
        let archive = release
            .package_sha256
            .as_ref()
            .filter(|s| digest(s))
            .ok_or(Error::Denied)?;
        Ok(Arc::new(Self {
            prompts: prompts::Prompts::shared(&profile),
            profile,
            package: package.to_owned(),
            id,
            version,
            publisher,
            archive: archive.clone(),
            release,
            retired,
            targets: Mutex::default(),
        }))
    }

    fn verify(&self, db: &Connection, host: &Host) -> Result<Scope<'_>> {
        if self.retired.is_cancelled()
            || network_binding(db, &self.id, &self.version)? != self.release
        {
            return Err(Error::Denied);
        }
        if let Host::Domain(name) = host
            && !network_domain(name).is_ok_and(|canonical| canonical == *name)
        {
            return Err(Error::Denied);
        }
        Ok(self.scope(host))
    }

    fn scope(&self, host: &Host) -> Scope<'_> {
        if let Host::Domain(name) = host
            && let Some(publisher) = &self.publisher
            && let Network::V1 { domains } = &self.release.network
            && domains.contains(name)
        {
            return Scope {
                kind: "publisher",
                binding: publisher,
            };
        }
        Scope {
            kind: "build",
            binding: &self.archive,
        }
    }

    /// An undeclared domain cannot inherit a publisher allow. A publisher
    /// deny still applies to that store build, even with an explicit build allow.
    fn decision(&self, db: &Connection, domain: &str, scope: Scope<'_>) -> Result<Option<bool>> {
        let mut rules = db.prepare(
            "SELECT scope,effect FROM package_network_rule WHERE package_name=?1 AND domain=?2
             AND ((scope='publisher' AND binding=?3) OR (scope='build' AND binding=?4))",
        )?;
        let mut rows = rules.query(params![self.package, domain, self.publisher, self.archive])?;
        let mut allow = None;
        while let Some(row) = rows.next()? {
            match row.get::<_, String>(1)?.as_str() {
                "deny" => return Ok(Some(false)),
                "allow" if row.get::<_, String>(0)? == scope.kind => allow = Some(true),
                "allow" => (),
                _ => return Err(Error::Denied),
            }
        }
        Ok(allow)
    }

    /// Take the shared catalog lock through registration of the cancellation
    /// token so a concurrent commit cannot miss this grant.
    pub(super) fn authorize(
        self: &Arc<Self>,
        subject: &str,
        origin: Origin,
        method: &Method,
        resource: &PathAndQuery,
    ) -> std::result::Result<Grant, Denial> {
        self.authorize_and_lock(subject, origin, method, resource)
            .map(|(grant, _lock)| grant)
    }

    fn authorize_and_lock(
        self: &Arc<Self>,
        subject: &str,
        origin: Origin,
        method: &Method,
        resource: &PathAndQuery,
    ) -> std::result::Result<(Grant, std::fs::File), Denial> {
        if !digest(subject) {
            return Err(denied(()));
        }
        if method == Method::CONNECT {
            return Err(Denial::Error(HttpError::HttpRequestMethodInvalid));
        }
        dial::check_path(resource.path(), None).map_err(Denial::Error)?;
        let lock = identity_lock(&self.profile, FlockOperation::LockShared).map_err(denied)?;
        let mut db =
            open_config(&self.profile, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(denied)?;
        let tx = db.transaction().map_err(denied)?;
        let scope = self.verify(&tx, &origin.host).map_err(denied)?;
        if let Host::Domain(domain) = &origin.host {
            match self.decision(&tx, domain, scope).map_err(denied)? {
                Some(true) => (),
                Some(false) => return Err(denied(())),
                None => return Err(Denial::Missing),
            }
        }
        let restriction =
            select_policy(&tx, &self.package, scope, &origin, method, resource).map_err(denied)?;
        let policy = match (&restriction, &origin.host) {
            (Some(row), _) => Policy::Restricted {
                origin: &origin,
                address_range: &row.range,
                method: row.method.as_deref(),
                path_prefix: row.prefix.as_deref(),
            },
            (None, Host::Domain(domain)) => Policy::Default { domain },
            (None, Host::Ip(_)) => return Err(denied(())),
        };
        let checked =
            Checked::new(origin.clone(), method, resource, Some(policy)).map_err(Denial::Error)?;
        let key = serde_json::to_vec(&(scope.kind, scope.binding, &restriction)).map_err(denied)?;
        let cancelled = self
            .targets
            .lock()
            .unwrap()
            .entry(origin.host.clone())
            .or_insert_with(|| self.retired.child_token())
            .clone();
        if cancelled.is_cancelled() {
            return Err(denied(()));
        }
        let grant = Grant {
            checked,
            origin,
            subject: subject.to_owned(),
            source: self.clone(),
            policy_id: restriction.as_ref().map(|r| r.id),
            http2_only: restriction.as_ref().is_some_and(|r| r.http2_only),
            limits: restriction.map_or([None; 7], |r| r.limits),
            key,
            cancelled,
        };
        Ok((grant, lock))
    }
}

#[derive(serde::Serialize)]
struct Restriction {
    id: i64,
    range: String,
    method: Option<String>,
    prefix: Option<String>,
    http2_only: bool,
    limits: [Option<i64>; 7],
}

fn select_policy(
    db: &Connection,
    package: &str,
    scope: Scope<'_>,
    origin: &Origin,
    method: &Method,
    resource: &PathAndQuery,
) -> Result<Option<Restriction>> {
    let (domain, ip) = match &origin.host {
        Host::Domain(domain) => (Some(domain.as_str()), None),
        Host::Ip(ip) => (None, Some(ip.to_string())),
    };
    // Check the entire replacement set. Filtering the SQL by port or method
    // would silently restore the default on a miss.
    let mut policies = db.prepare(
        "SELECT id,scheme,port,address_range,method,path_prefix,http2_only,
                connect_timeout_ms,first_byte_timeout_ms,read_idle_ms,write_idle_ms,
                max_request_bytes,max_response_bytes,max_concurrent
         FROM package_network_policy WHERE package_name=?1 AND scope=?2 AND binding=?3
         AND domain IS ?4 AND ip IS ?5",
    )?;
    let mut rows = policies.query(params![package, scope.kind, scope.binding, domain, ip])?;
    let mut restricted = false;
    let mut selected = None;
    while let Some(row) = rows.next()? {
        restricted = true;
        let required = row.get::<_, Option<String>>(4)?;
        let prefix = row.get::<_, Option<String>>(5)?;
        if row.get::<_, String>(1)? != origin.scheme.as_str()
            || row.get::<_, u16>(2)? != origin.port
            || required.as_deref().is_some_and(|m| m != method.as_str())
            || dial::check_path(resource.path(), prefix.as_deref()).is_err()
        {
            continue;
        }
        if selected.is_some() {
            return Err(Error::Denied);
        }
        selected = Some(Restriction {
            id: row.get(0)?,
            range: row.get(3)?,
            method: required,
            prefix,
            http2_only: row.get(6)?,
            limits: [
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
                row.get(10)?,
                row.get(11)?,
                row.get(12)?,
                row.get(13)?,
            ],
        });
    }
    if restricted && selected.is_none() {
        return Err(Error::Denied);
    }
    Ok(selected)
}

pub(super) struct Grant {
    pub source: Arc<Source>,
    pub subject: String,
    pub origin: Origin,
    pub checked: Checked,
    pub policy_id: Option<i64>,
    pub http2_only: bool,
    pub limits: [Option<i64>; 7],
    pub cancelled: CancellationToken,
    key: Vec<u8>,
}

impl Grant {
    /// Transport also keys by identity, release, origin and material snapshot.
    pub fn policy_key(&self) -> &[u8] {
        &self.key
    }

    pub fn selection(&self) -> Option<Selection<'_>> {
        if self.origin.scheme != Scheme::HTTPS {
            return None;
        }
        Some(Selection {
            profile: &self.source.profile,
            subject: &self.subject,
            package: &self.source.package,
            version: &self.source.version,
            archive: &self.source.archive,
            publisher: self.source.publisher.as_deref(),
            policy_id: self.policy_id?,
            origin: &self.origin,
        })
    }

    pub fn recheck(&self) -> wasmtime_wasi_http::Result<()> {
        self.recheck_for_dispatch().map(drop)
    }

    /// Keep the same reader lock from the final check through synchronous
    /// credential injection and dispatch. Never hold it across network I/O.
    pub fn recheck_for_dispatch(&self) -> wasmtime_wasi_http::Result<std::fs::File> {
        if self.cancelled.is_cancelled() {
            return Err(HttpError::HttpRequestDenied);
        }
        let (current, lock) = self.source.authorize_and_lock(
            &self.subject,
            self.origin.clone(),
            self.checked.method(),
            self.checked
                .uri()
                .path_and_query()
                .ok_or(HttpError::HttpRequestUriInvalid)?,
        )?;
        if self.cancelled.is_cancelled() || current.key != self.key {
            return Err(HttpError::HttpRequestDenied);
        }
        Ok(lock)
    }
}
