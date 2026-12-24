//! Internal boundary between a uniquely authorized v6 policy and ordinary TLS.
//! Nothing in this module grants network access or accepts caller-supplied IDs.
use http::{HeaderMap, HeaderName, HeaderValue, Method, uri::Scheme};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use super::{
    bindings::pishoo::host::identity::Caller,
    dial::check_path,
    target::{Host, Origin},
};
use crate::{
    identity::IdentityProfile,
    setup::{
        network_secrets::{self, MAX_BYTES, Store},
        open_config,
    },
};

pub mod replacement;
mod tls;

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Denied,
    Stale,
    Invalid,
    Unavailable,
}
use Failure::*;
type Result<T> = std::result::Result<T, Failure>;

impl From<rusqlite::Error> for Failure {
    fn from(_: rusqlite::Error) -> Self {
        Unavailable
    }
}
impl From<std::io::Error> for Failure {
    fn from(_: std::io::Error) -> Self {
        Unavailable
    }
}

/// Input from the verified running release and the policy decision. A local
/// release has no publisher, including when a store version coexists with it.
#[derive(Clone, Copy)]
pub struct Selection<'a> {
    pub profile: &'a IdentityProfile,
    pub subject: &'a str,
    pub package: &'a str,
    pub version: &'a str,
    pub archive: &'a str,
    pub publisher: Option<&'a str>,
    pub policy_id: i64,
    pub origin: &'a Origin,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Purpose {
    Ca,
    Mtls,
    Header(HeaderName),
}

impl Purpose {
    fn fields(&self) -> (&'static str, Option<&str>) {
        match self {
            Self::Ca => ("ca", None),
            Self::Mtls => ("mtls", None),
            Self::Header(name) => ("header", Some(name.as_str())),
        }
    }

    fn validate(&self) -> Result<()> {
        if let Self::Header(name) = self {
            // Only an explicitly named business field or Authorization may
            // carry a secret. Do not let punctuation aliases name a control.
            let s = name.as_str();
            if !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                || ["pishoo-", "proxy-", "x-forwarded-", "sec-", "content-"]
                    .iter()
                    .any(|p| s.starts_with(p))
                || matches!(
                    s,
                    "host"
                        | "connection"
                        | "upgrade"
                        | "keep-alive"
                        | "te"
                        | "transfer-encoding"
                        | "trailer"
                        | "expect"
                        | "if-reviewed"
                        | "cookie"
                        | "set-cookie"
                        | "forwarded"
                        | "via"
                        | "accept"
                        | "origin"
                        | "referer"
                        | "user-agent"
                        | "range"
                        | "location"
                        | "www-authenticate"
                )
            {
                return Err(Invalid);
            }
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct Reference {
    purpose: Purpose,
    id: String,
    revision: i64,
}

// Even a confirmed policy edit cannot transfer material across this boundary.
#[derive(PartialEq, Eq)]
struct Boundary {
    profile: String,
    subject: String,
    package: String,
    publisher: Option<String>,
    scope: String,
    binding: String,
    domain: Option<String>,
    ip: Option<String>,
    port: u16,
}

// Compare the full snapshot for confirmation and connection reuse. Publisher
// material can span declared versions, but a connection always pins one build.
#[derive(PartialEq, Eq)]
pub struct Binding {
    target: Boundary,
    policy_id: i64,
    range: String,
    archive: String,
    version: String,
    method: Option<String>,
    prefix: Option<String>,
    h2_only: bool,
    limits: [Option<i64>; 7],
    materials: Vec<Reference>,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct Status {
    pub private_ca: bool,
    pub client_certificate: bool,
    pub managed_headers: bool,
}

impl Binding {
    pub(in crate::sandbox) fn has_purpose(&self, purpose: &Purpose) -> bool {
        self.materials.iter().any(|m| &m.purpose == purpose)
    }

    pub fn status(&self) -> Status {
        Status {
            private_ca: self.materials.iter().any(|m| m.purpose == Purpose::Ca),
            client_certificate: self.materials.iter().any(|m| m.purpose == Purpose::Mtls),
            managed_headers: self
                .materials
                .iter()
                .any(|m| matches!(m.purpose, Purpose::Header(_))),
        }
    }

    fn context(&self, purpose: &Purpose, revision: i64) -> Result<Vec<u8>> {
        let target = &self.target;
        let scope = serde_json::to_vec(&(
            &target.profile,
            &target.subject,
            &target.package,
            &target.publisher,
            self.policy_id,
            &target.scope,
            &target.binding,
            &target.domain,
            &target.ip,
            target.port,
            &self.range,
            &self.method,
            &self.prefix,
            self.h2_only,
        ))
        .map_err(|_| Invalid)?;
        serde_json::to_vec(&(scope, purpose.fields(), revision)).map_err(|_| Invalid)
    }

    fn check_request(&self, caller: &Caller, method: &Method, path: &str) -> Result<()> {
        if matches!(caller, Caller::LocalService(_))
            && self.materials.iter().any(|m| m.purpose != Purpose::Ca)
        {
            return Err(Denied);
        }
        if self.method.as_ref().is_some_and(|m| m != method.as_str()) {
            return Err(Denied);
        }
        check_path(path, self.prefix.as_deref()).map_err(|_| Denied)
    }
}

fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

impl Selection<'_> {
    pub(in crate::sandbox) fn read(&self, db: &Connection) -> Result<Binding> {
        if self.origin.scheme != Scheme::HTTPS
            || !digest(self.subject)
            || !digest(self.archive)
            || self.publisher.is_some_and(|p| !digest(p))
        {
            return Err(Denied);
        }
        let (domain, ip) = match &self.origin.host {
            Host::Domain(d) => (Some(d.as_str()), None),
            Host::Ip(ip) => (None, Some(ip.to_string())),
        };
        let (scope, binding, range, method, prefix, h2_only, limits) = db.query_row(
            "SELECT n.scope,n.binding,n.address_range,n.method,n.path_prefix,n.http2_only,
                    n.connect_timeout_ms,n.first_byte_timeout_ms,n.read_idle_ms,n.write_idle_ms,
                    n.max_request_bytes,n.max_response_bytes,n.max_concurrent
             FROM package_network_policy n JOIN package p ON p.name=n.package_name
             JOIN package_release r ON r.name=p.name
             WHERE n.id=?1 AND p.name=?2 AND r.version=?3 AND r.package_sha256=?4
               AND r.network_version=1 AND n.scheme='https' AND n.port=?5
               AND n.domain IS ?6 AND n.ip IS ?7
               AND ((?8 IS NULL AND r.signer_fp IS NULL) OR
                    (?8=p.author_subject AND length(r.signer_fp)=64 AND instr(r.signer_fp,char(0))=0
                     AND r.signer_fp NOT GLOB '*[^a-f0-9]*'))
               AND NOT EXISTS (SELECT 1 FROM package_network_rule x
                   WHERE x.package_name=p.name AND x.domain=n.domain AND x.effect='deny'
                     AND ((x.scope='publisher' AND x.binding=?8) OR (x.scope='build' AND x.binding=?4)))
               AND ((n.scope='build' AND n.binding=?4) OR
                    (n.scope='publisher' AND n.binding=?8 AND EXISTS(
                       SELECT 1 FROM package_network_domain d WHERE d.package_name=r.name
                       AND d.package_version=r.version AND d.domain=n.domain)))",
            params![
                self.policy_id, self.package, self.version, self.archive,
                self.origin.port, domain, ip, self.publisher
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, bool>(5)?,
                    [r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?],
                ))
            },
        ).optional()?.ok_or(Denied)?;
        let mut stmt = db.prepare(
            "SELECT purpose,header_name,material_ref,revision FROM package_network_material
             WHERE policy_id=?1 ORDER BY purpose,header_name",
        )?;
        let mut rows = stmt.query([self.policy_id])?;
        let mut materials = Vec::new();
        while let Some(row) = rows.next()? {
            let purpose = match row.get::<_, String>(0)?.as_str() {
                "ca" => Purpose::Ca,
                "mtls" => Purpose::Mtls,
                "header" => Purpose::Header(row.get::<_, String>(1)?.parse().map_err(|_| Invalid)?),
                _ => return Err(Invalid),
            };
            purpose.validate()?;
            materials.push(Reference {
                purpose,
                id: row.get(2)?,
                revision: row.get(3)?,
            });
        }
        Ok(Binding {
            target: Boundary {
                profile: self.profile.name().to_owned(),
                subject: self.subject.to_owned(),
                package: self.package.to_owned(),
                publisher: self.publisher.map(str::to_owned),
                scope,
                binding,
                domain: domain.map(str::to_owned),
                ip,
                port: self.origin.port,
            },
            policy_id: self.policy_id,
            range,
            archive: self.archive.to_owned(),
            version: self.version.to_owned(),
            method,
            prefix,
            h2_only,
            limits,
            materials,
        })
    }

    pub fn inspect(&self) -> Result<Binding> {
        let mut db =
            open_config(self.profile, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|_| Unavailable)?;
        let tx = db.transaction()?;
        self.read(&tx)
    }

    /// Called only after trusted local confirmation. Compare the original
    /// binding under the write lock. None explicitly disables this purpose.
    #[cfg(test)]
    pub fn change(
        &self,
        expected: &Binding,
        purpose: Purpose,
        data: Option<&[u8]>,
    ) -> Result<Binding> {
        let mut db = open_config(self.profile, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|_| Unavailable)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        self.change_locked(tx, expected, purpose, data)
    }

    pub(in crate::sandbox) fn change_locked(
        &self,
        tx: rusqlite::Transaction<'_>,
        expected: &Binding,
        purpose: Purpose,
        data: Option<&[u8]>,
    ) -> Result<Binding> {
        purpose.validate()?;
        if self.read(&tx)? != *expected {
            return Err(Stale);
        }
        let previous = expected.materials.iter().find(|m| m.purpose == purpose);
        if data.is_none() && previous.is_none() {
            return Err(Stale);
        }
        let (kind, name) = purpose.fields();
        let revision = previous
            .map_or(Some(1), |m| m.revision.checked_add(1))
            .ok_or(Invalid)?;
        let store;
        let pending = if let Some(data) = data {
            if data.is_empty() || data.len() > MAX_BYTES {
                return Err(Invalid);
            }
            match &purpose {
                Purpose::Ca => {
                    tls::private_roots(data)?;
                }
                Purpose::Mtls => {
                    tls::client_identity(data)?;
                }
                Purpose::Header(_) => {
                    header_value(data)?;
                }
            }
            store = Store::open(self.profile, true)?;
            Some(store.stage(&expected.context(&purpose, revision)?, data)?)
        } else {
            None
        };
        if previous.is_some() {
            tx.execute("DELETE FROM package_network_material WHERE policy_id=?1 AND purpose=?2 AND header_name IS ?3",
                params![self.policy_id,kind,name])?;
        }
        if let Some(file) = &pending {
            tx.execute("INSERT INTO package_network_material(policy_id,purpose,header_name,material_ref,revision)
                VALUES(?1,?2,?3,?4,?5)", params![self.policy_id,kind,name,file.id(),revision])?;
        }
        let result = self.read(&tx)?;
        tx.commit()?;
        if let Some(file) = pending {
            file.commit();
        }
        if previous.is_some() {
            network_secrets::prune(self.profile);
        }
        Ok(result)
    }

    pub fn prepare(
        &self,
        caller: &Caller,
        method: &Method,
        path: &str,
        fields: &HeaderMap,
    ) -> Result<Prepared> {
        let binding = self.inspect()?;
        binding.check_request(caller, method, path)?;
        let prepared = Prepared { binding };
        prepared.check_fields(fields)?;
        prepared.load(self.profile)?;
        Ok(prepared)
    }
}

fn header_value(bytes: &[u8]) -> Result<HeaderValue> {
    if bytes.is_empty()
        || bytes.trim_ascii() != bytes
        || !bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
    {
        return Err(Invalid);
    }
    let mut value = HeaderValue::from_bytes(bytes).map_err(|_| Invalid)?;
    value.set_sensitive(true);
    Ok(value)
}

pub(super) fn system_tls() -> Result<rustls::ClientConfig> {
    tls::config(None, None, false)
}

// Pool entries retain a policy snapshot, never cached plaintext headers.
#[derive(PartialEq, Eq)]
pub struct Prepared {
    binding: Binding,
}

#[derive(Default)]
struct Loaded {
    roots: Option<rustls::RootCertStore>,
    client: Option<rustls::sign::CertifiedKey>,
    headers: HeaderMap,
}

impl Prepared {
    fn load(&self, profile: &IdentityProfile) -> Result<Loaded> {
        let mut loaded = Loaded::default();
        let binding = &self.binding;
        if !binding.materials.is_empty() {
            let store = Store::open(profile, false)?;
            for material in &binding.materials {
                let bytes = store.read(
                    &material.id,
                    &binding.context(&material.purpose, material.revision)?,
                )?;
                match &material.purpose {
                    Purpose::Ca => loaded.roots = Some(tls::private_roots(&bytes)?),
                    Purpose::Mtls => loaded.client = Some(tls::client_identity(&bytes)?),
                    Purpose::Header(name) => {
                        loaded.headers.insert(name, header_value(&bytes)?);
                    }
                }
            }
        }
        Ok(loaded)
    }

    /// Check request fields and every trailer frame, including duplicate values.
    pub fn check_fields(&self, fields: &HeaderMap) -> Result<()> {
        // A client certificate authenticates the TLS channel. Only managed
        // request fields reserve the corresponding HTTP credentials.
        if self.binding.status().managed_headers
            && fields.keys().any(|name| {
                let key = name.as_str().replace('_', "-");
                self.binding
                    .materials
                    .iter()
                    .any(|m| matches!(&m.purpose, Purpose::Header(name) if name.as_str() == key))
                    || matches!(
                        key.as_str(),
                        "authorization"
                            | "proxy-authorization"
                            | "cookie"
                            | "x-api-key"
                            | "api-key"
                    )
            })
        {
            return Err(Denied);
        }
        Ok(())
    }

    /// Before reusing TLS or sending, re-read the selected binding. A pool key
    /// containing only the origin (or only the policy id) is never sufficient.
    fn current(
        &self,
        selection: &Selection,
        caller: &Caller,
        method: &Method,
        path: &str,
    ) -> Result<Loaded> {
        self.binding.check_request(caller, method, path)?;
        if selection.inspect()? != self.binding {
            return Err(Denied);
        }
        self.load(selection.profile)
    }

    #[cfg(test)]
    pub fn recheck(
        &self,
        selection: &Selection,
        caller: &Caller,
        method: &Method,
        path: &str,
    ) -> Result<()> {
        self.current(selection, caller, method, path).map(drop)
    }

    pub fn tls_config(
        &self,
        selection: &Selection,
        caller: &Caller,
        method: &Method,
        path: &str,
    ) -> Result<(rustls::pki_types::ServerName<'static>, rustls::ClientConfig)> {
        let loaded = self.current(selection, caller, method, path)?;
        let name = match &selection.origin.host {
            Host::Domain(name) => name.clone().try_into().map_err(|_| Invalid)?,
            Host::Ip(ip) => (*ip).into(),
        };
        Ok((
            name,
            tls::config(loaded.roots, loaded.client, self.binding.h2_only)?,
        ))
    }

    pub fn inject_after_tls(
        &self,
        selection: &Selection,
        caller: &Caller,
        method: &Method,
        path: &str,
        fields: &mut HeaderMap,
    ) -> Result<()> {
        let loaded = self.current(selection, caller, method, path)?;
        self.check_fields(fields)?;
        for (name, value) in &loaded.headers {
            fields.insert(name, value.clone());
        }
        Ok(())
    }
}
