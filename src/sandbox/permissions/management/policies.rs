use super::*;
use crate::setup::network_secrets::Store;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Material {
    pub(super) purpose: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    header_name: Option<String>,
    material_ref: String,
    revision: i64,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
struct Limits {
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_timeout_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_byte_timeout_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_idle_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    write_idle_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_request_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_response_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrent: Option<i64>,
}

impl Limits {
    fn fields(&self) -> [Option<i64>; 7] {
        [
            self.connect_timeout_ms,
            self.first_byte_timeout_ms,
            self.read_idle_ms,
            self.write_idle_ms,
            self.max_request_bytes,
            self.max_response_bytes,
            self.max_concurrent,
        ]
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicySpec {
    scheme: String,
    port: u16,
    address_range: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    http2_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    limits: Option<Limits>,
    pub(super) materials: Vec<Material>,
}

impl PolicySpec {
    fn validate(&self, host: &Host) -> Result<()> {
        if !matches!(self.scheme.as_str(), "http" | "https")
            || self.port == 0
            || self.scheme == "http" && (self.http2_only || !self.materials.is_empty())
        {
            return Err(invalid());
        }
        if let Some(raw) = &self.method {
            let method = Method::from_bytes(raw.as_bytes()).map_err(|_| invalid())?;
            if method == Method::CONNECT {
                return Err(policy_denied());
            }
        }
        if let Some(p) = &self.path_prefix {
            // Stored prefixes are decoded segments, just as in dial::check_path.
            let encoded = p.replace('%', "%25");
            dial::check_path(&encoded, Some(p)).map_err(|_| invalid())?;
        }
        dial::validate_range(&self.address_range).map_err(|_| policy_denied())?;
        if let Host::Ip(ip) = host
            && ip.to_string() != self.address_range
        {
            return Err(policy_denied());
        }
        if let Some(limits) = &self.limits
            && limits
                .fields()
                .into_iter()
                .zip(MAX_LIMITS)
                .any(|(v, max)| v.is_some_and(|n| n <= 0 || n > max))
        {
            return Err(policy_denied());
        }
        let mut seen = std::collections::HashSet::new();
        for m in &self.materials {
            if !digest(&m.material_ref)
                || m.revision <= 0
                || !matches!(m.purpose.as_str(), "mtls" | "ca" | "header")
                || (m.purpose == "header") != m.header_name.is_some()
                || !seen.insert((
                    &m.purpose,
                    m.header_name.as_ref().map(|n| n.to_ascii_lowercase()),
                ))
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn overlaps(&self, other: &Self) -> bool {
        fn under(a: &str, b: &str) -> bool {
            a.strip_prefix(b)
                .is_some_and(|tail| tail.is_empty() || b.ends_with('/') || tail.starts_with('/'))
        }
        let a = self.path_prefix.as_deref().unwrap_or("/");
        let b = other.path_prefix.as_deref().unwrap_or("/");
        self.scheme == other.scheme
            && self.port == other.port
            && (self.method.is_none() || other.method.is_none() || self.method == other.method)
            && (under(a, b) || under(b, a))
    }
}

pub(super) fn read(
    db: &Connection,
    name: &str,
    target: &Target,
    scope: Scope<'_>,
) -> Result<Vec<PolicySpec>> {
    let (domain, ip) = target.fields();
    let mut stmt=db.prepare_cached("SELECT id,scheme,port,address_range,method,path_prefix,http2_only,
        connect_timeout_ms,first_byte_timeout_ms,read_idle_ms,write_idle_ms,max_request_bytes,max_response_bytes,max_concurrent
        FROM package_network_policy WHERE package_name=?1 AND scope=?2 AND binding=?3 AND domain IS ?4 AND ip IS ?5 ORDER BY id")?;
    let mut rows = stmt.query(params![name, scope.kind, scope.binding, domain, ip])?;
    let mut policies = Vec::new();
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        let limits = Limits {
            connect_timeout_ms: r.get(7)?,
            first_byte_timeout_ms: r.get(8)?,
            read_idle_ms: r.get(9)?,
            write_idle_ms: r.get(10)?,
            max_request_bytes: r.get(11)?,
            max_response_bytes: r.get(12)?,
            max_concurrent: r.get(13)?,
        };
        let materials = db.prepare_cached("SELECT purpose,header_name,material_ref,revision FROM package_network_material WHERE policy_id=?1 ORDER BY purpose,header_name")?
            .query_map([id],|m| Ok(Material{purpose:m.get(0)?,header_name:m.get(1)?,material_ref:m.get(2)?,revision:m.get(3)?}))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        policies.push(PolicySpec {
            scheme: r.get(1)?,
            port: r.get(2)?,
            address_range: r.get(3)?,
            method: r.get(4)?,
            path_prefix: r.get(5)?,
            http2_only: r.get(6)?,
            limits: (limits != Limits::default()).then_some(limits),
            materials,
        });
    }
    Ok(policies)
}

fn ids(db: &Connection, name: &str, target: &Target, scope: Scope<'_>) -> Result<Vec<i64>> {
    let (domain, ip) = target.fields();
    Ok(db.prepare("SELECT id FROM package_network_policy WHERE package_name=?1 AND scope=?2 AND binding=?3 AND domain IS ?4 AND ip IS ?5 ORDER BY id")?
        .query_map(params![name,scope.kind,scope.binding,domain,ip],|r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
}

pub(super) fn replace(
    tx: &Transaction<'_>,
    source: &Source,
    host: &Host,
    scope: Scope<'_>,
    policies: &[PolicySpec],
) -> Result<()> {
    let target = Target::of(host);
    let (domain, ip) = target.fields();
    if ip.is_some() && policies.is_empty() {
        return Err(invalid());
    }
    for (index, p) in policies.iter().enumerate() {
        p.validate(host)?;
        if policies[..index].iter().any(|other| p.overlaps(other)) {
            return Err(invalid());
        }
    }
    // Keep stable IDs for limits-only edits. The replacement layer rebinds
    // retained references if any other part of the boundary has changed.
    let old = ids(tx, &source.package, &target, scope)?;
    tx.execute("DELETE FROM package_network_policy WHERE package_name=?1 AND scope=?2 AND binding=?3 AND domain IS ?4 AND ip IS ?5",
        params![source.package,scope.kind,scope.binding,domain,ip])?;
    for (index, p) in policies.iter().enumerate() {
        let l = p.limits.as_ref().map_or([None; 7], Limits::fields);
        tx.execute("INSERT INTO package_network_policy(id,package_name,scope,binding,domain,ip,scheme,port,address_range,method,path_prefix,http2_only,
            connect_timeout_ms,first_byte_timeout_ms,read_idle_ms,write_idle_ms,max_request_bytes,max_response_bytes,max_concurrent)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",params![old.get(index),source.package,scope.kind,scope.binding,domain,ip,p.scheme,p.port,p.address_range,p.method,p.path_prefix,p.http2_only,
                l[0],l[1],l[2],l[3],l[4],l[5],l[6]])?;
        let id = tx.last_insert_rowid();
        for m in &p.materials {
            tx.execute("INSERT INTO package_network_material(policy_id,purpose,header_name,material_ref,revision) VALUES(?,?,?,?,?)",
                params![id,m.purpose,m.header_name,m.material_ref,m.revision])?;
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalImport {
    policy: usize,
    purpose: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    header_name: Option<String>,
}

pub(in crate::sandbox::permissions) struct Import {
    policy_id: i64,
    port: u16,
    purpose: Purpose,
    file: Zeroizing<Vec<u8>>,
    offset: usize,
}

pub(super) fn import(
    tx: &Transaction<'_>,
    source: &Source,
    host: &Host,
    scope: Scope<'_>,
    policies: &[PolicySpec],
    hash: &str,
) -> Result<Import> {
    let invalid_material = || material_error(Failure::Invalid);
    let file = Store::open(&source.profile, false)
        .and_then(|s| s.take_import(hash))
        .map_err(|_| material_error(Failure::Unavailable))?;
    let input = file.get(32..).ok_or_else(invalid_material)?;
    let end = input
        .iter()
        .position(|&b| b == b'\n')
        .filter(|&i| i <= 4063)
        .ok_or_else(invalid_material)?;
    let local: LocalImport = decode(&input[..end]).map_err(|_| invalid_material())?;
    let p = policies
        .get(local.policy)
        .filter(|p| p.scheme == "https")
        .ok_or_else(invalid_material)?;
    let purpose = match (local.purpose.as_str(), local.header_name) {
        ("ca", None) => Purpose::Ca,
        ("mtls", None) => Purpose::Mtls,
        ("header", Some(name)) => Purpose::Header(name.parse().map_err(|_| invalid_material())?),
        _ => return Err(invalid_material()),
    };
    let policy_id = *ids(tx, &source.package, &Target::of(host), scope)?
        .get(local.policy)
        .ok_or_else(stale)?;
    Ok(Import {
        policy_id,
        port: p.port,
        purpose,
        file,
        offset: 33 + end,
    })
}

impl Import {
    /// Return the policy to drain only for a rotation of an existing purpose.
    /// The management handler has already compared the full, unchanged scope.
    pub(in crate::sandbox::permissions) fn commit(
        self,
        tx: Transaction<'_>,
        source: &Source,
        host: &Host,
        subject: &str,
    ) -> Result<Option<i64>> {
        let origin = Origin {
            host: host.clone(),
            scheme: Scheme::HTTPS,
            port: self.port,
        };
        let selection = Selection {
            profile: &source.profile,
            subject,
            package: &source.package,
            version: &source.version,
            archive: &source.archive,
            publisher: source.publisher.as_deref(),
            origin: &origin,
            policy_id: self.policy_id,
        };
        let old = selection.read(&tx).map_err(material_error)?;
        let rotation = old.has_purpose(&self.purpose);
        selection
            .change_locked(tx, &old, self.purpose, Some(&self.file[self.offset..]))
            .map_err(material_error)?;
        Ok(rotation.then_some(self.policy_id))
    }
}
