//! Pinned online publishing proof and per-request trusted Lib installation.

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

#[cfg(test)]
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[cfg(test)]
use super::package_metadata;
use super::{Sandbox, format::VerifiedPackage, plan::Baseline};
use crate::{Error, Result, identity::IdentityProfile};

// Sandbox pins are a debug-build facility. Fail closed if a release build
// inherits either override, including an empty value, from its build environment.
pub(crate) const STORE_NAME: &str = {
    assert!(
        cfg!(debug_assertions)
            || (option_env!("PISHOO_REGISTRY_NAME").is_none()
                && option_env!("PISHOO_REGISTRY_OWNER_HASH").is_none()),
        "PISHOO_REGISTRY_NAME and PISHOO_REGISTRY_OWNER_HASH are only allowed in debug builds"
    );
    match option_env!("PISHOO_REGISTRY_NAME") {
        Some(value) => value,
        None => "store.dhttp.net",
    }
};
// Independent store-server/DEPLOYMENT.md, verified on 2026-10-13.
pub(crate) const STORE_OWNER: &str = match option_env!("PISHOO_REGISTRY_OWNER_HASH") {
    Some(value) => value,
    None => "ffc3e50e1dfb7baca1cc07a7cbfcf8cb34a9bf5a9c25024fcf9a9786bb230746",
};

// Resolve only through the authenticated, pinned store, then verify the canonical release normally.
async fn resolve_author(
    endpoint: &dhttp::Endpoint,
    name: &str,
    version: &str,
    resolved: &mut std::collections::HashMap<(String, String), Value>,
) -> Result<String> {
    let key = (name.to_owned(), version.to_owned());
    if let Some(metadata) = resolved.get(&key) {
        return Ok(metadata["author"].as_str().unwrap().to_owned());
    }
    super::valid_id(name)?;
    if !super::release_version(version) {
        return Err(Error::BadRequest(
            "invalid package name or exact version".into(),
        ));
    }
    let metadata: Value = serde_json::from_slice(
        &store_get(
            endpoint,
            &format!("/store/v1/packages/{}/versions/{version}", name.to_owned()),
            8 * 1024 * 1024,
        )
        .await?,
    )
    .map_err(|_| Error::InvalidComponent("invalid store metadata".into()))?;
    let author = metadata["author"]
        .as_str()
        .ok_or_else(|| Error::InvalidComponent("missing store package author".into()))?;
    super::valid_id(&format!("{author}/{name}"))?;
    if metadata["name"] != name
        || metadata["version"] != version
        || metadata["id"] != format!("{author}/{name}")
    {
        return Err(Error::InvalidComponent(
            "store resolved a different package".into(),
        ));
    }
    let author = author.to_owned();
    resolved.insert(key, metadata);
    Ok(author)
}

// The store supplies proof of a release, never local intent or proof of
// another generation. Drop compressed transport bytes after verification.
pub(super) struct Release {
    pub(super) id: String,
    pub(super) package: VerifiedPackage,
    pub(super) proof: Value,
    pub(super) previous: Option<Value>,
    pub(super) requested: bool,
}

async fn download_release(
    endpoint: &dhttp::Endpoint,
    publisher: &str,
    name: &str,
    version: &str,
    resolved: Option<&Value>,
) -> Result<Release> {
    let id = format!("{publisher}/{name}");
    super::valid_id(&id)?;
    if !super::release_version(version) {
        return Err(Error::BadRequest(
            "version must be MAJOR.MINOR.PATCH".into(),
        ));
    }
    let path = format!(
        "/store/v1/packages/{publisher}/{}/versions/{version}",
        name.to_owned()
    );
    let metadata = match resolved {
        Some(metadata) => metadata.clone(),
        None => serde_json::from_slice(&store_get(endpoint, &path, 8 * 1024 * 1024).await?)
            .map_err(|_| Error::InvalidComponent("invalid store metadata".into()))?,
    };
    let download = format!("{path}/package.waz");
    if metadata["id"] != id
        || metadata["author"] != publisher
        || metadata["name"] != name
        || metadata["version"] != version
        || metadata["status"] != "published"
        || metadata["download_path"] != download
    {
        return Err(Error::InvalidComponent(
            "store release identity, status or download path changed".into(),
        ));
    }
    // Legacy metadata remains auditable, but its bytes are no longer eligible
    // for new installation. Classify this before Registry rejects the download.
    let at = publication_time(&metadata)?;
    super::check_host(metadata.get("pishoo_version"))?;
    let size = metadata["size"]
        .as_u64()
        .filter(|size| *size > 0 && *size <= 64 * 1024 * 1024)
        .ok_or_else(|| Error::InvalidComponent("invalid store package size".into()))?;
    // Installed snapshots deliberately omit the original release proof. Fetch
    // signed source bytes so the authenticated store digest can still be checked.
    let bytes = store_get(endpoint, &download, size as usize).await?;
    let package = verify_release_at(&bytes, &metadata, publisher, name, version, at)?;
    Ok(Release {
        id,
        package,
        proof: metadata,
        previous: None,
        requested: false,
    })
}

pub(crate) async fn install_store_package(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    publisher: &str,
    name: &str,
    version: &str,
    sandbox: &Arc<RwLock<Sandbox>>,
) -> Result<Value> {
    super::valid_id(name)?;
    if !super::release_version(version) {
        return Err(Error::BadRequest("invalid package version".into()));
    }
    // Even the local fast path can block on the identity lock, the SQLite
    // writer or the files of a transitive dependency. Keep them off Tokio.
    let request = (publisher.to_owned(), name.to_owned(), version.to_owned());
    let (request, existing) = tokio::task::spawn_blocking({
        let profile = profile.clone();
        let sandbox = sandbox.clone();
        move || {
            let guard = sandbox.read().unwrap();
            let existing = reuse_installed(&profile, &guard, &request)?;
            Ok::<_, Error>((request, existing))
        }
    })
    .await??;
    if let Some(existing) = existing {
        return Ok(existing);
    }
    let result = install_store_packages(profile, endpoint, &[request], sandbox).await?;
    Ok(result[0].clone())
}

fn reuse_installed(
    profile: &IdentityProfile,
    sandbox: &Sandbox,
    (publisher, name, version): &(String, String, String),
) -> Result<Option<Value>> {
    if sandbox.tasks.is_closed() {
        return Err(Error::Denied);
    }
    let root = super::identity_lock(profile, rustix::fs::FlockOperation::LockShared)?;
    let mut db = crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut package = match super::registry::package_document(&tx, name) {
        Ok(package) => package,
        Err(Error::RouteNotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    if package["version"] != *version
        || !package["author"]
            .as_str()
            .is_some_and(|author| publisher.is_empty() || author == publisher)
        || !package["package_sha256"].is_string()
        || dependency_load_failed(&tx, name, &root, sandbox)?
        || !sandbox.release_ready(&root, &package)?
    {
        return Ok(None);
    }
    if let Some(lib) = sandbox.libs.get(package["id"].as_str().unwrap()) {
        super::describe_api(&mut package, &lib.openapi, false)?;
    }
    if package["is_root"] != true {
        if tx.execute("UPDATE package SET is_root=1 WHERE name=?1", [name])? != 1 {
            return Err(Error::InvalidConfig("package promotion failed".into()));
        }
        package["is_root"] = true.into();
    }
    tx.commit()?;
    Ok(Some(package))
}

fn dependency_load_failed(
    db: &rusqlite::Connection,
    name: &str,
    root: &std::fs::File,
    sandbox: &Sandbox,
) -> Result<bool> {
    if crate::setup::multi_version(db)? {
        let entries = super::registry::release_documents(db)?;
        let mut pending = vec![super::registry::package_document(db, name)?];
        let mut visited = std::collections::BTreeSet::new();
        while let Some(caller) = pending.pop() {
            if !visited.insert((caller["id"].to_string(), caller["version"].to_string())) {
                continue;
            }
            for edge in caller["dependencies"].as_array().unwrap() {
                let provider = entries
                    .iter()
                    .filter(|p| {
                        p["name"] == edge["name"]
                            && p["author"] == edge["author"]
                            && super::satisfies(
                                p["version"].as_str().unwrap(),
                                edge["version"].as_str().unwrap(),
                            )
                    })
                    .max_by_key(|p| super::version::release(p["version"].as_str().unwrap()))
                    .ok_or_else(|| {
                        super::signing::policy(
                            "dependency_version_conflict",
                            http::StatusCode::CONFLICT,
                        )
                    })?;
                if !sandbox.release_ready(root, provider)? {
                    return Ok(true);
                }
                pending.push(provider.clone());
            }
        }
        return Ok(false);
    }
    let mut statement = db.prepare(
        "WITH RECURSIVE callers(name) AS (
            SELECT ?1
            UNION
            SELECT d.dependency_name FROM package_dependency d JOIN callers ON d.package_name=callers.name
         )
         SELECT DISTINCT d.dependency_name, d.version, p.version,
                d.expected_author IS NOT NULL AND d.expected_author IS NOT p.author
         FROM callers JOIN package_dependency d ON d.package_name=callers.name
         LEFT JOIN package p ON p.name=d.dependency_name ORDER BY 1",
    )?;
    let mut rows = statement.query([name])?;
    let mut dependencies = std::collections::BTreeSet::new();
    while let Some(row) = rows.next()? {
        let required: String = row.get(1)?;
        let actual: Option<String> = row.get(2)?;
        if row.get::<_, bool>(3)? || actual.is_none_or(|v| !super::satisfies(&v, &required)) {
            return Err(super::signing::policy(
                "dependency_version_conflict",
                http::StatusCode::CONFLICT,
            ));
        }
        dependencies.insert(row.get::<_, String>(0)?);
    }
    for dependency in dependencies {
        let registered = super::registry::package_document(db, &dependency)?;
        if !sandbox.release_ready(root, &registered)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn other_publisher(name: &str) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("package {name} is already installed by another author"),
    ))
}

pub(super) async fn install_store_packages(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    requests: &[(String, String, String)],
    sandbox: &Arc<RwLock<Sandbox>>,
) -> Result<Value> {
    if requests.is_empty() || requests.len() > 100 {
        return Err(Error::BadRequest(
            "installation requires 1 to 100 roots".into(),
        ));
    }
    let mut unique = std::collections::BTreeSet::new();
    for (_, name, version) in requests {
        super::valid_id(name)?;
        if !unique.insert(name) {
            return Err(Error::BadRequest("duplicate installation root".into()));
        }
        if !super::release_version(version) {
            return Err(Error::BadRequest("invalid package version".into()));
        }
    }
    let (mut baseline, mut available) = tokio::task::spawn_blocking({
        let profile = profile.clone();
        let sandbox = sandbox.clone();
        move || {
            let guard = sandbox.read().unwrap();
            if guard.tasks.is_closed() {
                return Err(Error::Denied);
            }
            let root = super::identity_lock(&profile, rustix::fs::FlockOperation::LockShared)?;
            let baseline = Baseline::read(&profile)?;
            // Retain no directory handles or instances across network I/O.
            // An unrelated broken registration must not fail this request.
            let available = baseline
                .installed
                .iter()
                .map(|entry| {
                    (
                        (
                            entry["id"].as_str().unwrap().to_owned(),
                            entry["version"].as_str().unwrap().to_owned(),
                        ),
                        guard.release_ready(&root, entry),
                    )
                })
                .collect::<std::collections::HashMap<_, _>>();
            Ok::<_, Error>((baseline, available))
        }
    })
    .await??;
    let installed_versions = &baseline.installed;
    for (author, name, _) in requests {
        if !author.is_empty()
            && installed_versions
                .iter()
                .any(|entry| entry["name"] == *name && entry["author"] != *author)
        {
            return Err(other_publisher(name));
        }
    }
    let mut resolved = std::collections::HashMap::new();
    let mut roots = Vec::new();
    for (author, name, version) in requests {
        let author = if author.is_empty() {
            resolve_author(endpoint, name, version, &mut resolved).await?
        } else {
            author.clone()
        };
        let id = format!("{author}/{name}");
        super::valid_id(&id)?;
        roots.push((id, author, name.clone(), version.clone()));
    }
    let mut selected_versions = roots
        .iter()
        .map(|(_, _, name, version)| (name.clone(), version.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let mut pending = roots
        .iter()
        .rev()
        .map(|(_, author, name, version)| (author.clone(), name.clone(), version.clone()))
        .collect::<Vec<_>>();
    let mut resources: Vec<Release> = Vec::new();
    let mut visited = std::collections::BTreeSet::new();
    while let Some((publisher, name, version)) = pending.pop() {
        let id = format!("{publisher}/{name}");
        if !visited.insert((id.clone(), version.clone())) {
            continue;
        }
        let requested = roots
            .iter()
            .any(|(root, _, _, wanted)| root == &id && wanted == &version);
        let dependencies = if !requested
            && let Some(entry) = installed_versions
                .iter()
                .find(|entry| entry["id"] == id && entry["version"] == version)
            && available
                .remove(&(id.clone(), version.clone()))
                .transpose()?
                .unwrap_or(false)
        {
            // An available release can still depend on a failed one.
            baseline.reused.insert(name.clone());
            baseline
                .reused_versions
                .insert((name.clone(), version.clone()));
            &entry["dependencies"]
        } else {
            if resources.len() >= 100 {
                return Err(Error::BadRequest(
                    "installation exceeds 100 packages".into(),
                ));
            }
            if resources
                .iter()
                .any(|other| other.id != id && other.package.manifest["name"] == name)
            {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "conflicting package authors",
                )));
            }
            if installed_versions
                .iter()
                .any(|entry| entry["name"] == name && entry["id"] != id)
            {
                return Err(other_publisher(&name));
            }
            let mut release = download_release(
                endpoint,
                &publisher,
                &name,
                &version,
                resolved
                    .get(&(name.clone(), version.clone()))
                    .filter(|m| m["author"] == publisher),
            )
            .await?;
            release.requested = requested;
            if let Some(current) = installed_versions.iter().find(|p| p["id"] == id)
                && current["author_owner_hash"].is_null()
            {
                let old_version = current["version"].as_str().ok_or_else(|| {
                    super::signing::policy(
                        "publisher_ownership_conflict",
                        http::StatusCode::CONFLICT,
                    )
                })?;
                let previous =
                    match download_release(endpoint, &publisher, &name, old_version, None).await {
                        Ok(release) => release,
                        Err(Error::SigningStatusUnavailable) => {
                            return Err(Error::SigningStatusUnavailable);
                        }
                        Err(_) => {
                            return Err(super::signing::policy(
                                "publisher_ownership_conflict",
                                http::StatusCode::CONFLICT,
                            ));
                        }
                    };
                release.previous = Some(previous.proof);
            }
            resources.push(release);
            &resources.last().unwrap().package.manifest["dependencies"]
        };
        for dep in dependencies.as_array().unwrap() {
            let name = dep["name"].as_str().unwrap();
            let raw = dep["version"].as_str().unwrap();
            let selected = roots.iter().find(|(_, _, candidate, _)| candidate == name);
            let current = if baseline.multi {
                installed_versions
                    .iter()
                    .filter(|p| {
                        p["name"] == name && super::satisfies(p["version"].as_str().unwrap(), raw)
                    })
                    .max_by_key(|p| super::version::release(p["version"].as_str().unwrap()))
            } else {
                installed_versions.iter().find(|p| p["name"] == name)
            };
            let installed = current.and_then(|entry| entry["version"].as_str());
            let target = selected.map(|(_, _, _, v)| v.as_str());
            let version = if baseline.multi && installed.is_some() {
                target
                    .into_iter()
                    .chain(installed)
                    .filter(|v| super::satisfies(v, raw))
                    .max_by_key(|v| super::version::release(v))
                    .unwrap()
            } else {
                resolve_requirement(raw, target, installed)?
            };
            if !(baseline.multi && installed == Some(version))
                && selected_versions
                    .entry(name.to_owned())
                    .or_insert_with(|| version.to_owned())
                    .as_str()
                    != version
            {
                return Err(super::signing::policy(
                    "dependency_version_conflict",
                    http::StatusCode::CONFLICT,
                ));
            }
            let author = match dep["author"].as_str() {
                Some(author) => author.to_owned(),
                None => match current
                    .filter(|entry| entry["version"] == version)
                    .and_then(|entry| entry["author"].as_str())
                {
                    Some(author) => author.to_owned(),
                    None => resolve_author(endpoint, name, version, &mut resolved).await?,
                },
            };
            pending.push((author, name.to_owned(), version.to_owned()));
        }
    }
    if baseline.multi {
        let mut proposed = installed_versions.to_vec();
        for item in &resources {
            let mut release = item.package.manifest.clone();
            release["author_owner_hash"] = item.package.facts["author_owner_hash"].clone();
            proposed.retain(|p| p["name"] != release["name"] || p["version"] != release["version"]);
            proposed.push(release);
        }
        super::plan::validate_releases(&proposed)?;
    } else {
        super::plan::validate(
            installed_versions,
            resources.iter().map(|r| &r.package.manifest),
        )?;
    }
    let runtime = sandbox.read().unwrap().runtime.clone();
    let profile = profile.clone();
    let sandbox = sandbox.clone();
    tokio::task::spawn_blocking(move || {
        let compiled = super::install::compile_releases(&runtime, &profile, &mut resources)?;
        // Build the complete response before switching durable/runtime state.
        let result = roots
            .iter()
            .map(|(id, _, _, version)| {
                let release = resources
                    .iter()
                    .find(|r| r.id == *id && r.package.manifest["version"] == *version)
                    .ok_or_else(|| Error::InvalidConfig("missing requested release".into()))?;
                super::release_response(
                    release.package.manifest.clone(),
                    compiled.components.get(id).map(|lib| &lib.openapi),
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let mut sandbox = sandbox.write().unwrap();
        if sandbox.tasks.is_closed() {
            return Err(Error::Denied);
        }
        super::install::install_precompiled(
            &profile,
            &resources,
            compiled,
            &mut sandbox,
            &baseline,
        )?;
        Ok(Value::Array(result))
    })
    .await?
}

// A range is never a Registry path. Only the caller's explicit targets and
// installed releases are candidates. Exact edges retain historical resolution.
fn resolve_requirement<'a>(
    raw: &'a str,
    target: Option<&'a str>,
    installed: Option<&'a str>,
) -> Result<&'a str> {
    let conflict =
        || super::signing::policy("dependency_version_conflict", http::StatusCode::CONFLICT);
    let requirement = super::version::Requirement::dependency(raw).ok_or_else(conflict)?;
    if let Some(version) = target {
        return requirement
            .matches(version)
            .then_some(version)
            .ok_or_else(conflict);
    }
    match requirement {
        super::version::Requirement::Exact(_) => Ok(raw.strip_prefix('=').unwrap_or(raw)),
        super::version::Requirement::Range(_) => {
            let version = installed.ok_or_else(|| {
                super::signing::policy("dependency_unavailable", http::StatusCode::CONFLICT)
            })?;
            requirement
                .matches(version)
                .then_some(version)
                .ok_or_else(conflict)
        }
    }
}

async fn store_get(endpoint: &dhttp::Endpoint, path: &str, limit: usize) -> Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(120), async {
        let uri = format!("https://{STORE_NAME}{path}")
            .parse()
            .map_err(|_| Error::BadRequest("invalid store URI".into()))?;
        let owner = dhttp_identity::certificate::OwnerHash::try_from(STORE_OWNER)
            .map_err(|_| Error::InvalidIdentity("invalid pinned store identity".into()))?;
        let content_type = if path.ends_with(".waz") {
            "application/zip"
        } else {
            "application/json"
        };
        let response = endpoint
            .get(uri)
            .owner(owner)
            .header(
                http::header::ACCEPT,
                http::HeaderValue::from_static(content_type),
            )
            .await
            .map_err(|_| Error::SigningStatusUnavailable)?;
        let remote = response
            .extensions()
            .get::<dhttp::RemoteAuthority>()
            .ok_or(Error::MissingHandshake)?;
        let ski =
            dhttp_identity::identity::extract_dhttp_subject_key_identifier(remote.certificates())
                .map_err(|_| Error::InvalidIdentity("invalid store identity".into()))?;
        if remote.name() != STORE_NAME || ski.owner_hash().as_str() != STORE_OWNER {
            return Err(Error::InvalidIdentity(
                "store identity does not match the pinned owner".into(),
            ));
        }
        match response.status() {
            http::StatusCode::OK => {}
            http::StatusCode::NOT_FOUND => return Err(Error::RouteNotFound),
            http::StatusCode::GONE => {
                return Err(Error::BadRequest("store version has been withdrawn".into()));
            }
            _ => {
                return Err(Error::SigningStatusUnavailable);
            }
        }
        if !response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case(content_type))
        {
            return Err(Error::InvalidComponent(
                "unexpected store response content type".into(),
            ));
        }
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        use http_body_util::BodyExt;
        while let Some(frame) = body.frame().await {
            let data = frame
                .map_err(|_| Error::SigningStatusUnavailable)?
                .into_data()
                .map_err(|_| Error::BadRequest("store response trailers are unsupported".into()))?;
            if data.len() > limit.saturating_sub(bytes.len()) {
                return Err(Error::InvalidComponent(
                    "store response exceeds its size limit".into(),
                ));
            }
            bytes.extend_from_slice(&data);
        }
        Ok(bytes)
    })
    .await
    .map_err(|_| Error::SigningStatusUnavailable)?
}

fn publication_time(metadata: &Value) -> Result<i64> {
    let signature = &metadata["signature"];
    let invalid = || {
        super::signing::policy(
            "package_policy_upgrade_required",
            http::StatusCode::UNPROCESSABLE_ENTITY,
        )
    };
    let at = signature["verified_at"]
        .as_i64()
        .filter(|at| *at > 0 && *at <= chrono::Utc::now().timestamp())
        .ok_or_else(invalid)?;
    if signature["purpose"] != "code_signing" {
        return Err(invalid());
    }
    super::signing::verify_receipt(metadata, at)?;
    Ok(at)
}

#[cfg(test)]
pub(super) fn verify_release(
    bytes: &[u8],
    metadata: &Value,
    publisher: &str,
    name: &str,
    version: &str,
) -> Result<VerifiedPackage> {
    verify_release_at(
        bytes,
        metadata,
        publisher,
        name,
        version,
        publication_time(metadata)?,
    )
}

fn verify_release_at(
    bytes: &[u8],
    metadata: &Value,
    publisher: &str,
    name: &str,
    version: &str,
    at: i64,
) -> Result<VerifiedPackage> {
    let invalid = |message: &str| Error::InvalidComponent(message.into());
    let digest = format!("{:x}", Sha256::digest(bytes));
    if metadata["package_sha256"] != digest || metadata["size"].as_u64() != Some(bytes.len() as u64)
    {
        return Err(invalid("store package digest or size mismatch"));
    }
    let signature = &metadata["signature"];
    let package = super::format::read_package_at(bytes, at)?;
    super::check_host(package.manifest.get("pishoo_version"))?;
    let facts = &package.facts;
    for key in ["leaf_fingerprint_sha256", "issuer_id", "ski"] {
        if signature[key] != facts[key] {
            return Err(invalid(
                "publication signature differs from package certificate",
            ));
        }
    }
    if signature["serial_number"]
        .as_str()
        .map(|s| s.trim_start_matches('0').to_ascii_lowercase())
        != facts["serial_number"]
            .as_str()
            .map(|s| s.trim_start_matches('0').to_ascii_lowercase())
    {
        return Err(invalid(
            "publication serial differs from package certificate",
        ));
    }
    let document = &package.manifest;
    let envelope = super::format::waz_signature(&package.files)
        .map_err(|_| invalid("invalid signature envelope"))?;
    if metadata["id"] != format!("{publisher}/{name}")
        || metadata["name"] != name
        || metadata["version"] != version
        || document["author"] != publisher
        || metadata.get("pishoo_version") != document.get("pishoo_version")
        || metadata["author"] != publisher
        || document["name"] != name
        || document["version"] != version
        || metadata["dependencies"] != document["dependencies"]
        || ["title", "description", "changelog"]
            .iter()
            .any(|key| metadata[*key] != document[*key])
        || metadata
            .get("entry")
            .is_some_and(|entry| Some(entry) != document.get("entry"))
        || metadata
            .get("license")
            .is_some_and(|license| Some(license) != document.get("license"))
    {
        return Err(invalid(
            "store metadata differs from signed package manifest",
        ));
    }
    if envelope["certificates"] != metadata["signer_certificates"] {
        return Err(invalid(
            "signer certificates differ from the authenticated store proof",
        ));
    }
    if metadata["author_owner_hash"] != facts["author_owner_hash"] {
        return Err(invalid(
            "publisher owner_hash differs from the authenticated store proof",
        ));
    }
    Ok(package)
}

#[cfg(test)]
#[path = "../../tests/unit/package/store/tests.rs"]
mod tests;
