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
use super::{
    Sandbox,
    format::VerifiedPackage,
    model::{DependencyEdge, InstalledRelease, Registration, ReleaseVersion},
    plan::Baseline,
    version::Requirement,
};
use crate::{Error, Result, identity::IdentityProfile};

mod discovery;
pub(super) mod updates;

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

// A second path to a shared dependency still needs the resolved author after
// the first download has consumed its proof.
struct Resolution {
    author: String,
    proof: Option<Value>,
}

// Resolve only through the authenticated, pinned store, then verify the canonical release normally.
async fn resolve_author(
    endpoint: &dhttp::Endpoint,
    name: &str,
    version: &str,
    resolved: &mut std::collections::HashMap<(String, String), Resolution>,
) -> Result<String> {
    let key = (name.to_owned(), version.to_owned());
    if let Some(resolution) = resolved.get(&key) {
        return Ok(resolution.author.clone());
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
            &format!("/store/v1/packages/{name}/versions/{version}"),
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
    resolved.insert(
        key,
        Resolution {
            author: author.clone(),
            proof: Some(metadata),
        },
    );
    Ok(author)
}

// Keep the trust decision separate from manifest fields. Only a verified
// store package can enter the store constructor; deploy admits unsigned inputs.
pub(super) struct Archive {
    pub(super) files: super::PackageFiles,
    pub(super) manifest: super::format::Manifest,
    pub(super) openapi: Option<oas3::OpenApiV3Spec>,
}

pub(super) struct Release {
    pub(super) package: Archive,
    development: bool,
    pub(super) revocation_list: Option<String>,
    previous: Option<Registration>,
    // Explicit roots keep their request order, even when reached first as dependencies.
    pub(super) request_index: Option<usize>,
    // Only the explicitly confirmed default can be retired by an upgrade.
    pub(super) retire_default: bool,
}

impl Release {
    pub(super) fn new(
        package: VerifiedPackage,
        proof: &Value,
        request_index: Option<usize>,
    ) -> Self {
        Self {
            package: Archive {
                files: package.files,
                manifest: package.manifest,
                openapi: package.openapi,
            },
            development: false,
            revocation_list: proof
                .get("revocation_list")
                .and_then(Value::as_str)
                .map(str::to_owned),
            previous: None,
            request_index,
            retire_default: false,
        }
    }

    pub(super) fn development(package: Archive, root: bool) -> Self {
        Self {
            package,
            development: true,
            revocation_list: None,
            previous: None,
            request_index: root.then_some(0),
            retire_default: false,
        }
    }

    pub(super) fn is_development(&self) -> bool {
        self.development
    }

    pub(super) fn registration(&self) -> &Registration {
        &self.package.manifest.release
    }

    pub(super) fn bind_previous(
        &mut self,
        installed: &[InstalledRelease],
        verified: VerifiedPackage,
    ) -> Result<()> {
        let conflict = || super::conflict("publisher_ownership_conflict");
        let [row] = installed else {
            return Err(conflict());
        };
        let old = &row.release;
        let proof = verified.manifest.release;
        if proof.id != old.id
            || proof.version != old.version
            || old.package_sha256.is_some() && old.package_sha256 != proof.package_sha256
            || proof.author_owner_hash != self.registration().author_owner_hash
        {
            return Err(conflict());
        }
        let mut bound = old.clone();
        bound.author_owner_hash = proof.author_owner_hash;
        self.previous = Some(bound);
        Ok(())
    }

    pub(super) fn previous(&self) -> Option<&Registration> {
        self.previous.as_ref()
    }
}

async fn download_release(
    endpoint: &dhttp::Endpoint,
    publisher: &str,
    name: &str,
    version: &str,
    resolved: Option<Value>,
) -> Result<(VerifiedPackage, Value)> {
    let id = format!("{publisher}/{name}");
    super::valid_id(&id)?;
    if !super::release_version(version) {
        return Err(Error::BadRequest(
            "version must be MAJOR.MINOR.PATCH".into(),
        ));
    }
    let path = format!("/store/v1/packages/{id}/versions/{version}");
    let metadata = match resolved {
        Some(metadata) => metadata,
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
    let at = super::signing::verify_receipt(&metadata)?;
    if let Some(floor) = metadata.get("pishoo_version") {
        super::check_host(Some(floor.as_str().ok_or_else(|| {
            Error::InvalidComponent("invalid Pishoo version requirement".into())
        })?))?;
    }
    let size = metadata["size"]
        .as_u64()
        .filter(|size| *size > 0 && *size <= 64 * 1024 * 1024)
        .ok_or_else(|| Error::InvalidComponent("invalid store package size".into()))?;
    // Installed snapshots deliberately omit the original release proof. Fetch
    // signed source bytes so the authenticated store digest can still be checked.
    let bytes = store_get(endpoint, &download, size as usize).await?;
    let package = verify_release_at(&bytes, &metadata, publisher, name, version, at)?;
    Ok((package, metadata))
}

#[cfg(test)]
pub(crate) async fn install_store_package(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    publisher: &str,
    name: &str,
    version: &str,
    sandbox: &Arc<RwLock<Sandbox>>,
) -> Result<Value> {
    let request = (publisher.to_owned(), name.to_owned(), version.to_owned());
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
    let mut package = match super::registry::active_release(&tx, name) {
        Ok(package) => package,
        Err(Error::RouteNotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    let entry = &package.release;
    if entry.version.as_str() != version
        || !entry
            .author
            .as_deref()
            .is_some_and(|author| publisher.is_empty() || author == publisher)
        || entry.is_development()
        || entry.package_sha256.is_none()
        || !super::ReleaseGraph::installed(
            super::registry::catalog(&tx)?
                .registrations()
                .filter(|row| !row.is_development()),
        )
        .ready([entry], &root, sandbox)?
    {
        return Ok(None);
    }
    if !package.is_root {
        if tx.execute("UPDATE package SET is_root=1 WHERE name=?1", [name])? != 1 {
            return Err(Error::InvalidConfig("package promotion failed".into()));
        }
        package.is_root = true;
    }
    let mut document = package.document();
    if let Some(lib) = sandbox.lib_at(&entry.id, version) {
        super::describe_api(&mut document, &lib.openapi, false)?;
    }
    tx.commit()?;
    Ok(Some(document))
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
    install(profile, endpoint, requests, None, sandbox, Vec::new()).await
}

pub(super) async fn install_collection(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    requests: &[(String, String, String)],
    expected: &[&str],
    sandbox: &Arc<RwLock<Sandbox>>,
) -> Result<Value> {
    install(
        profile,
        endpoint,
        requests,
        Some(expected),
        sandbox,
        Vec::new(),
    )
    .await
}

pub(super) async fn deploy(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    sandbox: &Arc<RwLock<Sandbox>>,
    local: Vec<Release>,
) -> Result<()> {
    let requests = local
        .iter()
        .map(|input| {
            let row = input.registration();
            (
                row.author.clone().expect("validated WAZ author"),
                row.name.clone(),
                row.version.as_str().to_owned(),
            )
        })
        .collect::<Vec<_>>();
    install(profile, endpoint, &requests, None, sandbox, local)
        .await
        .map(|_| ())
        .map_err(|error| match error {
            Error::RouteNotFound => super::conflict("dependency_unavailable"),
            other => other,
        })
}

async fn install(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    requests: &[(String, String, String)],
    collection: Option<&[&str]>,
    sandbox: &Arc<RwLock<Sandbox>>,
    mut resources: Vec<Release>,
) -> Result<Value> {
    let deploying = !resources.is_empty();
    if requests.is_empty() || requests.len() > 100 {
        return Err(Error::BadRequest(
            "installation requires 1 to 100 roots".into(),
        ));
    }
    let mut targets = std::collections::BTreeMap::new();
    for (_, name, version) in requests {
        super::valid_id(name)?;
        if targets.contains_key(name.as_str()) {
            return Err(Error::BadRequest("duplicate installation root".into()));
        }
        let version = ReleaseVersion::new(version.clone());
        if version.parsed().is_none() {
            return Err(Error::BadRequest("invalid package version".into()));
        }
        targets.insert(name.clone(), version);
    }
    // Match the published offline fast path for both forms of a single
    // target. Never promote one root before a larger batch can commit.
    if !deploying
        && let [request] = requests
        && collection.is_none_or(<[_]>::is_empty)
    {
        let profile = profile.clone();
        let sandbox = sandbox.clone();
        let request = request.clone();
        let reused = tokio::task::spawn_blocking(move || {
            reuse_installed(&profile, &sandbox.read().unwrap(), &request)
        })
        .await??;
        if let Some(package) = reused {
            return Ok(Value::Array(vec![package]));
        }
    }
    let mut baseline = tokio::task::spawn_blocking({
        let profile = profile.clone();
        move || Baseline::read(&profile)
    })
    .await??;
    // A collection upgrade uses only the selected releases and the installed
    // snapshot. Never enter first-install discovery or repair another package.
    if let Some(expected) = collection
        && (!expected.is_empty()
            || requests.iter().any(|(_, name, _)| {
                baseline.installed.active(name).is_some_and(|old| {
                    !old.is_development() && targets[name].parsed() > old.version.parsed()
                })
            }))
    {
        let resources = updates::prepare(endpoint, &mut baseline, requests, expected).await?;
        return publish(profile, sandbox, baseline, resources).await;
    }
    // Check files only for dependencies selected by this request. No file
    // handles or runtime instances survive a store request.
    let reusable = async |entry: &Registration| {
        let profile = profile.clone();
        let sandbox = sandbox.clone();
        let entry = entry.clone();
        tokio::task::spawn_blocking(move || {
            let guard = sandbox.read().unwrap();
            if guard.tasks.is_closed() {
                return Err(Error::Denied);
            }
            let root = super::identity_lock(&profile, rustix::fs::FlockOperation::LockShared)?;
            guard.release_ready(&root, &entry)
        })
        .await?
    };
    let installed = &baseline.installed;
    // A supplied local project replaces its previous development version.
    // Resolve all edges against the supplied version, even in cycles.
    let local = resources
        .iter()
        .enumerate()
        .map(|(index, input)| (input.registration().name.clone(), index))
        .collect::<std::collections::HashMap<_, _>>();
    for index in local.values() {
        installed.check_deploy(resources[*index].registration())?;
    }
    let graph = super::ReleaseGraph::installed(
        installed
            .registrations()
            .filter(|row| !row.is_development() || (deploying && !local.contains_key(&row.name))),
    );
    for (author, name, _) in requests {
        if !author.is_empty()
            && installed
                .active(name)
                .is_some_and(|p| p.author.as_ref() != Some(author))
        {
            return Err(other_publisher(name));
        }
    }
    let mut resolved = std::collections::HashMap::new();
    let mut roots = std::collections::HashMap::new();
    let mut pending = Vec::with_capacity(requests.len());
    for (index, (author, name, version)) in requests.iter().enumerate() {
        let author = if author.is_empty() {
            resolve_author(endpoint, name, version, &mut resolved).await?
        } else {
            author.clone()
        };
        let id = format!("{author}/{name}");
        super::valid_id(&id)?;
        roots.insert((id, version.clone()), index);
        pending.push((author, name.clone(), version.clone()));
    }
    pending.reverse();
    let mut selected_versions = requests
        .iter()
        .map(|(_, name, version)| (name.clone(), version.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let mut visited = std::collections::BTreeSet::new();
    let mut missing = Vec::new();
    let mut planned = std::collections::BTreeMap::new();
    let mut verified = std::collections::BTreeMap::new();
    while !pending.is_empty() || !missing.is_empty() {
        if pending.is_empty() {
            // Collect constraints from every explicit root before choosing new releases.
            let choices = discovery::plan(
                endpoint,
                &graph,
                &resources,
                std::mem::take(&mut missing),
                &mut verified,
            )
            .await?;
            for (name, candidate) in choices {
                let version = candidate.version.to_string();
                targets.insert(name.clone(), ReleaseVersion::new(version.clone()));
                pending.push((candidate.author.clone(), name.clone(), version));
                planned.insert(name, candidate);
            }
        }
        let Some((publisher, name, version)) = pending.pop() else {
            break;
        };
        let id = format!("{publisher}/{name}");
        let key = (id.clone(), version.clone());
        let request_index = roots.get(&key).copied();
        if !visited.insert(key) {
            continue;
        }
        let dependencies = if let Some(index) = local.get(&name) {
            let supplied = resources[*index].registration();
            if supplied.id != id {
                return Err(other_publisher(&name));
            }
            if supplied.version.as_str() != version {
                return Err(super::conflict("dependency_version_conflict"));
            }
            &supplied.dependencies
        } else if request_index.is_none()
            && let Some(entry) = installed
                .get(&name, &version)
                .filter(|p| p.id == id && (deploying || !p.is_development()))
            && reusable(entry).await?
        {
            // An available release can still depend on a failed one.
            baseline.reused.insert((name.clone(), version.clone()));
            &entry.dependencies
        } else {
            // A retained dependency doesn't consume a download slot. A broken
            // one does, and must agree with any other download for that name.
            // A missing range may already require a different version before
            // discovery starts. Do not fetch a repair that cannot be committed.
            for edge in missing.iter().filter(|edge| edge.name == name) {
                if edge.author.as_ref().is_some_and(|a| a != &publisher) {
                    return Err(other_publisher(&name));
                }
                if !edge.requirement().is_some_and(|req| req.matches(&version)) {
                    return Err(super::conflict("dependency_version_conflict"));
                }
            }
            if selected_versions
                .entry(name.clone())
                .or_insert_with(|| version.clone())
                != &version
            {
                return Err(super::conflict("dependency_version_conflict"));
            }
            if installed
                .get(&name, &version)
                .is_some_and(Registration::is_deployed_waz)
            {
                return Err(super::conflict("package_version_conflict"));
            }
            if resources.len() >= jade_waz::deploy::MAX_PACKAGES {
                return Err(Error::BadRequest(
                    "installation exceeds 100 packages".into(),
                ));
            }
            if resources
                .iter()
                .any(|other| other.registration().id != id && other.registration().name == name)
            {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "conflicting package authors",
                )));
            }
            if installed.active(&name).is_some_and(|p| p.id != id) {
                return Err(other_publisher(&name));
            }
            let mut release = if let Some(cached) = verified.remove(&name) {
                let metadata = cached.registration();
                if metadata.id != id
                    || metadata.version.as_str() != version
                    || request_index.is_some()
                {
                    return Err(super::conflict("dependency_version_conflict"));
                }
                cached
            } else {
                let (package, proof) = download_release(
                    endpoint,
                    &publisher,
                    &name,
                    &version,
                    resolved
                        .get_mut(&(name.clone(), version.clone()))
                        .filter(|r| r.author == publisher)
                        .and_then(|r| r.proof.take()),
                )
                .await?;
                Release::new(package, &proof, request_index)
            };
            if let Some(candidate) = planned.get(&name)
                && candidate.version.to_string() == version
            {
                candidate.verify(release.registration())?;
            }
            if let Some(current) = installed.persisted_default(&name).filter(|p| p.id == id)
                && !current.is_deployed_waz()
                && current.author_owner_hash.is_none()
            {
                let old_version = current.version.as_str();
                let (previous, _) =
                    download_release(endpoint, &publisher, &name, old_version, None)
                        .await
                        .map_err(|e| match e {
                            Error::SigningStatusUnavailable => e,
                            _ => super::conflict("publisher_ownership_conflict"),
                        })?;
                release.bind_previous(installed.versions(&name), previous)?;
            }
            resources.push(release);
            &resources.last().unwrap().registration().dependencies
        };
        for dep in dependencies {
            let name = dep.name.as_str();
            let req = dep
                .requirement()
                .ok_or_else(|| super::conflict("dependency_version_conflict"))?;
            if let Some(index) = local.get(name) {
                let supplied = resources[*index].registration();
                if dep.author.is_some() && dep.author != supplied.author {
                    return Err(other_publisher(name));
                }
                if !req.matches(supplied.version.as_str()) {
                    return Err(super::conflict("dependency_version_conflict"));
                }
                // Every supplied project is already queued exactly once.
                continue;
            }
            let current = graph.matching(name, req);
            let installed = current.map(|p| &p.version);
            if installed.is_none()
                && !targets.contains_key(name)
                && matches!(req, Requirement::Range(_))
            {
                missing.push(dep.clone());
                continue;
            }
            let version = resolve_requirement(dep, targets.get(name), installed)?;
            if !installed.is_some_and(|v| v.as_str() == version)
                && selected_versions
                    .entry(name.to_owned())
                    .or_insert_with(|| version.to_owned())
                    .as_str()
                    != version
            {
                return Err(super::conflict("dependency_version_conflict"));
            }
            let known = dep
                .author
                .as_deref()
                .or_else(|| {
                    current
                        .filter(|p| p.version.as_str() == version)?
                        .author
                        .as_deref()
                })
                .or_else(|| {
                    planned
                        .get(name)
                        .filter(|p| p.version.to_string() == version)
                        .map(|p| p.author.as_str())
                });
            let author = match known {
                Some(author) => author.to_owned(),
                None => resolve_author(endpoint, name, &version, &mut resolved).await?,
            };
            pending.push((author, name.to_owned(), version));
        }
    }
    baseline.validate(&resources)?;
    publish(profile, sandbox, baseline, resources).await
}

async fn publish(
    profile: &IdentityProfile,
    sandbox: &Arc<RwLock<Sandbox>>,
    baseline: Baseline,
    mut resources: Vec<Release>,
) -> Result<Value> {
    let runtime = sandbox.read().unwrap().runtime.clone();
    let profile = profile.clone();
    let sandbox = sandbox.clone();
    tokio::task::spawn_blocking(move || {
        let compiled = super::install::compile_releases(&runtime, &profile, &mut resources)?;
        // Build the complete response before switching durable/runtime state.
        let mut result = std::collections::BTreeMap::new();
        for release in &resources {
            if !release.is_development()
                && let Some(index) = release.request_index
            {
                let api = compiled
                    .components
                    .get(&release.registration().id)
                    .map(|lib| &lib.openapi);
                result.insert(
                    index,
                    super::release_response(release.package.manifest.document(), api)?,
                );
            }
        }
        let mut sandbox = sandbox.write().unwrap();
        super::install::install_precompiled(
            &profile,
            &resources,
            compiled,
            &mut sandbox,
            &baseline,
        )?;
        Ok(Value::Array(result.into_values().collect()))
    })
    .await?
}

// Once discovery has selected concrete targets, use the same checks as for
// explicitly named versions. Exact edges retain historical resolution.
fn resolve_requirement(
    edge: &DependencyEdge,
    target: Option<&ReleaseVersion>,
    installed: Option<&ReleaseVersion>,
) -> Result<String> {
    let conflict = || super::conflict("dependency_version_conflict");
    let requirement = edge.requirement().ok_or_else(conflict)?;
    let matches = |v: &ReleaseVersion| v.parsed().is_some_and(|parsed| requirement.accepts(parsed));
    // The graph supplies only matching installed releases.
    if let Some(local) = installed {
        return Ok(target
            .filter(|v| matches(v) && v.parsed() > local.parsed())
            .unwrap_or(local)
            .as_str()
            .to_owned());
    }
    let version = match (target, requirement) {
        (Some(target), _) => target,
        (None, Requirement::Exact(pin)) => return Ok(pin.to_string()),
        (None, _) => return Err(super::conflict("dependency_unavailable")),
    };
    matches(version)
        .then(|| version.as_str().to_owned())
        .ok_or_else(conflict)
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
        super::signing::verify_receipt(metadata)?,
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
    let mut package = super::format::read_package_at(bytes, at)?;
    super::check_host(package.manifest.release.display.pishoo_version.as_deref())?;
    let facts = &package.facts;
    if signature["leaf_fingerprint_sha256"] != facts.leaf_fingerprint_sha256
        || signature["issuer_id"] != facts.issuer_id
        || signature["ski"] != facts.ski
    {
        return Err(invalid(
            "publication signature differs from package certificate",
        ));
    }
    if signature["serial_number"].as_str().is_none_or(|s| {
        !s.trim_start_matches('0')
            .eq_ignore_ascii_case(facts.serial_number.trim_start_matches('0'))
    }) {
        return Err(invalid(
            "publication serial differs from package certificate",
        ));
    }
    let document = &package.manifest.release;
    let envelope = super::format::waz_signature(&package.files)
        .map_err(|_| invalid("invalid signature envelope"))?;
    if metadata["id"] != format!("{publisher}/{name}")
        || metadata["name"] != name
        || metadata["version"] != version
        || document.author.as_deref() != Some(publisher)
        || metadata.get("pishoo_version").is_some() != document.display.pishoo_version.is_some()
        || metadata["pishoo_version"].as_str() != document.display.pishoo_version.as_deref()
        || metadata["author"] != publisher
        || document.name != name
        || document.version.as_str() != version
        || metadata["dependencies"] != serde_json::json!(document.dependencies)
        || metadata["title"].as_str() != document.display.title.as_deref()
        || metadata["description"].as_str() != document.display.description.as_deref()
        || metadata["changelog"] != package.manifest.changelog
        || metadata
            .get("entry")
            .is_some_and(|entry| !document.has_app || entry != "/")
        || metadata
            .get("license")
            .is_some_and(|license| license.as_str() != document.display.license.as_deref())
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
    if metadata["author_owner_hash"] != facts.author_owner_hash {
        return Err(invalid(
            "publisher owner_hash differs from the authenticated store proof",
        ));
    }
    package.manifest.release.package_sha256 = Some(digest);
    Ok(package)
}

#[cfg(test)]
#[path = "../../tests/unit/package/store/tests.rs"]
mod tests;
