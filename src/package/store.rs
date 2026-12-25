//! Pinned online publishing proof and per-request trusted Lib installation.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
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
    releases::InstallTarget,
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

type Resolutions = HashMap<(String, String), Resolution>;

fn take_proof(
    resolved: &mut Resolutions,
    author: &str,
    name: &str,
    version: &str,
) -> Result<Option<Value>> {
    match resolved.get_mut(&(name.to_owned(), version.to_owned())) {
        Some(row) if row.author != author => Err(super::conflict("package_name_conflict")),
        Some(row) => Ok(row.proof.take()),
        None => Ok(None),
    }
}

// Resolve only through the authenticated, pinned store, then verify the canonical release normally.
async fn resolve_author(
    endpoint: &dhttp::Endpoint,
    name: &str,
    version: &str,
    resolved: &mut Resolutions,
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

// The store constructor requires a verified package. Only the verifier
// populates the registration's publisher subject and signer fingerprint.
pub(super) struct Release {
    pub(super) files: super::PackageFiles,
    pub(super) manifest: super::format::Manifest,
    pub(super) openapi: Option<oas3::OpenApiV3Spec>,
    pub(super) revocation_list: Option<String>,
    previous: Option<Registration>,
    // Explicit roots keep their request order, even when reached first as dependencies.
    pub(super) request_index: Option<usize>,
}

impl Release {
    pub(super) fn new(
        package: VerifiedPackage,
        proof: &Value,
        request_index: Option<usize>,
    ) -> Self {
        Self {
            files: package.files,
            manifest: package.manifest,
            openapi: package.openapi,
            revocation_list: proof
                .get("revocation_list")
                .and_then(Value::as_str)
                .map(str::to_owned),
            previous: None,
            request_index,
        }
    }

    pub(super) fn development(
        files: super::PackageFiles,
        manifest: super::format::Manifest,
        openapi: Option<oas3::OpenApiV3Spec>,
        root: bool,
    ) -> Self {
        Self {
            files,
            manifest,
            openapi,
            revocation_list: None,
            previous: None,
            request_index: root.then_some(0),
        }
    }

    pub(super) fn is_development(&self) -> bool {
        self.registration().is_development()
    }

    pub(super) fn registration(&self) -> &Registration {
        &self.manifest.release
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

    // Both installation paths require proof before assigning an owner to an
    // older unbound registration. A development build is never publisher proof.
    async fn bind_publisher(
        &mut self,
        endpoint: &dhttp::Endpoint,
        catalog: &super::registry::Catalog,
    ) -> Result<()> {
        let target = self.registration();
        let Some(old) = catalog.persisted_default(&target.name) else {
            return Ok(());
        };
        if old.is_deployed_waz() || old.author_owner_hash.is_some() {
            return Ok(());
        }
        let author = old
            .author
            .as_deref()
            .filter(|_| old.id == target.id)
            .ok_or_else(|| super::conflict("publisher_ownership_conflict"))?;
        let (previous, _) =
            download_release(endpoint, author, &old.name, old.version.as_str(), None)
                .await
                .map_err(|error| match error {
                    Error::RouteNotFound => super::conflict("publisher_ownership_conflict"),
                    other => other,
                })?;
        self.bind_previous(catalog.versions(&old.name), previous)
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
        || metadata["download_path"] != download
    {
        return Err(Error::InvalidComponent(
            "store release identity, status or download path changed".into(),
        ));
    }
    match metadata["status"].as_str() {
        Some("published") => {}
        Some("yanked") => return Err(super::signing::policy("yanked", http::StatusCode::GONE)),
        _ => {
            return Err(Error::InvalidComponent(
                "invalid store release status".into(),
            ));
        }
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
    let request = InstallTarget {
        author: (!publisher.is_empty()).then(|| publisher.to_owned()),
        name: name.to_owned(),
        version: version.to_owned(),
        from_version: None,
    };
    let result =
        install_store_packages(profile, endpoint, &[request], Intent::Legacy(None), sandbox)
            .await?;
    Ok(result[0].clone())
}

fn reuse_installed(
    profile: &IdentityProfile,
    sandbox: &Sandbox,
    InstallTarget {
        author: publisher,
        name,
        version,
        ..
    }: &InstallTarget,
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
            .is_some_and(|author| publisher.as_deref().is_none_or(|p| author == p))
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

pub(super) enum Intent<'a> {
    Legacy(Option<&'a access_control::Visitor>),
    Collection(Option<&'a access_control::Visitor>),
}

pub(super) async fn deploy(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    sandbox: &Arc<RwLock<Sandbox>>,
    local: Vec<Release>,
) -> Result<()> {
    acquire(
        profile,
        endpoint,
        sandbox,
        snapshot(profile).await?,
        &[],
        BTreeMap::new(),
        local,
    )
    .await
    .map(|_| ())
    .map_err(|error| match error {
        Error::RouteNotFound => super::conflict("dependency_unavailable"),
        other => other,
    })
}

// A repair and a newly resolved dependency share a single download per name.
fn select_download(
    selected: &mut BTreeMap<String, ReleaseVersion>,
    name: &str,
    version: &str,
) -> Result<()> {
    if selected
        .entry(name.into())
        .or_insert_with(|| ReleaseVersion::new(version.to_owned()))
        .as_str()
        != version
    {
        return Err(super::conflict("dependency_version_conflict"));
    }
    Ok(())
}

async fn snapshot(profile: &IdentityProfile) -> Result<Baseline> {
    let profile = profile.clone();
    tokio::task::spawn_blocking(move || Baseline::read(&profile)).await?
}

pub(super) async fn install_store_packages(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    requests: &[InstallTarget],
    intent: Intent<'_>,
    sandbox: &Arc<RwLock<Sandbox>>,
) -> Result<Value> {
    if !(1..=jade_waz::deploy::MAX_PACKAGES).contains(&requests.len()) {
        return Err(Error::BadRequest(
            "installation requires 1 to 100 roots".into(),
        ));
    }
    let mut targets = BTreeMap::new();
    for InstallTarget { name, version, .. } in requests {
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
    if let [request] = requests
        && request.from_version.is_none()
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
    let mut baseline = snapshot(profile).await?;
    // Derive the operation from the same snapshot rechecked before commit.
    // Omitting the optimistic precondition cannot turn an upgrade into a fresh install.
    let upgrade = requests.iter().any(|target| {
        target.from_version.is_some()
            || baseline
                .installed
                .persisted_default(&target.name)
                .is_some_and(|old| {
                    !old.is_development() && targets[&target.name].parsed() > old.version.parsed()
                })
    });
    if upgrade {
        let (Intent::Legacy(visitor) | Intent::Collection(visitor)) = intent;
        crate::routes::require_owner(endpoint, visitor)?;
    }
    if upgrade && matches!(intent, Intent::Collection(_)) {
        let resources = updates::prepare(endpoint, &mut baseline, requests).await?;
        return publish(profile, sandbox, baseline, resources).await;
    }
    acquire(
        profile,
        endpoint,
        sandbox,
        baseline,
        requests,
        targets,
        Vec::new(),
    )
    .await
}

// Only a first install, legacy install or deployment can acquire dependencies.
async fn acquire(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    sandbox: &Arc<RwLock<Sandbox>>,
    mut baseline: Baseline,
    requests: &[InstallTarget],
    mut targets: BTreeMap<String, ReleaseVersion>,
    mut resources: Vec<Release>,
) -> Result<Value> {
    let deploying = !resources.is_empty();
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
    let mut local = HashMap::new();
    let mut pending = Vec::with_capacity(requests.len() + resources.len());
    for (index, package) in resources.iter().enumerate() {
        let row = package.registration();
        installed.check_deploy(row)?;
        local.insert(row.name.clone(), index);
        let author = row
            .author
            .clone()
            .ok_or_else(|| Error::InvalidComponent("missing author".into()))?;
        pending.push((author, row.name.clone(), row.version.as_str().to_owned()));
    }
    let graph = super::ReleaseGraph::installed(
        installed
            .registrations()
            .filter(|row| !row.is_development() || (deploying && !local.contains_key(&row.name))),
    );
    for InstallTarget { author, name, .. } in requests {
        if author.is_some() && installed.active(name).is_some_and(|p| p.author != *author) {
            return Err(super::conflict("publisher_ownership_conflict"));
        }
    }
    let mut resolved = HashMap::new();
    let mut roots = HashMap::new();
    for (index, target) in requests.iter().enumerate() {
        let name = &target.name;
        let version = &target.version;
        let author = match &target.author {
            Some(author) => author.clone(),
            None => resolve_author(endpoint, name, version, &mut resolved).await?,
        };
        let id = format!("{author}/{name}");
        super::valid_id(&id)?;
        roots.insert((id, version.clone()), index);
        pending.push((author, name.clone(), version.clone()));
    }
    pending.reverse();
    let mut visited = BTreeSet::new();
    let mut missing = Vec::new();
    let mut planned = BTreeMap::new();
    let mut verified = BTreeMap::new();
    while !pending.is_empty() || !missing.is_empty() {
        if pending.is_empty() {
            // Collect constraints from every explicit root before choosing new releases.
            let choices = discovery::plan(
                endpoint,
                &graph,
                &resources,
                std::mem::take(&mut missing),
                &mut verified,
                &mut resolved,
            )
            .await?;
            for (name, candidate) in choices {
                let version = candidate.version.to_string();
                select_download(&mut targets, &name, &version)?;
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
            // Local packages were validated and queued directly from their manifests.
            &resources[*index].registration().dependencies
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
                    return Err(super::conflict("publisher_ownership_conflict"));
                }
                if !edge.requirement().is_some_and(|req| req.matches(&version)) {
                    return Err(super::conflict("dependency_version_conflict"));
                }
            }
            select_download(&mut targets, &name, &version)?;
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
                return Err(super::conflict("package_name_conflict"));
            }
            if installed.active(&name).is_some_and(|p| p.id != id) {
                return Err(super::conflict("publisher_ownership_conflict"));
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
                    take_proof(&mut resolved, &publisher, &name, &version)?,
                )
                .await?;
                Release::new(package, &proof, request_index)
            };
            if let Some(candidate) = planned.get(&name)
                && candidate.version.to_string() == version
            {
                candidate.verify(
                    release.registration(),
                    jade_waz::signing::Format::of(&release.files)
                        .map_err(|_| Error::InvalidComponent("invalid WAZ format".into()))?,
                )?;
            }
            release.bind_publisher(endpoint, installed).await?;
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
                    return Err(super::conflict("publisher_ownership_conflict"));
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
            if installed.is_none_or(|v| v.as_str() != version) {
                select_download(&mut targets, name, &version)?;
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
    // Older Workspace releases submit owner upgrades on the install route.
    // Dependencies acquired implicitly must never remove installed releases.
    if !deploying {
        let roots = resources
            .iter()
            .filter(|r| r.request_index.is_some())
            .map(Release::registration)
            .collect::<Vec<_>>();
        baseline.retired = super::plan::retirements(&baseline.installed, &roots)?;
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
        let mut result = BTreeMap::new();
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
                    super::release_response(release.manifest.document(), api)?,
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

fn check_store_status(status: http::StatusCode) -> Result<()> {
    use http::StatusCode as Status;
    match status {
        Status::NOT_FOUND => Err(Error::RouteNotFound),
        Status::GONE => Err(super::signing::policy("yanked", status)),
        Status::REQUEST_TIMEOUT | Status::TOO_MANY_REQUESTS => Err(Error::SigningStatusUnavailable),
        Status::UNAUTHORIZED | Status::FORBIDDEN => Err(super::signing::policy(
            "store_request_rejected",
            Status::BAD_GATEWAY,
        )),
        s if s.is_server_error() => Err(Error::SigningStatusUnavailable),
        s if s == Status::OK || s.is_client_error() => Ok(()),
        _ => Err(Error::InvalidComponent(
            "unexpected store response status".into(),
        )),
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
        let status = response.status();
        check_store_status(status)?;
        let rejected = status.is_client_error();
        if !rejected
            && !response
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
        let limit = if rejected { 64 * 1024 } else { limit };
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
        if rejected {
            return Err(store_rejection(status, &bytes));
        }
        Ok(bytes)
    })
    .await
    .map_err(|_| Error::SigningStatusUnavailable)?
}

// Registry uses {code,message}. Preserve the authenticated refusal without
// forwarding arbitrary remote text or turning a policy denial into a retry.
fn store_rejection(status: http::StatusCode, bytes: &[u8]) -> Error {
    let body = serde_json::from_slice::<Value>(bytes).unwrap_or_default();
    let known = [
        "invalid_request",
        "package_name_conflict",
        "package_version_conflict",
        "package_policy_upgrade_required",
        "publisher_ownership_conflict",
        "developer_certificate_required",
        "signing_certificate_untrusted",
        "signing_certificate_revoked",
        "signing_identity_mismatch",
        "package_signature_invalid",
        "signing_revocation_list_invalid",
        "signing_revocation_list_stale",
    ];
    let code = known
        .into_iter()
        .find(|&key| body["code"] == key)
        .unwrap_or("store_request_rejected");
    super::signing::policy(code, status)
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
    package.manifest.release.check_host()?;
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
    if let Some(raw) = metadata.get("waz_format") {
        let actual = if package.files.contains_key("manifest.toml") {
            "waz/2"
        } else {
            "waz/1"
        };
        if raw != actual {
            return Err(invalid("store package format mismatch"));
        }
    }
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
    #[cfg(feature = "compat-wire")]
    DependencyEdge::bind_client_pins(&mut package.manifest.release.dependencies, &digest);
    package.manifest.release.package_sha256 = Some(digest);
    Ok(package)
}

#[cfg(test)]
#[path = "../../tests/unit/package/store/tests.rs"]
mod tests;
