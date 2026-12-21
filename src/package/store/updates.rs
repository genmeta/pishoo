//! Independent updates never invoke dependency acquisition. A candidate must
//! work against the complete installed snapshot, including non-default callers.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use futures::{StreamExt, TryStreamExt};
use serde_json::{Value, json};

use super::{Baseline, Registration, Release, discovery, download_release};
use crate::{
    Error, Result,
    identity::IdentityProfile,
    package::{self, ReleaseGraph, Sandbox, conflict, install, registry::Catalog},
};

fn check_target<'a>(
    catalog: &'a Catalog,
    author: &str,
    name: &str,
    version: &str,
    expected: Option<&str>,
) -> Result<&'a Registration> {
    let old = catalog
        .active(name)
        .ok_or_else(|| conflict("package_version_conflict"))?;
    if !author.is_empty() && old.author.as_deref() != Some(author) {
        return Err(conflict("publisher_ownership_conflict"));
    }
    if old.is_deployed_waz()
        || expected.is_some_and(|from| old.version.as_str() != from)
        || old.version.parsed().is_none()
        || package::release(version).as_ref() <= old.version.parsed()
    {
        return Err(conflict("package_version_conflict"));
    }
    Ok(old)
}

async fn fetch(
    endpoint: &dhttp::Endpoint,
    catalog: &Catalog,
    old: &Registration,
    version: &str,
    index: usize,
) -> Result<Release> {
    let author = old
        .author
        .as_deref()
        .ok_or_else(|| conflict("publisher_ownership_conflict"))?;
    let (package, proof) = download_release(endpoint, author, &old.name, version, None).await?;
    let mut release = Release::new(package, &proof, Some(index));
    if old.author_owner_hash.is_none() {
        let (previous, _) =
            download_release(endpoint, author, &old.name, old.version.as_str(), None).await?;
        release.bind_previous(catalog.versions(&old.name), previous)?;
    }
    Ok(release)
}

// Validate all retained edges first. Then walk only the new roots' actual
// provider selections for the file/readiness checks, cutting cycles by release.
fn providers<'a>(
    graph: &ReleaseGraph<'a>,
    targets: &[&'a Registration],
) -> Result<BTreeSet<(String, String)>> {
    let mut pending = targets.to_vec();
    let mut reused = BTreeSet::new();
    while let Some(caller) = pending.pop() {
        for edge in &caller.dependencies {
            let provider = edge
                .requirement()
                .and_then(|req| graph.matching(&edge.name, req))
                .ok_or_else(|| conflict("dependency_version_conflict"))?;
            if !targets
                .iter()
                .any(|t| t.name == provider.name && t.version == provider.version)
                && reused.insert((provider.name.clone(), provider.version.as_str().to_owned()))
            {
                pending.push(provider);
            }
        }
    }
    Ok(reused)
}

fn check(baseline: &Baseline, releases: &[Release]) -> Result<BTreeSet<(String, String)>> {
    let targets = releases
        .iter()
        .map(Release::registration)
        .collect::<Vec<_>>();
    for target in &targets {
        let current = baseline
            .installed
            .active(&target.name)
            .ok_or_else(|| conflict("package_version_conflict"))?;
        if current.has_lib && !target.has_lib || current.has_app && !target.has_app {
            return Err(conflict("package_resource_conflict"));
        }
        for edge in &target.dependencies {
            if let Some(provider) = baseline.installed.active(&edge.name)
                && edge.author.is_some()
                && edge.author != provider.author
            {
                return Err(conflict("publisher_ownership_conflict"));
            }
        }
        if let Some(existing) = baseline
            .installed
            .get(&target.name, target.version.as_str())
            && existing.package_sha256 != target.package_sha256
        {
            return Err(conflict("package_version_conflict"));
        }
    }
    let graph = baseline.validate(releases)?;
    // Run-time range negotiation can use a local release. An independent
    // store upgrade must still have a complete non-development dependency graph.
    let mut reused = providers(&graph, &targets)?;
    if baseline
        .installed
        .registrations()
        .any(Registration::is_development)
    {
        reused.extend(providers(&graph.without_deployments(), &targets)?);
    }
    Ok(reused)
}

pub(super) async fn prepare(
    endpoint: &dhttp::Endpoint,
    baseline: &mut Baseline,
    requests: &[(String, String, String)],
    expected: &[&str],
) -> Result<Vec<Release>> {
    let catalog = &baseline.installed;
    // Validate the entire batch before the first network request.
    let mut targets = Vec::with_capacity(requests.len());
    for (i, (author, name, version)) in requests.iter().enumerate() {
        let old = check_target(catalog, author, name, version, expected.get(i).copied())?;
        targets.push((old, version));
    }
    let mut releases = Vec::with_capacity(targets.len());
    for (index, (old, version)) in targets.into_iter().enumerate() {
        let mut release = fetch(endpoint, catalog, old, version, index).await?;
        release.retire_default = !expected.is_empty();
        // A batch cannot make an otherwise blocked single upgrade eligible.
        if requests.len() > 1 {
            check(baseline, std::slice::from_ref(&release))?;
        }
        releases.push(release);
    }
    baseline.reused = check(baseline, &releases)?;
    Ok(releases)
}

fn blocked(error: &Error) -> bool {
    matches!(
        error,
        Error::DatabaseLibConflict(_)
            | Error::PackagePolicy {
                code: "dependency_unavailable"
                    | "dependency_version_conflict"
                    | "package_resource_conflict"
                    | "app_mount_conflict"
                    | "route_conflict"
                    | "native_route_conflict",
                ..
            }
    )
}

fn inspect(
    profile: &IdentityProfile,
    sandbox: &RwLock<Sandbox>,
    baseline: &Baseline,
    release: &mut Release,
) -> Result<bool> {
    let reused = match check(baseline, std::slice::from_ref(release)) {
        Ok(rows) => rows,
        Err(error) if blocked(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let catalog = &baseline.installed;
    let target = release.registration();
    let db = crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    package::signing::inspect_revocations(
        &release.files,
        &db,
        release.revocation_list.as_deref(),
        chrono::Utc::now().timestamp(),
    )?;
    let runtime = {
        let guard = sandbox.read().unwrap();
        let root = package::identity_lock(profile, rustix::fs::FlockOperation::LockShared)?;
        for (name, version) in reused {
            let provider = catalog
                .get(&name, &version)
                .ok_or_else(|| conflict("dependency_version_conflict"))?;
            if !guard.release_ready(&root, provider)? {
                return Ok(false);
            }
        }
        let mut routes = BTreeMap::new();
        if let Some(api) = release.openapi.as_ref() {
            for lib in guard.all_libs().filter(|lib| lib.id != target.id) {
                install::register_routes(&mut routes, &lib.id, &lib.openapi)?;
            }
            if let Err(err) = install::register_routes(&mut routes, &target.id, api) {
                if blocked(&err) {
                    return Ok(false);
                }
                return Err(err);
            }
        }
        if target.has_app
            && catalog.registrations().any(|other| {
                other.has_app
                    && other.id != target.id
                    && package::app_name(&other.id) == package::app_name(&target.id)
                    && (catalog.is_default(other) || other.version == target.version)
            })
        {
            return Ok(false);
        }
        guard.runtime.clone()
    };
    // Compile and inspect without loading business code or initiating migration.
    install::compile_releases(&runtime, profile, std::slice::from_mut(release))?;
    Ok(true)
}

async fn latest(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    sandbox: Arc<RwLock<Sandbox>>,
    baseline: Arc<Baseline>,
    name: String,
) -> Result<Option<Value>> {
    let catalog = &baseline.installed;
    let old = catalog
        .active(&name)
        .ok_or_else(|| conflict("package_version_conflict"))?;
    let (Some(author), Some(version)) = (&old.author, old.version.parsed()) else {
        return Ok(None);
    };
    if old.is_development() || old.package_sha256.is_none() && !old.has_bound_publisher() {
        return Ok(None);
    }
    // A negative answer needs no provider selection or new graph. The signed
    // candidate and all retained callers are still checked by inspect.
    let available = |edge: &super::DependencyEdge| {
        let Some(req) = edge.requirement() else {
            return false;
        };
        catalog.versions(&edge.name).iter().any(|row| {
            !row.release.is_development()
                && row.release.version.parsed().is_some_and(|v| req.accepts(v))
        })
    };
    for candidate in discovery::history(&endpoint, &name, author, Some(version)).await? {
        if !candidate.dependencies.iter().all(available) {
            continue;
        }
        let next = candidate.version.to_string();
        let mut release = fetch(&endpoint, catalog, old, &next, 0).await?;
        candidate.verify(release.registration())?;
        let (profile, sandbox, snapshot) = (profile.clone(), sandbox.clone(), baseline.clone());
        if tokio::task::spawn_blocking(move || inspect(&profile, &sandbox, &snapshot, &mut release))
            .await??
        {
            return Ok(Some(
                json!({"name":name,"author":author,"version":old.version.as_str(),"latest_version":next}),
            ));
        }
    }
    Ok(None)
}

pub(in crate::package) async fn list(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    sandbox: &Arc<RwLock<Sandbox>>,
) -> Result<Vec<Value>> {
    let input = profile.clone();
    let baseline = Arc::new(tokio::task::spawn_blocking(move || Baseline::read(&input)).await??);
    let names = baseline.installed.defaults.keys().cloned();
    let rows = futures::stream::iter(names.map(|name| {
        latest(
            profile.clone(),
            endpoint.clone(),
            sandbox.clone(),
            baseline.clone(),
            name,
        )
    }))
    .buffered(3)
    .try_collect::<Vec<_>>()
    .await?;
    let input = profile.clone();
    if tokio::task::spawn_blocking(move || package::release_snapshot(&input)).await??
        != baseline.installed
    {
        return Err(conflict("package_version_conflict"));
    }
    Ok(rows.into_iter().flatten().collect())
}

#[cfg(test)]
#[path = "../../../tests/unit/package/store/updates.rs"]
mod tests;
