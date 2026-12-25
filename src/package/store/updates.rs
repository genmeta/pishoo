//! Independent updates never invoke dependency acquisition. A candidate must
//! work against the complete installed snapshot, including non-default callers.
use std::collections::BTreeSet;

use futures::{StreamExt, TryStreamExt};
use serde_json::{Value, json};

use super::{Baseline, Registration, Release, discovery, download_release};
use crate::{
    Result,
    identity::IdentityProfile,
    package::{self, ReleaseGraph, conflict, registry::Catalog},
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

// Only reused releases need a file check against the current sandbox.
fn providers<'a>(
    graph: &ReleaseGraph<'a>,
    targets: &[&'a Registration],
) -> Result<BTreeSet<(String, String)>> {
    let mut selected = graph.closure(targets.iter().copied())?;
    for target in targets {
        selected.remove(&(target.name.as_str(), target.version.as_str()));
    }
    Ok(selected
        .into_keys()
        .map(|(name, version)| (name.into(), version.into()))
        .collect())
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
    requests: &[super::InstallTarget],
) -> Result<Vec<Release>> {
    let catalog = &baseline.installed;
    // Validate the entire batch before the first network request.
    let mut targets = Vec::with_capacity(requests.len());
    for request in requests {
        let old = check_target(
            catalog,
            request.author.as_deref().unwrap_or_default(),
            &request.name,
            &request.version,
            request.from_version.as_deref(),
        )?;
        targets.push((old, &request.version));
    }
    let mut releases = Vec::with_capacity(targets.len());
    for (index, (old, version)) in targets.into_iter().enumerate() {
        let author = old
            .author
            .as_deref()
            .ok_or_else(|| conflict("publisher_ownership_conflict"))?;
        let (package, proof) = download_release(endpoint, author, &old.name, version, None).await?;
        let mut release = Release::new(package, &proof, Some(index));
        release.bind_publisher(endpoint, catalog).await?;
        releases.push(release);
    }
    let targets = releases
        .iter()
        .map(Release::registration)
        .collect::<Vec<_>>();
    let retired = package::plan::retirements(catalog, &targets)?;
    // Only replacements and their superseded callers need a joint decision.
    // Unrelated updates still have to work against the original snapshot.
    if requests.len() > 1 {
        for release in &releases {
            if !retired
                .iter()
                .any(|(name, _)| name == &release.registration().name)
            {
                check(baseline, std::slice::from_ref(release))?;
            }
        }
    }
    baseline.retired = retired;
    baseline.reused = check(baseline, &releases)?;
    Ok(releases)
}

// Discovery only reads authenticated history. The signed archive, routes,
// database and current revocations are checked by the installing POST.
async fn latest(
    endpoint: &dhttp::Endpoint,
    catalog: &Catalog,
    available: &ReleaseGraph<'_>,
    name: &str,
) -> Result<Option<Value>> {
    let old = catalog
        .active(name)
        .ok_or_else(|| conflict("package_version_conflict"))?;
    let (Some(author), Some(version)) = (&old.author, old.version.parsed()) else {
        return Ok(None);
    };
    if old.is_development() || old.package_sha256.is_none() && !old.has_bound_publisher() {
        return Ok(None);
    }
    // A shared database constraint can require replacing the old Lib.
    // Only the verified archive supplies the new release's constraint.
    for candidate in discovery::history(endpoint, name, author, Some(version)).await? {
        if !candidate
            .dependencies
            .iter()
            .all(|edge| available.provider(edge).is_some())
        {
            continue;
        }
        return Ok(Some(json!({
            "name":name, "author":author, "version":old.version.as_str(),
            "latest_version":candidate.version.to_string()
        })));
    }
    Ok(None)
}

pub(in crate::package) async fn list(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
) -> Result<Vec<Value>> {
    let snapshot = || {
        let profile = profile.clone();
        tokio::task::spawn_blocking(move || package::release_snapshot(&profile))
    };
    let catalog = snapshot().await??;
    let available =
        ReleaseGraph::installed(catalog.registrations().filter(|r| !r.is_development()));
    let pending: Vec<_> = catalog
        .defaults
        .keys()
        .map(|name| latest(endpoint, &catalog, &available, name))
        .collect();
    let rows = futures::stream::iter(pending)
        .buffered(3)
        .try_collect::<Vec<_>>()
        .await?;
    if snapshot().await?? != catalog {
        return Err(conflict("package_version_conflict"));
    }
    Ok(rows.into_iter().flatten().collect())
}

#[cfg(test)]
#[path = "../../../tests/unit/package/store/updates.rs"]
mod tests;
