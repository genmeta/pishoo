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
        let release = fetch(endpoint, catalog, old, version, index).await?;
        // A batch cannot make an otherwise blocked single upgrade eligible.
        if requests.len() > 1 {
            check(baseline, std::slice::from_ref(&release))?;
        }
        releases.push(release);
    }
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
    let allowed = catalog
        .versions(name)
        .iter()
        .filter(|row| old.has_lib && row.release.has_lib)
        .filter_map(|row| row.release.display.db_lib_versions.as_deref())
        .map(|raw| {
            package::version::Requirement::dependency(raw).ok_or_else(|| {
                crate::Error::InvalidConfig("invalid shared database requirement".into())
            })
        })
        .collect::<Result<Vec<_>>>()?;
    for candidate in discovery::history(endpoint, name, author, Some(version)).await? {
        if !allowed.iter().all(|req| req.accepts(&candidate.version))
            || !candidate.dependencies.iter().all(|edge| {
                edge.requirement()
                    .and_then(|req| available.matching(&edge.name, req))
                    .is_some_and(|row| edge.author.is_none() || row.author == edge.author)
            })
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
