//! Select missing ranges from authenticated Registry metadata before installation.
//! Only metadata constraints participate in search. Network, identity, receipt
//! and signed archive failures always terminate the request.
use std::collections::{BTreeMap, VecDeque};

use jade_waz::signing::Format;
use semver::Version;
use serde_json::Value;

use super::{DependencyEdge, Error, Registration, Release, Resolutions, Result, store_get};
use crate::package::{self, ReleaseGraph, conflict};

const PAGE: usize = 40;
const MAX_ROWS: usize = 10_000;

fn invalid() -> Error {
    Error::InvalidComponent("invalid Registry dependency metadata".into())
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value[field]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)
}

fn publisher(row: &Value, name: &str) -> Result<String> {
    let author = text(row, "author")?;
    if crate::identity::normalize_name(author).as_deref() != Some(author)
        || row["name"] != name
        || row["id"] != format!("{author}/{name}")
    {
        return Err(invalid());
    }
    Ok(author.to_owned())
}

async fn page(endpoint: &dhttp::Endpoint, path: &str, index: usize) -> Result<Value> {
    let data = store_get(endpoint, path, 8 * 1024 * 1024).await?;
    let result: Value = serde_json::from_slice(&data).map_err(|_| invalid())?;
    if result["page"] != index || result["page_size"] != PAGE {
        return Err(invalid());
    }
    Ok(result)
}

// Search only supplies a concrete version. The name lookup checks ownership
// across *all* history, including publishers hidden by host/status filtering.
async fn find_author(
    endpoint: &dhttp::Endpoint,
    name: &str,
    resolved: &mut Resolutions,
) -> Result<Option<String>> {
    let mut total = None;
    let query = name.replace('/', "%2F");
    for n in 1.. {
        let path = format!(
            "/store/v1/packages?q={query}&pishoo_version={}&page={n}&page_size={PAGE}",
            env!("CARGO_PKG_VERSION")
        );
        let result = page(endpoint, &path, n).await?;
        let count = result["total"]
            .as_u64()
            .filter(|c| *c <= MAX_ROWS as u64)
            .ok_or_else(invalid)? as usize;
        let rows = result["packages"].as_array().ok_or_else(invalid)?;
        if total
            .replace(count)
            .is_some_and(|previous| previous != count)
            || rows.len() != (count - (n - 1) * PAGE).min(PAGE)
        {
            return Err(invalid());
        }
        for row in rows {
            if text(row, "name")? == name {
                let listed = publisher(row, name)?;
                let author =
                    match super::resolve_author(endpoint, name, text(row, "version")?, resolved)
                        .await
                    {
                        Err(Error::RouteNotFound) => return Ok(None),
                        result => result?,
                    };
                if author != listed {
                    return Err(conflict("package_name_conflict"));
                }
                return Ok(Some(author));
            }
        }
        if n * PAGE >= count {
            break;
        }
    }
    Ok(None)
}

#[derive(Clone)]
pub(super) struct Candidate {
    pub(super) author: String,
    pub(super) version: Version,
    digest: String,
    format: Option<Format>,
    pub(super) dependencies: Vec<DependencyEdge>,
}

impl Candidate {
    fn read(row: &Value, name: &str, author: &str) -> Result<Option<Self>> {
        if publisher(row, name)? != author {
            return Err(invalid());
        }
        match text(row, "status")? {
            "published" => {}
            "yanked" => return Ok(None),
            _ => return Err(invalid()),
        }
        if row.get("signature").is_some_and(Value::is_null) {
            return Ok(None);
        }
        let version = package::release(text(row, "version")?).ok_or_else(invalid)?;
        if row.get("pishoo_version").is_some() {
            let (_, req) = package::version::host_requirement(text(row, "pishoo_version")?)
                .ok_or_else(invalid)?;
            if !req.matches(&package::release(env!("CARGO_PKG_VERSION")).ok_or_else(invalid)?) {
                return Ok(None);
            }
        }
        let format = match row.get("waz_format") {
            None => None,
            Some(v) if v == "waz/1" => Some(Format::V1),
            Some(v) if v == "waz/2" => Some(Format::V2),
            _ => return Err(invalid()),
        };
        let digest = text(row, "package_sha256")?;
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let edges = row["dependencies"]
            .as_array()
            .filter(|v| v.len() <= 100)
            .ok_or_else(invalid)?;
        let mut dependencies = Vec::new();
        for dep in edges {
            let child = text(dep, "name")?;
            package::valid_id(child)?;
            if package::package_name(child) != child {
                return Err(invalid());
            }
            let bound = dep.get("author").map(|_| text(dep, "author")).transpose()?;
            if bound.is_some_and(|a| crate::identity::normalize_name(a).as_deref() != Some(a)) {
                return Err(invalid());
            }
            let raw = text(dep, "version")?;
            if format == Some(Format::V1) && !package::release_version(raw) {
                return Err(invalid());
            }
            let edge = DependencyEdge::from_archive(
                child.into(),
                bound.map(str::to_owned),
                raw.into(),
                format.unwrap_or(Format::V2),
            );
            edge.requirement().ok_or_else(invalid)?;
            dependencies.push(edge);
        }
        #[cfg(feature = "compat-wire")]
        DependencyEdge::bind_client_pins(&mut dependencies, digest);
        Ok(Some(Self {
            author: author.into(),
            version,
            digest: digest.into(),
            format,
            dependencies,
        }))
    }

    pub(super) fn verify(&self, actual: &Registration, format: Format) -> Result<()> {
        if self.format.is_some_and(|v| v != format) {
            return Err(invalid());
        }
        if actual.author.as_ref() != Some(&self.author)
            || actual.package_sha256.as_ref() != Some(&self.digest)
            || actual.dependencies.len() != self.dependencies.len()
            || actual
                .dependencies
                .iter()
                .zip(&self.dependencies)
                .any(|(actual, advertised)| {
                    actual.name != advertised.name
                        || actual.author != advertised.author
                        || actual.version() != advertised.version()
                        || self.format.is_some() && actual.requirement() != advertised.requirement()
                })
        {
            return Err(Error::InvalidComponent(
                "Registry selection changed before installation".into(),
            ));
        }
        Ok(())
    }
}

pub(super) async fn history(
    endpoint: &dhttp::Endpoint,
    name: &str,
    author: &str,
    newer_than: Option<&Version>,
) -> Result<Vec<Candidate>> {
    package::valid_id(&format!("{author}/{name}"))?;
    let mut versions = BTreeMap::new();
    for n in 1.. {
        let path = format!("/store/v1/packages/{author}/{name}/versions?page={n}&page_size={PAGE}");
        let result = match page(endpoint, &path, n).await {
            Err(Error::RouteNotFound) if n == 1 && newer_than.is_some() => return Ok(vec![]),
            result => result?,
        };
        let rows = result["versions"]
            .as_array()
            .filter(|rows| rows.len() <= PAGE)
            .ok_or_else(invalid)?;
        if (n - 1) * PAGE + rows.len() > MAX_ROWS {
            return Err(invalid());
        }
        let mut finished = rows.len() < PAGE;
        for row in rows {
            if let Some(current) = newer_than {
                let version = package::release(text(row, "version")?).ok_or_else(invalid)?;
                if version <= *current {
                    // The Registry orders history by descending numeric version.
                    finished = true;
                    continue;
                }
            }
            if let Some(candidate) = Candidate::read(row, name, author)?
                && versions
                    .insert(candidate.version.clone(), candidate)
                    .is_some()
            {
                return Err(invalid());
            }
        }
        if finished {
            break;
        }
    }
    Ok(versions.into_values().rev().collect())
}

type Choices = BTreeMap<String, Candidate>;

enum Search {
    Complete,
    Fetch(String, Option<String>),
    Unsatisfied(&'static str),
}

struct Solver<'a> {
    installed: &'a ReleaseGraph<'a>,
    fixed: BTreeMap<&'a str, &'a Registration>,
    histories: BTreeMap<String, Vec<Candidate>>,
}

impl Solver<'_> {
    fn search(
        &self,
        mut queue: VecDeque<DependencyEdge>,
        chosen: &mut Choices,
        budget: &mut usize,
    ) -> Result<Search> {
        while let Some(edge) = queue.pop_front() {
            let name = &edge.name;
            let req = edge.requirement().ok_or_else(invalid)?;
            if let Some(row) = self.installed.matching(name, req) {
                if edge.author.is_some() && edge.author != row.author {
                    return Err(conflict("publisher_ownership_conflict"));
                }
                continue;
            }
            if let Some(row) = self.fixed.get(name.as_str()) {
                if edge.author.is_some() && edge.author != row.author {
                    return Err(conflict("publisher_ownership_conflict"));
                }
                if !req.matches(row.version.as_str()) {
                    return Ok(Search::Unsatisfied("dependency_version_conflict"));
                }
                continue;
            }
            if let Some(candidate) = chosen.get(name) {
                if edge.author.as_ref().is_some_and(|a| a != &candidate.author) {
                    return Err(conflict("publisher_ownership_conflict"));
                }
                if !req.accepts(&candidate.version) {
                    return Ok(Search::Unsatisfied("dependency_version_conflict"));
                }
                continue;
            }
            if self.fixed.len() + chosen.len() >= 100 {
                return Err(Error::BadRequest(
                    "installation exceeds 100 packages".into(),
                ));
            }
            let Some(history) = self.histories.get(name) else {
                let bound = self
                    .installed
                    .highest(name)
                    .and_then(|row| row.author.clone());
                if bound.is_some() && edge.author.is_some() && edge.author != bound {
                    return Err(conflict("publisher_ownership_conflict"));
                }
                return Ok(Search::Fetch(name.clone(), bound.or(edge.author)));
            };
            let mut reason = "dependency_unavailable";
            for candidate in history {
                if edge.author.as_ref().is_some_and(|a| a != &candidate.author) {
                    return Err(conflict("publisher_ownership_conflict"));
                }
                if !req.accepts(&candidate.version) {
                    continue;
                }
                *budget = budget
                    .checked_sub(1)
                    .ok_or_else(|| Error::BadRequest("dependency search limit exceeded".into()))?;
                let mut next = queue.clone();
                next.extend(candidate.dependencies.iter().cloned());
                chosen.insert(name.clone(), candidate.clone());
                match self.search(next, chosen, budget)? {
                    Search::Unsatisfied(code) => reason = code,
                    result => return Ok(result),
                }
                chosen.remove(name);
            }
            return Ok(Search::Unsatisfied(reason));
        }
        Ok(Search::Complete)
    }
}

pub(super) async fn plan(
    endpoint: &dhttp::Endpoint,
    installed: &ReleaseGraph<'_>,
    resources: &[Release],
    mut missing: Vec<DependencyEdge>,
    verified: &mut BTreeMap<String, Release>,
    resolved: &mut Resolutions,
) -> Result<Choices> {
    missing.sort_by(|a, b| a.name.cmp(&b.name));
    let mut solver = Solver {
        installed,
        fixed: resources
            .iter()
            .map(|r| (r.registration().name.as_str(), r.registration()))
            .collect(),
        histories: BTreeMap::new(),
    };
    let mut budget = MAX_ROWS;
    loop {
        let mut choices = Choices::new();
        match solver.search(missing.clone().into(), &mut choices, &mut budget)? {
            Search::Complete => {
                // Only older registries omit the archive generation. Their
                // bare dependencies must be checked against the signed bytes.
                verified.retain(|name, r| {
                    choices.get(name).is_some_and(|candidate| {
                        r.registration().package_sha256.as_ref() == Some(&candidate.digest)
                    })
                });
                let mut refined = false;
                for (name, candidate) in &choices {
                    if candidate.format.is_some()
                        || verified.contains_key(name)
                        || !candidate.dependencies.iter().any(|edge| {
                            package::release_version(edge.version())
                                && matches!(
                                    edge.requirement(),
                                    Some(package::version::Requirement::Range(_))
                                )
                        })
                    {
                        continue;
                    }
                    let version = candidate.version.to_string();
                    let (package, proof) = super::download_release(
                        endpoint,
                        &candidate.author,
                        name,
                        &version,
                        super::take_proof(resolved, &candidate.author, name, &version)?,
                    )
                    .await?;
                    let release = Release::new(package, &proof, None);
                    let actual = release.registration();
                    candidate.verify(actual, Format::of(&release.files).map_err(|_| invalid())?)?;
                    if candidate.dependencies != actual.dependencies {
                        let selected = solver
                            .histories
                            .get_mut(name)
                            .and_then(|entries| {
                                entries
                                    .iter_mut()
                                    .find(|item| item.version == candidate.version)
                            })
                            .ok_or_else(invalid)?;
                        selected.dependencies.clone_from(&actual.dependencies);
                        refined = true;
                    }
                    verified.insert(name.clone(), release);
                    if refined {
                        break;
                    }
                }
                if !refined {
                    return Ok(choices);
                }
            }
            Search::Unsatisfied(code) => return Err(conflict(code)),
            Search::Fetch(name, bound) => {
                let author = match bound {
                    Some(author) => Some(author),
                    None => find_author(endpoint, &name, resolved).await?,
                };
                let versions = match author {
                    None => vec![],
                    Some(author) => history(endpoint, &name, &author, None).await?,
                };
                solver.histories.insert(name, versions);
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/package/store/discovery.rs"]
mod tests;
