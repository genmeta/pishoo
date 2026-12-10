//! Pinned online publishing proof and per-request trusted Lib installation.

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{Sandbox, installed_packages, package_metadata};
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
    if !super::format::release_version(version) {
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

async fn download_release(
    endpoint: &dhttp::Endpoint,
    publisher: &str,
    name: &str,
    version: &str,
    resolved: Option<&Value>,
) -> Result<(Vec<u8>, Value)> {
    let id = format!("{publisher}/{name}");
    super::valid_id(&id)?;
    if !super::format::release_version(version) {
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
    publication_time(&metadata)?;
    let size = metadata["size"]
        .as_u64()
        .filter(|size| *size > 0 && *size <= 64 * 1024 * 1024)
        .ok_or_else(|| Error::InvalidComponent("invalid store package size".into()))?;
    // Installed snapshots deliberately omit the original release proof. Fetch
    // signed source bytes so the authenticated store digest can still be checked.
    let bytes = store_get(endpoint, &download, size as usize).await?;
    verify_release(&bytes, &metadata, publisher, name, version)?;
    Ok((bytes, metadata))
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
    {
        let guard = sandbox.read().unwrap();
        if guard.tasks.is_closed() {
            return Err(Error::Denied);
        }
        let mut db =
            crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let package = match super::registry::package_document(&tx, name) {
            Ok(package) => Some(package),
            Err(Error::RouteNotFound) => None,
            Err(error) => return Err(error),
        };
        if let Some(mut package) = package
            && package["version"] == version
            && package["author"]
                .as_str()
                .is_some_and(|author| publisher.is_empty() || author == publisher)
            && package["package_sha256"].is_string()
        {
            let id = package["id"].as_str().unwrap();
            let lib = guard
                .libs
                .get(id)
                .filter(|lib| lib.openapi.info.version == version);
            let app = guard.apps.get(id).filter(|(current, _)| current == version);
            if (package["has_lib"] != true || lib.is_some())
                && (package["has_app"] != true || app.is_some())
                && !dependency_load_failed(&tx, name, &guard.failures)?
            {
                if let Some(lib) = lib {
                    package["openapi"] =
                        serde_json::to_value(&lib.openapi).expect("OpenAPI is serializable");
                }
                tx.execute("UPDATE package SET is_root=1 WHERE name=?1", [name])?;
                tx.commit()?;
                package["is_root"] = true.into();
                return Ok(package);
            }
        }
    }
    let result = install_store_packages(
        profile,
        endpoint,
        &[(publisher.to_owned(), name.to_owned(), version.to_owned())],
        sandbox,
    )
    .await?;
    Ok(result[0].clone())
}

fn dependency_load_failed(
    db: &rusqlite::Connection,
    name: &str,
    failures: &crate::sandbox::PackageFailures,
) -> Result<bool> {
    if failures.is_empty() {
        return Ok(false);
    }
    let mut statement = db.prepare(
        "WITH RECURSIVE dependencies(name) AS (
            SELECT dependency_name FROM package_dependency WHERE package_name=?1
            UNION
            SELECT d.dependency_name FROM package_dependency d JOIN dependencies ON d.package_name=dependencies.name
         )
         SELECT coalesce(p.author||'/'||p.name,p.name),p.version FROM dependencies JOIN package p USING(name)",
    )?;
    let mut rows = statement.query([name])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let version: String = row.get(1)?;
        if failures.contains(&id, &version) {
            return Ok(true);
        }
    }
    Ok(false)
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
    let mut resolved = std::collections::HashMap::new();
    let mut roots = Vec::new();
    let mut unique = std::collections::BTreeSet::new();
    for (author, name, version) in requests {
        let author = if author.is_empty() {
            resolve_author(endpoint, name, version, &mut resolved).await?
        } else {
            author.clone()
        };
        let id = format!("{author}/{name}");
        super::valid_id(&id)?;
        if !unique.insert(name) {
            return Err(Error::BadRequest("duplicate installation root".into()));
        }
        roots.push((id, author, name.clone(), version.clone()));
    }
    let (installed, failures) = tokio::task::spawn_blocking({
        let profile = profile.clone();
        let sandbox = sandbox.clone();
        move || {
            let sandbox = sandbox.read().unwrap();
            Ok::<_, Error>((
                installed_packages(&profile, None)?,
                sandbox.failures.clone(),
            ))
        }
    })
    .await??;
    let installed_versions = installed.as_array().unwrap();
    let mut selected_versions = roots
        .iter()
        .map(|(_, _, name, version)| (name.clone(), version.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let mut pending = roots
        .iter()
        .rev()
        .map(|(_, author, name, version)| (author.clone(), name.clone(), version.clone()))
        .collect::<Vec<_>>();
    let mut resources: Vec<(String, Vec<u8>, Value)> = Vec::new();
    let mut visited = std::collections::BTreeSet::new();
    let mut reused = Vec::new();
    while let Some((publisher, name, version)) = pending.pop() {
        let id = format!("{publisher}/{name}");
        if !visited.insert((id.clone(), version.clone())) {
            continue;
        }
        let requested = roots
            .iter()
            .any(|(root, _, _, wanted)| root == &id && wanted == &version);
        let dependencies = if !requested
            && !failures.contains(&id, &version)
            && let Some(entry) = installed_versions
                .iter()
                .find(|entry| entry["id"] == id && entry["version"] == version)
        {
            // An available release can still depend on a failed one.
            reused.push((id, version));
            &entry["dependencies"]
        } else {
            if resources.len() >= 100 {
                return Err(Error::BadRequest(
                    "installation exceeds 100 packages".into(),
                ));
            }
            if resources.iter().any(|(other, _, _)| {
                other != &id
                    && other
                        .split_once('/')
                        .map(|(_, name)| name)
                        .or(Some(&other[..]))
                        == Some(name.as_str())
            }) {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "conflicting package authors",
                )));
            }
            if installed
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == name && entry["id"] != id)
            {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("package {name} is already installed by another author"),
                )));
            }
            let (bytes, mut proof) = download_release(
                endpoint,
                &publisher,
                &name,
                &version,
                resolved
                    .get(&(name.clone(), version.clone()))
                    .filter(|m| m["author"] == publisher),
            )
            .await?;
            proof.as_object_mut().unwrap().remove("_requested");
            if let Some(current) = installed.as_array().unwrap().iter().find(|p| p["id"] == id)
                && current["author_owner_hash"].is_null()
            {
                let old_version = current["version"].as_str().ok_or_else(|| {
                    super::signing::policy(
                        "publisher_ownership_conflict",
                        http::StatusCode::CONFLICT,
                    )
                })?;
                let (_, previous) =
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
                proof["_previous_release"] = previous;
            }
            if requested {
                proof["_requested"] = true.into();
            }
            resources.push((id, bytes, proof));
            &resources.last().unwrap().2["dependencies"]
        };
        for dep in dependencies.as_array().unwrap() {
            let name = dep["name"].as_str().unwrap();
            let version = dep["version"].as_str().unwrap();
            if selected_versions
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
                None => match installed_versions
                    .iter()
                    .find(|entry| {
                        entry["name"] == dep["name"] && entry["version"] == dep["version"]
                    })
                    .and_then(|entry| entry["author"].as_str())
                {
                    Some(author) => author.to_owned(),
                    None => resolve_author(endpoint, name, version, &mut resolved).await?,
                },
            };
            pending.push((author, name.to_owned(), version.to_owned()));
        }
    }
    let ordered = order_packages(resources, installed_versions)?;
    let runtime = sandbox.read().unwrap().runtime.clone();
    let profile = profile.clone();
    let sandbox = sandbox.clone();
    tokio::task::spawn_blocking(move || {
        let compiled = super::install::compile_releases(&runtime, &ordered)?;
        // Build the complete response before switching durable/runtime state.
        let result = roots
            .iter()
            .map(|(id, _, _, version)| {
                let (_, bytes, proof) = ordered
                    .iter()
                    .find(|(key, _, proof)| key == id && proof["version"] == *version)
                    .ok_or_else(|| Error::InvalidConfig("missing requested release".into()))?;
                Ok(super::lib_metadata(
                    &super::format::read_package_at(
                        bytes,
                        proof["signature"]["verified_at"].as_i64().unwrap(),
                    )?,
                    Some(id),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut sandbox = sandbox.write().unwrap();
        if sandbox.tasks.is_closed() {
            return Err(Error::Denied);
        }
        if reused
            .iter()
            .any(|(id, version)| sandbox.failures.contains(id, version))
        {
            return Err(super::signing::policy(
                "package_load_failed",
                http::StatusCode::SERVICE_UNAVAILABLE,
            ));
        }
        super::install::install_precompiled(&profile, &ordered, compiled, &mut sandbox)?;
        Ok(Value::Array(result))
    })
    .await?
}

fn order_packages(
    mut resources: Vec<(String, Vec<u8>, Value)>,
    installed: &[Value],
) -> Result<Vec<(String, Vec<u8>, Value)>> {
    // Runtime packages need no build order. Validate the complete closure before
    // registration; keep the requested root last for activation and its response.
    for (_, _, proof) in &resources {
        if !proof["dependencies"]
            .as_array()
            .ok_or_else(|| Error::InvalidComponent("missing release dependencies".into()))?
            .iter()
            .all(|dep| {
                resources.iter().any(|(id, _, proof)| {
                    proof["version"] == dep["version"]
                        && id.split_once('/').map_or(id.as_str(), |(_, name)| name)
                            == dep["name"].as_str().unwrap()
                        && dep["author"].as_str().is_none_or(|author| {
                            id.split_once('/')
                                .is_some_and(|(publisher, _)| publisher == author)
                        })
                }) || installed.iter().any(|entry| {
                    entry["name"] == dep["name"]
                        && entry["version"] == dep["version"]
                        && dep["author"]
                            .as_str()
                            .is_none_or(|author| entry["author"] == author)
                })
            })
        {
            return Err(Error::BadRequest("missing exact package dependency".into()));
        }
    }
    resources.reverse();
    let ordered = resources;
    Ok(ordered)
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

pub(super) fn verify_release(
    bytes: &[u8],
    metadata: &Value,
    publisher: &str,
    name: &str,
    version: &str,
) -> Result<super::PackageFiles> {
    let invalid = |message: &str| Error::InvalidComponent(message.into());
    let digest = format!("{:x}", Sha256::digest(bytes));
    if metadata["package_sha256"] != digest || metadata["size"].as_u64() != Some(bytes.len() as u64)
    {
        return Err(invalid("store package digest or size mismatch"));
    }
    let signature = &metadata["signature"];
    let at = publication_time(metadata)?;
    let package = super::format::read_package_at(bytes, at)?;
    let facts = super::signing::facts(&package, publisher, at)?;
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
    let document = package_metadata(&package)?;
    let envelope = super::format::waz_signature(&package)
        .map_err(|_| invalid("invalid signature envelope"))?;
    if metadata["id"] != format!("{publisher}/{name}")
        || metadata["name"] != name
        || metadata["version"] != version
        || document["author"] != publisher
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
    let certificates = envelope["certificates"]
        .as_array()
        .ok_or_else(|| invalid("missing signer certificates"))?
        .iter()
        .map(|certificate| {
            STANDARD
                .decode(
                    certificate
                        .as_str()
                        .ok_or_else(|| invalid("invalid signer certificate"))?,
                )
                .map(qtls::CertificateDer::from)
                .map_err(|_| invalid("invalid signer certificate encoding"))
        })
        .collect::<Result<Vec<_>>>()?;
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(&certificates)
        .map_err(|_| invalid("invalid publisher owner_hash"))?;
    if metadata["author_owner_hash"] != ski.owner_hash().as_str() {
        return Err(invalid(
            "publisher owner_hash differs from the authenticated store proof",
        ));
    }
    Ok(package)
}

#[cfg(test)]
#[path = "../../tests/unit/package/store/tests.rs"]
mod tests;
