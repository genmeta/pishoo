//! Standard ZIP release packages, signature verification and direct file access.
use std::collections::{BTreeMap, HashSet};

use super::model::{DependencyEdge, DisplayMetadata, Registration};
#[cfg(test)]
use base64::{Engine as _, engine::general_purpose::STANDARD};
use jade_waz::archive::{self, waz_payload, waz_read};
pub(super) use jade_waz::archive::{waz_backend, waz_signature};
use semver::Version;
use serde_json::Value;

use crate::{Error, Result};
pub(crate) use jade_waz::archive::Files as PackageFiles;
const METHODS: [&str; 8] = [
    "get", "head", "post", "put", "patch", "delete", "options", "trace",
];
fn invalid(message: &str) -> Error {
    Error::InvalidComponent(message.into())
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid(&format!("missing or empty {key}")))
}
#[cfg(test)]
pub(crate) fn read_package(bytes: &[u8]) -> Result<PackageFiles> {
    Ok(read_package_at(bytes, chrono::Utc::now().timestamp())?.files)
}

pub(super) struct Manifest {
    pub(super) release: Registration,
    pub(super) changelog: String,
    pub(super) docs: Option<BTreeMap<String, String>>,
}

pub(super) struct VerifiedPackage {
    pub(super) files: PackageFiles,
    pub(super) manifest: Manifest,
    pub(super) facts: super::signing::SignerFacts,
    pub(super) openapi: Option<oas3::OpenApiV3Spec>,
}

pub(super) fn read_package_at(bytes: &[u8], at: i64) -> Result<VerifiedPackage> {
    let files = waz_read(bytes).map_err(|error| invalid(&error.to_string()))?;
    let (mut manifest, openapi) = validate_contents(&files, false)?;
    let author = manifest
        .release
        .author
        .as_deref()
        .ok_or_else(|| invalid("missing author"))?;
    let facts = super::signing::facts(&files, author, at)?;
    verify_signature(&files, author)?;
    manifest.release.author_owner_hash = Some(facts.author_owner_hash.clone());
    manifest.release.signer_leaf_fingerprint_sha256 = Some(facts.leaf_fingerprint_sha256.clone());
    Ok(VerifiedPackage {
        files,
        manifest,
        facts,
        openapi,
    })
}

pub(super) fn validate_contents(
    files: &PackageFiles,
    unsigned_only: bool,
) -> Result<(Manifest, Option<oas3::OpenApiV3Spec>)> {
    let mut manifest = read_manifest(files, unsigned_only, &super::NETWORK_HOST_FLOOR)?;
    let metadata = &manifest.release;
    let name = metadata.name.as_str();
    if name == "std" {
        return Err(invalid(
            "package name conflicts with the native std namespace",
        ));
    }
    if metadata.has_lib {
        let standard = metadata
            .author
            .as_deref()
            .is_some_and(super::is_standard_author);
        if !standard && name == "app" {
            return Err(invalid(
                "ordinary Lib name conflicts with the frontend app namespace",
            ));
        }
        if !standard && (name == "sys" || name.starts_with("sys/")) {
            return Err(invalid(
                "ordinary Lib name conflicts with the device system namespace",
            ));
        }
        let backend = waz_backend(files).ok_or_else(|| invalid("package has no backend"))?;
        let (raw, versions) = super::manifest::sections(backend, super::ComponentSource::Archive)?;
        let api = super::validate_openapi(raw)?;
        if standard
            && api
                .paths
                .as_ref()
                .unwrap()
                .keys()
                .any(|path| crate::routes::reserved_standard_path(path))
        {
            return Err(invalid("standard Lib conflicts with a reserved API path"));
        }
        let document: Value =
            serde_json::from_slice(raw).map_err(|_| invalid("invalid OpenAPI JSON"))?;
        if document["info"]["version"] != metadata.version.as_str() {
            return Err(invalid("OpenAPI version differs from package version"));
        }
        validate_declarations(&document)?;
        let groups = document
            .get("x-access-groups")
            .or_else(|| document["x-pishoo"].get("access-groups"));
        if !metadata.has_app
            && groups
                .and_then(Value::as_object)
                .is_some_and(|groups| groups.values().any(|group| group["app"] == true))
        {
            return Err(invalid(
                "app capability requires this package's public resources",
            ));
        }
        manifest.release.display.db_lib_versions =
            super::manifest::database_versions(versions, &api.info.version)?;
        return Ok((manifest, Some(api)));
    }
    Ok((manifest, None))
}

#[cfg(test)]
pub(crate) fn package_openapi(files: &PackageFiles) -> Result<&[u8]> {
    let backend = waz_backend(files).ok_or_else(|| invalid("package has no backend"))?;
    super::manifest::sections(backend, super::ComponentSource::Archive).map(|(api, _)| api)
}

fn verify_signature(files: &PackageFiles, publisher: &str) -> Result<()> {
    let envelope = waz_signature(files).map_err(|error| invalid(&error.to_string()))?;
    let invalid_package = |err: Box<dyn std::error::Error + Send + Sync>| invalid(&err.to_string());
    let signature = jade_waz::signing::signature_bytes(&envelope).map_err(invalid_package)?;
    let certificates = jade_waz::signing::certificates(&envelope).map_err(invalid_package)?;
    let payload = waz_payload(files).map_err(invalid_package)?;
    let format = jade_waz::signing::Format::of(files).map_err(invalid_package)?;
    if !jade_waz::signing::verify_content(&certificates, publisher, format, &payload, &signature)
        .map_err(invalid_package)?
    {
        return Err(super::signing::policy(
            "package_signature_invalid",
            http::StatusCode::UNPROCESSABLE_ENTITY,
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn package_metadata(files: &PackageFiles) -> Result<Value> {
    Ok(read_manifest(files, false, &super::NETWORK_HOST_FLOOR)?.document())
}

fn read_manifest(
    files: &PackageFiles,
    unsigned_only: bool,
    first_network_host: &Version,
) -> Result<Manifest> {
    let (manifest, network) = archive::read_manifest_with_network(files, first_network_host)
        .map_err(|error| invalid(&error.to_string()))?;
    if unsigned_only && manifest.get("signature").is_some() {
        return Err(super::signing::policy(
            "unsigned_build_required",
            http::StatusCode::UNPROCESSABLE_ENTITY,
        ));
    }
    let package = &manifest["package"];
    let publisher = text(package, "author")?;
    let name = text(package, "name")?;
    let id = format!("{publisher}/{name}");
    super::valid_id(&id).map_err(|_| invalid("invalid full package identity"))?;
    if crate::identity::normalize_name(publisher).as_deref() != Some(publisher) {
        return Err(invalid("author must be normalized"));
    }
    let version = text(package, "version")?;
    let dependencies = manifest["dependencies"]
        .as_array()
        .ok_or_else(|| invalid("missing dependencies"))?;
    let format =
        jade_waz::signing::Format::of(files).map_err(|error| invalid(&error.to_string()))?;
    let mut edges = Vec::with_capacity(dependencies.len());
    for dependency in dependencies {
        let author = dependency
            .get("author")
            .map(|_| text(dependency, "author"))
            .transpose()?;
        let dep_name = text(dependency, "name")?;
        let dep_id = format!("{}/{dep_name}", author.unwrap_or(publisher));
        if super::valid_id(&dep_id).is_err()
            || author.is_some_and(|author| {
                crate::identity::normalize_name(author).as_deref() != Some(author)
            })
        {
            return Err(invalid("invalid package dependency identity"));
        }
        edges.push(DependencyEdge::from_archive(
            dep_name.into(),
            author.map(str::to_owned),
            text(dependency, "version")?.into(),
            format,
        ));
    }
    let has_lib = manifest.get("wasm").is_some() || manifest.get("backend").is_some();
    let has_app = manifest.get("web").is_some() || manifest.get("frontend").is_some();
    if let Some(repository) = package.get("repository") {
        archive::validate_repository(repository).map_err(|error| invalid(&error.to_string()))?;
    }
    let mut release = Registration::new(
        name.into(),
        Some(publisher.into()),
        version.into(),
        has_lib,
        has_app,
    );
    release.dependencies = edges;
    release.network = Ok(network);
    release.display = DisplayMetadata {
        db_lib_versions: None,
        title: Some(text(package, "title")?.into()),
        description: Some(text(package, "description")?.into()),
        license: Some(text(package, "license")?.into()),
        repository: package
            .get("repository")
            .and_then(Value::as_str)
            .map(str::to_owned),
        pishoo_version: package
            .get("pishoo-version")
            .and_then(Value::as_str)
            .map(str::to_owned),
    };
    let docs = manifest
        .get("docs")
        .map(serde::Deserialize::deserialize)
        .transpose()
        .map_err(|_| invalid("invalid documentation links"))?;
    Ok(Manifest {
        release,
        changelog: text(package, "release-notes")?.into(),
        docs,
    })
}

fn valid_name(value: &str) -> bool {
    value.len() <= 63
        && value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn validate_declarations(document: &Value) -> Result<()> {
    let info = &document["info"];
    text(info, "title")?;
    let extension = &document["x-pishoo"];
    if extension.get("templates").is_some() {
        return Err(invalid("external templates are not part of store v1"));
    }
    if extension
        .as_object()
        .is_some_and(|o| o.keys().any(|k| k != "access-groups"))
    {
        return Err(invalid("OpenAPI cannot declare package metadata"));
    }
    let groups = match (
        document.get("x-access-groups"),
        extension.get("access-groups"),
    ) {
        (Some(_), Some(_)) => return Err(invalid("duplicate access-groups declarations")),
        (groups, legacy) => groups.or(legacy),
    };
    let paths = document["paths"]
        .as_object()
        .ok_or_else(|| invalid("paths must be an object"))?;
    let mut operations = BTreeMap::new();
    let mut annotated = BTreeMap::<String, HashSet<String>>::new();
    for (path, item) in paths {
        if ["/api", "/app"].iter().any(|mount| {
            path == mount
                || path
                    .strip_prefix(mount)
                    .is_some_and(|tail| tail.starts_with('/'))
        }) {
            return Err(invalid(
                "business API cannot contain host mounting prefixes",
            ));
        }
        for method in METHODS {
            let Some(operation) = item.get(method) else {
                continue;
            };
            let id = text(operation, "operationId")?;
            text(operation, "summary")?;
            if operations.insert(id.to_owned(), (path, method)).is_some() {
                return Err(invalid("duplicate operationId"));
            }
            let op_extension = &operation["x-pishoo"];
            if op_extension.as_object().is_some_and(|o| {
                o.keys()
                    .any(|key| !matches!(key.as_str(), "access-group" | "initial-access"))
            }) {
                return Err(invalid("template operations are unsupported"));
            }
            let group = match (
                operation.get("x-access-group"),
                op_extension.get("access-group"),
            ) {
                (Some(_), Some(_)) => return Err(invalid("duplicate access-group declarations")),
                (group, legacy) => group.or(legacy),
            };
            if let Some(group) = group {
                let group = group
                    .as_str()
                    .filter(|s| valid_name(s))
                    .ok_or_else(|| invalid("invalid access-group"))?;
                annotated
                    .entry(group.to_owned())
                    .or_default()
                    .insert(id.to_owned());
            }
            if let Some(initial) = op_extension.get("initial-access") {
                let initial = initial
                    .as_array()
                    .ok_or_else(|| invalid("initial-access must be an array"))?;
                let mut grantees = HashSet::new();
                for rule in initial {
                    if rule.as_object().is_none_or(|o| o.len() != 2) {
                        return Err(invalid("initial-access requires only grantee and effect"));
                    }
                    let grantee = text(rule, "grantee")?;
                    grantee
                        .parse::<access_control::Grantee>()
                        .map_err(|_| invalid("invalid grantee"))?;
                    text(rule, "effect")?
                        .parse::<access_control::Effect>()
                        .map_err(|_| invalid("invalid effect"))?;
                    if !grantees.insert(grantee) {
                        return Err(invalid("duplicate initial-access grantee"));
                    }
                }
                if grantees.contains("*?") && (grantees.contains("**") || grantees.contains("?")) {
                    return Err(invalid("conflicting wildcard grantees"));
                }
            }
        }
    }
    let mut declared = BTreeMap::<String, HashSet<String>>::new();
    let mut members = HashSet::new();
    let mut app_group = false;
    if let Some(groups) = groups {
        for (name, group) in groups
            .as_object()
            .ok_or_else(|| invalid("access-groups must be an object"))?
        {
            if !valid_name(name) {
                return Err(invalid("invalid group name"));
            }
            if let Some(titles) = group["title"].as_object() {
                if titles.len() != 2 || !titles.contains_key("en") || !titles.contains_key("zh-CN")
                {
                    return Err(invalid("localized group title requires en and zh-CN"));
                }
                text(&group["title"], "en")?;
                text(&group["title"], "zh-CN")?;
            } else {
                text(group, "title")?;
            }
            if group.get("app").is_some_and(|app| !app.is_boolean()) {
                return Err(invalid("group app must be a boolean"));
            }
            if group["app"] == true {
                if app_group {
                    return Err(invalid("app entry belongs to multiple groups"));
                }
                app_group = true;
            }
            let ids = group["operations"]
                .as_array()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| invalid("group must contain operations"))?;
            for id in ids {
                let id = id
                    .as_str()
                    .filter(|id| operations.contains_key(*id))
                    .ok_or_else(|| invalid("unknown group operation"))?;
                if !members.insert(id.to_owned()) {
                    return Err(invalid("overlapping or duplicate group operation"));
                }
                declared
                    .entry(name.to_owned())
                    .or_default()
                    .insert(id.to_owned());
            }
        }
    }
    if declared != annotated {
        return Err(invalid("access-groups disagree with operation annotations"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/package/format/tests.rs"]
mod tests;
#[cfg(test)]
pub(crate) use tests::signed_by;

#[cfg(test)]
#[path = "../../tests/common/package_format.rs"]
mod test_support;
#[cfg(test)]
pub(crate) use test_support::{runtime_fixture, waz_write};
