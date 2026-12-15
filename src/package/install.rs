//! Verify, stage and publish releases for one identity under its catalog lock.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    path::Path,
    sync::Arc,
};

use rusqlite::{OpenFlags, TransactionBehavior};
use rustix::fs::FlockOperation;
use serde_json::{Value, json};

use super::{Sandbox, files::*, package_name, registry, signing, store};
use crate::{Error, Result, identity::IdentityProfile, sandbox::Lib, setup::open_config};

use super::releases::{Removal, Target};
use super::{permissions::Changes, plan::Baseline};
use store::Release;

pub(super) struct Prepared {
    pub(super) components: HashMap<String, crate::sandbox::CompiledLib>,
    storage: BTreeMap<String, crate::sandbox::StorageCheck>,
}

pub(super) fn compile_releases(
    runtime: &crate::WasmRuntime,
    profile: &IdentityProfile,
    packages: &mut [Release],
) -> Result<Prepared> {
    for release in packages.iter() {
        super::check_host(release.package.manifest.get("pishoo_version"))?;
    }
    let mut compiled = HashMap::new();
    for release in packages.iter_mut() {
        if let Some(api) = release.package.openapi.take() {
            let wasm =
                super::format::waz_backend(&release.package.files).ok_or_else(expanded_error)?;
            compiled.insert(
                release.id.clone(),
                runtime.compile_validated_lib(&release.id, wasm, api)?,
            );
        }
    }
    // Capture all managed databases before staging files or initializing any
    // Lib. Compilation and the initial inspection run outside the write lock.
    let mut storage = BTreeMap::new();
    if !compiled.is_empty() {
        let root = identity_lock(profile, FlockOperation::LockShared)?;
        for (id, component) in &compiled {
            if let Some(check) = component.inspect_storage(runtime, &root, profile, id)? {
                storage.insert(id.clone(), check);
            }
        }
    }
    Ok(Prepared {
        components: compiled,
        storage,
    })
}

#[cfg(test)]
pub(crate) fn install_packages(
    profile: &IdentityProfile,
    packages: &[(String, Vec<u8>, Value)],
    sandbox: &mut Sandbox,
) -> Result<()> {
    let mut releases = packages
        .iter()
        .map(|(id, bytes, proof)| {
            let (author, name) = id.split_once('/').ok_or_else(expanded_error)?;
            let version = proof["version"].as_str().ok_or_else(expanded_error)?;
            let package = store::verify_release(bytes, proof, author, name, version)?;
            Ok(Release {
                id: id.clone(),
                package,
                proof: proof.clone(),
                requested: true,
                previous: None,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let compiled = compile_releases(&sandbox.runtime, profile, &mut releases)?;
    // These fixtures supply a complete local batch, with no earlier
    // resolution or network phase. Serialize its initial view with commit.
    let root = identity_lock(profile, FlockOperation::LockExclusive)?;
    let baseline = Baseline::read(profile)?;
    commit(profile, root, &releases, compiled, sandbox, &baseline)
}

pub(super) fn install_precompiled(
    profile: &IdentityProfile,
    packages: &[Release],
    compiled: Prepared,
    sandbox: &mut Sandbox,
    baseline: &Baseline,
) -> Result<()> {
    let root = identity_lock(profile, FlockOperation::LockExclusive)?;
    commit(profile, root, packages, compiled, sandbox, baseline)
}

fn commit(
    profile: &IdentityProfile,
    root: File,
    packages: &[Release],
    prepared: Prepared,
    sandbox: &mut Sandbox,
    baseline: &Baseline,
) -> Result<()> {
    if packages.is_empty() || packages.len() > 100 {
        return Err(Error::BadRequest(
            "installation requires 1 to 100 packages".into(),
        ));
    }
    if sandbox.tasks.is_closed() {
        return Err(Error::Denied);
    }
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let Prepared {
        components: mut compiled,
        storage,
    } = prepared;
    let multi = crate::setup::multi_version(&tx)?;
    let mut changed = HashSet::new();
    if multi != baseline.multi {
        return Err(Error::InvalidConfig(
            "identity schema changed during installation".into(),
        ));
    }
    let previous = registry::catalog(&tx)?;
    baseline.recheck(
        &previous,
        packages.iter().map(|release| package_name(&release.id)),
    )?;
    for (name, version) in &baseline.reused {
        let entry = previous
            .get(name, version)
            .ok_or_else(|| super::conflict("dependency_version_conflict"))?;
        if !sandbox.release_ready(&root, entry)? {
            return Err(signing::policy(
                "package_load_failed",
                http::StatusCode::SERVICE_UNAVAILABLE,
            ));
        }
    }
    let mut access = Changes::default();
    let mut verified = Vec::new();
    for Release {
        id,
        package,
        proof,
        previous: history,
        requested,
    } in packages
    {
        valid_id(id)?;
        let name = package_name(id);
        if name == "std" || !changed.insert(name) {
            return Err(Error::BadRequest(
                "duplicate or reserved package name".into(),
            ));
        }
        let release = &package.files;
        if let Err(error) = signing::check_revocations(
            release,
            &tx,
            &proof["revocation_list"],
            chrono::Utc::now().timestamp(),
        ) {
            if matches!(
                error,
                Error::PackagePolicy {
                    code: "signing_certificate_revoked" | "signing_revocation_list_stale",
                    ..
                }
            ) {
                // The authenticated CRL can deny installation before any package rows are written.
                tx.commit()?;
            }
            return Err(error);
        }
        let mut metadata = package.manifest.clone();
        metadata["author_owner_hash"] = package.facts["author_owner_hash"].clone();
        metadata["package_sha256"] = proof["package_sha256"].clone();
        metadata["signer_leaf_fingerprint_sha256"] =
            package.facts["leaf_fingerprint_sha256"].clone();
        let old = previous
            .get(
                name,
                metadata["version"].as_str().ok_or_else(expanded_error)?,
            )
            .or_else(|| previous.active(name));
        if let Some(old) = old {
            verify_continuity(old, id, &metadata, history.as_ref())?;
        }
        let prior_api = old.and_then(|old| {
            sandbox
                .lib_at(id, old["version"].as_str()?)
                .filter(|lib| {
                    old["version"] == lib.openapi.info.version
                        && lib.author_owner_hash.as_deref() == old["author_owner_hash"].as_str()
                })
                .map(|lib| &lib.openapi)
        });
        access.record(
            id,
            prior_api,
            old,
            compiled.get(id).map(|lib| &lib.openapi),
            metadata["has_app"] == true,
        );
        verified.push((id, release, metadata, *requested));
    }

    let mut stage = InstallStage::new(profile, &root)?;
    let mut routes = BTreeMap::new();
    for (index, (id, release, metadata, requested)) in verified.into_iter().enumerate() {
        let version = metadata["version"].as_str().unwrap();
        registry::save_package(&tx, id, &metadata, requested)?;
        if metadata["has_lib"] == true {
            let component = compiled.get(id).ok_or_else(expanded_error)?;
            component.check_version(id, version)?;
            register_routes(&mut routes, id, &component.openapi)?;
        }

        let mut resources = Vec::new();
        for kind in ["lib", "app"] {
            if metadata[format!("has_{kind}")] != true {
                continue;
            }
            let leaf = resource_name(kind, id, &metadata)?;
            let source = format!("{index}/{kind}");
            let directory = resource_directory(&stage.dir, &source, true)?;
            write_expanded(&directory, release, &leaf, kind)?;
            let source = if kind == "lib" {
                format!("{source}/{leaf}")
            } else {
                source
            };
            resources.push((kind, source));
        }
        stage.add(id.to_owned(), metadata, resources)?;
    }

    for lib in sandbox.all_libs().filter(|lib| {
        !changed.contains(package_name(&lib.id))
            || (multi
                && !stage
                    .packages
                    .iter()
                    .any(|(id, m, _)| *id == lib.id && m["version"] == lib.openapi.info.version))
    }) {
        register_routes(&mut routes, &lib.id, &lib.openapi)?;
    }
    let definitions = stage.verify(&tx, profile, access, &storage, Some(&sandbox.runtime))?;
    // Loading a Lib can migrate its persistent volume. Validate the proposed
    // catalog and mounts before opening any of the new Libs.
    let mut next = (**sandbox).clone();
    for (id, metadata, resources) in &stage.packages {
        let mut slot = crate::sandbox::ReleaseSlot::default();
        let version = metadata["version"].as_str().ok_or_else(expanded_error)?;
        let installed = definitions
            .get(package_name(id), version)
            .filter(|row| row["id"] == *id)
            .ok_or_else(expanded_error)?;
        if metadata["has_lib"] == true {
            let component = compiled.remove(id).ok_or_else(expanded_error)?;
            let mut lib = Lib::load_precompiled(
                sandbox.runtime.clone(),
                id.clone(),
                component,
                &lib_data_path(profile, id),
            )?;
            lib.author_owner_hash = metadata["author_owner_hash"].as_str().map(str::to_owned);
            lib.dependencies = super::runtime_dependencies(installed);
            slot.lib = Some(Arc::new(lib));
        }
        if metadata["has_app"] == true {
            let app = resources
                .iter()
                .find(|r| r.kind == "app")
                .ok_or_else(expanded_error)?;
            let directory = resource_directory(&stage.dir, &app.source, false)?;
            slot.app = Some((version.into(), Arc::new(directory)));
        }
        if !multi {
            next.remove(id);
        }
        next.put(id, version, &definitions.defaults[package_name(id)], slot);
    }
    stage.publish(tx, &previous, multi, Some(&mut next))?;
    sandbox.replace_packages(next);
    Ok(())
}

/// Local development inputs for an already configured identity.
pub struct DevInstall<'a> {
    pub profile: &'a IdentityProfile,
    pub name: &'a str,
    pub author: &'a str,
    pub version: &'a str,
    pub pishoo_version: Option<&'a str>,
    pub wasm: Option<&'a Path>,
    pub app: Option<&'a Path>,
    pub dependencies: &'a [(String, String)],
}

/// Publish an unsigned local development build through the identity's package catalog.
pub fn dev_install(options: DevInstall<'_>) -> Result<()> {
    dev_install_packages(options.profile, &[options])
}

/// Install a batch of local builds and their dependency graph atomically.
pub fn dev_install_packages(profile: &IdentityProfile, options: &[DevInstall<'_>]) -> Result<()> {
    if !(1..=100).contains(&options.len()) {
        return Err(Error::BadRequest(
            "development installation requires 1 to 100 packages".into(),
        ));
    }
    let root = identity_lock(profile, FlockOperation::LockExclusive)?;
    let mut changed = HashSet::new();
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let previous = registry::catalog(&tx)?;
    for item in options {
        if let Some(floor) = item.pishoo_version {
            super::check_host(Some(&json!(floor)))?;
        }
        if item.profile.path() != profile.path() || !changed.insert(item.name) {
            return Err(Error::BadRequest(
                "duplicate development package or mismatched profile".into(),
            ));
        }
    }
    let unchanged = previous
        .releases
        .iter()
        .filter(|package| !changed.contains(package["name"].as_str().unwrap()));
    let mut routes = BTreeMap::new();
    for package in unchanged {
        let id = package["id"].as_str().unwrap();
        if package["has_lib"] == true {
            let dir = resource_directory(&root, "lib", false)?;
            let bytes = read_runtime_wasm(registered_wasm_file(&dir, id, package)?)?;
            register_routes(&mut routes, id, &super::validate_lib(&bytes)?)?;
        }
    }
    let runtime = options
        .iter()
        .any(|item| item.wasm.is_some())
        .then(crate::WasmRuntime::new)
        .transpose()?;
    let mut stage = InstallStage::new(profile, &root)?;
    let mut storage = BTreeMap::new();
    let mut access = Changes::default();
    for (index, item) in options.iter().enumerate() {
        let DevInstall {
            name,
            author,
            version,
            wasm,
            app,
            dependencies,
            ..
        } = *item;
        let id = format!("{author}/{name}");
        if crate::identity::normalize_name(author).as_deref() != Some(author)
            || package_name(&id) != name
            || name == "std"
            || !super::release_version(version)
            || (wasm.is_none() && app.is_none())
        {
            return Err(Error::BadRequest(
                "invalid development package or missing --wasm/--app".into(),
            ));
        }
        valid_id(&id)?;
        let mut seen = HashSet::new();
        let dependencies = dependencies
            .iter()
            .map(|(dependency, version)| {
                if dependency == name
                    || super::version::Requirement::dependency(version).is_none()
                    || !seen.insert(dependency)
                {
                    return Err(Error::BadRequest(
                        "invalid or duplicate development dependency".into(),
                    ));
                }
                valid_id(&format!("{author}/{dependency}"))?;
                Ok(json!({"name":dependency,"version":version}))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut metadata = json!({
            "version":version,"has_lib":wasm.is_some(),"has_app":app.is_some(),"dependencies":dependencies,
        });
        if let Some(floor) = item.pishoo_version {
            metadata["pishoo_version"] = floor.into();
        }
        let mut resources = Vec::new();
        let old = previous.active(name).filter(|entry| entry["id"] == id);
        if let Some(wasm) = wasm {
            let bytes = read_runtime_wasm(File::open(wasm)?)?;
            let openapi = super::validate_lib(&bytes)?;
            let runtime = runtime.as_ref().unwrap();
            let compiled = runtime.compile_validated_lib(&id, &bytes, openapi)?;
            compiled.check_version(&id, version)?;
            if let Some(check) = compiled.inspect_storage(runtime, &root, profile, &id)? {
                storage.insert(id.clone(), check);
            }
            register_routes(&mut routes, &id, &compiled.openapi)?;
            let previous_api = old
                .filter(|entry| entry["has_lib"] == true)
                .and_then(|entry| {
                    let dir = resource_directory(&root, "lib", false).ok()?;
                    let bytes =
                        read_runtime_wasm(registered_wasm_file(&dir, &id, entry).ok()?).ok()?;
                    super::validate_lib(&bytes).ok()
                });
            access.record(
                &id,
                previous_api.as_ref(),
                old,
                Some(&compiled.openapi),
                app.is_some(),
            );
            metadata["title"] = compiled.openapi.info.title.into();
            metadata["description"] = compiled.openapi.info.description.into();
            let key = format!("backend-{index}");
            write_component(&stage.dir, &key, &bytes)?;
            resources.push(("lib", key));
        }
        if let Some(app) = app {
            if wasm.is_none() {
                access.record(&id, None, old, None, true);
            }
            if stage
                .temp
                .path()
                .canonicalize()?
                .starts_with(app.canonicalize()?)
            {
                return Err(Error::BadRequest(
                    "App source contains the installation directory".into(),
                ));
            }
            let source = File::from(
                rustix::fs::open(
                    app,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(std::io::Error::from)?,
            );
            let key = format!("frontend-{index}");
            let directory = resource_directory(&stage.dir, &key, true)?;
            copy_development_app(&source, &directory)?;
            resources.push(("app", key));
        }
        stage.add(id, metadata, resources)?;
    }
    let multi = crate::setup::multi_version(&tx)?;
    for (id, metadata, _) in &stage.packages {
        if multi
            && let [old] = previous.versions(package_name(id))
            && old["id"] == *id
            && old["version"] != metadata["version"]
            && old["author_owner_hash"].is_null()
            && old["package_sha256"].is_null()
            && old["signer_leaf_fingerprint_sha256"].is_null()
        {
            let name = package_name(id);
            tx.execute("DELETE FROM package_release WHERE name=?1 AND package_sha256 IS NULL AND signer_fp IS NULL",[name])?;
            tx.execute(
                "UPDATE package SET default_version=?1 WHERE name=?2 AND author_subject IS NULL",
                [metadata["version"].as_str().unwrap(), name],
            )?;
        }
        registry::save_package(&tx, id, metadata, true)?;
    }
    stage.verify(&tx, profile, access, &storage, runtime.as_ref())?;
    stage.publish(tx, &previous, false, None)
}

fn verify_continuity(old: &Value, id: &str, new: &Value, history: Option<&Value>) -> Result<()> {
    if old["id"] != id {
        return Err(super::conflict("publisher_ownership_conflict"));
    }
    let subject = if old["author_owner_hash"].is_null() {
        let unavailable = || super::conflict("publisher_ownership_conflict");
        let prior = history.ok_or_else(unavailable)?;
        if prior["id"] != id
            || prior["version"] != old["version"]
            || (old["package_sha256"].is_string()
                && prior["package_sha256"] != old["package_sha256"])
            || prior["signature"]["purpose"] != "code_signing"
        {
            return Err(unavailable());
        }
        signing::verify_receipt(
            prior,
            prior["signature"]["verified_at"]
                .as_i64()
                .ok_or_else(unavailable)?,
        )?;
        &prior["author_owner_hash"]
    } else {
        &old["author_owner_hash"]
    };
    if subject != &new["author_owner_hash"] {
        return Err(super::conflict("publisher_ownership_conflict"));
    }
    if old["version"] == new["version"]
        && !old["package_sha256"].is_null()
        && old["package_sha256"] != new["package_sha256"]
    {
        return Err(super::conflict("package_version_conflict"));
    }
    Ok(())
}

pub(crate) fn register_routes(
    routes: &mut BTreeMap<String, String>,
    id: &str,
    openapi: &oas3::OpenApiV3Spec,
) -> Result<()> {
    let standard = id
        .split_once('/')
        .is_some_and(|(author, _)| super::is_standard_author(author));
    let prefix = super::api_prefix(id);
    let paths = openapi.paths.iter().flat_map(|paths| paths.keys());
    for path in paths.clone() {
        if (standard && crate::routes::reserved_standard_path(path))
            || (!standard && (crate::routes::reserved(&prefix) || prefix == "/app"))
        {
            return Err(super::conflict("native_route_conflict"));
        }
        let path = format!("{prefix}{path}");
        if routes
            .iter()
            .any(|(other, owner)| owner != id && super::api_paths_overlap(other, &path))
        {
            return Err(super::conflict("route_conflict"));
        }
    }
    routes.extend(paths.map(|path| (format!("{prefix}{path}"), id.to_owned())));
    Ok(())
}

fn check_app_mounts(definitions: &registry::Catalog) -> Result<()> {
    let mut mounts = HashSet::new();
    for entry in definitions
        .releases
        .iter()
        .filter(|e| definitions.is_default(e))
    {
        if entry["has_app"] == true && !mounts.insert(app_name(entry["id"].as_str().unwrap())) {
            return Err(super::conflict("app_mount_conflict"));
        }
    }
    Ok(())
}

pub(super) fn remove_targets(
    profile: &IdentityProfile,
    removal: Removal,
    sandbox: &mut Sandbox,
) -> Result<()> {
    let root = identity_lock(profile, FlockOperation::LockExclusive)?;
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let multi = crate::setup::multi_version(&tx)?;
    let scoped = matches!(removal, Removal::Scoped(_));
    if scoped && !multi {
        return Err(Error::BadRequest(
            "versioned removal requires a multi-version profile".into(),
        ));
    }
    let catalog = registry::catalog(&tx)?;
    // Resolve the single-name protocol and check its precondition under the
    // same lock and transaction as removal, including the absent-package case.
    let targets = match removal {
        Removal::Whole(items) | Removal::Scoped(items) => items,
        Removal::Name(name, expected) => {
            let registered = catalog
                .versions(&name)
                .first()
                .and_then(|row| row["id"].as_str());
            if expected.is_some_and(|id| registered.map(str::as_bytes) != Some(id.as_bytes())) {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "installed package identity changed; query the catalog before removing",
                )));
            }
            let Some(id) = registered else { return Ok(()) };
            valid_id(id)?;
            if package_name(id) != name {
                return Err(Error::InvalidConfig(
                    "invalid installed package name".into(),
                ));
            }
            vec![Target {
                id: id.into(),
                version: None,
            }]
        }
    };
    let all = &catalog.releases;
    let mut removed = HashSet::new();
    for target in &targets {
        let name = package_name(&target.id);
        let mut found = false;
        for row in catalog.versions(name) {
            if row["id"] != target.id {
                return Err(if scoped {
                    super::conflict("package_identity_changed")
                } else {
                    Error::RouteNotFound
                });
            }
            let version = row["version"].as_str().ok_or_else(expanded_error)?;
            if target.version.as_deref().is_none_or(|v| v == version) {
                if multi && sandbox.in_use(&target.id, version) {
                    return Err(super::conflict("package_busy"));
                }
                removed.insert((target.id.as_str(), version));
                found = true;
            }
        }
        if !found {
            return Err(Error::RouteNotFound);
        }
    }
    let (packages, remaining): (Vec<_>, Vec<_>) = all.iter().partition(|row| {
        removed.contains(&(
            row["id"].as_str().unwrap(),
            row["version"].as_str().unwrap(),
        ))
    });
    let before = super::ReleaseGraph::installed(all);
    let after = super::ReleaseGraph::installed(remaining.iter().copied());
    let affected = targets
        .iter()
        .map(|t| package_name(&t.id))
        .collect::<HashSet<_>>();
    let mut blocked = Vec::new();
    let mut replacements = Vec::new();
    for caller in &remaining {
        for edge in caller["dependencies"]
            .as_array()
            .ok_or_else(expanded_error)?
        {
            if !affected.contains(edge["name"].as_str().ok_or_else(expanded_error)?) {
                continue;
            }
            let Some(provider) = after.provider(edge) else {
                blocked.push((
                    caller["id"].as_str().unwrap().to_owned(),
                    caller["version"].as_str().unwrap().to_owned(),
                ));
                break;
            };
            // Only revalidate the providers whose selected version changes.
            if before
                .provider(edge)
                .is_none_or(|old| old["version"] != provider["version"])
            {
                replacements.push(provider);
            }
        }
    }
    if !blocked.is_empty() {
        return Err(Error::PackageInUse(blocked));
    }
    let mut next = (**sandbox).clone();
    // Remove all outgoing edges before deleting the last version of a cycle.
    for (id, version) in removed {
        let name = package_name(id);
        if multi {
            if tx.execute(
                "DELETE FROM package_release WHERE name=?1 AND version=?2",
                [name, version],
            )? != 1
            {
                return Err(Error::RouteNotFound);
            }
            next.remove_release(id, version);
        } else {
            tx.execute(
                "DELETE FROM package_dependency WHERE package_name=?1",
                [name],
            )?;
        }
    }
    for removed in packages.iter().filter(|row| catalog.is_default(row)) {
        let id = removed["id"].as_str().unwrap();
        let name = package_name(id);
        if let Some(row) = after.highest(name) {
            let version = row["version"].as_str().unwrap();
            replacements.push(row);
            next.replace_default(id, version)?;
            tx.execute(
                "UPDATE package SET default_version=?1 WHERE name=?2",
                [version, name],
            )?;
        } else {
            if remaining.iter().any(|row| row["name"] == name) {
                return Err(expanded_error());
            }
            tx.execute("DELETE FROM package WHERE name=?1", [name])?;
            next.remove(id);
        }
    }
    if multi {
        if !after.ready(replacements, &root, sandbox)? {
            return Err(signing::policy(
                "package_load_failed",
                http::StatusCode::SERVICE_UNAVAILABLE,
            ));
        }
        check_app_mounts(&registry::checked_documents(&tx)?)?;
    }
    let stage = tempfile::Builder::new()
        .prefix(".pishoo-remove-")
        .tempdir_in(profile.path())?;
    let directory = File::open(stage.path())?;
    let mut moves = Vec::new();
    let result = (|| {
        for row in packages {
            retire_package(&mut moves, &root, &directory, row)?;
        }
        tx.commit()?;
        Ok(())
    })();
    result.map_err(|error| rollback(stage, moves, error))?;
    sandbox.replace_packages(next);
    Ok(())
}

fn retire_package(moves: &mut Vec<Move>, root: &File, stage: &File, row: &Value) -> Result<()> {
    let id = row["id"].as_str().ok_or_else(expanded_error)?;
    for kind in ["lib", "app"] {
        if row[format!("has_{kind}")] == true {
            retire_resource(moves, root, stage, id, row, kind)?;
        }
    }
    Ok(())
}

struct Resource {
    kind: &'static str,
    source: String,
    target: File,
    leaf: String,
}

/// Signed and development installs have different trust checks. Once staged
/// they share dependency validation, publication and reverse-order rollback.
struct InstallStage<'a> {
    root: &'a File,
    temp: tempfile::TempDir,
    dir: File,
    packages: Vec<(String, Value, Vec<Resource>)>,
}

impl<'a> InstallStage<'a> {
    fn new(profile: &IdentityProfile, root: &'a File) -> Result<Self> {
        let temp = tempfile::Builder::new()
            .prefix(".pishoo-install-")
            .tempdir_in(profile.path())?;
        let dir = File::open(temp.path())?;
        inherit_owner(&dir, root)?;
        Ok(Self {
            root,
            temp,
            dir,
            packages: Vec::new(),
        })
    }

    fn add(
        &mut self,
        id: String,
        metadata: Value,
        sources: Vec<(&'static str, String)>,
    ) -> Result<()> {
        let mut resources = Vec::new();
        for (kind, source) in sources {
            let target = runtime_parent(self.root, &id, kind, true)?;
            let leaf = resource_name(kind, &id, &metadata)?;
            resources.push(Resource {
                kind,
                source,
                target,
                leaf,
            });
        }
        self.packages.push((id, metadata, resources));
        Ok(())
    }

    fn verify(
        &self,
        tx: &rusqlite::Transaction<'_>,
        profile: &IdentityProfile,
        access: Changes,
        storage: &BTreeMap<String, crate::sandbox::StorageCheck>,
        runtime: Option<&crate::WasmRuntime>,
    ) -> Result<registry::Catalog> {
        for (id, metadata, _) in &self.packages {
            registry::save_dependencies(tx, id, metadata)?;
        }
        let catalog = registry::checked_documents(tx)?;
        check_app_mounts(&catalog)?;
        let config = crate::setup::read_config(tx)?;
        crate::setup::check_proxy_mounts(tx, &config.proxy_locations)?;
        access.inspect(tx, profile.name());
        for (id, check) in storage {
            check.recheck(runtime.ok_or_else(expanded_error)?, self.root, profile, id)?;
        }
        Ok(catalog)
    }

    fn publish(
        self,
        tx: rusqlite::Transaction<'_>,
        previous: &registry::Catalog,
        keep_other_versions: bool,
        mut next: Option<&mut crate::sandbox::RuntimePackages>,
    ) -> Result<()> {
        let mut moves = Vec::new();
        let commit = (|| {
            for (id, metadata, resources) in &self.packages {
                let version = metadata["version"].as_str().ok_or_else(expanded_error)?;
                for old in previous.versions(package_name(id)) {
                    let old_id = old["id"].as_str().ok_or_else(expanded_error)?;
                    let same = old_id == id && old["version"] == version;
                    if !same && keep_other_versions {
                        continue;
                    }
                    for kind in ["lib", "app"] {
                        let flag = format!("has_{kind}");
                        if old[&flag] == true && (!same || metadata[&flag] != true) {
                            retire_resource(&mut moves, self.root, &self.dir, old_id, old, kind)?;
                        }
                    }
                }
                for file in resources {
                    let target = &file.target;
                    let leaf = &file.leaf;
                    let exchange = guess_exists(target, leaf)?;
                    move_resource(&mut moves, &self.dir, &file.source, target, leaf, exchange)?;
                    if file.kind == "lib"
                        && let Some(next) = next.as_deref_mut()
                    {
                        let lib = next.new_lib(id, version).ok_or_else(expanded_error)?;
                        lib.fingerprint = Some(regular_fingerprint(target, leaf)?);
                    }
                }
            }
            tx.commit()?;
            Ok(())
        })();
        commit.map_err(|error| rollback(self.temp, moves, error))
    }
}

struct Move {
    source: File,
    from: String,
    target: File,
    to: String,
    exchanged: bool,
}

fn move_resource(
    moves: &mut Vec<Move>,
    source: &File,
    from: &str,
    target: &File,
    to: &str,
    exchanged: bool,
) -> Result<()> {
    let restore = Move {
        source: source.try_clone()?,
        from: from.into(),
        target: target.try_clone()?,
        to: to.into(),
        exchanged,
    };
    let op = if exchanged {
        exchange_resource
    } else {
        rename_resource
    };
    let (source_dir, target_dir) = op(source, from, target, to)?;
    moves.push(restore);
    source_dir.sync_all()?;
    target_dir.sync_all()?;
    Ok(())
}

fn retire_resource(
    moves: &mut Vec<Move>,
    root: &File,
    stage: &File,
    id: &str,
    metadata: &Value,
    kind: &str,
) -> Result<()> {
    let target = match runtime_parent(root, id, kind, false) {
        Ok(target) => target,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let leaf = resource_name(kind, id, metadata)?;
    if guess_exists(&target, &leaf)? {
        let backup = format!("retired-{}", moves.len());
        move_resource(moves, &target, &leaf, stage, &backup, false)?;
    }
    Ok(())
}

fn rollback(stage: tempfile::TempDir, moves: Vec<Move>, error: Error) -> Error {
    for moved in moves.into_iter().rev() {
        let undo = if moved.exchanged {
            exchange_resource
        } else {
            rename_resource
        };
        let restore =
            undo(&moved.target, &moved.to, &moved.source, &moved.from).and_then(|(from, to)| {
                from.sync_all()?;
                to.sync_all()?;
                Ok(())
            });
        if let Err(rollback) = restore {
            let preserved = stage.keep();
            return Error::InvalidConfig(format!(
                "package operation failed: {error}; cannot restore files: {rollback}; staged files kept at {}",
                preserved.display()
            ));
        }
    }
    error
}

fn resource_name(kind: &str, id: &str, metadata: &Value) -> Result<String> {
    if kind == "lib" {
        versioned_wasm_name(id, metadata)
    } else {
        versioned_app_name(id, metadata)
    }
}
