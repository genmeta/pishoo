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

use super::plan::Baseline;
use store::Release;
type Apps = HashMap<String, (String, Arc<File>)>;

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
        for release in packages.iter() {
            if let Some(component) = compiled.get(&release.id)
                && let Some(check) =
                    component.inspect_storage(runtime, &root, profile, &release.id)?
            {
                storage.insert(release.id.clone(), check);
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
    let previous = registry::release_documents(&tx)?;
    baseline.recheck(
        &previous,
        packages.iter().map(|release| package_name(&release.id)),
    )?;
    for entry in &previous {
        if baseline
            .reused
            .contains(entry["name"].as_str().ok_or_else(expanded_error)?)
            && (!multi
                || baseline.reused_versions.contains(&(
                    entry["name"].as_str().unwrap().into(),
                    entry["version"].as_str().unwrap().into(),
                )))
            && !sandbox.release_ready(&root, entry)?
        {
            return Err(signing::policy(
                "package_load_failed",
                http::StatusCode::SERVICE_UNAVAILABLE,
            ));
        }
    }
    let mut access = super::permissions::Changes::default();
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
            .iter()
            .find(|entry| entry["name"] == name && entry["version"] == metadata["version"])
            .or_else(|| previous.iter().find(|entry| entry["name"] == name));
        if let Some(old) = old {
            verify_continuity(old, id, &metadata, history.as_ref())?;
        }
        let prior_api = old.and_then(|old| {
            sandbox
                .libs
                .get(id)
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

    let stage = tempfile::Builder::new()
        .prefix(".pishoo-install-")
        .tempdir_in(profile.path())?;
    let stage_dir = File::open(stage.path())?;
    inherit_owner(&stage_dir, &root)?;
    let mut routes = BTreeMap::new();
    let mut staged = Vec::new();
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
            let directory = resource_directory(&stage_dir, &source, true)?;
            write_expanded(&directory, release, &leaf, kind)?;
            let source = if kind == "lib" {
                format!("{source}/{leaf}")
            } else {
                source
            };
            let target = runtime_parent(&root, id, kind, true)?;
            resources.push(Resource {
                source,
                target,
                leaf,
            });
        }
        staged.push((id, metadata, resources));
    }

    for (id, metadata, _) in &staged {
        registry::save_dependencies(&tx, id, metadata)?;
    }
    let definitions = registry::checked_documents(&tx)?;
    for lib in sandbox.all_libs().filter(|lib| {
        !changed.contains(package_name(&lib.id))
            || (multi
                && !staged
                    .iter()
                    .any(|(id, m, _)| **id == lib.id && m["version"] == lib.openapi.info.version))
    }) {
        register_routes(&mut routes, &lib.id, &lib.openapi)?;
    }
    check_app_mounts(&definitions)?;
    let config = crate::setup::read_config(&tx)?;
    crate::setup::check_proxy_mounts(&tx, &config.proxy_locations)?;
    access.inspect(&tx, profile.name());
    for (id, check) in &storage {
        check.recheck(&sandbox.runtime, &root, profile, id)?;
    }
    // Loading a Lib can migrate its persistent volume. Validate the proposed
    // catalog and mounts before opening any of the new Libs.
    let mut pending_libs = HashMap::new();
    let mut pending_apps: Apps = HashMap::new();
    for (id, metadata, resources) in &staged {
        if metadata["has_lib"] == true {
            let document = definitions
                .iter()
                .find(|entry| entry["id"] == id.as_str())
                .ok_or_else(expanded_error)?;
            let component = compiled.remove(*id).ok_or_else(expanded_error)?;
            let mut lib = Lib::load_precompiled(
                sandbox.runtime.clone(),
                (*id).clone(),
                component,
                &lib_data_path(profile, id),
            )?;
            lib.author_owner_hash = metadata["author_owner_hash"].as_str().map(str::to_owned);
            lib.dependencies = super::runtime_dependencies(document);
            pending_libs.insert((*id).clone(), lib);
        }
        if metadata["has_app"] == true {
            let app = resources
                .iter()
                .find(|resource| resource.source.ends_with("/app"))
                .unwrap();
            let directory = resource_directory(&stage_dir, &app.source, false)?;
            pending_apps.insert(
                (*id).clone(),
                (
                    metadata["version"].as_str().unwrap().to_owned(),
                    Arc::new(directory),
                ),
            );
        }
    }
    let mut moves = Vec::new();
    let result = (|| {
        // A same-version replacement needs its own backup. New-version paths do
        // not displace a resource named by the previous database snapshot.
        for (_, _, resources) in &staged {
            for resource in resources {
                if guess_exists(&resource.target, &resource.leaf)? {
                    let backup = format!("backup-{}", moves.len());
                    move_resource(
                        &mut moves,
                        &resource.target,
                        &resource.leaf,
                        &stage_dir,
                        &backup,
                    )?;
                }
                move_resource(
                    &mut moves,
                    &stage_dir,
                    &resource.source,
                    &resource.target,
                    &resource.leaf,
                )?;
            }
        }
        for (id, metadata, _) in &staged {
            let Some(old) = previous.iter().find(|entry| entry["id"] == id.as_str()) else {
                continue;
            };
            if multi && old["version"] != metadata["version"] {
                continue;
            }
            for kind in ["lib", "app"] {
                let flag = format!("has_{kind}");
                if old[&flag] == true
                    && (old["version"] != metadata["version"] || metadata[&flag] != true)
                {
                    retire_resource(&mut moves, &root, &stage_dir, id, old, kind)?;
                }
            }
        }
        for (id, metadata, _) in &staged {
            if let Some(lib) = pending_libs.get_mut(*id) {
                let parent = runtime_parent(&root, id, "lib", false)?;
                lib.fingerprint = Some(regular_fingerprint(
                    &parent,
                    &versioned_wasm_name(id, metadata)?,
                )?);
            }
        }
        tx.commit()?;
        Ok::<_, Error>(())
    })();
    if let Err(error) = result {
        return Err(rollback(stage, moves, error));
    }

    sandbox.update_packages(|next| {
        for (id, metadata, _) in &staged {
            if multi {
                next.promote(id, metadata["version"].as_str().unwrap());
            } else {
                next.remove(id);
            }
        }
        next.libs.extend(
            pending_libs
                .into_iter()
                .map(|(id, lib)| (id, Arc::new(lib))),
        );
        next.apps.extend(pending_apps);
    });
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
    let previous = registry::release_documents(&tx)?;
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
    let mut mounts = HashSet::new();
    let unchanged = previous
        .iter()
        .filter(|package| !changed.contains(package["name"].as_str().unwrap()));
    let mut app_mounts = HashSet::new();
    let mut routes = BTreeMap::new();
    for package in unchanged {
        let id = package["id"].as_str().unwrap();
        if package["has_app"] == true
            && mounts.insert(id)
            && !app_mounts.insert(app_name(id).to_owned())
        {
            return Err(signing::policy(
                "app_mount_conflict",
                http::StatusCode::CONFLICT,
            ));
        }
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
    let stage = tempfile::Builder::new()
        .prefix(".pishoo-install-")
        .tempdir_in(profile.path())?;
    let stage_dir = File::open(stage.path())?;
    inherit_owner(&stage_dir, &root)?;
    let mut staged = Vec::new();
    let mut storage = BTreeMap::new();
    let mut access = super::permissions::Changes::default();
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
        let old = previous.iter().find(|entry| entry["id"] == id);
        if let Some(wasm) = wasm {
            let bytes = read_runtime_wasm(File::open(wasm)?)?;
            let openapi = super::validate_lib(&bytes)?;
            if openapi.info.version != version {
                return Err(Error::InvalidComponent(format!(
                    "{id} {version} declares runtime version {}",
                    openapi.info.version
                )));
            }
            let runtime = runtime.as_ref().unwrap();
            let compiled = runtime.compile_validated_lib(&id, &bytes, openapi)?;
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
            write_component(&stage_dir, &key, &bytes)?;
            resources.push(("lib", key));
        }
        if let Some(app) = app {
            if wasm.is_none() {
                access.record(&id, None, old, None, true);
            }
            if !app_mounts.insert(app_name(&id).to_owned()) {
                return Err(signing::policy(
                    "app_mount_conflict",
                    http::StatusCode::CONFLICT,
                ));
            }
            if stage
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
            let directory = resource_directory(&stage_dir, &key, true)?;
            copy_development_app(&source, &directory)?;
            resources.push(("app", key));
        }
        staged.push((id, metadata, resources));
    }
    for (id, metadata, _) in &staged {
        if crate::setup::multi_version(&tx)? {
            let mut prior = previous.iter().filter(|row| row["id"] == *id);
            if let Some(old) = prior.next()
                && prior.next().is_none()
                && old["version"] != metadata["version"]
                && old["author_owner_hash"].is_null()
                && old["package_sha256"].is_null()
                && old["signer_leaf_fingerprint_sha256"].is_null()
            {
                let name = package_name(id);
                tx.execute("DELETE FROM package_release WHERE name=?1 AND package_sha256 IS NULL AND signer_fp IS NULL",[name])?;
                tx.execute("UPDATE package SET default_version=?1 WHERE name=?2 AND author_subject IS NULL",
                    [metadata["version"].as_str().unwrap(),name])?;
            }
        }
        registry::save_package(&tx, id, metadata, true)?;
    }
    for (id, metadata, _) in &staged {
        registry::save_dependencies(&tx, id, metadata)?;
    }
    registry::checked_documents(&tx)?;
    let config = crate::setup::read_config(&tx)?;
    crate::setup::check_proxy_mounts(&tx, &config.proxy_locations)?;
    access.inspect(&tx, profile.name());
    for (id, check) in &storage {
        check.recheck(runtime.as_ref().unwrap(), &root, profile, id)?;
    }
    let mut moves = Vec::new();
    let result = (|| {
        for old in previous
            .iter()
            .filter(|package| changed.contains(package["name"].as_str().unwrap()))
        {
            let old_id = old["id"].as_str().unwrap();
            for kind in ["lib", "app"] {
                if old[format!("has_{kind}")] == true {
                    retire_resource(&mut moves, &root, &stage_dir, old_id, old, kind)?;
                }
            }
        }
        for (id, metadata, resources) in staged {
            for (kind, source) in resources {
                let target = runtime_parent(&root, &id, kind, true)?;
                let leaf = resource_name(kind, &id, &metadata)?;
                if guess_exists(&target, &leaf)? {
                    swap_resource(&mut moves, &stage_dir, &source, &target, &leaf)?;
                } else {
                    move_resource(&mut moves, &stage_dir, &source, &target, &leaf)?;
                }
            }
        }
        tx.commit()?;
        Ok::<_, Error>(())
    })();
    if let Err(error) = result {
        return Err(rollback(stage, moves, error));
    }
    Ok(())
}

fn verify_continuity(old: &Value, id: &str, new: &Value, history: Option<&Value>) -> Result<()> {
    if old["id"] != id {
        return Err(signing::policy(
            "publisher_ownership_conflict",
            http::StatusCode::CONFLICT,
        ));
    }
    let subject = if old["author_owner_hash"].is_null() {
        let unavailable =
            || signing::policy("publisher_ownership_conflict", http::StatusCode::CONFLICT);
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
        return Err(signing::policy(
            "publisher_ownership_conflict",
            http::StatusCode::CONFLICT,
        ));
    }
    if old["version"] == new["version"]
        && !old["package_sha256"].is_null()
        && old["package_sha256"] != new["package_sha256"]
    {
        return Err(signing::policy(
            "package_version_conflict",
            http::StatusCode::CONFLICT,
        ));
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
            return Err(Error::PackagePolicy {
                code: "native_route_conflict",
                status: http::StatusCode::CONFLICT,
            });
        }
        let path = format!("{prefix}{path}");
        if routes
            .iter()
            .any(|(other, owner)| owner != id && super::api_paths_overlap(other, &path))
        {
            return Err(Error::PackagePolicy {
                code: "route_conflict",
                status: http::StatusCode::CONFLICT,
            });
        }
    }
    routes.extend(paths.map(|path| (format!("{prefix}{path}"), id.to_owned())));
    Ok(())
}

pub(crate) fn remove_package(profile: &IdentityProfile, id: &str) -> Result<()> {
    remove_packages(profile, &[id])
}

pub(super) fn remove_packages(profile: &IdentityProfile, ids: &[&str]) -> Result<()> {
    let mut selected = HashSet::new();
    for &id in ids {
        valid_id(id)?;
        if !selected.insert(id) {
            return Err(Error::BadRequest("duplicate package ID".into()));
        }
    }
    let root = identity_lock(profile, FlockOperation::LockExclusive)?;
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut packages = Vec::new();
    let mut dependents = Vec::new();
    for &id in ids {
        let name = package_name(id);
        let metadata = registry::package_document(&tx, name)?;
        if metadata["id"] != id {
            return Err(Error::RouteNotFound);
        }
        dependents.extend(
            registry::dependents(&tx, name)?
                .into_iter()
                .filter(|(id, _)| !selected.contains(id.as_str())),
        );
        if crate::setup::multi_version(&tx)? {
            packages.extend(
                registry::release_documents(&tx)?
                    .into_iter()
                    .filter(|m| m["id"] == id)
                    .map(|entry| (id, entry)),
            );
        } else {
            packages.push((id, metadata));
        }
    }
    if !dependents.is_empty() {
        dependents
            .sort_unstable_by(|(left, _), (right, _)| package_name(left).cmp(package_name(right)));
        dependents.dedup();
        return Err(Error::PackageInUse(dependents));
    }
    // Remove outgoing edges first so SQLite's RESTRICT constraint remains
    // enabled while deleting the members of a dependency cycle.
    for &id in ids {
        tx.execute(
            "DELETE FROM package_dependency WHERE package_name=?1",
            [package_name(id)],
        )?;
    }
    for &id in ids {
        tx.execute("DELETE FROM package WHERE name=?1", [package_name(id)])?;
    }
    finish_removal(profile, &root, tx, &packages)
}

fn check_app_mounts(definitions: &[Value]) -> Result<()> {
    let mut mounts = HashSet::new();
    for entry in definitions {
        if entry["has_app"] == true && !mounts.insert(app_name(entry["id"].as_str().unwrap())) {
            return Err(signing::policy(
                "app_mount_conflict",
                http::StatusCode::CONFLICT,
            ));
        }
    }
    Ok(())
}

pub(super) fn remove_targets(
    profile: &IdentityProfile,
    targets: &[super::releases::Target],
    sandbox: &mut Sandbox,
) -> Result<()> {
    let root = identity_lock(profile, FlockOperation::LockExclusive)?;
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !crate::setup::multi_version(&tx)? {
        return Err(Error::BadRequest(
            "versioned removal requires a multi-version profile".into(),
        ));
    }
    let all = registry::release_documents(&tx)?;
    let mut packages = Vec::new();
    let mut removed_defaults = HashSet::new();
    for target in targets {
        let name = package_name(&target.id);
        let active = registry::package_document(&tx, name)?;
        if active["id"] != target.id {
            return Err(signing::policy(
                "package_identity_changed",
                http::StatusCode::CONFLICT,
            ));
        }
        if target
            .version
            .as_ref()
            .is_none_or(|v| active["version"] == v.as_str())
        {
            removed_defaults.insert(target.id.as_str());
        }
        let before = packages.len();
        for release in all.iter().filter(|r| {
            r["id"] == target.id
                && target
                    .version
                    .as_ref()
                    .is_none_or(|v| r["version"] == v.as_str())
        }) {
            if sandbox.in_use(&target.id, release["version"].as_str().unwrap()) {
                return Err(signing::policy("package_busy", http::StatusCode::CONFLICT));
            }
            packages.push((target.id.as_str(), release.clone()));
        }
        if before == packages.len() {
            return Err(Error::RouteNotFound);
        }
    }
    // Validate the entire remaining graph before deleting any edge. In
    // particular, two individually removable versions may be required jointly.
    let remaining = all
        .into_iter()
        .filter(|entry| {
            !packages.iter().any(|(_, removed)| {
                removed["id"] == entry["id"] && removed["version"] == entry["version"]
            })
        })
        .collect::<Vec<_>>();
    let mut blocked = Vec::new();
    for caller in &remaining {
        for edge in caller["dependencies"].as_array().unwrap() {
            if !remaining.iter().any(|row| {
                row["name"] == edge["name"]
                    && row["author"] == edge["author"]
                    && super::satisfies(
                        row["version"].as_str().unwrap(),
                        edge["version"].as_str().unwrap(),
                    )
            }) {
                blocked.push((
                    caller["id"].as_str().unwrap().to_owned(),
                    caller["version"].as_str().unwrap().to_owned(),
                ));
            }
        }
    }
    if !blocked.is_empty() {
        return Err(Error::PackageInUse(blocked));
    }
    // Removing releases cascades their outgoing edges. The default pointer is
    // deferred until commit, so the replacement can be chosen from the final set.
    let mut next = (**sandbox).clone();
    for (id, entry) in &packages {
        let version = entry["version"].as_str().unwrap();
        let changed = tx.execute(
            "DELETE FROM package_release WHERE name=?1 AND version=?2",
            [package_name(id), version],
        )?;
        if changed != 1 {
            return Err(Error::RouteNotFound);
        }
        next.remove_release(id, version);
    }
    for id in removed_defaults {
        let name = package_name(id);
        let highest = remaining
            .iter()
            .filter(|row| row["id"] == id)
            .max_by_key(|row| row["version"].as_str().and_then(super::version::release));
        if let Some(row) = highest {
            let version = row["version"]
                .as_str()
                .and_then(super::version::release)
                .ok_or_else(expanded_error)?;
            next.replace_default(id, &version)?;
            tx.execute(
                "UPDATE package SET default_version=?1 WHERE name=?2",
                (version.to_string(), name),
            )?;
        } else {
            tx.execute("DELETE FROM package WHERE name=?1", [name])?;
            next.remove(id);
        }
    }
    check_app_mounts(&registry::checked_documents(&tx)?)?;
    finish_removal(profile, &root, tx, &packages)?;
    sandbox.replace_packages(next);
    Ok(())
}

fn finish_removal(
    profile: &IdentityProfile,
    root: &File,
    tx: rusqlite::Transaction<'_>,
    packages: &[(&str, Value)],
) -> Result<()> {
    let stage = tempfile::Builder::new()
        .prefix(".pishoo-remove-")
        .tempdir_in(profile.path())?;
    let directory = File::open(stage.path())?;
    let mut moves = Vec::new();
    let result = (|| {
        for (id, metadata) in packages {
            for kind in ["lib", "app"] {
                if metadata[format!("has_{kind}")] == true {
                    retire_resource(&mut moves, root, &directory, id, metadata, kind)?;
                }
            }
        }
        tx.commit()?;
        Ok::<_, Error>(())
    })();
    if let Err(error) = result {
        return Err(rollback(stage, moves, error));
    }
    Ok(())
}

struct Resource {
    source: String,
    target: File,
    leaf: String,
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
) -> Result<()> {
    let restore = Move {
        source: source.try_clone()?,
        from: from.into(),
        target: target.try_clone()?,
        to: to.into(),
        exchanged: false,
    };
    let (source_dir, target_dir) = rename_resource(source, from, target, to)?;
    moves.push(restore);
    source_dir.sync_all()?;
    target_dir.sync_all()?;
    Ok(())
}

fn swap_resource(
    moves: &mut Vec<Move>,
    source: &File,
    from: &str,
    target: &File,
    to: &str,
) -> Result<()> {
    let restore = Move {
        source: source.try_clone()?,
        from: from.into(),
        target: target.try_clone()?,
        to: to.into(),
        exchanged: true,
    };
    let (source_dir, target_dir) = exchange_resource(source, from, target, to)?;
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
        move_resource(moves, &target, &leaf, stage, &backup)?;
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
