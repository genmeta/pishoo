//! Verify, stage and publish an identity's single active release per package.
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

type Release = (String, Vec<u8>, Value);
type Apps = HashMap<String, (String, Arc<File>)>;

pub(super) fn compile_releases(
    runtime: &crate::WasmRuntime,
    packages: &[Release],
) -> Result<HashMap<String, crate::sandbox::CompiledLib>> {
    let mut compiled = HashMap::new();
    for (id, bytes, proof) in packages {
        valid_id(id)?;
        let (author, name) = id.split_once('/').ok_or_else(expanded_error)?;
        let version = proof["version"].as_str().ok_or_else(expanded_error)?;
        let release = store::verify_release(bytes, proof, author, name, version)?;
        if let Some(wasm) = super::format::waz_backend(&release) {
            compiled.insert(id.clone(), runtime.compile_lib(id, wasm)?);
        }
    }
    Ok(compiled)
}

#[cfg(test)]
pub(crate) fn install_packages(
    profile: &IdentityProfile,
    packages: &[Release],
    sandbox: &mut Sandbox,
) -> Result<()> {
    let compiled = compile_releases(&sandbox.runtime, packages)?;
    install_precompiled(profile, packages, compiled, sandbox)
}

pub(super) fn install_precompiled(
    profile: &IdentityProfile,
    packages: &[Release],
    mut compiled: HashMap<String, crate::sandbox::CompiledLib>,
    sandbox: &mut Sandbox,
) -> Result<()> {
    let root = identity_lock(profile, FlockOperation::LockExclusive)?;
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

    let mut changed = HashSet::new();
    let previous = registry::package_documents(&tx)?;
    let mut verified = Vec::new();
    for (id, bytes, proof) in packages {
        valid_id(id)?;
        let (author, name) = id.split_once('/').ok_or_else(expanded_error)?;
        if name == "std" || !changed.insert(name) {
            return Err(Error::BadRequest(
                "duplicate or reserved package name".into(),
            ));
        }
        let version = proof["version"].as_str().ok_or_else(expanded_error)?;
        let release = store::verify_release(bytes, proof, author, name, version)?;
        let at = proof["signature"]["verified_at"]
            .as_i64()
            .ok_or_else(expanded_error)?;
        let facts = signing::facts(&release, author, at)?;
        if let Err(error) = signing::check_revocations(
            &release,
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
        let mut metadata = super::package_metadata(&release)?;
        if metadata["author"] != author
            || metadata["name"] != name
            || metadata["version"] != version
        {
            return Err(signing::policy(
                "signing_identity_mismatch",
                http::StatusCode::FORBIDDEN,
            ));
        }
        metadata["author_owner_hash"] = facts["author_owner_hash"].clone();
        metadata["package_sha256"] = proof["package_sha256"].clone();
        metadata["signer_leaf_fingerprint_sha256"] = facts["leaf_fingerprint_sha256"].clone();
        let old = previous.iter().find(|entry| entry["name"] == name);
        if let Some(old) = old {
            verify_continuity(old, id, &metadata, proof)?;
        }

        verified.push((id, release, metadata, proof["_requested"] == true));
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
        let lib = if metadata["has_lib"] == true {
            let component = compiled.remove(id).ok_or_else(expanded_error)?;
            let lib = Lib::load_precompiled(
                sandbox.runtime.clone(),
                id.clone(),
                component,
                &lib_data_path(profile, id),
            )?;
            if lib.openapi.info.version != version {
                return Err(Error::InvalidComponent(format!(
                    "{id} {version} declares runtime version {}",
                    lib.openapi.info.version
                )));
            }
            register_routes(&mut routes, &lib.id, &lib.openapi)?;
            Some(lib)
        } else {
            None
        };

        let mut resources = Vec::new();
        for kind in ["lib", "app"] {
            if metadata[format!("has_{kind}")] != true {
                continue;
            }
            let leaf = resource_name(kind, id, &metadata)?;
            let source = format!("{index}/{kind}");
            let directory = resource_directory(&stage_dir, &source, true)?;
            write_expanded(&directory, &release, id, kind)?;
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
        staged.push((id, metadata, lib, resources));
    }

    for (id, metadata, _, _) in &staged {
        registry::save_dependencies(&tx, id, metadata)?;
    }
    registry::check_dependencies(&tx)?;
    for lib in sandbox
        .libs
        .values()
        .filter(|lib| !changed.contains(package_name(&lib.id)))
    {
        register_routes(&mut routes, &lib.id, &lib.openapi)?;
    }
    let definitions = registry::package_documents(&tx)?;
    let mut app_mounts = HashSet::new();
    for entry in &definitions {
        if entry["has_app"] == true && !app_mounts.insert(app_name(entry["id"].as_str().unwrap())) {
            return Err(Error::PackagePolicy {
                code: "app_mount_conflict",
                status: http::StatusCode::CONFLICT,
            });
        }
    }
    let config = crate::setup::read_config(&tx)?;
    crate::setup::check_proxy_mounts(&tx, &config.proxy_locations)?;
    let mut pending_libs = HashMap::new();
    let mut pending_apps: Apps = HashMap::new();
    for (id, metadata, lib, resources) in &mut staged {
        if let Some(lib) = lib {
            lib.author_owner_hash = metadata["author_owner_hash"].as_str().map(str::to_owned);
            let document = registry::package_document(&tx, package_name(id))?;
            lib.dependencies = super::runtime_dependencies(&document);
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
        for (_, _, _, resources) in &staged {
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
        for (id, metadata, _, _) in &staged {
            let Some(old) = previous.iter().find(|entry| entry["id"] == id.as_str()) else {
                continue;
            };
            for kind in ["lib", "app"] {
                let flag = format!("has_{kind}");
                if old[&flag] == true
                    && (old["version"] != metadata["version"] || metadata[&flag] != true)
                {
                    retire_resource(&mut moves, &root, &stage_dir, id, old, kind)?;
                }
            }
        }
        for (id, metadata, lib, _) in &mut staged {
            if let Some(lib) = lib {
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

    for (id, _, _, _) in &staged {
        if let Some(lib) = sandbox.libs.remove(*id) {
            lib.stream_retired.cancel();
        }
        sandbox.apps.remove(*id);
    }
    for (id, _, lib, _) in staged {
        if let Some(lib) = lib {
            pending_libs.insert(id.clone(), Arc::new(lib));
        }
    }
    sandbox.libs.extend(pending_libs);
    sandbox.apps.extend(pending_apps);
    Ok(())
}

/// Local development inputs for an already configured identity.
pub struct DevInstall<'a> {
    pub profile: &'a IdentityProfile,
    pub name: &'a str,
    pub author: &'a str,
    pub version: &'a str,
    pub wasm: Option<&'a Path>,
    pub app: Option<&'a Path>,
    pub dependencies: &'a [(String, String)],
}

/// Publish an unsigned local development build through the identity's package catalog.
pub fn dev_install(options: DevInstall<'_>) -> Result<()> {
    dev_install_packages(options.profile, &[options])
}

/// Install a batch of local builds and their exact dependency graph atomically.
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
    let previous = registry::package_documents(&tx)?;
    for item in options {
        if item.profile.path() != profile.path() || !changed.insert(item.name) {
            return Err(Error::BadRequest(
                "duplicate development package or mismatched profile".into(),
            ));
        }
    }
    let unchanged = previous
        .iter()
        .filter(|package| !changed.contains(package["name"].as_str().unwrap()));
    let mut app_mounts = HashSet::new();
    let mut routes = BTreeMap::new();
    for package in unchanged {
        let id = package["id"].as_str().unwrap();
        if package["has_app"] == true && !app_mounts.insert(app_name(id).to_owned()) {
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
                    || !super::release_version(version)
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
        let mut resources = Vec::new();
        if let Some(wasm) = wasm {
            let bytes = read_runtime_wasm(File::open(wasm)?)?;
            let openapi = super::validate_lib(&bytes)?;
            if openapi.info.version != version {
                return Err(Error::InvalidComponent(format!(
                    "{id} {version} declares runtime version {}",
                    openapi.info.version
                )));
            }
            runtime.as_ref().unwrap().compile(&bytes)?;
            register_routes(&mut routes, &id, &openapi)?;
            metadata["title"] = openapi.info.title.into();
            metadata["description"] = openapi.info.description.into();
            let key = format!("backend-{index}");
            write_component(&stage_dir, &key, &bytes)?;
            resources.push(("lib", key));
        }
        if let Some(app) = app {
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
        registry::save_package(&tx, id, metadata, true)?;
    }
    for (id, metadata, _) in &staged {
        registry::save_dependencies(&tx, id, metadata)?;
    }
    registry::check_dependencies(&tx)?;
    let config = crate::setup::read_config(&tx)?;
    crate::setup::check_proxy_mounts(&tx, &config.proxy_locations)?;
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

fn verify_continuity(old: &Value, id: &str, new: &Value, proof: &Value) -> Result<()> {
    if old["id"] != id {
        return Err(signing::policy(
            "publisher_ownership_conflict",
            http::StatusCode::CONFLICT,
        ));
    }
    let subject = if old["author_owner_hash"].is_null() {
        let prior = &proof["_previous_release"];
        let unavailable =
            || signing::policy("publisher_ownership_conflict", http::StatusCode::CONFLICT);
        if prior["id"] != id
            || prior["version"] != old["version"]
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
    let prefix = if standard {
        "/std".to_owned()
    } else {
        format!("/{}", package_name(id))
    };
    for path in openapi
        .paths
        .as_ref()
        .into_iter()
        .flat_map(|paths| paths.keys())
    {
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
        routes.insert(path, id.to_owned());
    }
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
        packages.push((id, metadata));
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
    let stage = tempfile::Builder::new()
        .prefix(".pishoo-remove-")
        .tempdir_in(profile.path())?;
    let directory = File::open(stage.path())?;
    let mut moves = Vec::new();
    let result = (|| {
        for (id, metadata) in &packages {
            for kind in ["lib", "app"] {
                if metadata[format!("has_{kind}")] == true {
                    retire_resource(&mut moves, &root, &directory, id, metadata, kind)?;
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
