//! Verify, stage and publish releases for one identity under its catalog lock.
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    path::Path,
    sync::Arc,
};

use rusqlite::{OpenFlags, TransactionBehavior};
use rustix::fs::FlockOperation;
#[cfg(test)]
use serde_json::Value;

use super::{
    Sandbox,
    files::*,
    model::{DependencyEdge, Registration},
    package_name, registry, signing, store,
};
use crate::{Error, Result, identity::IdentityProfile, sandbox::Lib, setup::open_config};

use super::plan::Baseline;
use super::releases::{Removal, Target};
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
    let mut compiled = HashMap::new();
    for release in packages.iter_mut() {
        if let Some(api) = release.package.openapi.take() {
            let wasm =
                super::format::waz_backend(&release.package.files).ok_or_else(expanded_error)?;
            let id = &release.registration().id;
            compiled.insert(id.clone(), runtime.compile_validated_lib(id, wasm, api)?);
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
        .enumerate()
        .map(|(index, (id, bytes, proof))| {
            let (author, name) = id.split_once('/').ok_or_else(expanded_error)?;
            let version = proof["version"].as_str().ok_or_else(expanded_error)?;
            let package = store::verify_release(bytes, proof, author, name, version)?;
            Ok(Release::new(package, proof, Some(index)))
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
    if sandbox.tasks.is_closed() {
        return Err(Error::Denied);
    }
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let Prepared {
        components: mut compiled,
        storage,
    } = prepared;
    let previous = registry::catalog(&tx)?;
    baseline.recheck(
        &previous,
        packages
            .iter()
            .map(|release| release.registration().name.as_str()),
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
    for candidate in packages {
        if let Err(error) = signing::check_revocations(
            &candidate.package.files,
            &tx,
            candidate.revocation_list.as_deref(),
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
    }

    let mut stage = InstallStage::new(profile, &root)?;
    let mut routes = BTreeMap::new();
    for (index, candidate) in packages.iter().enumerate() {
        let metadata = candidate.registration();
        let id = &metadata.id;
        // Only after all CRLs and continuity proofs have passed. A rejected
        // CRL may commit its cache independently of the package transaction.
        if let Some(bound) = candidate.previous() {
            tx.execute(
                "UPDATE package SET author_subject=?1 WHERE name=?2 AND author_subject IS NULL",
                rusqlite::params![bound.author_owner_hash, bound.name],
            )?;
        }
        registry::save_package(&tx, metadata, candidate.request_index.is_some())?;
        if metadata.has_lib {
            let component = compiled.get(id).ok_or_else(expanded_error)?;
            register_routes(&mut routes, id, &component.openapi)?;
        }

        let mut resources = Vec::new();
        for kind in metadata.resources() {
            let leaf = resource_name(kind, metadata)?;
            let source = format!("{index}/{kind}");
            let directory = resource_directory(&stage.dir, &source, true)?;
            write_expanded(&directory, &candidate.package.files, &leaf, kind)?;
            let source = if kind == "lib" {
                format!("{source}/{leaf}")
            } else {
                source
            };
            resources.push((kind, source));
        }
        stage.add(Cow::Borrowed(metadata), resources)?;
    }

    for lib in sandbox.all_libs().filter(|lib| {
        !stage
            .packages
            .iter()
            .any(|(m, _)| m.id == lib.id && m.version.as_str() == lib.openapi.info.version)
    }) {
        register_routes(&mut routes, &lib.id, &lib.openapi)?;
    }
    let definitions = stage.verify(&tx, profile, &storage, Some(&sandbox.runtime))?;
    // Validate coexistence *before* considering cleanup. Retiring a version
    // must never be a way to admit an incompatible database migration.
    let retired = obsolete_defaults(&previous, &definitions, packages, sandbox, &root)?;
    for old in &retired {
        if tx.execute(
            "DELETE FROM package_release WHERE name=?1 AND version=?2",
            [&old.name, old.version.as_str()],
        )? != 1
        {
            return Err(super::conflict("package_version_conflict"));
        }
    }
    if !retired.is_empty() {
        registry::checked_documents(&tx)?;
    }
    // Loading a Lib can migrate its persistent volume. Validate the proposed
    // catalog and mounts before opening any of the new Libs.
    let mut next = (**sandbox).clone();
    for old in &retired {
        next.remove_release(&old.id, old.version.as_str());
    }
    for (metadata, resources) in &stage.packages {
        let id = &metadata.id;
        let mut slot = crate::sandbox::ReleaseSlot::default();
        let version = metadata.version.as_str();
        let installed = definitions
            .get(package_name(id), version)
            .filter(|row| row.id == *id)
            .ok_or_else(expanded_error)?;
        if metadata.has_lib {
            let component = compiled.remove(id).ok_or_else(expanded_error)?;
            let mut lib = Lib::load_precompiled(
                sandbox.runtime.clone(),
                id.clone(),
                component,
                &lib_data_path(profile, id),
            )?;
            lib.author_owner_hash = metadata.author_owner_hash.clone();
            lib.db_lib_versions = metadata.display.db_lib_versions.clone();
            lib.dependencies = installed.runtime_dependencies();
            slot.lib = Some(Arc::new(lib));
        }
        if metadata.has_app {
            let app = resources
                .iter()
                .find(|r| r.kind == "app")
                .ok_or_else(expanded_error)?;
            let directory = resource_directory(&stage.dir, &app.source, false)?;
            slot.app = Some(Arc::new(directory));
        }
        next.put(id, version, &definitions.defaults[package_name(id)], slot);
    }
    stage.publish(tx, &previous, Some(&mut next), &retired)?;
    sandbox.replace_packages(next);
    Ok(())
}

// Only former defaults explicitly selected by the owner are candidates.
// A browser may keep its startup pin after the request handle is gone.
fn obsolete_defaults<'a>(
    previous: &'a registry::Catalog,
    current: &registry::Catalog,
    packages: &[Release],
    sandbox: &Sandbox,
    root: &File,
) -> Result<Vec<&'a Registration>> {
    let mut candidates = BTreeMap::new();
    for release in packages.iter().filter(|r| r.retire_default) {
        let new = release.registration();
        let old = previous.active(&new.name).ok_or_else(expanded_error)?;
        if old.has_app
            || !new.has_lib
            || old.package_sha256.is_none()
            || sandbox.in_use(&old.id, old.version.as_str())
            || !sandbox.release_ready(root, old)?
        {
            continue;
        }
        let pinned_by_page = current.registrations().any(|caller| {
            caller.has_app
                && caller.dependencies.iter().any(|edge| {
                    edge.name == old.name
                        && edge
                            .requirement()
                            .is_some_and(|req| req.matches(old.version.as_str()))
                })
        });
        if !pinned_by_page {
            candidates.insert((old.name.as_str(), old.version.as_str()), old);
        }
    }
    if candidates.is_empty() {
        return Ok(vec![]);
    }
    // Start from every protected release, not only default roots. An isolated
    // cycle of replaced versions can be retired together.
    let graph = super::ReleaseGraph::installed(current.registrations());
    let mut pending = current
        .registrations()
        .filter(|r| !candidates.contains_key(&(r.name.as_str(), r.version.as_str())))
        .collect::<Vec<_>>();
    while let Some(caller) = pending.pop() {
        for edge in &caller.dependencies {
            let selected = graph
                .provider(edge)
                .ok_or_else(|| super::conflict("dependency_version_conflict"))?;
            if candidates
                .remove(&(selected.name.as_str(), selected.version.as_str()))
                .is_some()
            {
                pending.push(selected);
            }
        }
    }
    Ok(candidates.into_values().collect())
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
    let mut changed = HashSet::new();
    for item in options {
        super::check_host(item.pishoo_version)?;
        if item.profile.path() != profile.path() || !changed.insert(item.name) {
            return Err(Error::BadRequest(
                "duplicate development package or mismatched profile".into(),
            ));
        }
    }
    // A development install can target a configured but disabled v4 identity.
    // Migrate before acquiring the publication lock, never create a new identity.
    if crate::setup::legacy_listen(profile)?.is_some() {
        crate::setup::initialize_config(profile)?;
    }
    let root = identity_lock(profile, FlockOperation::LockExclusive)?;
    let mut db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let previous = registry::catalog(&tx)?;
    let unchanged = previous
        .registrations()
        .filter(|package| !changed.contains(package.name.as_str()));
    let mut routes = BTreeMap::new();
    for package in unchanged {
        let id = package.id.as_str();
        if package.has_lib {
            let dir = resource_directory(&root, "lib", false)?;
            let bytes =
                read_runtime_wasm(registered_wasm_file(&dir, id, package.version.as_str())?)?;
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
        let mut metadata = Registration::new(
            name.into(),
            Some(author.into()),
            version.into(),
            wasm.is_some(),
            app.is_some(),
        );
        let id = &metadata.id;
        if crate::identity::normalize_name(author).as_deref() != Some(author)
            || package_name(id) != name
            || name == "std"
            || metadata.version.parsed().is_none()
            || (wasm.is_none() && app.is_none())
        {
            return Err(Error::BadRequest(
                "invalid development package or missing --wasm/--app".into(),
            ));
        }
        valid_id(id)?;
        let mut seen = HashSet::new();
        metadata.dependencies = dependencies
            .iter()
            .map(|(dependency, version)| {
                let edge = DependencyEdge::new(dependency.clone(), None, version.clone());
                if dependency == name || edge.requirement().is_none() || !seen.insert(dependency) {
                    return Err(Error::BadRequest(
                        "invalid or duplicate development dependency".into(),
                    ));
                }
                valid_id(&format!("{author}/{dependency}"))?;
                Ok(edge)
            })
            .collect::<Result<Vec<_>>>()?;
        metadata.display.pishoo_version = item.pishoo_version.map(str::to_owned);
        let mut resources = Vec::new();
        if let Some(wasm) = wasm {
            let bytes = read_runtime_wasm(File::open(wasm)?)?;
            let (openapi, versions) =
                super::component_metadata(&bytes, super::ComponentSource::Standalone)?;
            metadata.display.db_lib_versions = versions;
            let runtime = runtime.as_ref().unwrap();
            let compiled = runtime.compile_validated_lib(id, &bytes, openapi)?;
            compiled.check_version(id, version)?;
            if let Some(check) = compiled.inspect_storage(runtime, &root, profile, id)? {
                storage.insert(id.clone(), check);
            }
            register_routes(&mut routes, id, &compiled.openapi)?;
            metadata.display.title = Some(compiled.openapi.info.title);
            metadata.display.description = compiled.openapi.info.description;
            let key = format!("backend-{index}");
            write_component(&stage.dir, &key, &bytes)?;
            resources.push(("lib", key));
        }
        if let Some(app) = app {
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
        stage.add(Cow::Owned(metadata), resources)?;
    }
    for (metadata, _) in &stage.packages {
        let name = metadata.name.as_str();
        if let [old] = previous.versions(name)
            && old.release.id == metadata.id
            && old.release.version != metadata.version
            && old.release.author_owner_hash.is_none()
            && old.release.package_sha256.is_none()
            && old.release.signer_leaf_fingerprint_sha256.is_none()
        {
            tx.execute("DELETE FROM package_release WHERE name=?1 AND package_sha256 IS NULL AND signer_fp IS NULL",[name])?;
            tx.execute(
                "UPDATE package SET default_version=?1 WHERE name=?2 AND author_subject IS NULL",
                [metadata.version.as_str(), name],
            )?;
        }
        registry::save_package(&tx, metadata, true)?;
    }
    stage.verify(&tx, profile, &storage, runtime.as_ref())?;
    stage.publish(tx, &previous, None, &[])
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
    let mut directories = HashSet::new();
    for entry in definitions.registrations().filter(|e| e.has_app) {
        // Only defaults are mounted, but every retained App owns its files.
        // The names "std/notes" and "notes" both expand to app/notes.<version>.
        if !directories.insert(versioned_app_name(&entry.id, entry.version.as_str())?)
            || (definitions.is_default(entry) && !mounts.insert(app_name(&entry.id)))
        {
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
    let scoped = matches!(removal, Removal::Scoped(_));
    let catalog = registry::catalog(&tx)?;
    // Resolve the single-name protocol and check its precondition under the
    // same lock and transaction as removal, including the absent-package case.
    let targets = match removal {
        Removal::Whole(items) | Removal::Scoped(items) => items,
        Removal::Name(name, expected) => {
            let registered = catalog
                .versions(&name)
                .first()
                .map(|row| row.release.id.as_str());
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
    let mut removed = HashSet::new();
    for target in &targets {
        let name = package_name(&target.id);
        let mut found = false;
        for entry in catalog.versions(name) {
            let row = &entry.release;
            if row.id != target.id {
                return Err(if scoped {
                    super::conflict("package_identity_changed")
                } else {
                    Error::RouteNotFound
                });
            }
            let version = row.version.as_str();
            if target.version.as_deref().is_none_or(|v| v == version) {
                if sandbox.in_use(&target.id, version) {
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
    let (packages, remaining): (Vec<_>, Vec<_>) = catalog
        .registrations()
        .partition(|row| removed.contains(&(row.id.as_str(), row.version.as_str())));
    let before = super::ReleaseGraph::installed(catalog.registrations());
    let after = super::ReleaseGraph::installed(remaining.iter().copied());
    let affected = targets
        .iter()
        .map(|t| package_name(&t.id))
        .collect::<HashSet<_>>();
    let mut blocked = Vec::new();
    let mut replacements = Vec::new();
    for caller in &remaining {
        for edge in &caller.dependencies {
            if !affected.contains(edge.name.as_str()) {
                continue;
            }
            let Some(provider) = after.provider(edge) else {
                blocked.push((caller.id.clone(), caller.version.as_str().to_owned()));
                break;
            };
            // Only revalidate the providers whose selected version changes.
            if before
                .provider(edge)
                .is_none_or(|old| old.version != provider.version)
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
        if tx.execute(
            "DELETE FROM package_release WHERE name=?1 AND version=?2",
            [name, version],
        )? != 1
        {
            return Err(Error::RouteNotFound);
        }
        next.remove_release(id, version);
    }
    for removed in packages.iter().filter(|row| catalog.is_default(row)) {
        let id = removed.id.as_str();
        let name = package_name(id);
        if let Some(row) = after.highest(name) {
            let version = row.version.as_str();
            replacements.push(row);
            next.replace_default(id, version)?;
            tx.execute(
                "UPDATE package SET default_version=?1 WHERE name=?2",
                [version, name],
            )?;
        } else {
            if remaining.iter().any(|row| row.name == name) {
                return Err(expanded_error());
            }
            tx.execute("DELETE FROM package WHERE name=?1", [name])?;
            next.remove(id);
        }
    }
    if !after.ready(replacements, &root, sandbox)? {
        return Err(signing::policy(
            "package_load_failed",
            http::StatusCode::SERVICE_UNAVAILABLE,
        ));
    }
    check_app_mounts(&registry::checked_documents(&tx)?)?;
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

fn retire_package(
    moves: &mut Vec<Move>,
    root: &File,
    stage: &File,
    row: &Registration,
) -> Result<()> {
    for kind in row.resources() {
        retire_resource(moves, root, stage, row, kind)?;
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
    packages: Vec<(Cow<'a, Registration>, Vec<Resource>)>,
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
        metadata: Cow<'a, Registration>,
        sources: Vec<(&'static str, String)>,
    ) -> Result<()> {
        let mut resources = Vec::new();
        for (kind, source) in sources {
            let target = runtime_parent(self.root, &metadata.id, kind, true)?;
            let leaf = resource_name(kind, &metadata)?;
            resources.push(Resource {
                kind,
                source,
                target,
                leaf,
            });
        }
        self.packages.push((metadata, resources));
        Ok(())
    }

    fn verify(
        &self,
        tx: &rusqlite::Transaction<'_>,
        profile: &IdentityProfile,
        storage: &BTreeMap<String, crate::sandbox::StorageCheck>,
        runtime: Option<&crate::WasmRuntime>,
    ) -> Result<registry::Catalog> {
        for (metadata, _) in &self.packages {
            registry::save_dependencies(tx, metadata)?;
        }
        let catalog = registry::checked_documents(tx)?;
        check_app_mounts(&catalog)?;
        let config = crate::setup::read_config(tx)?;
        crate::setup::check_proxy_mounts(tx, &config.proxy_locations)?;
        if let Some(runtime) = runtime {
            for (id, check) in storage {
                check.recheck(runtime, self.root, profile, id)?;
            }
        }
        Ok(catalog)
    }

    fn publish(
        self,
        tx: rusqlite::Transaction<'_>,
        previous: &registry::Catalog,
        mut next: Option<&mut crate::sandbox::RuntimePackages>,
        retired: &[&Registration],
    ) -> Result<()> {
        let mut moves = Vec::new();
        let commit = (|| {
            for old in retired {
                retire_package(&mut moves, self.root, &self.dir, old)?;
            }
            for (metadata, resources) in &self.packages {
                let id = &metadata.id;
                let version = metadata.version.as_str();
                for entry in previous.versions(&metadata.name) {
                    let old = &entry.release;
                    let same = old.id == *id && old.version == metadata.version;
                    if !same && next.is_some() {
                        continue;
                    }
                    for kind in old.resources() {
                        if !same || !metadata.resources().any(|new| new == kind) {
                            retire_resource(&mut moves, self.root, &self.dir, old, kind)?;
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
    metadata: &Registration,
    kind: &str,
) -> Result<()> {
    let target = match runtime_parent(root, &metadata.id, kind, false) {
        Ok(target) => target,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let leaf = resource_name(kind, metadata)?;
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

fn resource_name(kind: &str, metadata: &Registration) -> Result<String> {
    if kind == "lib" {
        versioned_wasm_name(&metadata.id, metadata.version.as_str())
    } else {
        versioned_app_name(&metadata.id, metadata.version.as_str())
    }
}
