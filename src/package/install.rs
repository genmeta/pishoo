//! Verify, stage and publish releases for one identity under its catalog lock.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    sync::Arc,
};

use rusqlite::{OpenFlags, TransactionBehavior};
use rustix::fs::FlockOperation;
#[cfg(test)]
use serde_json::Value;

use super::{Sandbox, files::*, model::Registration, package_name, registry, signing, store};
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
        if let Some(api) = release.openapi.take() {
            let wasm = super::format::waz_backend(&release.files).ok_or_else(expanded_error)?;
            let metadata = &mut release.manifest.release;
            let component = runtime.compile_validated_lib(&metadata.id, wasm, api)?;
            metadata.component_sha256 = Some(component.sha256.clone());
            compiled.insert(metadata.id.clone(), component);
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
        components: compiled,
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
    // Keep the activation gate above registration and all staging, for both
    // verified store releases and each individual WAZ of a deployment batch.
    for candidate in packages {
        candidate.registration().check_host()?;
    }
    for candidate in packages.iter().filter(|r| !r.is_development()) {
        if let Err(error) = signing::check_revocations(
            &candidate.files,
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

    // Only after the CRL checks: a rejection above can commit its cache.
    // The catalog lock and sandbox write lock span retirement and activation.
    let mut replaced = retire_incompatible(&root, &tx, &previous, baseline, packages, sandbox)?;
    let mut stage = InstallStage::new(profile, &root)?;
    let mut routes = BTreeMap::new();
    for candidate in packages {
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
        let requested = candidate.request_index.is_some();
        if candidate.is_development() {
            if let Some(old) = save_development(&tx, &previous, metadata, requested)? {
                replaced.push(old);
            }
        } else {
            // A verified first store installation may arrive after the local
            // WAZ. Bind only the store row, never the unsigned release.
            if let Some(base) = previous.persisted_default(&metadata.name)
                && base.is_deployed_waz()
            {
                if metadata.id != base.id || !metadata.has_bound_publisher() {
                    return Err(super::conflict("publisher_ownership_conflict"));
                }
                tx.execute(
                    "UPDATE package SET author_subject=?1,default_version=?2,is_root=?3
                     WHERE name=?4 AND author_subject IS NULL",
                    rusqlite::params![
                        metadata.author_owner_hash,
                        metadata.version.as_str(),
                        requested,
                        metadata.name
                    ],
                )?;
            }
            if previous
                .get(&metadata.name, metadata.version.as_str())
                .is_some_and(Registration::is_deployed_waz)
            {
                return Err(super::conflict("package_version_conflict"));
            }
            registry::save_package(&tx, metadata, requested)?;
        }
        if metadata.has_lib {
            let component = compiled.get(id).ok_or_else(expanded_error)?;
            register_routes(&mut routes, id, &component.openapi)?;
        }

        stage.add_archive(metadata, &candidate.files)?;
    }

    for lib in sandbox.all_libs().filter(|lib| {
        !replaced
            .iter()
            .any(|old| old.id == lib.id && old.version.as_str() == lib.openapi.info.version)
            && !stage
                .packages
                .iter()
                .any(|(m, _)| m.id == lib.id && m.version.as_str() == lib.openapi.info.version)
    }) {
        register_routes(&mut routes, &lib.id, &lib.openapi)?;
    }
    let definitions = stage.verify(&tx, profile, &storage, &sandbox.runtime)?;
    if !baseline.retired.is_empty() {
        check_rebindings(&root, &previous, &definitions, &replaced, packages, sandbox)?;
    }
    let mut next = stage.load(profile, sandbox, &definitions, compiled, &replaced)?;
    stage.publish(tx, &previous, &mut next, &replaced)?;
    sandbox.replace_packages(next);
    Ok(())
}

// save_package sets a new default before the deferred FK is checked.
// An already upgraded caller keeps its current default. InstallStage
// retires the same files and runtime slots as the catalog transaction.
fn retire_incompatible<'a>(
    root: &File,
    tx: &rusqlite::Transaction<'_>,
    previous: &'a registry::Catalog,
    baseline: &Baseline,
    packages: &[Release],
    sandbox: &Sandbox,
) -> Result<Vec<&'a Registration>> {
    if baseline.retired.is_empty() {
        return Ok(Vec::new());
    }
    let targets: Vec<_> = packages
        .iter()
        .filter(|candidate| candidate.request_index.is_some() && !candidate.is_development())
        .map(Release::registration)
        .collect();
    let conflict = || super::conflict("package_version_conflict");
    if super::plan::retirements(previous, &targets)? != baseline.retired {
        return Err(conflict());
    }
    let mut retired = Vec::with_capacity(baseline.retired.len());
    for (name, version) in &baseline.retired {
        let old = previous.get(name, version).ok_or_else(conflict)?;
        let (new, bound) = if let Some(candidate) = packages
            .iter()
            .find(|p| p.request_index.is_some() && p.registration().name == *name)
        {
            (
                candidate.registration(),
                candidate.previous().unwrap_or(old),
            )
        } else {
            // Only an obsolete caller can lose a provider outside the batch.
            // Its replacement must already be installed, loaded and usable.
            let active = previous.active(name).ok_or_else(conflict)?;
            if !sandbox.release_ready(root, active)? {
                return Err(signing::policy(
                    "package_load_failed",
                    http::StatusCode::SERVICE_UNAVAILABLE,
                ));
            }
            (active, old)
        };
        if bound.id != old.id
            || bound.version != old.version
            || bound.author_owner_hash != new.author_owner_hash
            || !matches!(new.binding()?.origin, super::ReleaseOrigin::Store { .. })
        {
            return Err(super::conflict("publisher_ownership_conflict"));
        }
        if sandbox.replacement_busy(&old.id, version) {
            return Err(super::conflict("package_busy"));
        }
        if tx.execute(
            "DELETE FROM package_release WHERE name=?1 AND version=?2",
            [name, version],
        )? != 1
        {
            return Err(conflict());
        }
        retired.push(old);
    }
    Ok(retired)
}

// A retained caller may select an older compatible provider after the
// previous highest match is retired. Verify that provider's actual files
// and its transitive dependencies, excluding the newly staged artifacts.
fn check_rebindings(
    root: &File,
    previous: &registry::Catalog,
    definitions: &registry::Catalog,
    retired: &[&Registration],
    packages: &[Release],
    sandbox: &Sandbox,
) -> Result<()> {
    let before = super::ReleaseGraph::installed(previous.registrations());
    let after = super::ReleaseGraph::installed(definitions.registrations());
    let mut replacements = Vec::new();
    for edge in definitions.registrations().flat_map(|r| &r.dependencies) {
        if before
            .provider(edge)
            .is_some_and(|old| retired.contains(&old))
        {
            replacements.push(
                after
                    .provider(edge)
                    .ok_or_else(|| super::conflict("dependency_version_conflict"))?,
            );
        }
    }
    for row in after.closure(replacements)?.into_values() {
        if !packages
            .iter()
            .any(|p| p.registration().id == row.id && p.registration().version == row.version)
            && !sandbox.release_ready(root, row)?
        {
            return Err(signing::policy(
                "package_load_failed",
                http::StatusCode::SERVICE_UNAVAILABLE,
            ));
        }
    }
    Ok(())
}

fn save_development<'a>(
    tx: &rusqlite::Transaction<'_>,
    previous: &'a registry::Catalog,
    metadata: &Registration,
    requested: bool,
) -> Result<Option<&'a Registration>> {
    previous.check_deploy(metadata)?;
    let name = metadata.name.as_str();
    let retired = previous
        .versions(name)
        .iter()
        .map(|row| &row.release)
        .find(|old| old.is_development() && old.version != metadata.version);
    if let Some(old) = retired
        && tx.execute(
            "DELETE FROM package_release WHERE name=?1 AND version=?2 AND signer_fp IS NULL",
            [name, old.version.as_str()],
        )? != 1
    {
        return Err(super::conflict("package_version_conflict"));
    }
    registry::save_package(tx, metadata, requested)?;
    Ok(retired)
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
    let development = matches!(removal, Removal::Development { .. });
    let scoped = development || matches!(removal, Removal::Scoped(_));
    let catalog = registry::catalog(&tx)?;
    // Resolve the single-name protocol and check its precondition under the
    // same lock and transaction as removal, including the absent-package case.
    let targets = match removal {
        Removal::Whole(items) | Removal::Scoped(items) => items,
        Removal::Development { id, version } => vec![Target {
            id,
            version: Some(version),
        }],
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
                // Recheck under the catalog lock, including a concurrent switch to a signed release.
                if development && !row.is_development() {
                    return Err(super::conflict("development_package_required"));
                }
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
    for &(id, version) in &removed {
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
    for name in affected {
        let original = catalog.persisted_default(name).ok_or_else(expanded_error)?;
        let id = original.id.as_str();
        let Some(highest) = after.highest(name) else {
            if remaining.iter().any(|row| row.name == name) {
                return Err(expanded_error());
            }
            tx.execute("DELETE FROM package WHERE name=?1", [name])?;
            next.remove(id);
            continue;
        };
        let store = after.highest_store(name);
        // Keep the exact saved default if it survived. Only deleting that
        // store release explicitly selects a new highest store version.
        let available =
            |entry: &Registration| !removed.contains(&(entry.id.as_str(), entry.version.as_str()));
        let base = if available(original) {
            original
        } else {
            let base = store.unwrap_or(highest);
            tx.execute(
                "UPDATE package SET default_version=?1, author_subject=?2 WHERE name=?3",
                rusqlite::params![base.version.as_str(), base.author_owner_hash, name],
            )?;
            base
        };
        let active = catalog.active(name).ok_or_else(expanded_error)?;
        if !available(original) || !available(active) {
            replacements.push(base);
        }
        if !available(active) {
            next.replace_default(id, base.version.as_str())?;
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
    packages: Vec<(&'a Registration, Vec<Resource>)>,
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

    fn add_archive(
        &mut self,
        metadata: &'a Registration,
        files: &super::PackageFiles,
    ) -> Result<()> {
        let index = self.packages.len();
        let mut resources = Vec::new();
        for kind in metadata.resources() {
            let leaf = resource_name(kind, metadata)?;
            let source = format!("{index}/{kind}");
            let directory = resource_directory(&self.dir, &source, true)?;
            write_expanded(&directory, files, &leaf, kind)?;
            let source = if kind == "lib" {
                format!("{source}/{leaf}")
            } else {
                source
            };
            resources.push(Resource {
                kind,
                source,
                target: runtime_parent(self.root, &metadata.id, kind, true)?,
                leaf,
            });
        }
        self.packages.push((metadata, resources));
        Ok(())
    }

    fn load(
        &self,
        profile: &IdentityProfile,
        sandbox: &Sandbox,
        definitions: &registry::Catalog,
        mut compiled: HashMap<String, crate::sandbox::CompiledLib>,
        retired: &[&Registration],
    ) -> Result<crate::sandbox::RuntimePackages> {
        // Loading a Lib can migrate its persistent volume. Validate the proposed
        // catalog and mounts before opening any of the new Libs.
        let mut next = (**sandbox).clone();
        for old in retired {
            next.remove_release(&old.id, old.version.as_str());
        }
        for (metadata, resources) in &self.packages {
            let id = &metadata.id;
            let mut slot = crate::sandbox::ReleaseSlot::default();
            let version = metadata.version.as_str();
            let installed = definitions
                .get(package_name(id), version)
                .filter(|row| row.id == *id)
                .ok_or_else(expanded_error)?;
            if metadata.has_lib {
                let component = compiled.remove(id).ok_or_else(expanded_error)?;
                let lib =
                    Lib::load_registered(sandbox.runtime.clone(), installed, component, profile)?;
                slot.lib = Some(Arc::new(lib));
            }
            if metadata.has_app {
                let app = resources
                    .iter()
                    .find(|r| r.kind == "app")
                    .ok_or_else(expanded_error)?;
                let directory = resource_directory(&self.dir, &app.source, false)?;
                slot.app = Some(Arc::new(directory));
                slot.app_description = metadata.display.description.clone();
                slot.app_dependencies = installed.runtime_dependencies();
            }
            next.put(
                id,
                version,
                definitions.default_version(package_name(id)),
                slot,
            );
        }
        Ok(next)
    }

    fn verify(
        &self,
        tx: &rusqlite::Transaction<'_>,
        profile: &IdentityProfile,
        storage: &BTreeMap<String, crate::sandbox::StorageCheck>,
        runtime: &crate::WasmRuntime,
    ) -> Result<registry::Catalog> {
        for (metadata, _) in &self.packages {
            registry::save_dependencies(tx, metadata)?;
        }
        let catalog = registry::checked_documents(tx)?;
        check_app_mounts(&catalog)?;
        let config = crate::setup::read_config(tx)?;
        crate::setup::check_proxy_mounts(tx, &config.proxy_locations)?;
        for (id, check) in storage {
            check.recheck(runtime, self.root, profile, id)?;
        }
        Ok(catalog)
    }

    fn publish(
        self,
        tx: rusqlite::Transaction<'_>,
        previous: &registry::Catalog,
        next: &mut crate::sandbox::RuntimePackages,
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
                    if !same {
                        continue;
                    }
                    for kind in old.resources() {
                        if !metadata.resources().any(|new| new == kind) {
                            retire_resource(&mut moves, self.root, &self.dir, old, kind)?;
                        }
                    }
                }
                for file in resources {
                    let target = &file.target;
                    let leaf = &file.leaf;
                    let exchange = guess_exists(target, leaf)?;
                    move_resource(&mut moves, &self.dir, &file.source, target, leaf, exchange)?;
                    if file.kind == "lib" {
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
