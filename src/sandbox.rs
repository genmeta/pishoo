//! Per-identity WASM components, host capabilities, and execution resources.

use std::{
    collections::{BTreeMap, HashMap},
    os::unix::fs::MetadataExt,
    sync::{Arc, RwLock},
    time::Duration,
};

use http_body_util::BodyExt;
use tokio_util::task::TaskTracker;
use wasmtime::{
    Engine, StoreLimits,
    component::{Component, Linker, ResourceTable},
};
use wasmtime_wasi::{WasiCtx, filesystem::WasiFilesystemCtx};
use wasmtime_wasi_http::WasiHttpCtx;

use crate::{Error, Result, identity::IdentityProfile};
use host::db::Admission;
pub(crate) use host::db::StorageCheck;

mod host;
mod runtime;
mod version_router;
pub(crate) use runtime::CompiledLib;
pub(crate) use version_router::select_library;
use version_router::version_response;

use crate::package::{
    FileFingerprint, app_file, identity_lock, installed_app_directory, lib_data_path, package_name,
    read_runtime_wasm, registered_app_inode, registered_wasm_file, registered_wasm_fingerprint,
    resource_directory, runtime_dependencies,
};

#[derive(Clone)]
pub(crate) struct InternalApi(pub(crate) axum::Router);

/// The exact provider whose OpenAPI authorized a guest-side access check.
#[derive(Clone)]
pub(crate) struct AuthorizedProvider(pub(crate) Arc<Lib>);

#[derive(Clone)]
pub(crate) struct Sandbox {
    packages: Arc<RuntimePackages>,
    pub(crate) runtime: Arc<WasmRuntime>,
    pub(crate) tasks: TaskTracker,
}

#[derive(Clone, Default)]
pub(crate) struct RuntimePackages {
    pub(crate) libs: HashMap<String, Arc<Lib>>,
    pub(crate) apps: HashMap<String, (String, Arc<std::fs::File>)>,
    pub(crate) failures: PackageFailures,
    // The existing maps project only the default release for legacy readers.
    retained: HashMap<String, BTreeMap<semver::Version, ReleaseSlot>>,
}

#[derive(Clone, Default)]
struct ReleaseSlot {
    lib: Option<Arc<Lib>>,
    app: Option<(String, Arc<std::fs::File>)>,
    lib_failure: Option<LoadFailure>,
    app_failure: Option<LoadFailure>,
}

impl std::ops::Deref for Sandbox {
    type Target = RuntimePackages;

    fn deref(&self) -> &Self::Target {
        &self.packages
    }
}

// Unit fixtures populate routers directly. Production always publishes a
// complete snapshot after the durable change succeeds.
#[cfg(test)]
impl std::ops::DerefMut for Sandbox {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.packages)
    }
}

impl RuntimePackages {
    pub(crate) fn all_libs(&self) -> impl Iterator<Item = &Arc<Lib>> {
        self.libs.values().chain(
            self.retained
                .values()
                .flat_map(|versions| versions.values().filter_map(|slot| slot.lib.as_ref())),
        )
    }

    fn retained_slot(&self, id: &str, version: &str) -> Option<&ReleaseSlot> {
        self.retained
            .get(id)?
            .get(&semver::Version::parse(version).ok()?)
    }

    pub(crate) fn lib_at(&self, id: &str, version: &str) -> Option<&Arc<Lib>> {
        self.libs
            .get(id)
            .filter(|lib| lib.openapi.info.version == version)
            .or_else(|| self.retained_slot(id, version)?.lib.as_ref())
    }

    pub(crate) fn describe_release(&self, entry: &mut serde_json::Value) {
        self.failures.describe(entry);
        let id = entry["id"].as_str().unwrap();
        let version = entry["version"].as_str().unwrap();
        if let Some(slot) = self.retained_slot(id, version) {
            let errors: serde_json::Map<_, _> =
                [("lib", &slot.lib_failure), ("app", &slot.app_failure)]
                    .into_iter()
                    .filter_map(|(kind, failure)| {
                        Some((kind.to_owned(), failure.as_ref()?.reason.clone().into()))
                    })
                    .collect();
            if !errors.is_empty() {
                entry["load_status"] = "failed".into();
                entry["load_errors"] = errors.into();
            }
        }
    }

    pub(crate) fn in_use(&self, id: &str, version: &str) -> bool {
        self.lib_at(id, version)
            .is_some_and(|lib| Arc::strong_count(lib) > 1)
            || self
                .apps
                .get(id)
                .filter(|a| a.0 == version)
                .or_else(|| self.retained_slot(id, version)?.app.as_ref())
                .is_some_and(|(_, dir)| Arc::strong_count(dir) > 1)
    }

    fn take_retained(&mut self, id: &str, version: &semver::Version) -> Option<ReleaseSlot> {
        let versions = self.retained.get_mut(id)?;
        let slot = versions.remove(version);
        if versions.is_empty() {
            self.retained.remove(id);
        }
        slot
    }

    fn take_default(&mut self, id: &str) -> ReleaseSlot {
        ReleaseSlot {
            lib: self.libs.remove(id),
            app: self.apps.remove(id),
            lib_failure: self.failures.libs.remove(id),
            app_failure: self.failures.apps.remove(id),
        }
    }

    pub(crate) fn remove_release(&mut self, id: &str, version: &str) {
        if let Ok(key) = semver::Version::parse(version) {
            self.take_retained(id, &key);
        }
    }

    // Reuse the exact instances (including load failures) already serving this
    // release. Do not reinitialize storage or retire its in-flight streams.
    pub(crate) fn replace_default(&mut self, id: &str, version: &semver::Version) -> Result<()> {
        let slot = self
            .take_retained(id, version)
            .ok_or(Error::PackagePolicy {
                code: "package_identity_changed",
                status: http::StatusCode::CONFLICT,
            })?;
        self.take_default(id);
        if let Some(lib) = slot.lib {
            self.libs.insert(id.to_owned(), lib);
        }
        if let Some(app) = slot.app {
            self.apps.insert(id.to_owned(), app);
        }
        if let Some(error) = slot.lib_failure {
            self.failures.libs.insert(id.to_owned(), error);
        }
        if let Some(error) = slot.app_failure {
            self.failures.apps.insert(id.to_owned(), error);
        }
        Ok(())
    }

    pub(crate) fn promote(&mut self, id: &str, version: &str) {
        let old = self.take_default(id);
        let previous = old
            .lib
            .as_ref()
            .map(|l| &l.openapi.info.version)
            .or_else(|| old.app.as_ref().map(|a| &a.0))
            .or_else(|| old.lib_failure.as_ref().map(|f| &f.version))
            .or_else(|| old.app_failure.as_ref().map(|f| &f.version));
        let retained = self.retained.entry(id.to_owned()).or_default();
        if let Some(key) = previous.and_then(|v| semver::Version::parse(v).ok()) {
            retained.insert(key, old);
        }
        retained.remove(&semver::Version::parse(version).expect("validated release version"));
    }

    pub(crate) fn remove(&mut self, id: &str) {
        self.retained.remove(id);
        self.failures.remove(id);
        self.apps.remove(id);
        self.libs.remove(id);
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct PackageFailures {
    libs: HashMap<String, LoadFailure>,
    apps: HashMap<String, LoadFailure>,
}

#[derive(Clone, PartialEq, Eq)]
struct LoadFailure {
    version: String,
    reason: String,
    standard_paths: Vec<String>,
}

impl LoadFailure {
    fn record(profile: &IdentityProfile, id: &str, version: &str, error: Error) -> Self {
        tracing::warn!(identity = profile.name(), package_id = id, version, %error, "Package could not be loaded");
        Self {
            version: version.to_owned(),
            reason: error.to_string(),
            standard_paths: Vec::new(),
        }
    }
}

impl PackageFailures {
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.libs.is_empty() && self.apps.is_empty()
    }

    pub(crate) fn contains(&self, id: &str, version: &str) -> bool {
        self.for_release(id, version)
            .into_iter()
            .any(|(_, failure)| failure.is_some())
    }

    pub(crate) fn describe(&self, package: &mut serde_json::Value) {
        let id = package["id"].as_str().unwrap();
        let version = package["version"].as_str().unwrap();
        let errors: serde_json::Map<_, _> = self
            .for_release(id, version)
            .into_iter()
            .filter_map(|(kind, failure)| Some((kind.to_owned(), failure?.reason.clone().into())))
            .collect();
        if !errors.is_empty() {
            package["load_status"] = "failed".into();
            package["load_errors"] = errors.into();
        }
    }

    pub(crate) fn remove(&mut self, id: &str) {
        self.libs.remove(id);
        self.apps.remove(id);
    }

    fn for_release(&self, id: &str, version: &str) -> [(&'static str, Option<&LoadFailure>); 2] {
        [
            (
                "lib",
                self.libs
                    .get(id)
                    .filter(|failure| failure.version == version),
            ),
            (
                "app",
                self.apps
                    .get(id)
                    .filter(|failure| failure.version == version),
            ),
        ]
    }
}

pub struct WasmRuntime {
    engine: Engine,
    linker: Linker<StoreData>,
    _epoch_shutdown: std::sync::mpsc::Sender<()>,
    volumes: host::db::Pools,
}

pub(crate) struct Lib {
    pub(crate) id: String,
    pub(crate) author_owner_hash: Option<String>,
    pub(crate) dependencies: HashMap<String, (String, String)>,
    pub(crate) stream_retired: tokio_util::sync::CancellationToken,
    pub(crate) openapi: oas3::OpenApiV3Spec,
    pub(crate) fingerprint: Option<FileFingerprint>,
    component: Component,
    runtime: Arc<WasmRuntime>,
    filesystem: WasiFilesystemCtx,
    database: Arc<host::db::Pool>,
    files: Option<Arc<host::files::Storage>>,
}

struct StoreData {
    identity: host::bindings::pishoo::host::identity::Context,
    namespace: String,
    admission: Arc<Admission>,
    transactions: Arc<tokio::sync::Semaphore>,
    files: Option<Arc<host::files::Storage>>,
    file_handles: Arc<tokio::sync::Semaphore>,
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    memory: StoreLimits,
    outgoing: Outgoing,
    local: dhttp::LocalAuthority,
    remote: Option<dhttp::RemoteAuthority>,
}

impl Lib {
    fn matches_registration(
        &self,
        entry: &serde_json::Value,
        fingerprint: FileFingerprint,
        dependencies: &HashMap<String, (String, String)>,
    ) -> bool {
        !self.stream_retired.is_cancelled()
            && self.fingerprint == Some(fingerprint)
            && self.openapi.info.version == entry["version"]
            && self.author_owner_hash.as_deref() == entry["author_owner_hash"].as_str()
            && &self.dependencies == dependencies
    }

    fn admit(&self, tasks: &TaskTracker) -> Result<Arc<Admission>> {
        if tasks.is_closed() {
            return Err(Error::Denied);
        }
        self.database.admit(tasks).ok_or_else(package_unavailable)
    }
}

pub(crate) struct Invocation {
    lib: Arc<Lib>,
    local: dhttp::LocalAuthority,
    remote: Option<dhttp::RemoteAuthority>,
    admission: Arc<Admission>,
    outgoing: Outgoing,
}

pub(crate) enum Outgoing {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "explicit deny-by-default outgoing policy")
    )]
    Denied,
    Granted {
        profile: Option<IdentityProfile>,
        source: Option<Arc<Lib>>,
        endpoint: dhttp::Endpoint,
        api: axum::Router,
    },
}

// Capture every volume under the publication lock, then close idle
// connections and wait without holding the lock or counting maintenance as
// another guest. A deadline leaves unfinished executions owning their Store.
pub(crate) struct Shutdown {
    tasks: TaskTracker,
    volumes: Vec<host::db::Pause>,
}

impl Shutdown {
    pub(crate) async fn wait(self) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(15), async move {
            let _exclusive =
                futures::future::join_all(self.volumes.into_iter().map(host::db::Pause::drain))
                    .await;
            self.tasks.wait().await;
        })
        .await
        .map_err(|_| Error::ShutdownDeadline)
    }
}

impl Sandbox {
    pub(crate) fn new(runtime: Arc<WasmRuntime>) -> Self {
        Self {
            packages: Arc::default(),
            runtime,
            tasks: TaskTracker::new(),
        }
    }

    /// Close WASM task tracking and discard the published Lib set.
    /// Server separately clears the HTTP router.
    pub(crate) fn close(&mut self) -> Shutdown {
        self.tasks.close();
        let volumes = self
            .all_libs()
            .filter_map(|lib| {
                lib.stream_retired.cancel();
                lib.database.pause()
            })
            .collect();
        self.packages = Arc::default();
        Shutdown {
            tasks: self.tasks.clone(),
            volumes,
        }
    }

    pub(crate) fn load_libs(&mut self, profile: &IdentityProfile) -> Result<()> {
        let packages = self.prepare_packages(profile, false)?;
        self.replace_packages(packages);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn refresh_packages(&mut self, profile: &IdentityProfile) -> Result<()> {
        let packages = self.prepare_packages(profile, true)?;
        self.replace_packages(packages);
        Ok(())
    }

    pub(crate) fn refresh_running(
        sandbox: &RwLock<Self>,
        profile: &IdentityProfile,
        refresh: bool,
    ) -> Result<()> {
        let snapshot = sandbox.read().unwrap().clone();
        if snapshot.tasks.is_closed() {
            return Ok(());
        }
        let packages = snapshot.prepare_packages(profile, refresh)?;
        sandbox
            .write()
            .unwrap()
            .publish_refresh(&snapshot.packages, packages);
        Ok(())
    }

    fn publish_refresh(&mut self, base: &Arc<RuntimePackages>, packages: RuntimePackages) {
        // A later install, removal or refresh wins even if it restored the
        // same identifiers. Do not cancel streams from a discarded snapshot.
        if Arc::ptr_eq(&self.packages, base) {
            self.replace_packages(packages);
        }
    }

    pub(crate) fn update_packages(&mut self, edit: impl FnOnce(&mut RuntimePackages)) {
        let mut next = (*self.packages).clone();
        edit(&mut next);
        self.replace_packages(next);
    }

    fn prepare_packages(
        &self,
        profile: &IdentityProfile,
        refresh: bool,
    ) -> Result<RuntimePackages> {
        let root = identity_lock(profile, rustix::fs::FlockOperation::LockShared)?;
        let registrations = crate::package::release_snapshot(profile)?;
        let mut retained = HashMap::<String, BTreeMap<semver::Version, ReleaseSlot>>::new();
        let mut libs = HashMap::new();
        let mut apps = HashMap::new();
        let mut mounts = std::collections::HashSet::new();
        let mut routes = BTreeMap::new();
        let mut failures = PackageFailures::default();
        let mut entries = registrations.iter().collect::<Vec<_>>();
        let mut releases = HashMap::<&str, Vec<&str>>::new();
        for entry in &entries {
            releases
                .entry(entry["id"].as_str().unwrap())
                .or_default()
                .push(entry["version"].as_str().unwrap());
        }
        // When repairing resources on disk, newly loaded routes must preserve
        // the providers that were already serving the identity.
        entries.sort_by_key(|entry| {
            let id = entry["id"].as_str().unwrap();
            (!self.libs.contains_key(id), !self.apps.contains_key(id))
        });
        for entry in entries {
            let id = entry["id"]
                .as_str()
                .ok_or_else(|| Error::InvalidConfig("missing installed identity".into()))?;
            let version = entry["version"]
                .as_str()
                .ok_or_else(|| Error::InvalidConfig("missing installed version".into()))?;
            if entry["name"].as_str() != Some(package_name(id)) {
                return Err(Error::InvalidConfig(
                    "invalid installed package name".into(),
                ));
            }
            let mut slot = ReleaseSlot::default();
            let primary = releases[id][0] == version;
            let dependencies = runtime_dependencies(entry);
            let unavailable = dependencies
                .iter()
                .filter(|(_, (provider, expected))| {
                    releases.get(provider.as_str()).is_none_or(|available| {
                        !available
                            .iter()
                            .any(|actual| crate::package::satisfies(actual, expected))
                    })
                })
                .min_by_key(|(name, _)| *name);
            let dependency_error = || -> Result<()> {
                crate::package::check_host(entry.get("pishoo_version"))?;
                if !crate::package::release_version(version) {
                    return Err(Error::InvalidConfig(format!(
                        "invalid registered version {version} for {id}"
                    )));
                }
                if let Some((_, (provider, expected))) = unavailable {
                    let actual = releases
                        .get(provider.as_str())
                        .and_then(|v| v.first())
                        .copied()
                        .unwrap_or("<missing>");
                    return Err(Error::InvalidConfig(format!(
                        "requires {provider} {expected}; active version is {actual}"
                    )));
                }
                Ok(())
            };
            if entry["has_lib"] == true {
                let loaded = dependency_error().and_then(|()| {
                    self.registered_lib(profile, &root, entry, refresh, &mut routes)
                });
                match loaded {
                    Ok(lib) => {
                        if primary {
                            libs.insert(id.to_owned(), lib);
                        } else {
                            slot.lib = Some(lib);
                        }
                    }
                    Err(error) => {
                        let mut failure = LoadFailure::record(profile, id, version, error);
                        if standard_author(id) {
                            failure.standard_paths = self.standard_paths(&root, id, entry);
                        }
                        if primary {
                            failures.libs.insert(id.to_owned(), failure);
                        } else {
                            slot.lib_failure = Some(failure);
                        }
                    }
                }
            }
            if entry["has_app"] == true {
                let mount = crate::package::app_name(id);
                let loaded = dependency_error()
                    .and_then(|()| self.registered_app(&root, id, entry))
                    .and_then(|directory| {
                        if primary && !mounts.insert(mount) {
                            return Err(Error::InvalidConfig(format!(
                                "duplicate App mount /app/{mount}"
                            )));
                        }
                        Ok(directory)
                    });
                match loaded {
                    Ok(directory) => {
                        let app = (version.to_owned(), directory);
                        if primary {
                            apps.insert(id.to_owned(), app);
                        } else {
                            slot.app = Some(app);
                        }
                    }
                    Err(error) => {
                        let failure = LoadFailure::record(profile, id, version, error);
                        if primary {
                            failures.apps.insert(id.to_owned(), failure);
                        } else {
                            slot.app_failure = Some(failure);
                        }
                    }
                }
            }
            if !primary {
                let key = semver::Version::parse(version)
                    .map_err(|_| Error::InvalidConfig("invalid retained version".into()))?;
                retained.entry(id.to_owned()).or_default().insert(key, slot);
            }
        }
        Ok(RuntimePackages {
            retained,
            libs,
            apps,
            failures,
        })
    }

    fn standard_paths(
        &self,
        root: &std::fs::File,
        id: &str,
        entry: &serde_json::Value,
    ) -> Vec<String> {
        let read = || {
            let root = resource_directory(root, "lib", false)?;
            let bytes = read_runtime_wasm(registered_wasm_file(&root, id, entry)?)?;
            runtime::runtime_openapi(&bytes)
        };
        read()
            .ok()
            .or_else(|| {
                self.libs
                    .get(id)
                    .filter(|lib| entry["version"] == lib.openapi.info.version)
                    .map(|lib| lib.openapi.clone())
            })
            .and_then(|api| api.paths)
            .map(|paths| paths.into_iter().map(|(path, _)| path).collect())
            .or_else(|| {
                self.failures
                    .libs
                    .get(id)
                    .filter(|failure| entry["version"] == failure.version)
                    .map(|failure| failure.standard_paths.clone())
            })
            .unwrap_or_default()
    }

    pub(crate) fn replace_packages(&mut self, next: RuntimePackages) {
        if self.tasks.is_closed() {
            return;
        }
        for lib in self.all_libs() {
            if next
                .lib_at(&lib.id, &lib.openapi.info.version)
                .is_none_or(|new| !Arc::ptr_eq(lib, new))
            {
                lib.stream_retired.cancel();
            }
        }
        self.packages = Arc::new(next);
    }

    // Reuse requires the loaded instance, the live files and the registration
    // to agree. A successful refresh may have replaced all three since planning.
    pub(crate) fn release_ready(
        &self,
        root: &std::fs::File,
        entry: &serde_json::Value,
    ) -> Result<bool> {
        match self.check_release_files(root, entry) {
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(Error::RouteNotFound) => Ok(false),
            result => result,
        }
    }

    fn check_release_files(&self, root: &std::fs::File, entry: &serde_json::Value) -> Result<bool> {
        crate::package::check_host(entry.get("pishoo_version"))?;
        let id = entry["id"]
            .as_str()
            .ok_or_else(|| Error::InvalidConfig("missing package identity".into()))?;
        let version = entry["version"]
            .as_str()
            .ok_or_else(|| Error::InvalidConfig("missing package version".into()))?;
        if self.failures.contains(id, version) {
            return Ok(false);
        }
        if entry["has_lib"] == true {
            let Some(lib) = self.lib_at(id, version) else {
                return Ok(false);
            };
            let dir = resource_directory(root, "lib", false)?;
            let fingerprint = registered_wasm_fingerprint(&dir, id, entry)?;
            if !lib.matches_registration(entry, fingerprint, &runtime_dependencies(entry)) {
                return Ok(false);
            }
        }
        if entry["has_app"] == true {
            let Some((loaded, dir)) = self
                .apps
                .get(id)
                .filter(|a| a.0 == version)
                .or_else(|| self.retained_slot(id, version)?.app.as_ref())
            else {
                return Ok(false);
            };
            let apps = resource_directory(root, "app", false)?;
            let stat = dir.metadata()?;
            if loaded != version
                || registered_app_inode(&apps, id, entry)? != (stat.dev(), stat.ino())
            {
                return Ok(false);
            }
            app_file(dir, "index.html")?;
        }
        Ok(true)
    }

    fn registered_lib(
        &self,
        profile: &IdentityProfile,
        root: &std::fs::File,
        entry: &serde_json::Value,
        refresh: bool,
        routes: &mut BTreeMap<String, String>,
    ) -> Result<Arc<Lib>> {
        let id = entry["id"].as_str().unwrap();
        let version = entry["version"].as_str().unwrap();
        let root = resource_directory(root, "lib", false)?;
        let fingerprint = registered_wasm_fingerprint(&root, id, entry)?;
        let subject = entry["author_owner_hash"].as_str();
        let dependencies = runtime_dependencies(entry);
        if refresh
            && let Some(lib) = self.lib_at(id, version)
            && lib.matches_registration(entry, fingerprint, &dependencies)
        {
            crate::package::install::register_routes(routes, id, &lib.openapi)?;
            return Ok(lib.clone());
        }

        let file = registered_wasm_file(&root, id, entry)?;
        let fingerprint = FileFingerprint::from(file.metadata()?);
        let bytes = read_runtime_wasm(file)?;
        let compiled = self.runtime.compile_lib(id, &bytes)?;
        compiled.check_version(id, version)?;
        let mut proposed = routes.clone();
        crate::package::install::register_routes(&mut proposed, id, &compiled.openapi)?;
        let loaded = Lib::load_precompiled(
            self.runtime.clone(),
            id.to_owned(),
            compiled,
            &lib_data_path(profile, id),
        );
        let mut lib = loaded?;
        *routes = proposed;
        lib.author_owner_hash = subject.map(str::to_owned);
        lib.dependencies = dependencies;
        lib.fingerprint = Some(fingerprint);
        Ok(Arc::new(lib))
    }

    fn registered_app(
        &self,
        root: &std::fs::File,
        id: &str,
        entry: &serde_json::Value,
    ) -> Result<Arc<std::fs::File>> {
        let root = resource_directory(root, "app", false)?;
        let inode = registered_app_inode(&root, id, entry)?;
        if let Some((_, directory)) = self.apps.get(id) {
            let current = directory.metadata()?;
            if inode == (current.dev(), current.ino()) {
                app_file(directory, "index.html")?;
                return Ok(directory.clone());
            }
        }
        let directory = installed_app_directory(&root, id, entry)?;
        app_file(&directory, "index.html")?;
        Ok(Arc::new(directory))
    }

    pub(crate) async fn dispatch(
        sandbox: Arc<RwLock<Self>>,
        endpoint: dhttp::Endpoint,
        native_api: axum::Router,
        request: http::Request<axum::body::Body>,
    ) -> axum::response::Response {
        Self::dispatch_library(sandbox, endpoint, native_api, request, async |_| {
            reject_api(Error::RouteNotFound)
        })
        .await
    }

    async fn dispatch_library(
        sandbox: Arc<RwLock<Self>>,
        endpoint: dhttp::Endpoint,
        native_api: axum::Router,
        request: http::Request<axum::body::Body>,
        fallback: impl AsyncFnOnce(http::Request<axum::body::Body>) -> axum::response::Response,
    ) -> axum::response::Response {
        let selected = {
            let sandbox = sandbox.read().unwrap();
            select_library(&sandbox, &request).and_then(|selection| {
                let admission = selection.lib.admit(&sandbox.tasks)?;
                Ok((selection, admission))
            })
        };
        if matches!(selected, Err(Error::RouteNotFound))
            && !crate::routes::reserved(request.uri().path())
        {
            return fallback(request).await;
        }
        let result: Result<axum::response::Response> = async {
            let (selection, admission) = selected?;
            let lib = selection.lib;
            let path = selection.path;
            let version = lib.openapi.info.version.clone();
            if let Some(allow) = selection.allow {
                let mut response = crate::error::respond(Error::MethodNotAllowed);
                response
                    .headers_mut()
                    .insert(http::header::ALLOW, allow.parse().unwrap());
                return Ok(if cfg!(feature = "multi-version") {
                    response
                } else {
                    version_response(response, &version)
                });
            }
            let handshake = request
                .extensions()
                .get::<dhttp::HandshakeSummary>()
                .cloned()
                .or_else(|| {
                    request
                        .extensions()
                        .get::<dhttp::LocalAuthority>()
                        .cloned()
                        .map(|local| dhttp::HandshakeSummary {
                            local: Some(local),
                            remote: None,
                            alpn: None,
                        })
                })
                .ok_or(Error::MissingHandshake)?;
            let invocation = Invocation::admitted(
                lib,
                endpoint.clone(),
                &handshake,
                admission,
                Outgoing::Granted {
                    profile: request.extensions().get::<IdentityProfile>().cloned(),
                    source: None,
                    endpoint,
                    api: native_api,
                },
            )?;
            let mut request = request.map(|body| body.map_err(Into::into).boxed_unsync());
            let mut parts = request.uri().clone().into_parts();
            parts.path_and_query = Some(
                match request.uri().query() {
                    Some(query) => format!("{path}?{query}"),
                    None => path,
                }
                .parse()
                .map_err(|_| Error::BadRequest("invalid API path".into()))?,
            );
            *request.uri_mut() = http::Uri::from_parts(parts)
                .map_err(|_| Error::BadRequest("invalid request URI".into()))?;
            invocation
                .execute(request)
                .await
                .map(|response| version_response(response.map(axum::body::Body::new), &version))
        }
        .await;
        result.unwrap_or_else(reject_api)
    }

    pub(crate) fn mounted_app(
        &self,
        tail: &str,
    ) -> Option<(&str, &str, Option<&Arc<std::fs::File>>)> {
        self.failures
            .apps
            .keys()
            .map(|id| (id, None))
            .chain(
                self.apps
                    .iter()
                    .map(|(id, (_, directory))| (id, Some(directory))),
            )
            .filter_map(|(id, directory)| {
                crate::package::app_mount(id, tail).map(|mount| (id.as_str(), mount, directory))
            })
            .max_by_key(|(_, mount, directory)| (mount.len(), directory.is_some()))
    }

    pub(crate) async fn route_request(
        sandbox: Arc<RwLock<Self>>,
        endpoint: dhttp::Endpoint,
        native_api: axum::Router,
        request: http::Request<axum::body::Body>,
        fallback: impl AsyncFnOnce(http::Request<axum::body::Body>) -> axum::response::Response,
    ) -> axum::response::Response {
        let path = request.uri().path();
        if let Some(tail) = path.strip_prefix("/app/") {
            // Select the longest registered name at a path-segment boundary.
            let app = sandbox
                .read()
                .unwrap()
                .mounted_app(tail)
                .map(|(_, mount, directory)| (directory.cloned(), tail[mount.len()..].to_owned()));
            if let Some((directory, suffix)) = app {
                let result = if let Some(directory) = directory {
                    tokio::task::spawn_blocking(move || app_response(&directory, &suffix, &request))
                        .await
                        .map_err(Error::from)
                        .and_then(|response| response)
                } else {
                    Err(package_unavailable())
                };
                return result.unwrap_or_else(|error| {
                    use axum::response::IntoResponse;
                    (
                        [(http::header::CACHE_CONTROL, "no-store")],
                        reject_api(error),
                    )
                        .into_response()
                });
            }
        } else if path
            .strip_prefix("/std/")
            .is_some_and(|tail| !tail.is_empty())
            || !crate::routes::reserved(path)
        {
            return Self::dispatch_library(sandbox, endpoint, native_api, request, fallback).await;
        }
        fallback(request).await
    }

    #[cfg(test)]
    pub(crate) fn api_router(
        sandbox: Arc<RwLock<Self>>,
        endpoint: dhttp::Endpoint,
        native_api: axum::Router,
    ) -> axum::Router {
        axum::Router::new().fallback(move |request| {
            Self::route_request(
                sandbox.clone(),
                endpoint.clone(),
                native_api.clone(),
                request,
                async |request: http::Request<axum::body::Body>| {
                    let mut response = reject_api(Error::RouteNotFound);
                    if request.uri().path().starts_with("/app/") {
                        response.headers_mut().insert(
                            http::header::CACHE_CONTROL,
                            http::HeaderValue::from_static("no-store"),
                        );
                    }
                    response
                },
            )
        })
    }
}

fn package_unavailable() -> Error {
    Error::PackagePolicy {
        code: "package_load_failed",
        status: http::StatusCode::SERVICE_UNAVAILABLE,
    }
}

fn standard_author(id: &str) -> bool {
    id.split_once('/')
        .is_some_and(|(author, _)| crate::package::is_standard_author(author))
}

pub(crate) fn app_response(
    directory: &std::fs::File,
    suffix: &str,
    request: &http::Request<axum::body::Body>,
) -> Result<axum::response::Response> {
    use axum::response::IntoResponse;
    use http::{Method, header};
    if !matches!(request.method(), &Method::GET | &Method::HEAD) {
        let mut response = crate::error::respond(Error::MethodNotAllowed);
        response
            .headers_mut()
            .insert(header::ALLOW, http::HeaderValue::from_static("GET, HEAD"));
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        return Ok(response);
    }
    if suffix.is_empty() {
        let location = match request.uri().query() {
            Some(query) => format!("{}/?{query}", request.uri().path()),
            None => format!("{}/", request.uri().path()),
        };
        return Ok((
            [(header::CACHE_CONTROL, "no-store")],
            axum::response::Redirect::temporary(&location),
        )
            .into_response());
    }
    let suffix = percent_encoding::percent_decode_str(suffix)
        .decode_utf8()
        .map_err(|_| Error::RouteNotFound)?;
    if suffix.contains(['\\', '\0', '%'])
        || suffix.split('/').any(|part| matches!(part, "." | ".."))
        || suffix.chars().any(|c| c.is_control())
    {
        return Err(Error::RouteNotFound);
    }
    let mut file = if suffix == "/" {
        "index.html".to_owned()
    } else {
        suffix.trim_start_matches('/').to_owned()
    };
    let opened = match app_file(directory, &file) {
        Ok(file) => file,
        Err(_) => {
            let resource = suffix
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("");
            let asset = suffix.starts_with("/assets/")
                || suffix.starts_with("/static/")
                || matches!(suffix.as_ref(), "/assets" | "/static")
                || mime_guess::from_path(resource).first().is_some()
                || request
                    .headers()
                    .get("sec-fetch-dest")
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| !matches!(value, "document" | "iframe" | "empty"));
            if asset {
                return Err(Error::RouteNotFound);
            }
            file = "index.html".to_owned();
            app_file(directory, &file)?
        }
    };
    let companion = file
        .rsplit_once('.')
        .filter(|(_, extension)| matches!(*extension, "js" | "mjs" | "css"))
        .and_then(|_| app_file(directory, &format!("{file}.gz")).ok());
    let varies = companion.is_some();
    let headers = request.headers();
    let gzip = companion.filter(|_| {
        (request.method() == Method::HEAD
            || (!headers.contains_key(header::RANGE) && !headers.contains_key(header::IF_RANGE)))
            && accepts_gzip(headers)
    });
    let compressed = gzip.is_some();
    let mut response = crate::static_files::response(gzip.unwrap_or(opened), &file, request)?;
    if varies {
        response.headers_mut().append(
            header::VARY,
            http::HeaderValue::from_static("Accept-Encoding"),
        );
    }
    if compressed
        && matches!(
            response.status(),
            http::StatusCode::OK | http::StatusCode::NOT_MODIFIED
        )
    {
        response.headers_mut().insert(
            header::CONTENT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
    }
    for (name, value) in [
        ("referrer-policy", "no-referrer"),
        ("cross-origin-resource-policy", "same-origin"),
        ("x-frame-options", "DENY"),
    ] {
        response
            .headers_mut()
            .insert(name, http::HeaderValue::from_static(value));
    }
    Ok(response)
}

fn accepts_gzip(headers: &http::HeaderMap) -> bool {
    let mut gzip = None;
    let mut wildcard = None;
    for entry in headers
        .get_all(http::header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
    {
        let (coding, weight) = entry.split_once(';').unwrap_or((entry, "q=1"));
        let preference = match coding.trim() {
            "*" => &mut wildcard,
            coding if coding.eq_ignore_ascii_case("gzip") => &mut gzip,
            _ => continue,
        };
        let accepted = weight.trim().split_once('=').is_some_and(|(key, value)| {
            key.eq_ignore_ascii_case("q")
                && match value.as_bytes() {
                    [b'1'] => true,
                    [b'1', b'.', fraction @ ..] => {
                        fraction.len() <= 3 && fraction.iter().all(|digit| *digit == b'0')
                    }
                    [b'0', b'.', fraction @ ..] => {
                        fraction.len() <= 3
                            && fraction.iter().all(u8::is_ascii_digit)
                            && fraction.iter().any(|digit| *digit != b'0')
                    }
                    _ => false,
                }
        });
        *preference = Some(preference.unwrap_or(true) && accepted);
    }
    gzip.or(wildcard).unwrap_or(false)
}

fn reject_api(error: Error) -> axum::response::Response {
    crate::error::respond(error)
}

#[cfg(test)]
#[path = "../tests/unit/sandbox/tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "../tests/unit/development.rs"]
mod development_tests;
