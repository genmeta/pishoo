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
mod network;
mod runtime;
mod version_router;
use crate::routes::lib_version::response as version_response;
pub(crate) use runtime::CompiledLib;
pub(crate) use version_router::{Rejection as LibraryRejection, select_library};

use crate::package::{
    FileFingerprint, Registration, app_file, identity_lock, installed_app_directory, lib_data_path,
    package_name, read_runtime_wasm, registered_app_inode, registered_wasm_file,
    registered_wasm_fingerprint, resource_directory,
};

#[derive(Clone)]
pub(crate) struct InternalApi(pub(crate) axum::Router);

/// Pin the authorized Lib instance until dispatch.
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
    by_id: HashMap<String, PackageRuntime>,
}

#[derive(Clone, Default)]
struct PackageRuntime {
    default: String,
    // Retain even a malformed historical registration as an isolated failure.
    // Only parsed release versions participate in ordered selection.
    releases: HashMap<String, ReleaseSlot>,
}

#[derive(Clone, Default)]
pub(crate) struct ReleaseSlot {
    pub(crate) lib: Option<Arc<Lib>>,
    pub(crate) app: Option<Arc<std::fs::File>>,
    pub(crate) app_description: Option<String>,
    pub(crate) app_dependencies: HashMap<String, (String, String)>,
    errors: BTreeMap<&'static str, String>,
    standard_paths: Vec<String>,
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
    pub(crate) fn default_releases(&self) -> impl Iterator<Item = (&str, &str, &ReleaseSlot)> {
        self.by_id.iter().filter_map(|(id, p)| {
            Some((id.as_str(), p.default.as_str(), p.releases.get(&p.default)?))
        })
    }

    fn defaults(&self) -> impl Iterator<Item = (&str, &ReleaseSlot)> {
        self.default_releases().map(|(id, _, slot)| (id, slot))
    }

    pub(crate) fn active(&self, id: &str) -> Option<&ReleaseSlot> {
        let p = self.by_id.get(id)?;
        p.releases.get(&p.default)
    }

    pub(crate) fn default_libs(&self) -> impl Iterator<Item = &Arc<Lib>> {
        self.defaults().filter_map(|(_, slot)| slot.lib.as_ref())
    }

    pub(crate) fn all_libs(&self) -> impl Iterator<Item = &Arc<Lib>> {
        self.by_id
            .values()
            .flat_map(|p| p.releases.values())
            .filter_map(|s| s.lib.as_ref())
    }

    fn slot(&self, id: &str, version: &str) -> Option<&ReleaseSlot> {
        self.by_id.get(id)?.releases.get(version)
    }

    // Only newly staged instances are unique in an unpublished snapshot.
    pub(crate) fn new_lib(&mut self, id: &str, version: &str) -> Option<&mut Lib> {
        let slot = self.by_id.get_mut(id)?.releases.get_mut(version)?;
        Some(Arc::get_mut(slot.lib.as_mut()?).expect("unpublished Lib"))
    }

    pub(crate) fn lib_at(&self, id: &str, version: &str) -> Option<&Arc<Lib>> {
        self.slot(id, version)?.lib.as_ref()
    }

    pub(crate) fn load_errors(
        &self,
        id: &str,
        version: &str,
    ) -> Option<&BTreeMap<&'static str, String>> {
        let errors = &self.slot(id, version)?.errors;
        (!errors.is_empty()).then_some(errors)
    }

    pub(crate) fn in_use(&self, id: &str, version: &str) -> bool {
        self.slot(id, version).is_some_and(|s| {
            s.lib.as_ref().is_some_and(|l| Arc::strong_count(l) > 1)
                || s.app.as_ref().is_some_and(|dir| Arc::strong_count(dir) > 1)
        })
    }

    // The sandbox write lock excludes new invocations. Detached database
    // cleanup can still hold an admission after the old Lib was released.
    pub(crate) fn replacement_busy(&self, id: &str, version: &str) -> bool {
        self.in_use(id, version)
            || self
                .lib_at(id, version)
                .is_some_and(|lib| lib.database.is_paused() || lib.database.has_admissions())
    }

    pub(crate) fn put(&mut self, id: &str, version: &str, default: &str, slot: ReleaseSlot) {
        let package = self.by_id.entry(id.into()).or_default();
        package.default = default.into();
        package.releases.insert(version.into(), slot);
    }

    pub(crate) fn remove_release(&mut self, id: &str, version: &str) {
        if let Some(p) = self.by_id.get_mut(id) {
            p.releases.remove(version);
        }
    }

    pub(crate) fn replace_default(&mut self, id: &str, version: &str) -> Result<()> {
        let p = self
            .by_id
            .get_mut(id)
            .filter(|p| p.releases.contains_key(version))
            .ok_or_else(|| crate::package::conflict("package_identity_changed"))?;
        p.default = version.into();
        Ok(())
    }

    pub(crate) fn remove(&mut self, id: &str) {
        self.by_id.remove(id);
    }
}

pub struct WasmRuntime {
    engine: Engine,
    linker: Linker<StoreData>,
    _epoch_shutdown: std::sync::mpsc::Sender<()>,
    volumes: host::db::Pools,
    network: host::transport::Pool,
}

pub(crate) struct Lib {
    pub(crate) id: String,
    pub(crate) db_lib_versions: Option<String>,
    pub(crate) release: crate::package::ReleaseBinding,
    network_source: Option<Arc<network::Source>>,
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
    pub(crate) fn is_standard_service(&self) -> bool {
        standard_author(&self.id) && package_name(&self.id).starts_with("std/")
    }

    fn matches_registration(
        &self,
        entry: &Registration,
        fingerprint: FileFingerprint,
        dependencies: &HashMap<String, (String, String)>,
    ) -> bool {
        !self.stream_retired.is_cancelled()
            && self.fingerprint == Some(fingerprint)
            && self.openapi.info.version == entry.version.as_str()
            && self.db_lib_versions == entry.display.db_lib_versions
            && self
                .release
                .component_sha256
                .as_deref()
                .is_some_and(|actual| {
                    entry
                        .binding()
                        .and_then(|binding| binding.with_component(actual))
                        .is_ok_and(|binding| binding == self.release)
                })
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

pub(crate) struct HttpInvocation {
    subject: String,
    cancelled: tokio_util::sync::CancellationToken,
}

pub(crate) enum Outgoing {
    #[cfg(test)]
    Probe(Box<dyn wasmtime_wasi_http::WasiHttpHooks + Sync>),
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "explicit deny-by-default outgoing policy")
    )]
    Denied,
    Granted {
        invocation: Option<Arc<HttpInvocation>>,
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

    #[cfg(test)]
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
        let mut next = RuntimePackages::default();
        let mut mounts = std::collections::HashSet::new();
        let mut routes = BTreeMap::new();
        let graph = crate::package::ReleaseGraph::installed(registrations.registrations());
        let mut entries = registrations.registrations().collect::<Vec<_>>();
        // Preserve existing providers when refreshing repaired resources.
        entries.sort_by_key(|entry| {
            let active = self.active(entry.id.as_str());
            (
                active.is_none_or(|s| s.lib.is_none()),
                active.is_none_or(|s| s.app.is_none()),
            )
        });
        for entry in entries {
            let id = entry.id.as_str();
            let version = entry.version.as_str();
            if entry.name != package_name(id) {
                return Err(Error::InvalidConfig(
                    "invalid installed package name".into(),
                ));
            }
            let mut slot = ReleaseSlot::default();
            let mut fail = |kind, error: &Error| {
                tracing::warn!(identity = profile.name(), package_id = id, version, %error, "Package could not be loaded");
                slot.errors.insert(kind, error.to_string());
            };
            // Diagnose a damaged explicit release before the capability gate.
            // Keep its failed slot (including the App) even when another
            // version of the same package could otherwise serve the request.
            let checked = Self::check_registered_component(&root, entry)
                .and_then(|()| registrations.check_dependencies(&graph, entry));
            if let Err(error) = checked {
                if entry.has_lib {
                    fail("lib", &error);
                }
                if entry.has_app {
                    fail("app", &error);
                }
            } else {
                if entry.has_lib {
                    match self.registered_lib(profile, &root, entry, refresh, &mut routes) {
                        Ok(lib) => slot.lib = Some(lib),
                        Err(error) => fail("lib", &error),
                    }
                }
                if entry.has_app {
                    let mount = crate::package::app_name(id);
                    match self.registered_app(&root, id, version) {
                        Ok(_) if registrations.is_default(entry) && !mounts.insert(mount) => fail(
                            "app",
                            &Error::InvalidConfig(format!("duplicate App mount /app/{mount}")),
                        ),
                        Ok(dir) => {
                            slot.app = Some(dir);
                            slot.app_description = entry.display.description.clone();
                            slot.app_dependencies = entry.runtime_dependencies();
                        }
                        Err(error) => fail("app", &error),
                    }
                }
            }
            if slot.errors.contains_key("lib") && standard_author(id) {
                slot.standard_paths = self.standard_paths(&root, id, version);
            }
            next.put(
                id,
                version,
                registrations.default_version(package_name(id)),
                slot,
            );
        }
        Ok(next)
    }

    fn check_registered_component(root: &std::fs::File, entry: &Registration) -> Result<()> {
        if entry.network()? != &jade_waz::archive::Network::Legacy {
            let binding = entry.binding()?;
            let dir = resource_directory(root, "lib", false)?;
            let file = registered_wasm_file(&dir, &entry.id, entry.version.as_str())?;
            binding.with_component(&runtime::component_digest(&read_runtime_wasm(file)?))?;
        }
        Ok(())
    }

    fn standard_paths(&self, root: &std::fs::File, id: &str, version: &str) -> Vec<String> {
        let read = || {
            let root = resource_directory(root, "lib", false)?;
            let bytes = read_runtime_wasm(registered_wasm_file(&root, id, version)?)?;
            runtime::runtime_openapi(&bytes)
        };
        let old = self.slot(id, version);
        read()
            .ok()
            .or_else(|| Some(old?.lib.as_ref()?.openapi.clone()))
            .and_then(|api| api.paths)
            .map(|paths| paths.into_iter().map(|(path, _)| path).collect())
            .or_else(|| Some(old?.standard_paths.clone()))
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
    pub(crate) fn release_ready(&self, root: &std::fs::File, entry: &Registration) -> Result<bool> {
        match self.check_release_files(root, entry) {
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(Error::RouteNotFound) => Ok(false),
            result => result,
        }
    }

    fn check_release_files(&self, root: &std::fs::File, entry: &Registration) -> Result<bool> {
        entry.check_host()?;
        let id = entry.id.as_str();
        let version = entry.version.as_str();
        let Some(slot) = self.slot(id, version).filter(|slot| slot.errors.is_empty()) else {
            return Ok(false);
        };
        if entry.has_lib {
            let Some(lib) = &slot.lib else {
                return Ok(false);
            };
            let dir = resource_directory(root, "lib", false)?;
            let fingerprint = registered_wasm_fingerprint(&dir, id, version)?;
            if !lib.matches_registration(entry, fingerprint, &entry.runtime_dependencies()) {
                return Ok(false);
            }
        }
        if entry.has_app {
            let Some(dir) = &slot.app else {
                return Ok(false);
            };
            let apps = resource_directory(root, "app", false)?;
            let stat = dir.metadata()?;
            if registered_app_inode(&apps, id, version)? != (stat.dev(), stat.ino()) {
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
        entry: &Registration,
        refresh: bool,
        routes: &mut BTreeMap<String, String>,
    ) -> Result<Arc<Lib>> {
        let id = entry.id.as_str();
        let version = entry.version.as_str();
        let root = resource_directory(root, "lib", false)?;
        let fingerprint = registered_wasm_fingerprint(&root, id, version)?;
        let dependencies = entry.runtime_dependencies();
        if refresh
            && let Some(lib) = self.lib_at(id, version)
            && lib.matches_registration(entry, fingerprint, &dependencies)
        {
            crate::package::install::register_routes(routes, id, &lib.openapi)?;
            return Ok(lib.clone());
        }

        let file = registered_wasm_file(&root, id, version)?;
        let fingerprint = FileFingerprint::from(file.metadata()?);
        let bytes = read_runtime_wasm(file)?;
        let (compiled, versions) = self.runtime.compile_lib(id, &bytes)?;
        if versions != entry.display.db_lib_versions {
            return Err(Error::InvalidConfig(format!(
                "database declaration mismatch for {id} {version}"
            )));
        }
        let mut proposed = routes.clone();
        crate::package::install::register_routes(&mut proposed, id, &compiled.openapi)?;
        let mut lib = Lib::load_registered(self.runtime.clone(), entry, compiled, profile)?;
        *routes = proposed;
        lib.fingerprint = Some(fingerprint);
        Ok(Arc::new(lib))
    }

    fn registered_app(
        &self,
        root: &std::fs::File,
        id: &str,
        version: &str,
    ) -> Result<Arc<std::fs::File>> {
        let root = resource_directory(root, "app", false)?;
        let inode = registered_app_inode(&root, id, version)?;
        if let Some(directory) = self.slot(id, version).and_then(|s| s.app.as_ref()) {
            let current = directory.metadata()?;
            if inode == (current.dev(), current.ino()) {
                app_file(directory, "index.html")?;
                return Ok(directory.clone());
            }
        }
        let directory = installed_app_directory(&root, id, version)?;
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
                if request
                    .extensions()
                    .get::<crate::routes::ReviewedProxy>()
                    .is_some()
                {
                    return Err(
                        crate::package::conflict("package_changed_during_authorization").into(),
                    );
                }
                let admission = selection.lib.admit(&sandbox.tasks)?;
                Ok((selection, admission))
            })
        };
        let (selection, admission) = match selected {
            Ok(selected) => selected,
            Err(LibraryRejection::Other(Error::RouteNotFound))
                if !crate::routes::reserved(request.uri().path()) =>
            {
                return fallback(request).await;
            }
            Err(rejection) => return rejection.into_response(),
        };
        let result: Result<axum::response::Response> = async {
            let lib = selection.lib;
            let path = selection.path;
            if let Some(allow) = selection.allow {
                let mut response = crate::error::respond(Error::MethodNotAllowed);
                response
                    .headers_mut()
                    .insert(http::header::ALLOW, allow.parse().unwrap());
                return Ok(response);
            }
            let version = lib.openapi.info.version.clone();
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
                    invocation: None,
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
        self.defaults()
            .filter(|(_, slot)| slot.app.is_some() || slot.errors.contains_key("app"))
            .filter_map(|(id, slot)| {
                crate::package::app_mount(id, tail).map(|mount| (id, mount, slot.app.as_ref()))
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
            let app = {
                let current = sandbox.read().unwrap();
                current.mounted_app(tail).map(|(id, mount, directory)| {
                    let suffix = &tail[mount.len()..];
                    let versions = if request.method() == http::Method::HEAD && suffix == "/" {
                        current.app_versions(id)
                    } else {
                        None
                    };
                    (directory.cloned(), suffix.to_owned(), versions)
                })
            };
            if let Some(pin) = request.extensions().get::<crate::routes::ReviewedApp>()
                && !app
                    .as_ref()
                    .and_then(|(dir, _, _)| dir.as_ref())
                    .is_some_and(|dir| Arc::ptr_eq(dir, &pin.0))
            {
                return reject_api(crate::package::conflict(
                    "package_changed_during_authorization",
                ));
            }
            if let Some((directory, suffix, versions)) = app {
                let result = if let Some(directory) = directory {
                    tokio::task::spawn_blocking(move || app_response(&directory, &suffix, &request))
                        .await
                        .map_err(Error::from)
                        .and_then(|response| response)
                } else {
                    Err(package_unavailable())
                };
                return result
                    .map(|mut response| {
                        if (response.status().is_success()
                            || response.status() == http::StatusCode::NOT_MODIFIED)
                            && let Some(versions) = versions
                        {
                            response
                                .headers_mut()
                                .insert("pishoo-app-versions", versions);
                        }
                        response
                    })
                    .unwrap_or_else(|error| {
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
