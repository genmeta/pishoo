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

mod host;
mod runtime;
pub(crate) use runtime::CompiledLib;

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

pub(crate) struct Sandbox {
    pub(crate) libs: HashMap<String, Arc<Lib>>,
    pub(crate) apps: HashMap<String, (String, Arc<std::fs::File>)>,
    pub(crate) failures: PackageFailures,
    pub(crate) runtime: Arc<WasmRuntime>,
    pub(crate) tasks: TaskTracker,
}

struct RuntimePackages {
    libs: HashMap<String, Arc<Lib>>,
    apps: HashMap<String, (String, Arc<std::fs::File>)>,
    failures: PackageFailures,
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
    database: Option<Arc<host::db::Pool>>,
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

pub(crate) struct Invocation {
    lib: Arc<Lib>,
    local: dhttp::LocalAuthority,
    remote: Option<dhttp::RemoteAuthority>,
    tasks: TaskTracker,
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

impl Sandbox {
    pub(crate) fn new(runtime: Arc<WasmRuntime>) -> Self {
        Self {
            libs: HashMap::new(),
            apps: HashMap::new(),
            failures: PackageFailures::default(),
            runtime,
            tasks: TaskTracker::new(),
        }
    }

    /// Close WASM task tracking and discard the published Lib set.
    /// Server separately clears the HTTP router.
    pub(crate) fn close(&mut self) {
        for lib in self.libs.values() {
            lib.stream_retired.cancel();
        }
        self.tasks.close();
        self.libs.clear();
        self.apps.clear();
        self.failures = PackageFailures::default();
    }

    /// A timeout leaves unfinished executions owning their Store.
    pub(crate) async fn wait(tasks: TaskTracker) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(15), tasks.wait())
            .await
            .map_err(|_| Error::ShutdownDeadline)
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
        let snapshot = {
            let current = sandbox.read().unwrap();
            Self {
                libs: current.libs.clone(),
                apps: current.apps.clone(),
                failures: current.failures.clone(),
                runtime: current.runtime.clone(),
                tasks: current.tasks.clone(),
            }
        };
        let packages = snapshot.prepare_packages(profile, refresh)?;
        let mut current = sandbox.write().unwrap();
        // An install or removal can publish while components compile. Its
        // result is newer than the snapshot and takes precedence.
        if !current.tasks.is_closed()
            && current.libs.len() == snapshot.libs.len()
            && current.apps.len() == snapshot.apps.len()
            && current.failures == snapshot.failures
            && current.libs.iter().all(|(id, lib)| {
                snapshot
                    .libs
                    .get(id)
                    .is_some_and(|old| Arc::ptr_eq(lib, old))
            })
            && current.apps.iter().all(|(id, (version, dir))| {
                snapshot.apps.get(id).is_some_and(|(old_version, old_dir)| {
                    old_version == version && Arc::ptr_eq(dir, old_dir)
                })
            })
        {
            current.replace_packages(packages);
        }
        Ok(())
    }

    fn prepare_packages(
        &self,
        profile: &IdentityProfile,
        refresh: bool,
    ) -> Result<RuntimePackages> {
        let root = identity_lock(profile, rustix::fs::FlockOperation::LockShared)?;
        let registrations = crate::package::installed_packages(profile, None)?;
        let mut libs = HashMap::new();
        let mut apps = HashMap::new();
        let mut mounts = std::collections::HashSet::new();
        let mut routes = BTreeMap::new();
        let mut failures = PackageFailures::default();
        let mut entries = registrations.as_array().unwrap().iter().collect::<Vec<_>>();
        let releases = entries
            .iter()
            .map(|entry| {
                (
                    entry["id"].as_str().unwrap(),
                    entry["version"].as_str().unwrap(),
                )
            })
            .collect::<HashMap<_, _>>();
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
            let dependencies = runtime_dependencies(entry);
            let unavailable = dependencies
                .iter()
                .filter(|(_, (provider, expected))| {
                    releases.get(provider.as_str()).copied() != Some(expected.as_str())
                })
                .min_by_key(|(name, _)| *name);
            let dependency_error = || -> Result<()> {
                if let Some((_, (provider, expected))) = unavailable {
                    let actual = releases
                        .get(provider.as_str())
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
                        libs.insert(id.to_owned(), lib);
                    }
                    Err(error) => {
                        let mut failure = LoadFailure::record(profile, id, version, error);
                        if standard_author(id) {
                            failure.standard_paths = self.standard_paths(&root, id, entry);
                        }
                        failures.libs.insert(id.to_owned(), failure);
                    }
                }
            }
            if entry["has_app"] == true {
                let mount = crate::package::app_name(id);
                let loaded = dependency_error()
                    .and_then(|()| self.registered_app(&root, id, entry))
                    .and_then(|directory| {
                        if !mounts.insert(mount) {
                            return Err(Error::InvalidConfig(format!(
                                "duplicate App mount /app/{mount}"
                            )));
                        }
                        Ok(directory)
                    });
                match loaded {
                    Ok(directory) => {
                        apps.insert(id.to_owned(), (version.to_owned(), directory));
                    }
                    Err(error) => {
                        failures.apps.insert(
                            id.to_owned(),
                            LoadFailure::record(profile, id, version, error),
                        );
                    }
                }
            }
        }
        Ok(RuntimePackages {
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

    fn replace_packages(
        &mut self,
        RuntimePackages {
            libs,
            apps,
            failures,
        }: RuntimePackages,
    ) {
        for (id, lib) in &self.libs {
            if libs.get(id).is_none_or(|next| !Arc::ptr_eq(lib, next)) {
                lib.stream_retired.cancel();
            }
        }
        self.libs = libs;
        self.apps = apps;
        self.failures = failures;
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
            && let Some(lib) = self.libs.get(id)
            && lib.fingerprint == Some(fingerprint)
            && lib.openapi.info.version == version
            && lib.author_owner_hash.as_deref() == subject
            && lib.dependencies == dependencies
        {
            crate::package::install::register_routes(routes, id, &lib.openapi)?;
            return Ok(lib.clone());
        }

        let file = registered_wasm_file(&root, id, entry)?;
        let fingerprint = FileFingerprint::from(file.metadata()?);
        let bytes = read_runtime_wasm(file)?;
        let compiled = self.runtime.compile_lib(id, &bytes)?;
        compiled.check_version(id, version)?;
        crate::package::install::register_routes(routes, id, &compiled.openapi)?;
        let loaded = Lib::load_precompiled(
            self.runtime.clone(),
            id.to_owned(),
            compiled,
            &lib_data_path(profile, id),
        );
        if loaded.is_err() {
            routes.retain(|_, owner| owner != id);
        }
        let mut lib = loaded?;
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
        let (selected, tasks) = {
            let sandbox = sandbox.read().unwrap();
            (
                select_library(&sandbox, &endpoint, &request),
                sandbox.tasks.clone(),
            )
        };
        if matches!(selected, Err(Error::RouteNotFound))
            && !crate::routes::reserved(request.uri().path())
        {
            return fallback(request).await;
        }
        let result: Result<axum::response::Response> = async {
            let (lib, path) = selected?;
            let version = lib.openapi.info.version.clone();
            #[cfg(not(feature = "compat-wire"))]
            let legacy = false;
            #[cfg(feature = "compat-wire")]
            let legacy =
                crate::compat::provider(request.method(), &path) == Some(package_name(&lib.id));
            if request.uri().path().starts_with("/std/") && !legacy {
                let paths = lib.openapi.paths.as_ref().unwrap();
                let methods = paths
                    .get(&path)
                    .or_else(|| {
                        paths
                            .iter()
                            .filter(|(pattern, _)| crate::package::api_path_matches(pattern, &path))
                            .min_by_key(|(pattern, _)| {
                                pattern.bytes().filter(|b| *b == b'{').count()
                            })
                            .map(|(_, item)| item)
                    })
                    .ok_or(Error::RouteNotFound)?
                    .methods()
                    .into_iter()
                    .map(|(method, _)| method.as_str().to_owned())
                    .collect::<Vec<_>>();
                if !methods
                    .iter()
                    .any(|method| method == request.method().as_str())
                {
                    let mut response = crate::error::respond(Error::MethodNotAllowed);
                    response
                        .headers_mut()
                        .insert(http::header::ALLOW, methods.join(", ").parse().unwrap());
                    return Ok(version_response(response, &version));
                }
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
            let invocation = Invocation::new(
                lib,
                endpoint.clone(),
                &handshake,
                tasks,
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

fn package_prefix(tail: &str, prefix: &str) -> bool {
    tail.strip_prefix(prefix)
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
}

pub(crate) fn requested_version(request: &http::Request<axum::body::Body>) -> Result<Option<&str>> {
    let mut values = request.headers().get_all("pishoo-package-version").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let version = value.to_str().map_err(|_| Error::PackagePolicy {
        code: "invalid_package_version",
        status: http::StatusCode::BAD_REQUEST,
    })?;
    if values.next().is_some() || !crate::package::release_version(version) {
        return Err(Error::PackagePolicy {
            code: "invalid_package_version",
            status: http::StatusCode::BAD_REQUEST,
        });
    }
    Ok(Some(version))
}

pub(crate) fn select_library(
    sandbox: &Sandbox,
    _endpoint: &dhttp::Endpoint,
    request: &http::Request<axum::body::Body>,
) -> Result<(Arc<Lib>, String)> {
    let path = request.uri().path();
    let standard = path.starts_with("/std/");
    let standard_path = path.strip_prefix("/std").unwrap_or(path);
    let legacy_provider: Option<&str> = None;
    #[cfg(feature = "compat-wire")]
    let legacy_provider =
        crate::compat::provider(request.method(), standard_path).or(legacy_provider);
    let tail = path.trim_start_matches('/');
    let source = request.extensions().get::<Arc<Lib>>();
    let candidates = sandbox
        .libs
        .iter()
        .map(|(id, lib)| (id.as_str(), lib))
        .chain(source.into_iter().map(|lib| (lib.id.as_str(), lib)));
    let mut providers = std::collections::BTreeSet::new();
    for (id, lib) in candidates {
        let matches = if standard {
            standard_author(id)
                && (legacy_provider == Some(package_name(id))
                    || lib.openapi.paths.as_ref().is_some_and(|paths| {
                        paths
                            .keys()
                            .any(|pattern| crate::package::api_path_matches(pattern, standard_path))
                    }))
        } else {
            !standard_author(id) && package_prefix(tail, package_name(id))
        };
        if matches {
            providers.insert(id.to_owned());
        }
    }
    if standard
        && providers.is_empty()
        && !crate::routes::reserved_standard_path(standard_path)
        && sandbox.failures.libs.iter().any(|(id, failure)| {
            standard_author(id)
                && (legacy_provider == Some(package_name(id))
                    || failure
                        .standard_paths
                        .iter()
                        .any(|pattern| crate::package::api_path_matches(pattern, standard_path))
                    || package_prefix(tail, package_name(id)))
        })
    {
        return Err(package_unavailable());
    }
    if !standard && !crate::routes::reserved(path) {
        for id in sandbox
            .failures
            .libs
            .keys()
            .filter(|id| !standard_author(id))
        {
            if package_prefix(tail, package_name(id)) {
                providers.insert(id.clone());
            }
        }
    }
    let requested = if standard || !providers.is_empty() {
        requested_version(request)?
    } else {
        None
    };
    let id = if standard {
        if providers.len() > 1 {
            return Err(Error::PackagePolicy {
                code: "route_conflict",
                status: http::StatusCode::CONFLICT,
            });
        }
        providers.into_iter().next()
    } else {
        providers
            .into_iter()
            .max_by_key(|id| package_name(id).len())
    }
    .ok_or(Error::RouteNotFound)?;
    let dependency = source.and_then(|lib| lib.dependencies.get(package_name(&id)));
    let self_call = source.filter(|lib| lib.id == id);
    if self_call.is_none() && sandbox.failures.libs.contains_key(&id) {
        return Err(package_unavailable());
    }
    let bound_version = self_call
        .map(|lib| lib.openapi.info.version.as_str())
        .or_else(|| dependency.map(|(_, version)| version.as_str()));
    if dependency.is_some_and(|(provider, _)| provider != &id) && self_call.is_none() {
        return Err(Error::PackagePolicy {
            code: "package_version_unavailable",
            status: http::StatusCode::NOT_ACCEPTABLE,
        });
    }
    if requested
        .zip(bound_version)
        .is_some_and(|(request, bound)| request != bound)
    {
        return Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            status: http::StatusCode::CONFLICT,
        });
    }
    let version = bound_version.or(requested);
    let lib = if let Some(lib) = self_call {
        lib
    } else if let Some(version) = version {
        sandbox
            .libs
            .get(&id)
            .filter(|lib| lib.openapi.info.version == version)
            .ok_or(Error::PackagePolicy {
                code: "package_version_unavailable",
                status: http::StatusCode::NOT_ACCEPTABLE,
            })?
    } else {
        sandbox.libs.get(&id).ok_or(Error::PackagePolicy {
            code: "package_inactive",
            status: http::StatusCode::SERVICE_UNAVAILABLE,
        })?
    };
    if request
        .extensions()
        .get::<AuthorizedProvider>()
        .is_some_and(|checked| !Arc::ptr_eq(&checked.0, lib))
    {
        return Err(Error::PackagePolicy {
            code: "package_changed_during_authorization",
            status: http::StatusCode::CONFLICT,
        });
    }
    let lib = Arc::clone(lib);
    let path = if standard {
        if legacy_provider.is_none()
            && !lib.openapi.paths.as_ref().is_some_and(|paths| {
                paths
                    .keys()
                    .any(|pattern| crate::package::api_path_matches(pattern, standard_path))
            })
        {
            return Err(Error::RouteNotFound);
        }
        standard_path.to_owned()
    } else {
        match tail
            .strip_prefix(package_name(&id))
            .ok_or(Error::RouteNotFound)?
        {
            "" => "/".to_owned(),
            suffix => suffix.to_owned(),
        }
    };
    Ok((lib, path))
}

pub(crate) fn version_response(
    mut response: axum::response::Response,
    version: &str,
) -> axum::response::Response {
    if let Ok(value) = http::HeaderValue::from_str(version) {
        response
            .headers_mut()
            .insert("pishoo-package-version", value);
    }
    let varies = response
        .headers()
        .get_all(http::header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value.split(',').any(|name| {
                name.trim().eq_ignore_ascii_case("pishoo-package-version") || name.trim() == "*"
            })
        });
    if !varies {
        response.headers_mut().append(
            http::header::VARY,
            http::HeaderValue::from_static("Pishoo-Package-Version"),
        );
    }
    response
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
