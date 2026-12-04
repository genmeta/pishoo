//! Per-identity WASM components, host capabilities, and execution resources.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Duration,
};

use dhttp_home::identity::IdentityProfile;
use http_body_util::BodyExt;
use tokio_util::task::TaskTracker;
use wasmtime::{
    Engine, StoreLimits,
    component::{Component, Linker, ResourceTable},
};
use wasmtime_wasi::{WasiCtx, filesystem::WasiFilesystemCtx};
use wasmtime_wasi_http::WasiHttpCtx;

use crate::{Error, Result};

mod host;
mod runtime;

use crate::package::{app_file, installed_apps, lib_root, package_name};

/// The exact provider whose OpenAPI authorized a guest-side access check.
#[derive(Clone)]
pub(crate) struct AuthorizedProvider(pub(crate) Arc<Lib>);

pub(crate) struct Sandbox {
    pub(crate) libs: HashMap<String, Arc<Lib>>,
    pub(crate) versions: HashMap<(String, String), Arc<Lib>>,
    pub(crate) apps: HashMap<String, (String, Arc<std::fs::File>)>,
    pub(crate) runtime: Arc<WasmRuntime>,
    pub(crate) tasks: TaskTracker,
    pub(crate) dev_libs: HashMap<String, (std::fs::Metadata, Arc<Lib>)>,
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
    commands: Arc<HashMap<String, Component>>,
    pub(crate) stream_retired: tokio_util::sync::CancellationToken,
    pub(crate) openapi: oas3::OpenApiV3Spec,
    component: Component,
    runtime: Arc<WasmRuntime>,
    filesystem: WasiFilesystemCtx,
    volume_access: std::fs::File,
}

struct StoreData {
    caller_service: Option<(String, String, String)>,
    commands: Arc<HashMap<String, Component>>,
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    memory: StoreLimits,
    outgoing: Outgoing,
    local: dhttp::LocalAuthority,
    remote: Option<dhttp::RemoteAuthority>,
    sqlite_locks: host::sqlite::SqliteLocks,
}

pub(crate) struct Invocation {
    lib: Arc<Lib>,
    local: dhttp::LocalAuthority,
    remote: Option<dhttp::RemoteAuthority>,
    tasks: TaskTracker,
    outgoing: Outgoing,
}

pub(crate) enum Outgoing {
    Denied,
    Granted {
        profile: Option<IdentityProfile>,
        source: Option<Arc<Lib>>,
        endpoint: dhttp::Endpoint,
        access: Arc<access_control::AccessService>,
        api: axum::Router,
    },
}

impl Sandbox {
    pub(crate) fn new(runtime: Arc<WasmRuntime>) -> Self {
        Self {
            libs: HashMap::new(),
            versions: HashMap::new(),
            apps: HashMap::new(),
            runtime,
            tasks: TaskTracker::new(),
            dev_libs: HashMap::new(),
        }
    }

    /// Close WASM task tracking and discard the published Lib set.
    /// Server separately clears the HTTP router.
    pub(crate) fn close(&mut self) {
        for lib in self
            .versions
            .values()
            .chain(self.libs.values())
            .chain(self.dev_libs.values().map(|(_, lib)| lib))
        {
            lib.stream_retired.cancel();
        }
        self.tasks.close();
        self.libs.clear();
        self.versions.clear();
        self.apps.clear();
        self.dev_libs.clear();
    }

    /// A timeout leaves unfinished executions owning their Store.
    pub(crate) async fn wait(tasks: TaskTracker) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(15), tasks.wait())
            .await
            .map_err(|_| Error::ShutdownDeadline)
    }

    pub(crate) fn load_libs(&mut self, profile: &IdentityProfile) -> Result<()> {
        let parent = std::fs::File::from(
            rustix::fs::open(
                profile.path(),
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(std::io::Error::from)?,
        );
        rustix::fs::flock(&parent, rustix::fs::FlockOperation::LockShared)
            .map_err(std::io::Error::from)?;
        let registrations = crate::package::runtime_libs(profile)?;
        let mut candidates = HashMap::new();
        let mut versions: HashMap<(String, String), Arc<Lib>> = HashMap::new();
        let root = if registrations.is_empty() {
            None
        } else {
            Some(lib_root(profile)?)
        };
        for entry in registrations {
            let id = entry["id"]
                .as_str()
                .ok_or_else(|| Error::InvalidConfig("missing installed identity".into()))?;
            let version = entry["version"]
                .as_str()
                .ok_or_else(|| Error::InvalidConfig("missing installed version".into()))?;
            if package_name(id) != entry["name"].as_str().unwrap() {
                return Err(Error::InvalidConfig(
                    "invalid installed package name".into(),
                ));
            }
            let bytes = crate::package::registered_wasm(root.as_ref().unwrap(), id, &entry)?;
            let mut lib = Lib::load(
                self.runtime.clone(),
                id.to_owned(),
                &bytes,
                &profile.join(".volume").join(
                    if crate::package::is_standard_author(id.split('/').next().unwrap_or(""))
                        && !package_name(id).starts_with("std/")
                    {
                        format!("std/{}", package_name(id))
                    } else {
                        package_name(id).to_owned()
                    },
                ),
            )?;
            lib.author_owner_hash = entry["author_owner_hash"].as_str().map(str::to_owned);
            if lib.openapi.info.version != version {
                return Err(Error::InvalidComponent(format!(
                    "installed {id} {version} has runtime version {}",
                    lib.openapi.info.version
                )));
            }
            for dependency in entry["dependencies"].as_array().unwrap() {
                let name = dependency["name"].as_str().unwrap();
                let id = dependency["publisher"]
                    .as_str()
                    .map_or_else(|| name.to_owned(), |author| format!("{author}/{name}"));
                lib.dependencies.insert(
                    name.to_owned(),
                    (id, dependency["version"].as_str().unwrap().to_owned()),
                );
            }
            let lib = Arc::new(lib);
            if entry["active"] == true {
                candidates.insert(id.to_owned(), lib.clone());
            }
            versions.insert((id.to_owned(), version.to_owned()), lib);
        }
        let apps = installed_apps(profile, None)?;
        for lib in self.versions.values().chain(self.libs.values()) {
            lib.stream_retired.cancel();
        }
        self.versions = versions;
        self.libs = candidates;
        self.apps = apps;
        Ok(())
    }

    pub(crate) fn api_router(
        sandbox: Arc<RwLock<Self>>,
        endpoint: dhttp::Endpoint,
        access: Arc<access_control::AccessService>,
        native_api: axum::Router,
    ) -> axum::Router {
        use tower::ServiceExt;

        let frontend_sandbox = sandbox.clone();
        let api = axum::routing::any(move |request: http::Request<axum::body::Body>| {
            let (endpoint, sandbox, access, native_api) = (
                endpoint.clone(),
                sandbox.clone(),
                access.clone(),
                native_api.clone(),
            );
            async move {
                let result: Result<axum::response::Response> = async {
                    let (lib, path, tasks) = {
                        let sandbox = sandbox.read().unwrap();
                        let (lib, path) = select_library(&sandbox, &endpoint, &request)?;
                        (lib, path, sandbox.tasks.clone())
                    };
                    let version = lib.openapi.info.version.clone();
                    if request.uri().path().starts_with("/std/") {
                        let paths = lib.openapi.paths.as_ref().unwrap();
                        let methods = paths
                            .get(&path)
                            .or_else(|| {
                                paths
                                    .iter()
                                    .filter(|(pattern, _)| {
                                        crate::package::api_path_matches(pattern, &path)
                                    })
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
                            use axum::response::IntoResponse;
                            return Ok(version_response(
                                (
                                    http::StatusCode::METHOD_NOT_ALLOWED,
                                    [(http::header::ALLOW, methods.join(", "))],
                                )
                                    .into_response(),
                                &version,
                            ));
                        }
                    }
                    let handshake = request
                        .extensions()
                        .get::<dhttp::HandshakeSummary>()
                        .ok_or(Error::MissingHandshake)?;
                    let invocation = Invocation::new(
                        lib,
                        endpoint.clone(),
                        handshake,
                        tasks,
                        Outgoing::Granted {
                            profile: request.extensions().get::<IdentityProfile>().cloned(),
                            source: None,
                            endpoint,
                            access,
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
                    invocation.execute(request).await.map(|response| {
                        version_response(response.map(axum::body::Body::new), &version)
                    })
                }
                .await;
                result.unwrap_or_else(reject_api)
            }
        });
        let lib_api = api.clone();
        let frontend = axum::routing::any(move |request: http::Request<axum::body::Body>| {
            let sandbox = frontend_sandbox.clone();
            let api = lib_api.clone();
            async move {
                if !request.uri().path().starts_with("/app/") {
                    return api.oneshot(request).await.expect("route is infallible");
                }
                let result =
                    tokio::task::spawn_blocking(move || -> Result<axum::response::Response> {
                        let tail = request
                            .uri()
                            .path()
                            .strip_prefix("/app/")
                            .ok_or(Error::RouteNotFound)?;
                        // Select the complete registered name at a path-segment boundary.
                        let sandbox = sandbox.read().unwrap();
                        let (name, directory) = sandbox
                            .apps
                            .iter()
                            .filter_map(|(id, (_, directory))| {
                                crate::package::app_mount(id, tail).map(|name| (name, directory))
                            })
                            .max_by_key(|(name, _)| name.len())
                            .ok_or(Error::RouteNotFound)?;
                        app_response(directory, tail.strip_prefix(name).unwrap(), &request)
                    })
                    .await;
                result
                    .map_err(Error::from)
                    .and_then(|response| response)
                    .unwrap_or_else(|error| {
                        use axum::response::IntoResponse;
                        (
                            [(http::header::CACHE_CONTROL, "no-store")],
                            reject_api(error),
                        )
                            .into_response()
                    })
            }
        });
        axum::Router::new()
            .route(
                "/std",
                axum::routing::any(|| async { reject_api(Error::RouteNotFound) }),
            )
            .route("/std/{*path}", api)
            .fallback(frontend)
    }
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
    let tail = path.trim_start_matches('/');
    let source = request.extensions().get::<Arc<Lib>>();
    let requested = requested_version(request)?;
    let candidates = sandbox
        .versions
        .iter()
        .map(|((id, _), lib)| (id.as_str(), lib))
        .chain(sandbox.libs.iter().map(|(id, lib)| (id.as_str(), lib)))
        .chain(
            sandbox
                .dev_libs
                .iter()
                .map(|(id, (_, lib))| (id.as_str(), lib)),
        )
        .chain(source.into_iter().map(|lib| (lib.id.as_str(), lib)));
    let mut providers = std::collections::BTreeSet::new();
    for (id, lib) in candidates {
        let matches = if standard {
            crate::package::is_standard_author(id.split('/').next().unwrap_or(""))
                && lib.openapi.paths.as_ref().is_some_and(|paths| {
                    paths
                        .keys()
                        .any(|pattern| crate::package::api_path_matches(pattern, standard_path))
                })
        } else {
            !crate::package::is_standard_author(id.split('/').next().unwrap_or(""))
                && tail
                    .strip_prefix(package_name(id))
                    .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
        };
        if matches {
            providers.insert(id.to_owned());
        }
    }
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
    let preview = sandbox.dev_libs.get(&id).map(|(_, lib)| lib);
    let dependency = source.and_then(|lib| lib.dependencies.get(package_name(&id)));
    let self_call = source.filter(|lib| lib.id == id);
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
    } else if let Some(lib) =
        preview.filter(|lib| version.is_none_or(|v| lib.openapi.info.version == v))
    {
        lib
    } else if let Some(version) = version {
        sandbox
            .versions
            .get(&(id.clone(), version.to_owned()))
            .or_else(|| {
                sandbox
                    .libs
                    .get(&id)
                    .filter(|lib| lib.openapi.info.version == version)
            })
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
        if !lib.openapi.paths.as_ref().is_some_and(|paths| {
            paths
                .keys()
                .any(|pattern| crate::package::api_path_matches(pattern, standard_path))
        }) {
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
    use http::{Method, StatusCode, header};
    if !matches!(request.method(), &Method::GET | &Method::HEAD) {
        return Ok((
            StatusCode::METHOD_NOT_ALLOWED,
            [
                (header::ALLOW, "GET, HEAD"),
                (header::CACHE_CONTROL, "no-store"),
            ],
        )
            .into_response());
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
    let gzip = file
        .rsplit_once('.')
        .filter(|(_, extension)| matches!(*extension, "js" | "mjs" | "css"))
        .and_then(|_| app_file(directory, &format!("{file}.gz")).ok());
    let varies = gzip.is_some();
    let gzip = gzip.filter(|_| {
        let headers = request.headers();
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
    if compressed && matches!(response.status(), StatusCode::OK | StatusCode::NOT_MODIFIED) {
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
        let (coding, quality) = entry.split_once(';').unwrap_or((entry, "q=1"));
        let accepted = quality
            .trim()
            .strip_prefix("q=")
            .and_then(|quality| quality.parse::<f32>().ok())
            .is_some_and(|quality| quality > 0.0 && quality <= 1.0);
        if coding.trim().eq_ignore_ascii_case("gzip") {
            gzip = Some(gzip.unwrap_or(true) && accepted);
        } else if coding.trim() == "*" {
            wildcard = Some(wildcard.unwrap_or(true) && accepted);
        }
    }
    gzip.or(wildcard).unwrap_or(false)
}

fn reject_api(error: Error) -> axum::response::Response {
    if let Error::PackagePolicy { code, status } = &error {
        return axum::response::IntoResponse::into_response((
            *status,
            axum::Json(serde_json::json!({"error":{"code":code}})),
        ));
    }
    let status = error.status();
    if status.is_server_error() {
        tracing::error!(%error, "request failed");
    }
    axum::response::IntoResponse::into_response((
        status,
        status.canonical_reason().unwrap_or("request failed"),
    ))
}

#[cfg(test)]
#[path = "../tests/unit/sandbox/tests.rs"]
pub(crate) mod tests;
