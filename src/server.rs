use std::sync::{Arc, RwLock};

use axum::{Router, body::Body as AxumBody, routing::any};
use http::Request;
use tokio::sync::Notify;
use tower::ServiceExt;

use crate::{
    Body, Error, Result,
    identity::IdentityProfile,
    routes::{DHTTP_PREFIX, authorize, capabilities_router, forward_dhttp, proxy_pass},
    sandbox::{Sandbox, WasmRuntime},
    setup::{ProxyLocation, ServerConfig, config_router},
};

mod access;
mod files;
pub(crate) mod ocsp;
mod reconcile;
mod refresh;
mod run;

#[cfg(test)]
pub(crate) use self::access::load_access as access_for_system;
pub(crate) use self::reconcile::local_profiles;
pub use self::run::run;
use self::{
    access::load_access,
    files::initialize_directories,
    ocsp::{cache_ocsp, fetch_ocsp},
};

struct Server {
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    // qbase builds fresh endpoints from DER. Keep the loaded key for staple
    // renewal so a staged key rotation cannot affect the running identity.
    ocsp_key: Arc<qtls::PrivateKeyDer<'static>>,
    config: ServerConfig,
    #[cfg(test)]
    #[cfg(test)]
    access: Arc<access_control::AccessService>,
    router: Router,
    proxy_locations: Arc<RwLock<Vec<ProxyLocation>>>,
    sandbox: Arc<RwLock<Sandbox>>,
    listener: Option<dhttp::Listener>,
    publisher: Option<ddns::Publisher>,
    renewal: Option<tokio_util::task::AbortOnDropHandle<()>>,
}

#[cfg(test)]
#[path = "../tests/unit/server/tests.rs"]
mod tests;

fn dhttp_router(apis: &mut crate::routes::api::Catalog, endpoint: dhttp::Endpoint) -> Router {
    crate::routes::api::native_routes! { apis;
        &format!("{DHTTP_PREFIX}{{*path}}") => any(move |request: Request<AxumBody>| forward_dhttp(endpoint.clone(), request), Acl, "Forward a DHTTP request");
    }
}

fn server_router(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    access: &Arc<access_control::AccessService>,
    sandbox: &Arc<RwLock<Sandbox>>,
    proxy_locations: Arc<RwLock<Vec<ProxyLocation>>>,
    system_router: Router<Router>,
    reconcile_notify: Arc<Notify>,
) -> Router {
    let mut apis = crate::routes::api::Catalog::default();
    let forward = dhttp_router(&mut apis, endpoint.clone());
    let catalog = capabilities_router(&mut apis, sandbox.clone());
    let native = catalog
        .clone()
        .merge(crate::file::personal_files_router(
            &mut apis,
            profile.join("file"),
            endpoint.clone(),
        ))
        .merge(crate::routes::access_router(&mut apis, access.clone()))
        .merge(crate::contact::contact_router(
            &mut apis,
            profile.clone(),
            endpoint.clone(),
            access.clone(),
        ))
        .merge(crate::routes::agents::router(
            &mut apis,
            profile.clone(),
            endpoint.clone(),
        ))
        .merge(config_router(
            &mut apis,
            profile.clone(),
            endpoint.clone(),
            reconcile_notify,
        ))
        .merge(crate::package::pkg_management_router(
            &mut apis,
            profile.clone(),
            endpoint.clone(),
            sandbox.clone(),
        ))
        .merge(crate::routes::api::router(&mut apis, sandbox.clone()))
        .layer(axum::middleware::from_fn(
            crate::routes::native_error_response,
        ))
        .merge(forward);
    let host_routes = crate::routes::HostRoutes {
        native: Arc::new(apis),
        proxies: proxy_locations.clone(),
    };
    let delegation_version = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let authorize_requests = axum::middleware::from_fn_with_state(access.clone(), authorize);
    let outgoing = native
        .clone()
        .fallback(any(
            |axum::Extension(sandbox): axum::Extension<Arc<RwLock<Sandbox>>>,
             axum::Extension(endpoint): axum::Extension<dhttp::Endpoint>,
             axum::Extension(crate::sandbox::InternalApi(api)): axum::Extension<
                crate::sandbox::InternalApi,
            >,
             request: Request<AxumBody>| {
                Sandbox::dispatch(sandbox, endpoint, api, request)
            },
        ))
        .layer(authorize_requests.clone())
        .layer(axum::middleware::from_fn(crate::routes::identify_server))
        .layer(axum::Extension(sandbox.clone()))
        .layer(axum::Extension(profile.clone()))
        .layer(axum::Extension(delegation_version.clone()))
        .layer(axum::Extension(endpoint.clone()));
    let (sandbox_routes, endpoint_routes) = (sandbox.clone(), endpoint.clone());
    let routes = native.fallback(move |request| {
        let (sandbox, endpoint, outgoing, proxy_locations) = (
            sandbox_routes.clone(),
            endpoint_routes.clone(),
            outgoing.clone(),
            proxy_locations.clone(),
        );
        async move {
            Sandbox::route_request(sandbox, endpoint, outgoing, request, async move |request| {
                let proxies = proxy_locations.read().unwrap().clone();
                proxy_pass(proxies, request).await
            })
            .await
        }
    });
    system_router
        .with_state(catalog.layer(authorize_requests.clone()))
        .fallback_service(routes.layer(authorize_requests))
        .layer(axum::Extension(host_routes))
        .layer(axum::Extension(sandbox.clone()))
        .layer(axum::middleware::from_fn(crate::routes::normalize_uri))
        .layer(axum::middleware::from_fn(
            crate::routes::signatures::ingress,
        ))
        .layer(axum::middleware::from_fn(crate::routes::delegation::cors))
        .layer(axum::middleware::from_fn(crate::routes::identify_server))
        .layer(axum::Extension(profile.clone()))
        .layer(axum::Extension(delegation_version))
        .layer(axum::Extension(endpoint.clone()))
}

fn open_access_log(profile: &IdentityProfile) -> Result<crate::log::RotatingFile> {
    let owner = profile.path().symlink_metadata()?;
    crate::log::RotatingFile::open(
        &profile.join("log"),
        "access.log",
        crate::log::DEFAULT_MAX_BYTES,
        crate::log::DEFAULT_MAX_BACKUPS,
        Some(owner),
    )
    .map_err(Error::Io)
}

fn response_bytes(response: &http::Response<AxumBody>) -> Option<u64> {
    http_body::Body::size_hint(response.body())
        .exact()
        .or_else(|| {
            response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
        })
}

async fn serve_request<W: std::io::Write>(
    router: Router,
    request: Request<Body>,
    name: &str,
    access_log: &std::sync::Mutex<W>,
) -> http::Response<AxumBody> {
    let started = std::time::Instant::now();
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let version = request.version();
    let peer = request
        .extensions()
        .get::<dhttp::HandshakeSummary>()
        .and_then(|handshake| handshake.remote.as_ref())
        .map(|authority| authority.name().to_owned());
    let referer = request
        .headers()
        .get(http::header::REFERER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let user_agent = request
        .headers()
        .get(http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let response = router
        .oneshot(request.map(axum::body::Body::new))
        .await
        .expect("Router is infallible");
    let elapsed = started.elapsed();
    let status = response.status();
    let bytes = response_bytes(&response);
    // Use the selected mount for both logs, including local timeouts. A
    // Referer can carry the same path ticket even after removing its query.
    let (path, referer) = match response.extensions().get::<crate::routes::MountLogPath>() {
        Some(mount) => (mount.0.as_str(), None),
        None => (path.as_str(), referer.as_deref()),
    };
    // Upstream errors are already attributed by the forwarding route.
    if status.is_server_error()
        && response
            .extensions()
            .get::<crate::routes::Upstream>()
            .is_none()
    {
        let request_line = format!(
            "\"{}\"",
            crate::log::format_request_line(&method, path, version)
        );
        tracing::error!(
            server = name,
            peer = peer.as_deref().unwrap_or("-"),
            request = %request_line,
            status = status.as_u16(),
            "request failed"
        );
    }
    let line = crate::log::format_access_line(&crate::log::AccessEntry {
        peer: peer.as_deref(),
        method: &method,
        path,
        version,
        status,
        bytes,
        referer,
        user_agent: user_agent.as_deref(),
        elapsed,
    });
    // The listener owns the file; one lock keeps concurrent request lines intact.
    let result = access_log
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .write_all(line.as_bytes());
    if let Err(error) = result {
        tracing::error!(server = name, %error, "cannot write access.log");
    }
    response
}

#[derive(Debug)]
enum LoadError {
    Ocsp(Error),
    Other(Error),
}

impl From<Error> for LoadError {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

impl Server {
    async fn load(
        profile: IdentityProfile,
        config: ServerConfig,
        runtime: Arc<WasmRuntime>,
        system_router: Router<Router>,
        reconcile_notify: Arc<Notify>,
    ) -> std::result::Result<Self, LoadError> {
        initialize_directories(&profile)?;
        let certs = profile
            .load_certificates()
            .await
            .map_err(|e| Error::InvalidIdentity(e.to_string()))?;
        let staple = match profile.load_ocsp().await {
            // A due renewal runs in the background once the listener is up.
            Ok(response)
                if qtls::validate_ocsp(&response, &certs, qtls::UnixTime::now()).is_ok() =>
            {
                response
            }
            _ => {
                let response = fetch_ocsp(&certs).await.map_err(|error| {
                    if ocsp::can_retry_startup(&certs) {
                        LoadError::Ocsp(error)
                    } else {
                        LoadError::Other(error)
                    }
                })?;
                cache_ocsp(&profile, &response)?;
                response
            }
        };
        let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(&certs)
            .map_err(|error| Error::InvalidIdentity(error.to_string()))?;
        let subject = access_control::SubjectId::parse(ski.owner_hash().as_str())
            .map_err(|_| Error::InvalidIdentity("invalid certificate subject".into()))?;
        let ocsp_key = Arc::new(
            profile
                .load_private_key()
                .await
                .map_err(|error| Error::InvalidIdentity(error.to_string()))?,
        );
        let endpoint = profile
            .endpoint_with_credentials(certs, ocsp_key.clone_key(), staple)
            .map_err(|error| Error::InvalidIdentity(error.to_string()))?;
        if config.listen != "off" {
            ddns::Publisher::validate(&endpoint)
                .map_err(|error| Error::InvalidIdentity(error.to_string()))?;
        }
        let access = load_access(&profile, &subject).await?;
        let mut sandbox = Sandbox::new(runtime);
        sandbox.load_libs(&profile)?;
        let sandbox = Arc::new(RwLock::new(sandbox));
        let proxy_locations = Arc::new(RwLock::new(config.proxy_locations.clone()));
        let router = server_router(
            &profile,
            &endpoint,
            &access,
            &sandbox,
            proxy_locations.clone(),
            system_router,
            reconcile_notify,
        );
        Ok(Self {
            profile,
            endpoint,
            ocsp_key,
            config,
            #[cfg(test)]
            access,
            router,
            proxy_locations,
            sandbox,
            listener: None,
            publisher: None,
            renewal: None,
        })
    }

    pub(super) fn name(&self) -> &str {
        self.profile.name()
    }

    fn scopes(&self) -> Result<dhttp::Scopes> {
        match self.config.listen.as_str() {
            "off" => Err(Error::InvalidConfig("listen is disabled".into())),
            "loopback" => Ok(dhttp::Scope::Loopback.into()),
            "internal" => Ok(dhttp::Scope::Internal.into()),
            "external" => Ok(dhttp::Scope::External.into()),
            "all" => Ok(dhttp::Scopes::ALL),
            _ => Err(Error::InvalidConfig("invalid listen mode".into())),
        }
    }

    pub(super) fn listen(&mut self) -> Result<()> {
        let scopes = self.scopes()?;
        let access_log = Arc::new(std::sync::Mutex::new(open_access_log(&self.profile)?));
        let name = self.name().to_owned();
        let router = self.router.clone();
        let service = tower::service_fn(move |request: http::Request<Body>| {
            let (router, name, access_log) = (router.clone(), name.clone(), access_log.clone());
            async move {
                let response = serve_request(router, request, &name, &access_log).await;
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let listener = self.endpoint.listen(scopes, service)?;
        let publisher =
            ddns::Publisher::new(&self.endpoint, scopes).map_err(std::io::Error::other)?;
        self.listener = Some(listener);
        self.publisher = Some(publisher);
        self.renewal.get_or_insert_with(|| {
            ocsp::spawn_renewal(
                self.profile.clone(),
                self.endpoint.clone(),
                self.ocsp_key.clone(),
            )
        });
        Ok(())
    }

    pub(super) async fn close(&mut self) -> Result<()> {
        self.listener.take();
        self.publisher.take();
        if let Some(renewal) = self.renewal.take() {
            renewal.abort();
            let _ = renewal.await;
        }
        let shutdown = self.sandbox.write().unwrap().close();
        shutdown.wait().await
    }
}
