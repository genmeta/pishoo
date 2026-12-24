//! Ordinary HTTPS trusts only the operating system's root store. It is
//! independent of DHttp identity roots and never offers a client identity.
use rustls::{
    ClientConfig, RootCertStore, crypto::ring::default_provider, pki_types::CertificateDer,
};
use std::sync::{Arc, Mutex};
use wasmtime_wasi_http::{Error::ConfigurationError as Unavailable, Result};

fn system_roots() -> Result<Arc<RootCertStore>> {
    // Only the first successful native root snapshot lives for the process.
    static CACHE: Mutex<Option<Arc<RootCertStore>>> = Mutex::new(None);
    cached_system_roots(
        &CACHE,
        |var| std::env::var_os(var).is_some(),
        || rustls_native_certs::load_native_certs().certs,
    )
}

fn cached_system_roots(
    cache: &Mutex<Option<Arc<RootCertStore>>>,
    is_set: impl Fn(&str) -> bool,
    load: impl FnOnce() -> Vec<CertificateDer<'static>>,
) -> Result<Arc<RootCertStore>> {
    // Check alternate PEM paths even on cache hits. Never log their values.
    for variable in ["SSL_CERT_DIR", "SSL_CERT_FILE"] {
        if is_set(variable) {
            tracing::warn!(
                variable,
                "WASI HTTPS system roots unavailable while a trust override is set"
            );
            return Err(Unavailable);
        }
    }
    let mut cached = cache.lock().map_err(|_| Unavailable)?;
    if let Some(roots) = &*cached {
        return Ok(roots.clone());
    }
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(load());
    if roots.is_empty() {
        tracing::warn!("WASI HTTPS found no usable system roots");
        return Err(Unavailable);
    }
    let roots = Arc::new(roots);
    *cached = Some(roots.clone());
    Ok(roots)
}

pub(super) fn config() -> Result<Arc<ClientConfig>> {
    client(system_roots()?)
}

fn client(roots: Arc<RootCertStore>) -> Result<Arc<ClientConfig>> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| Unavailable)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
#[path = "../../../tests/unit/sandbox/host/system_roots.rs"]
mod tests;
#[cfg(test)]
pub(super) use tests::test_config;
