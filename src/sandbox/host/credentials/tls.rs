//! Ordinary TLS only. The DHttp provider and root store never participate.
use std::sync::{Arc, Mutex};

use rustls::{
    ClientConfig, RootCertStore,
    crypto::ring::default_provider,
    pki_types::{
        CertificateDer, PrivateKeyDer,
        pem::{PemObject, SectionKind},
    },
    sign::{CertifiedKey, SingleCertAndKey},
};

use super::{
    Failure::{Invalid, Unavailable},
    Result,
};

fn validate_cert(der: &[u8], ca: bool) -> Result<()> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| Invalid)?;
    if !rest.is_empty()
        || !cert.validity().is_valid()
        || cert.is_ca() != ca
        || cert.key_usage().map_err(|_| Invalid)?.is_some_and(|usage| {
            if ca {
                !usage.value.key_cert_sign()
            } else {
                !usage.value.digital_signature()
            }
        })
        || (!ca
            && cert
                .extended_key_usage()
                .map_err(|_| Invalid)?
                .is_some_and(|usage| !usage.value.client_auth && !usage.value.any))
    {
        return Err(Invalid);
    }
    Ok(())
}

fn pem(data: &[u8]) -> impl Iterator<Item = Result<(SectionKind, Vec<u8>)>> {
    <(SectionKind, Vec<u8>)>::pem_slice_iter(data).map(|part| part.map_err(|_| Invalid))
}

pub(super) fn private_roots(data: &[u8]) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for item in pem(data) {
        let (SectionKind::Certificate, der) = item? else {
            return Err(Invalid);
        };
        validate_cert(&der, true)?;
        roots.add(CertificateDer::from(der)).map_err(|_| Invalid)?;
    }
    if roots.is_empty() {
        return Err(Invalid);
    }
    Ok(roots)
}

fn system_roots() -> Result<Arc<RootCertStore>> {
    // Only the first successful native root snapshot lives for the process.
    // Client identities and private CAs remain specific to each binding.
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

pub(super) fn client_identity(data: &[u8]) -> Result<CertifiedKey> {
    let mut chain = Vec::new();
    let mut key = None;
    for item in pem(data) {
        let (kind, der) = item?;
        if kind == SectionKind::Certificate {
            validate_cert(&der, !chain.is_empty())?;
            chain.push(CertificateDer::from(der));
        } else if key.is_none() {
            key = Some(PrivateKeyDer::from_pem(kind, der).ok_or(Invalid)?);
        } else {
            return Err(Invalid);
        }
    }
    // A lone client leaf is valid. When an issuer chain is supplied,
    // check its actual order and signatures up to the last supplied CA.
    // This CA is never added to the server trust store.
    let (leaf, issuers) = chain.split_first().ok_or(Invalid)?;
    if let Some((last, intermediates)) = issuers.split_last() {
        let anchors = [webpki::anchor_from_trusted_cert(last).map_err(|_| Invalid)?];
        let leaf = webpki::EndEntityCert::try_from(leaf).map_err(|_| Invalid)?;
        let path = leaf
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &anchors,
                intermediates,
                rustls::pki_types::UnixTime::now(),
                webpki::KeyUsage::client_auth(),
                None,
                None,
            )
            .map_err(|_| Invalid)?;
        if !path
            .intermediate_certificates()
            .map(|c| c.der())
            .eq(intermediates.iter().cloned())
        {
            return Err(Invalid);
        }
    }
    let key = CertifiedKey::from_der(chain, key.ok_or(Invalid)?, &default_provider())
        .map_err(|_| Invalid)?;
    key.keys_match().map_err(|_| Invalid)?;
    Ok(key)
}

pub(super) fn config(
    roots: Option<RootCertStore>,
    client: Option<CertifiedKey>,
    h2_only: bool,
) -> Result<ClientConfig> {
    let roots = match roots {
        Some(private) => Arc::new(private),
        None => system_roots()?,
    };
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| Invalid)?
        .with_root_certificates(roots);
    let mut config = match client {
        Some(key) => builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(key))),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols.push(b"h2".to_vec());
    if !h2_only {
        config.alpn_protocols.push(b"http/1.1".to_vec());
    }
    Ok(config)
}

#[cfg(test)]
#[path = "../../../../tests/unit/sandbox/host/system_roots.rs"]
mod tests;
