use super::*;

#[test]
fn system_roots_retry_failed_loads_and_recheck_overrides_before_reuse() {
    let cache = Mutex::new(None);
    let no_override = |_: &str| false;
    let no_load = || panic!("unexpected system trust store access");
    let denied = |name: &str| {
        assert!(matches!(
            cached_system_roots(&cache, |var| var == name, no_load),
            Err(Unavailable)
        ));
    };
    denied("SSL_CERT_FILE");
    assert!(matches!(
        cached_system_roots(&cache, no_override, Vec::new),
        Err(Unavailable)
    ));

    let key = rcgen::generate_simple_self_signed(vec!["api.invalid".into()]).unwrap();
    let roots = cached_system_roots(&cache, no_override, || vec![key.cert.der().clone()]).unwrap();
    denied("SSL_CERT_FILE");
    denied("SSL_CERT_DIR");
    let reused = cached_system_roots(&cache, no_override, no_load).unwrap();
    assert!(Arc::ptr_eq(&roots, &reused));
}

pub(in crate::sandbox::host) fn test_config(ca: CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca).unwrap();
    client(Arc::new(roots)).unwrap()
}
