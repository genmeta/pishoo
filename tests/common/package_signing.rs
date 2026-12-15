use super::*;

// Archive checks must exercise the same verification code with the real
// pinned anchors, never a root supplied by an archive or by the environment.
// Scope the choice to this synchronous verification, including on panic.
std::thread_local! {
    static ARCHIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(in crate::package) fn archive<T>(verify: impl FnOnce() -> T) -> T {
    let _restore = scopeguard::guard(ARCHIVE.replace(true), |old| ARCHIVE.set(old));
    verify()
}

pub(super) fn registry_anchor() -> Vec<u8> {
    if ARCHIVE.get() {
        dhttp::DHTTP_ROOT_CA_DER.to_vec()
    } else {
        crate::package::tests::packages::signing_root()
            .as_ref()
            .to_vec()
    }
}

pub(super) fn verify_fixture_chain(
    chain: &[qtls::CertificateDer<'_>],
    domain: &str,
    at: i64,
) -> Result<()> {
    if ARCHIVE.get() {
        return verify_chain_with_root(chain, domain, at, dhttp::DHTTP_ROOT_CA_DER);
    }
    let root = crate::package::tests::packages::signing_root();
    verify_chain_with_root(chain, domain, at, root.as_ref()).or_else(|_| {
        // A second explicit TEST ONLY anchor consumes the same real Jade
        // bytes as Registry. Packages can never nominate their own root.
        let (_, pem) = x509_parser::pem::parse_x509_pem(include_bytes!(
            "../fixtures/code-signing/root.cert.pem"
        ))
        .map_err(|_| {
            policy(
                "signing_certificate_untrusted",
                http::StatusCode::UNPROCESSABLE_ENTITY,
            )
        })?;
        verify_chain_with_root(chain, domain, at, &pem.contents)
    })
}

// Real archived WAZ must never be accepted against a test anchor.
pub(in crate::package) fn verify_published_chain(
    files: &crate::package::PackageFiles,
    author: &str,
) -> Result<()> {
    verify_chain_with_root(
        &certificates(files)?,
        author,
        chrono::Utc::now().timestamp(),
        dhttp::DHTTP_ROOT_CA_DER,
    )
}
