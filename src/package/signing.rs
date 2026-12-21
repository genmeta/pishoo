//! Offline developer trust, portable publication receipts and optional signed CRLs.
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{Error, Result};

pub(super) fn policy(code: &'static str, status: http::StatusCode) -> Error {
    Error::PackagePolicy { code, status }
}
pub(super) fn certificates(
    files: &super::PackageFiles,
) -> Result<Vec<qtls::CertificateDer<'static>>> {
    let bad = || {
        policy(
            "developer_certificate_required",
            http::StatusCode::UNPROCESSABLE_ENTITY,
        )
    };
    let envelope = super::format::waz_signature(files).map_err(|_| bad())?;
    let chain = jade_waz::signing::certificates(&envelope).map_err(|_| bad())?;
    if !(2..=3).contains(&chain.len()) {
        return Err(bad());
    }
    Ok(chain)
}

pub(super) fn verify_chain(
    chain: &[qtls::CertificateDer<'_>],
    domain: &str,
    at: i64,
) -> Result<()> {
    #[cfg(not(test))]
    {
        verify_chain_with_root(chain, domain, at, dhttp::DHTTP_ROOT_CA_DER)
    }
    #[cfg(test)]
    {
        test_support::verify_fixture_chain(chain, domain, at)
    }
}
fn verify_chain_with_root(
    chain: &[qtls::CertificateDer<'_>],
    domain: &str,
    at: i64,
    root_der: &[u8],
) -> Result<()> {
    let bad = || {
        policy(
            "signing_certificate_untrusted",
            http::StatusCode::UNPROCESSABLE_ENTITY,
        )
    };
    use jade_waz::certificates::{self, ChainError};
    let at = u64::try_from(at).map_err(|_| bad())?;
    let mismatch = || policy("signing_identity_mismatch", http::StatusCode::FORBIDDEN);
    if crate::identity::normalize_name(domain).as_deref() != Some(domain) {
        return Err(mismatch());
    }
    certificates::verify_chain(
        chain,
        domain,
        qtls::UnixTime::since_unix_epoch(Duration::from_secs(at)),
        root_der,
    )
    .map_err(|error| match error {
        ChainError::Usage | ChainError::Constraints => policy(
            "developer_certificate_required",
            http::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        ChainError::Subject | ChainError::CommonName => mismatch(),
        ChainError::Untrusted | ChainError::MissingUsage => bad(),
    })
}

#[cfg_attr(test, derive(serde::Serialize))]
pub(super) struct SignerFacts {
    pub(super) leaf_fingerprint_sha256: String,
    pub(super) issuer_id: String,
    pub(super) serial_number: String,
    pub(super) ski: String,
    pub(super) author_owner_hash: String,
}

pub(super) fn facts(files: &super::PackageFiles, domain: &str, at: i64) -> Result<SignerFacts> {
    let chain = certificates(files)?;
    verify_chain(&chain, domain, at)?;
    let (_, leaf) = x509_parser::parse_x509_certificate(chain[0].as_ref()).unwrap();
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(&chain)
        .map_err(|_| policy("signing_identity_mismatch", http::StatusCode::FORBIDDEN))?;
    Ok(SignerFacts {
        leaf_fingerprint_sha256: format!("{:x}", Sha256::digest(chain[0].as_ref())),
        issuer_id: format!("{:x}", Sha256::digest(chain[1].as_ref())),
        serial_number: leaf
            .raw_serial()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect(),
        ski: ski.to_string(),
        author_owner_hash: ski.owner_hash().as_str().to_owned(),
    })
}

/// Verify portable Registry evidence before its historical time is used.
pub(super) fn verify_receipt(metadata: &Value) -> Result<i64> {
    let signature = &metadata["signature"];
    let unsupported = || {
        policy(
            "package_policy_upgrade_required",
            http::StatusCode::UNPROCESSABLE_ENTITY,
        )
    };
    let at = signature["verified_at"]
        .as_i64()
        .filter(|at| *at > 0 && *at <= chrono::Utc::now().timestamp())
        .ok_or_else(unsupported)?;
    if signature["purpose"] != "code_signing" {
        return Err(unsupported());
    }
    #[cfg(not(test))]
    let root = dhttp::DHTTP_ROOT_CA_DER.to_vec();
    #[cfg(test)]
    let root = test_support::registry_anchor();
    verify_receipt_with_root(metadata, at, &root)?;
    Ok(at)
}

fn verify_receipt_with_root(metadata: &Value, at: i64, root: &[u8]) -> Result<()> {
    let bad = || {
        policy(
            "package_publication_invalid",
            http::StatusCode::UNPROCESSABLE_ENTITY,
        )
    };
    let receipt = &metadata["publication_receipt"];
    let payload = STANDARD
        .decode(receipt["payload"].as_str().ok_or_else(bad)?)
        .map_err(|_| bad())?;
    if payload.len() > 16 * 1024 {
        return Err(bad());
    }
    let value: Value = serde_json::from_slice(&payload).map_err(|_| bad())?;
    let expected = serde_json::json!({
        "format":"pishoo-publication/1", "registry":super::store::STORE_NAME,
        "registry_owner_hash":super::store::STORE_OWNER,
        "author":metadata["author"], "name":metadata["name"], "version":metadata["version"],
        "package_sha256":metadata["package_sha256"], "size":metadata["size"],
        "author_owner_hash":metadata["author_owner_hash"],
        "leaf_fingerprint_sha256":metadata["signature"]["leaf_fingerprint_sha256"],
        "issuer_id":metadata["signature"]["issuer_id"], "verified_at":at
    });
    if value != expected {
        return Err(bad());
    }
    let chain = receipt["certificates"]
        .as_array()
        .filter(|c| (2..=3).contains(&c.len()))
        .ok_or_else(bad)?
        .iter()
        .map(|c| {
            STANDARD
                .decode(c.as_str().ok_or_else(bad)?)
                .map(qtls::CertificateDer::from)
                .map_err(|_| bad())
        })
        .collect::<Result<Vec<_>>>()?;
    if chain.len() == 3 && chain[2].as_ref() != root {
        return Err(bad());
    }
    let root = qtls::CertificateDer::from(root);
    let anchor = webpki::anchor_from_trusted_cert(&root).map_err(|_| bad())?;
    let leaf = webpki::EndEntityCert::try_from(&chain[0]).map_err(|_| bad())?;
    leaf.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &chain[1..2],
        qtls::UnixTime::since_unix_epoch(Duration::from_secs(at.try_into().map_err(|_| bad())?)),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|_| bad())?;
    leaf.verify_is_valid_for_subject_name(
        &qtls::ServerName::try_from(super::store::STORE_NAME).map_err(|_| bad())?,
    )
    .map_err(|_| bad())?;
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(&chain)
        .map_err(|_| bad())?;
    if ski.owner_hash().as_str() != super::store::STORE_OWNER {
        return Err(bad());
    }
    let (rest, cert) = x509_parser::parse_x509_certificate(chain[0].as_ref()).map_err(|_| bad())?;
    if !rest.is_empty() {
        return Err(bad());
    }
    let signature = STANDARD
        .decode(receipt["signature"].as_str().ok_or_else(bad)?)
        .map_err(|_| bad())?;
    let mut input = b"pishoo-publication-receipt-v1\0".to_vec();
    input.extend_from_slice(&payload);
    if !dhttp_identity::identity::verify_signature(cert.public_key().raw.into(), &input, &signature)
        .map_err(|_| bad())?
    {
        return Err(bad());
    }
    Ok(())
}

/// Optional issuer-signed CRLs are imported independently of package operations.
/// No list means no claim about current revocation, never an online lookup.
pub(super) fn check_revocations(
    files: &super::PackageFiles,
    db: &Connection,
    supplied: Option<&str>,
    now: i64,
) -> Result<()> {
    verify_revocations(files, db, supplied, now, true)
}

pub(super) fn inspect_revocations(
    files: &super::PackageFiles,
    db: &Connection,
    supplied: Option<&str>,
    now: i64,
) -> Result<()> {
    verify_revocations(files, db, supplied, now, false)
}

fn verify_revocations(
    files: &super::PackageFiles,
    db: &Connection,
    supplied: Option<&str>,
    now: i64,
    persist: bool,
) -> Result<()> {
    let chain = certificates(files)?;
    let issuer_id = format!("{:x}", Sha256::digest(chain[1].as_ref()));
    let cached: Option<Vec<u8>> = db
        .query_row(
            "SELECT crl_der FROM code_signing_crl WHERE issuer_id=?1",
            [&issuer_id],
            |row| row.get(0),
        )
        .optional()?;
    let incoming = supplied
        .map(|s| {
            STANDARD.decode(s).map_err(|_| {
                policy(
                    "signing_revocation_list_invalid",
                    http::StatusCode::UNPROCESSABLE_ENTITY,
                )
            })
        })
        .transpose()?;
    // Authenticate both snapshots before comparing their monotonic CRL numbers.
    let old = cached
        .as_deref()
        .map(|b| validate_crl(b, &chain, now, false))
        .transpose()?;
    let new = incoming
        .as_deref()
        .map(|b| validate_crl(b, &chain, now, false))
        .transpose()?;
    let selected = match (&old, &new) {
        (Some(old), Some(new)) if old >= new => cached.as_deref(),
        (_, Some(_)) => incoming.as_deref(),
        _ => cached.as_deref(),
    };
    if let Some(bytes) = selected {
        if persist && new > old {
            db.execute(
                "INSERT INTO code_signing_crl (issuer_id,crl_der,updated_at) VALUES (?1,?2,?3)
                 ON CONFLICT(issuer_id) DO UPDATE SET crl_der=excluded.crl_der,updated_at=excluded.updated_at",
                params![issuer_id, bytes, now],
            )?;
        }
        validate_crl(bytes, &chain, now, true)?;
    }
    Ok(())
}

fn validate_crl(
    bytes: &[u8],
    chain: &[qtls::CertificateDer<'_>],
    now: i64,
    enforce: bool,
) -> Result<Vec<u8>> {
    use x509_parser::prelude::FromDer;
    let bad = || {
        policy(
            "signing_revocation_list_invalid",
            http::StatusCode::UNPROCESSABLE_ENTITY,
        )
    };
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(bad());
    }
    let (rest, crl) = x509_parser::revocation_list::CertificateRevocationList::from_der(bytes)
        .map_err(|_| bad())?;
    let (_, issuer) = x509_parser::parse_x509_certificate(chain[1].as_ref()).map_err(|_| bad())?;
    let (_, leaf) = x509_parser::parse_x509_certificate(chain[0].as_ref()).map_err(|_| bad())?;
    if !rest.is_empty()
        || crl.issuer() != issuer.subject()
        || issuer
            .key_usage()
            .map_err(|_| bad())?
            .is_none_or(|ku| !ku.value.crl_sign())
        || crl.signature_algorithm.algorithm.to_id_string() != "1.2.840.10045.4.3.3"
        || crl.tbs_cert_list.signature != crl.signature_algorithm
        || crl.tbs_cert_list.extensions_map().is_err()
        || crl.extensions().iter().any(|e| e.critical)
        || crl
            .iter_revoked_certificates()
            .any(|e| e.extensions().iter().any(|x| x.critical))
        || !dhttp_identity::identity::verify_signature(
            issuer.public_key().raw.into(),
            crl.tbs_cert_list.as_ref(),
            crl.signature_value.data.as_ref(),
        )
        .map_err(|_| bad())?
    {
        return Err(bad());
    }
    let number = crl.crl_number().ok_or_else(bad)?.to_bytes_be();
    // Length first makes byte-wise comparison a numeric comparison.
    if number.len() > 20 {
        return Err(bad());
    }
    let mut ordered = vec![number.len() as u8];
    ordered.extend(number);
    if enforce {
        // Known revocations remain denied even when the list has expired.
        if crl
            .iter_revoked_certificates()
            .any(|e| e.raw_serial() == leaf.raw_serial())
        {
            return Err(policy(
                "signing_certificate_revoked",
                http::StatusCode::FORBIDDEN,
            ));
        }
        let start = crl.last_update().timestamp();
        if start > now
            || crl
                .next_update()
                .is_none_or(|t| t.timestamp() <= now || t.timestamp() <= start)
        {
            return Err(policy(
                "signing_revocation_list_stale",
                http::StatusCode::SERVICE_UNAVAILABLE,
            ));
        }
    }
    Ok(ordered)
}

#[cfg(test)]
#[path = "../../tests/unit/package/signing/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/common/package_signing.rs"]
pub(super) mod test_support;
