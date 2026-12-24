//! Host capabilities backed by authenticated invocation context.
use super::StoreData;

pub(super) mod credentials;
pub(super) mod db;
pub(super) mod dial;
pub(super) mod files;
mod http;
pub(super) mod target;
pub(super) mod transport;

pub(super) mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "guest",
        with: {
            "wasi:io/error": wasmtime_wasi::p2::bindings::io::error,
            "wasi:io/poll": wasmtime_wasi::p2::bindings::io::poll,
            "wasi:io/streams": wasmtime_wasi::p2::bindings::io::streams,
            "pishoo:host/db.transaction": super::db::Transaction,
            "pishoo:host/fs.file": super::files::FileHandle,
        },
        imports: { default: async },
    });
}

use bindings::pishoo::host::{
    identity::{self, Context},
    signatures::{self, Algorithm, SignError, Signature, VerifyError},
};
use dhttp_identity::identity::{extract_dhttp_subject_key_identifier, verify_signature};
use x509_parser::{
    oid_registry::{
        OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_PKCS1_RSAENCRYPTION,
        OID_SIG_ED25519,
    },
    prelude::FromDer,
    x509::SubjectPublicKeyInfo,
};

const MAX_INPUT: usize = 1024 * 1024;
const MAX_SIGNATURE: usize = 8192;

impl identity::Host for StoreData {
    async fn current(&mut self) -> Context {
        self.identity.clone()
    }
}

fn valid_domain(domain: &str) -> bool {
    (1..=64).contains(&domain.len())
        && domain.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}

fn transcript(namespace: &str, domain: &str, data: &[u8]) -> Vec<u8> {
    [
        b"pishoo.sig.v1\0".as_slice(),
        namespace.as_bytes(),
        b"\0",
        domain.as_bytes(),
        b"\0",
        &(data.len() as u64).to_be_bytes(),
        data,
    ]
    .concat()
}

fn algorithm(spki: &[u8]) -> Option<(Algorithm, qtls::SignatureScheme)> {
    use qtls::SignatureScheme;
    let (rest, spki) = SubjectPublicKeyInfo::from_der(spki).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let oid = spki.algorithm.algorithm;
    if oid == OID_PKCS1_RSAENCRYPTION {
        Some((Algorithm::RsaPssSha512, SignatureScheme::RSA_PSS_SHA512))
    } else if oid == OID_SIG_ED25519 {
        Some((Algorithm::Ed25519, SignatureScheme::ED25519))
    } else if oid == OID_KEY_TYPE_EC_PUBLIC_KEY {
        let curve = spki.algorithm.parameters.as_ref()?.as_oid().ok()?;
        if curve == OID_EC_P256 {
            Some((
                Algorithm::EcdsaP256Sha256,
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ))
        } else if curve == OID_NIST_EC_P384 {
            Some((
                Algorithm::EcdsaP384Sha384,
                SignatureScheme::ECDSA_NISTP384_SHA384,
            ))
        } else {
            None
        }
    } else {
        None
    }
}

impl signatures::Host for StoreData {
    async fn sign(&mut self, domain: String, data: Vec<u8>) -> Result<Signature, SignError> {
        if !valid_domain(&domain) {
            return Err(SignError::InvalidDomain(
                "expected 1–64 characters in [a-z0-9._-]".into(),
            ));
        }
        if data.len() > MAX_INPUT {
            return Err(SignError::InputTooLarge);
        }
        let ski = extract_dhttp_subject_key_identifier(self.local.certificates())
            .map_err(|error| SignError::Failed(error.to_string()))?;
        let (algorithm, scheme) = algorithm(self.local.public_key().as_ref())
            .ok_or_else(|| SignError::Failed("unsupported signing key".into()))?;
        let bytes = self
            .local
            .sign(scheme, &transcript(&self.namespace, &domain, &data))
            .map_err(|error| SignError::Failed(error.to_string()))?;
        if bytes.len() > MAX_SIGNATURE {
            return Err(SignError::Failed("signature exceeds host limit".into()));
        }
        Ok(Signature {
            algorithm,
            signer: self.identity.local.clone(),
            key_sequence: u64::from(ski.chain().sequence().get()),
            bytes,
        })
    }

    async fn verify(
        &mut self,
        domain: String,
        data: Vec<u8>,
        signature: Signature,
    ) -> Result<(), VerifyError> {
        if !valid_domain(&domain) {
            return Err(VerifyError::InvalidDomain(
                "expected 1–64 characters in [a-z0-9._-]".into(),
            ));
        }
        if data.len() > MAX_INPUT || signature.bytes.len() > MAX_SIGNATURE {
            return Err(VerifyError::InputTooLarge);
        }
        let name = crate::identity::normalize_name(&signature.signer.name)
            .ok_or(VerifyError::SignerNotPresent)?;
        let subject = signature.signer.subject.as_str();
        let matches = |certificates: &[qtls::CertificateDer<'_>]| {
            extract_dhttp_subject_key_identifier(certificates)
                .ok()
                .filter(|ski| ski.owner_hash().as_str() == subject)
        };
        let (ski, key) = (self.identity.local.name == name)
            .then(|| matches(self.local.certificates()).map(|ski| (ski, self.local.public_key())))
            .flatten()
            .or_else(|| {
                self.remote
                    .as_ref()
                    .filter(|remote| {
                        crate::identity::normalize_name(remote.name()).as_deref() == Some(&name)
                    })
                    .and_then(|remote| {
                        matches(remote.certificates()).map(|ski| (ski, remote.public_key()))
                    })
            })
            .ok_or(VerifyError::SignerNotPresent)?;
        if u64::from(ski.chain().sequence().get()) != signature.key_sequence
            || !algorithm(key.as_ref()).is_some_and(|(algorithm, _)| {
                std::mem::discriminant(&algorithm) == std::mem::discriminant(&signature.algorithm)
            })
            || !verify_signature(
                key.as_ref().into(),
                &transcript(&self.namespace, &domain, &data),
                &signature.bytes,
            )
            .unwrap_or(false)
        {
            return Err(VerifyError::InvalidSignature);
        }
        Ok(())
    }
}
