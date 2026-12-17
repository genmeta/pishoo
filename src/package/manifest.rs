use std::collections::HashSet;

use wasmparser::{Parser, Payload};

use crate::{Error, Result};

pub fn validate_lib(bytes: &[u8]) -> Result<oas3::OpenApiV3Spec> {
    component_metadata(bytes, ComponentSource::Standalone).map(|(api, _)| api)
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum ComponentSource {
    /// An independent component may carry its own final signature.
    Standalone,
    /// The signed WAZ is the only signature authority.
    Archive,
    /// Cold load of an already authenticated installation.
    Installed,
}

pub(crate) fn component_metadata(
    bytes: &[u8],
    source: ComponentSource,
) -> Result<(oas3::OpenApiV3Spec, Option<String>)> {
    let (document, versions) = sections(bytes, source)?;
    let api = validate_openapi(document)?;
    let versions = database_versions(versions, &api.info.version)?;
    Ok((api, versions))
}

pub(super) fn database_versions(raw: Option<&str>, version: &str) -> Result<Option<String>> {
    if let Some(raw) = raw
        && !super::version::satisfies(version, raw)
    {
        return Err(Error::InvalidComponent(format!(
            "invalid pishoo:db-lib-versions requirement for Lib {version}"
        )));
    }
    Ok(raw.map(str::to_owned))
}

pub(super) fn sections(bytes: &[u8], source: ComponentSource) -> Result<(&[u8], Option<&str>)> {
    let invalid = |s: &str| Error::InvalidComponent(s.into());
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(invalid("component exceeds 64 MiB"));
    }
    if source != ComponentSource::Installed && !Parser::is_component(bytes) {
        return Err(invalid(match source {
            ComponentSource::Archive => "backend must be a WASM component",
            _ => "lib.wasm must be a component",
        }));
    }
    let mut document = None;
    let mut versions = None;
    let mut depth = 0;
    let mut section_end = 8;
    let mut signature = None;
    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|e| {
            if source == ComponentSource::Archive {
                invalid("malformed backend")
            } else {
                Error::InvalidComponent(e.to_string())
            }
        })?;
        let start = section_end;
        if depth == 0
            && let Some((_, range)) = payload.as_section()
        {
            section_end = range.end as usize;
        }
        match payload {
            Payload::ModuleSection { .. } | Payload::ComponentSection { .. } => depth += 1,
            Payload::End(_) if depth > 0 => depth -= 1,
            // Rust's link_section lives in the component's core module.
            // Accept one declaration across the whole signed component.
            Payload::CustomSection(section) if section.name() == "pishoo:db-lib-versions" => {
                if versions.is_some() || section.data().len() > 256 {
                    return Err(invalid("duplicate or oversized pishoo:db-lib-versions"));
                }
                versions = Some(
                    std::str::from_utf8(section.data())
                        .map_err(|_| invalid("invalid pishoo:db-lib-versions encoding"))?,
                );
            }
            Payload::CustomSection(section) if section.name() == "pishoo:openapi" => {
                if source == ComponentSource::Standalone && depth != 0 {
                    continue;
                }
                if depth != 0 {
                    return Err(invalid("OpenAPI must be a top-level section"));
                }
                if document.is_some() {
                    return Err(invalid("duplicate pishoo:openapi section"));
                }
                if section.data().len() > 1024 * 1024 {
                    return Err(invalid("OpenAPI exceeds 1 MiB"));
                }
                document = Some(section.data());
            }
            Payload::CustomSection(section)
                if section.name() == "pishoo:signature" && source != ComponentSource::Installed =>
            {
                if source == ComponentSource::Archive {
                    return Err(invalid(
                        "backend must not embed a second publisher signature",
                    ));
                }
                if depth != 0
                    || signature.is_some()
                    || section.range().end as usize != bytes.len()
                    || section.data().len() > 64 * 1024
                {
                    return Err(invalid("signature must be a unique bounded final section"));
                }
                signature = Some((start, section.data()));
            }
            _ => {}
        }
    }
    let document = document.ok_or_else(|| {
        invalid(if source == ComponentSource::Archive {
            "missing embedded OpenAPI"
        } else {
            "missing pishoo:openapi section"
        })
    })?;
    if let Some((signed_end, envelope)) = signature {
        verify_component_signature(bytes, signed_end, envelope, document)?;
    }
    Ok((document, versions))
}

/// Validate an independent OpenAPI document without requiring a WASM section.
pub fn validate_openapi(bytes: &[u8]) -> Result<oas3::OpenApiV3Spec> {
    let invalid = |s: &str| Error::InvalidComponent(s.into());
    if bytes.len() > 1024 * 1024 {
        return Err(invalid("OpenAPI exceeds 1 MiB"));
    }
    let openapi: oas3::OpenApiV3Spec =
        serde_json::from_slice(bytes).map_err(|e| Error::InvalidComponent(e.to_string()))?;
    if !openapi.openapi.starts_with("3.1.") {
        return Err(invalid("only OpenAPI 3.1.x is supported"));
    }
    let paths = openapi
        .paths
        .as_ref()
        .ok_or_else(|| invalid("missing OpenAPI paths"))?;
    let mut ids = HashSet::new();
    let mut declared = Vec::<&str>::new();
    for (path, item) in paths {
        // These paths are relative to the authenticated package's mount.
        // Native namespace checks require that publisher, supplied at install.
        if !valid_path(path) {
            return Err(invalid("unsupported API path"));
        }
        if declared.iter().any(|other| {
            api_paths_overlap(other, path)
                && !more_specific(other, path)
                && !more_specific(path, other)
        }) {
            return Err(invalid("overlapping API paths"));
        }
        declared.push(path);
        if item.reference.is_some() {
            return Err(invalid("path-level references are unsupported"));
        }
        for (_, operation) in item.methods() {
            if let Some(id) = &operation.operation_id
                && !ids.insert(id)
            {
                return Err(invalid("duplicate operationId"));
            }
        }
    }
    Ok(openapi)
}

// Historical certificates authenticate signed bytes here. Online store
// installation additionally authenticates the publishing proof through the
// pinned store; startup does not apply today's expiry to an old release.
fn verify_component_signature(
    bytes: &[u8],
    signed_end: usize,
    envelope: &[u8],
    document: &[u8],
) -> Result<()> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};
    let invalid = |message: &str| Error::InvalidComponent(message.into());
    let envelope: serde_json::Value =
        serde_json::from_slice(envelope).map_err(|_| invalid("invalid signature envelope"))?;
    if envelope.as_object().is_none_or(|object| object.len() != 3)
        || envelope["version"].as_u64() != Some(1)
    {
        return Err(invalid("unsupported signature envelope"));
    }
    let certificates = envelope["certificates"]
        .as_array()
        .filter(|values| !values.is_empty())
        .ok_or_else(|| invalid("missing signer certificates"))?;
    let certificates = certificates
        .iter()
        .map(|value| {
            STANDARD
                .decode(
                    value
                        .as_str()
                        .ok_or_else(|| invalid("invalid signer certificate"))?,
                )
                .map(qtls::CertificateDer::from)
                .map_err(|_| invalid("invalid signer certificate encoding"))
        })
        .collect::<Result<Vec<_>>>()?;
    let (remaining, certificate) = x509_parser::parse_x509_certificate(certificates[0].as_ref())
        .map_err(|_| invalid("invalid signer certificate"))?;
    if !remaining.is_empty() {
        return Err(invalid("trailing signer certificate data"));
    }
    let document: serde_json::Value =
        serde_json::from_slice(document).map_err(|_| invalid("invalid signed OpenAPI"))?;
    let publisher = document["x-pishoo"]["publisher"]
        .as_str()
        .filter(|name| crate::identity::normalize_name(name).as_deref() == Some(*name))
        .ok_or_else(|| invalid("invalid signed publisher"))?;
    dhttp_identity::identity::extract_dhttp_subject_key_identifier(&certificates)
        .map_err(|_| invalid("invalid signer owner_hash"))?;
    if certificate.subject_alternative_name().map_err(|_| invalid("invalid signer names"))?
        .is_none_or(|names| !names.value.general_names.iter().any(|name| {
            matches!(name, x509_parser::extensions::GeneralName::DNSName(name) if *name == publisher)
        }))
    {
        return Err(invalid("signer certificate and publisher disagree"));
    }
    let signature = STANDARD
        .decode(
            envelope["signature"]
                .as_str()
                .ok_or_else(|| invalid("missing signature"))?,
        )
        .map_err(|_| invalid("invalid signature encoding"))?;
    if signature.is_empty() || signature.len() > 8192 {
        return Err(invalid("invalid signature size"));
    }
    let mut input = b"pishoo-lib-signature-v1\0".to_vec();
    input.extend_from_slice(&Sha256::digest(&bytes[..signed_end]));
    if !dhttp_identity::identity::verify_signature(
        certificate.public_key().raw.into(),
        &input,
        &signature,
    )
    .map_err(|_| invalid("unsupported publisher signing key"))?
    {
        return Err(invalid("publisher signature verification failed"));
    }
    Ok(())
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.contains(['?', '#', '%', '\\'])
        && !path.split('/').any(|p| p == "." || p == "..")
        && !path.chars().any(|c| c.is_whitespace() || c.is_control())
        && !path
            .trim_start_matches('/')
            .split('/')
            .next()
            .unwrap_or("")
            .contains(['{', '}'])
        && {
            let mut names = HashSet::new();
            path.split('/').all(|segment| {
                if !segment.contains(['{', '}']) {
                    return true;
                }
                let Some(name) = segment.strip_prefix('{').and_then(|v| v.strip_suffix('}')) else {
                    return false;
                };
                !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && names.insert(name)
            })
        }
}

// Within one provider a narrower template may coexist with its strict
// superset. Intersections where each side fixes a different segment remain
// ambiguous, even if one side happens to have more literal segments overall.
fn more_specific(narrow: &str, broad: &str) -> bool {
    let mut strict = false;
    for (left, right) in narrow.split('/').zip(broad.split('/')) {
        if left.starts_with('{') && !right.starts_with('{') {
            return false;
        }
        strict |= !left.starts_with('{') && right.starts_with('{');
    }
    strict
}

/// Parameters consume one nonempty path segment, never a subtree.
pub(crate) fn api_path_matches(pattern: &str, path: &str) -> bool {
    let mut target = path.split('/');
    for segment in pattern.split('/') {
        let Some(actual) = target.next() else {
            return false;
        };
        if segment.starts_with('{') {
            if actual.is_empty() || matches!(actual, "." | "..") {
                return false;
            }
        } else if segment != actual {
            return false;
        }
    }
    target.next().is_none()
}
/// Reject intersecting declarations before installing two providers.
pub(crate) fn api_paths_overlap(left: &str, right: &str) -> bool {
    let mut right = right.split('/');
    for left in left.split('/') {
        let Some(right) = right.next() else {
            return false;
        };
        if left == right {
            continue;
        }
        if left.is_empty() || right.is_empty() {
            return false;
        }
        if !left.starts_with('{') && !right.starts_with('{') {
            return false;
        }
    }
    right.next().is_none()
}
