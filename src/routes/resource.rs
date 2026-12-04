//! Canonical wire paths shared by routing and per-request authorization.
use super::*;

pub(super) const CONTACT: &str = "/std/contact";
pub(super) const MESSAGE: &str = "/std/comm/message";
pub(super) const GROUP: &str = "/std/comm/group";

pub(super) fn invalid() -> Error {
    Error::BadRequest("invalid communication resource path".into())
}

pub(crate) fn identity_segment(raw: &str, reserved: &[&str]) -> Result<String> {
    let raw = raw.to_ascii_lowercase();
    let short = raw
        .strip_suffix(".dhttp.net")
        .or_else(|| raw.strip_suffix('~'))
        .unwrap_or(&raw);
    if short.ends_with(".dhttp.net")
        || short.len() + 10 > 253
        || !short.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
    {
        return Err(invalid());
    }
    Ok(if reserved.contains(&short) {
        format!("{short}.dhttp.net")
    } else {
        short.to_owned()
    })
}

pub(super) fn segment(raw: &str) -> Result<String> {
    let mut bytes = raw.bytes();
    let mut output = String::with_capacity(raw.len());
    while let Some(byte) = bytes.next() {
        let decoded = if byte == b'%' {
            let hex = |c: Option<u8>| c.and_then(|c| (c as char).to_digit(16)).ok_or_else(invalid);
            (hex(bytes.next())? * 16 + hex(bytes.next())?) as u8
        } else {
            byte
        };
        if decoded == b'#' && byte == b'%' {
            output.push_str("%23");
        } else if decoded.is_ascii_alphanumeric() || b"-._~".contains(&decoded) {
            output.push(decoded as char);
        } else {
            return Err(invalid());
        }
    }
    if output.is_empty() || matches!(output.as_str(), "." | "..") {
        return Err(invalid());
    }
    Ok(output)
}

fn file_segment(raw: &str) -> Result<String> {
    let name = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| invalid())?;
    if name.is_empty()
        || name.len() > 255
        || matches!(name.as_ref(), "." | "..")
        || name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\'))
    {
        return Err(invalid());
    }
    let mut encoded = String::with_capacity(raw.len());
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write;
            write!(&mut encoded, "%{byte:02X}").unwrap();
        }
    }
    Ok(encoded)
}

pub(super) fn conversation(value: &str, reserved: &[&str]) -> Result<String> {
    if let Some((host, topic)) = value.split_once("~%23") {
        if topic.is_empty()
            || topic.len() > 80
            || matches!(topic, "." | "..")
            || !topic
                .bytes()
                .all(|v| v.is_ascii_lowercase() || v.is_ascii_digit() || b"._-".contains(&v))
        {
            return Err(invalid());
        }
        return Ok(format!("{}~%23{topic}", identity_segment(host, &[])?));
    }
    identity_segment(value, reserved)
}

pub(crate) fn canonical(path: &str) -> Result<String> {
    // Walk forwarding hops iteratively so input length cannot grow the stack.
    let mut prefix = String::new();
    let mut inner = path;
    while let Some(tail) = inner.strip_prefix(super::DHTTP_PREFIX) {
        let (target, suffix) = tail.split_once('/').unwrap_or((tail, ""));
        if target.is_empty() {
            if tail.is_empty() {
                return Ok(format!("{prefix}/std/forward"));
            }
            return Err(invalid());
        }
        prefix.push_str(super::DHTTP_PREFIX);
        prefix.push_str(&super::outbound::target_authority(target)?);
        inner = &tail[target.len()..];
        if suffix.is_empty() {
            return Ok(prefix);
        }
    }
    if let Some(tail) = inner.strip_prefix("/std/acl/rules/")
        && let Some((grantee, tail)) = tail.split_once('/')
        && let Some((method, resource)) = tail.split_once('/')
    {
        let resource = format!("/{resource}");
        if resource.starts_with("/std/acl/rules/") {
            return Err(invalid());
        }
        let resource = if resource.contains("%7B") {
            // Scoped source IDs returned by the policy API use these fixed tokens.
            // Treat a template as a policy address, never as a business resource.
            let mut checked = resource.clone();
            for token in [
                "own_group",
                "peer_group",
                "member",
                "file",
                "owner",
                "peer",
                "caller",
            ] {
                checked = checked.replace(&format!("%7B{token}%7D"), "bound");
            }
            if checked.contains("%7B")
                || checked.contains("%7D")
                || checked.contains("//")
                || checked.split('/').any(|p| matches!(p, "." | ".."))
            {
                return Err(invalid());
            }
            resource
        } else {
            canonical(&resource)?
        };
        return Ok(format!(
            "{prefix}/std/acl/rules/{grantee}/{method}{}",
            resource.trim_end_matches('/')
        ));
    }
    let path = inner;
    let Some((base, tail)) = [CONTACT, MESSAGE, GROUP].into_iter().find_map(|base| {
        path.strip_prefix(base)
            .filter(|s| s.is_empty() || s.starts_with('/'))
            .map(|s| (base, s))
    }) else {
        return Ok(format!("{prefix}{path}"));
    };
    if tail.contains("//") {
        return Err(invalid());
    }
    let tail = tail.trim_matches('/');
    if tail.is_empty() {
        return Ok(format!("{prefix}{base}"));
    }
    let raw: Vec<_> = tail.split('/').collect();
    let mut parts: Vec<_> = raw
        .iter()
        .enumerate()
        .map(|(index, part)| {
            if base == MESSAGE && raw.len() == 3 && raw[1] == "file" && index == 2 {
                file_segment(part)
            } else {
                segment(part)
            }
        })
        .collect::<Result<_>>()?;
    match base {
        MESSAGE if !matches!(parts[0].as_str(), "list" | "history") => {
            parts[0] = conversation(&parts[0], &["list", "history"])?
        }
        CONTACT if !matches!(parts[0].as_str(), "list" | "requests" | "bindings") => {
            parts[0] = conversation(&parts[0], &["list", "requests", "bindings"])?
        }
        GROUP => {
            if parts[0].contains("%23") {
                parts[0] = conversation(&parts[0], &[])?;
            }
            if parts.len() >= 3
                && matches!(
                    parts[1].as_str(),
                    "profile" | "member" | "membership" | "requests" | "invitations" | "leaves"
                )
                && (parts[2] != "list" || parts[1] == "profile")
            {
                parts[2] = identity_segment(
                    &parts[2],
                    if parts[0].contains("~%23") {
                        &["list"]
                    } else {
                        &[]
                    },
                )?;
            }
        }
        _ => (),
    }
    Ok(format!("{prefix}{base}/{}", parts.join("/")))
}

pub(super) fn normalize_uri(uri: &http::Uri) -> Result<http::Uri> {
    let path = canonical(uri.path())?;
    if uri.path() == path {
        return Ok(uri.clone());
    }
    let mut parts = uri.clone().into_parts();
    let target = match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path,
    };
    parts.path_and_query = Some(target.parse().map_err(|_| invalid())?);
    http::Uri::from_parts(parts).map_err(|_| invalid())
}
