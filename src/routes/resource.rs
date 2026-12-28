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
        } else if decoded == b'$' && byte == b'%' {
            output.push_str("%24");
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

pub(super) fn conversation(value: &str, reserved: &[&str]) -> Result<String> {
    if let Some((host, suffix)) = value.split_once("~%24") {
        let valid = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        let mut parts = suffix.split('.');
        if suffix.len() > 80
            || !valid(parts.next().unwrap_or_default())
            || parts.next().is_some_and(|s| !valid(s))
            || parts.next().is_some()
        {
            return Err(invalid());
        }
        return Ok(format!("{}~%24{suffix}", identity_segment(host, &[])?));
    }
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
    if let Some(tail) = inner.strip_prefix("/std/acl/rule/")
        && let Some((grantee, tail)) = tail.split_once('/')
        && let Some((method, resource)) = tail.split_once('/')
    {
        let resource = format!("/{resource}");
        if resource.starts_with("/std/acl/rule/") {
            return Err(invalid());
        }
        // Literal OpenAPI templates in rule-management URLs identify a saved
        // operation. A placeholder such as {conversation} is not a peer name.
        let resource = if resource.contains("%7B") && resource.contains("%7D") {
            resource
        } else {
            canonical(&resource)?
        };
        return Ok(format!(
            "{prefix}/std/acl/rule/{grantee}/{method}{}",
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
    let mut parts: Vec<_> = tail.split('/').map(segment).collect::<Result<_>>()?;
    // A Task can occur as a member only in a task group. A member
    // address must be the identity itself, never one of its topics.
    let task_member = base == GROUP
        && parts.len() == 3
        && parts[0].contains("~%24")
        && parts[1] == "member"
        && parts[2]
            .split_once("~%24")
            .is_some_and(|(_, slug)| !slug.contains('.'));
    if parts.iter().enumerate().any(|(i, p)| {
        p.contains("%24")
            && !(i == 0 && base != CONTACT && p.contains("~%24") || i == 2 && task_member)
    }) {
        return Err(invalid());
    }
    match base {
        MESSAGE if parts[0] != "list" => parts[0] = conversation(&parts[0], &["list"])?,
        CONTACT if !matches!(parts[0].as_str(), "list") => {
            parts[0] = conversation(&parts[0], &["list", "requests"])?
        }
        GROUP => {
            if parts[0].contains("%23") || parts[0].contains("%24") {
                parts[0] = conversation(&parts[0], &[])?;
            }
            if task_member {
                parts[2] = conversation(&parts[2], &[])?;
            } else if parts.len() >= 3 && parts[1] == "member" && parts[2] != "list" {
                parts[2] = identity_segment(
                    &parts[2],
                    if parts[0].contains("~%23") || parts[0].contains("~%24") {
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
    let path = uri.path();
    #[cfg(feature = "compat-wire")]
    let path = crate::compat::catalog_path(path);
    let path = canonical(path)?;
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
