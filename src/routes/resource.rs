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
    if raw.contains('#') {
        return Err(invalid());
    }
    let mut output = String::with_capacity(raw.len());
    for byte in percent_encoding::percent_decode_str(raw) {
        match byte {
            b'#' => output.push_str("%23"),
            b if b.is_ascii_alphanumeric() || b"-._~".contains(&b) => output.push(b as char),
            _ => return Err(invalid()),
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
    const ESCAPED: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    Ok(percent_encoding::utf8_percent_encode(&name, ESCAPED).to_string())
}

pub(crate) fn conversation(value: &str, reserved: &[&str]) -> Result<String> {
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
                && matches!(parts[1].as_str(), "profile" | "member")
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

fn rule_path(raw: &str) -> Result<String> {
    if !raw.starts_with('/') {
        return Err(invalid());
    }
    if raw.contains(['{', '}']) {
        let mut checked = raw.to_owned();
        for token in [
            "own_group",
            "peer_group",
            "member",
            "file",
            "owner",
            "peer",
            "caller",
        ] {
            checked = checked.replace(&format!("{{{token}}}"), "bound");
        }
        if checked.contains(['{', '}'])
            || checked.contains("//")
            || checked.split('/').any(|p| matches!(p, "." | ".."))
        {
            return Err(invalid());
        }
        return Ok(raw.to_owned());
    }
    canonical(raw)
}

// Canonicalize concrete paths at rule creation and deletion as well as at use.
pub(super) async fn rule_target(request: &mut Request<AxumBody>) -> Result<()> {
    if request.uri().path() == "/std/acl/access"
        && let Some(query) = request.uri().query()
    {
        let mut params = form_urlencoded::Serializer::new(String::new());
        for (k, v) in form_urlencoded::parse(query.as_bytes()) {
            if k == "api" {
                params.append_pair(&k, &rule_path(&v)?);
            } else {
                params.append_pair(&k, &v);
            }
        }
        let mut parts = request.uri().clone().into_parts();
        parts.path_and_query = Some(
            format!("/std/acl/access?{}", params.finish())
                .parse()
                .map_err(|_| invalid())?,
        );
        *request.uri_mut() = http::Uri::from_parts(parts).map_err(|_| invalid())?;
    } else if request.uri().path() == "/std/acl/allow"
        && matches!(*request.method(), Method::PATCH | Method::DELETE)
    {
        let body = std::mem::replace(request.body_mut(), AxumBody::empty());
        let bytes = axum::body::to_bytes(body, 65536)
            .await
            .map_err(|_| Error::BadRequest("invalid bounded request body".into()))?;
        let mut doc: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::BadRequest("invalid JSON".into()))?;
        if let Some(raw) = doc["api"].as_str() {
            let path = rule_path(raw)?;
            if path != raw {
                doc["api"] = path.into();
                let bytes = serde_json::to_vec(&doc).map_err(|_| invalid())?;
                request.headers_mut().remove(header::CONTENT_LENGTH);
                *request.body_mut() = AxumBody::from(bytes);
                return Ok(());
            }
        }
        *request.body_mut() = AxumBody::from(bytes);
    }
    Ok(())
}
