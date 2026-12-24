//! The URI and the selected release's addressing mode are the only inputs.
//! No policy lookup, name resolution, or connection attempt happens here.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dhttp_identity::{certificate::CertificateSequence, name::DhttpName};
use http::{Uri, uri::Scheme};
use jade_waz::archive::{Network, network_domain};
use wasmtime_wasi_http::Error as HttpError;

use HttpError::HttpRequestUriInvalid as Invalid;

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) enum Host {
    Domain(String),
    Ip(IpAddr),
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(in crate::sandbox) struct Origin {
    pub scheme: Scheme,
    pub host: Host,
    pub port: u16,
}

#[derive(Debug, PartialEq)]
pub(in crate::sandbox) enum Target {
    Local(Option<CertificateSequence>),
    Peer(String, Option<CertificateSequence>),
    Http(Origin),
}

fn sequence(raw: &str) -> Result<CertificateSequence, HttpError> {
    raw.parse::<u64>()
        .ok()
        .and_then(|n| CertificateSequence::try_from(n).ok())
        .ok_or(Invalid)
}

fn identity(
    name: &str,
    local: &str,
    seq: Option<CertificateSequence>,
) -> Result<Target, HttpError> {
    let name = crate::identity::normalize_name(name).ok_or(Invalid)?;
    Ok(if name == local {
        Target::Local(seq)
    } else {
        Target::Peer(name, seq)
    })
}

pub(in crate::sandbox) fn classify(
    uri: &Uri,
    mode: &Network,
    local: &str,
) -> Result<Target, HttpError> {
    if mode == &Network::Legacy && uri.scheme() != Some(&Scheme::HTTPS) {
        return Err(HttpError::HttpRequestDenied);
    }
    let authority = uri.authority().ok_or(Invalid)?;
    if authority.as_str().contains('@') {
        return Err(Invalid);
    }
    let host = authority.host();
    // Authority::port() collapses an invalid or >u16 sequence into absence.
    // Keep the original digits (including :443) until the target is known.
    let number = match &authority.as_str()[host.len()..] {
        "" => None,
        tail => Some(
            tail.strip_prefix(':')
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .ok_or(Invalid)?,
        ),
    };
    if mode == &Network::Legacy {
        let name = if host == "~" {
            local.to_owned()
        } else {
            host.replace('~', DhttpName::SUFFIX)
        };
        return identity(&name, local, number.map(sequence).transpose()?);
    }

    let scheme = uri
        .scheme()
        .filter(|s| **s == Scheme::HTTPS || **s == Scheme::HTTP)
        .ok_or(Invalid)?;
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if name == "dhttp.net" || name.ends_with('.') {
        return Err(Invalid);
    }
    if name.contains('~') || name.ends_with(DhttpName::SUFFIX) {
        if scheme != &Scheme::HTTPS || host.ends_with("~.") {
            return Err(Invalid);
        }
        let seq = number.map(sequence).transpose()?;
        if name == "~" {
            return Ok(Target::Local(seq));
        }
        let short = name
            .strip_suffix('~')
            .or_else(|| name.strip_suffix(DhttpName::SUFFIX))
            .ok_or(Invalid)?;
        if short.is_empty()
            || short.contains('~')
            || short.ends_with('.')
            || short == "dhttp.net"
            || short.ends_with(DhttpName::SUFFIX)
        {
            return Err(Invalid);
        }
        return identity(short, local, seq);
    }

    let port = match number {
        Some(raw) => raw.parse::<u16>().ok().filter(|n| *n != 0).ok_or(Invalid)?,
        None if scheme == &Scheme::HTTPS => 443,
        None => 80,
    };
    let host = if let Some(literal) = host.strip_prefix('[') {
        let addr = literal
            .strip_suffix(']')
            .ok_or(Invalid)?
            .parse::<Ipv6Addr>()
            .map_err(|_| Invalid)?;
        Host::Ip(IpAddr::V6(addr).to_canonical())
    } else if let Ok(addr) = host.parse::<Ipv4Addr>() {
        Host::Ip(IpAddr::V4(addr))
    } else {
        // Use the declaration reader for IDNA, reserved names, label limits
        // and rejection of noncanonical numeric IP spellings.
        Host::Domain(network_domain(host).map_err(|_| Invalid)?)
    };
    Ok(Target::Http(Origin {
        scheme: scheme.clone(),
        host,
        port,
    }))
}
