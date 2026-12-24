//! One ordinary request, one checked origin. No HTTP redirect, proxy, or
//! credential handling here. A Location requires a separate policy decision.
use std::{
    collections::HashSet,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use http::{
    Method, Uri,
    uri::{PathAndQuery, Scheme},
};
use rustls::pki_types::ServerName;
use tokio::{
    net::{TcpStream, lookup_host},
    time::{Instant, timeout, timeout_at},
};
use wasmtime_wasi_http::{Error, Result};

use super::target::{Host, Origin};
use Error::{
    DestinationIpProhibited as Prohibited, HttpRequestDenied as Denied,
    HttpRequestUriInvalid as Invalid,
};
use address::{Range, canonical_socket};

mod address;

#[cfg(test)]
#[path = "../../../tests/unit/sandbox/host/dial_rotation.rs"]
mod rotation;

const MAX_AGE: Duration = Duration::from_secs(60);

pub(in crate::sandbox) fn validate_range(raw: &str) -> Result<()> {
    let range = Range::parse(raw)?;
    if let Range::Exact(ip) = range
        && !range.allows(ip)
    {
        return Err(Prohibited);
    }
    Ok(())
}

/// The unique, current decision from the host, after checking the actual
/// release, owner grants and any required credentials. Never guest input.
pub enum Policy<'a> {
    Default {
        domain: &'a str,
    },
    Restricted {
        origin: &'a Origin,
        address_range: &'a str,
        method: Option<&'a str>,
        path_prefix: Option<&'a str>,
    },
}

/// Origin comes from target::classify. Rebuild the wire URI from that origin
/// and the original resource, retaining query order, escaping and duplicates.
pub struct Checked {
    origin: Origin,
    range: Range,
    method: Method,
    uri: Uri,
}

impl Checked {
    pub fn new(
        origin: Origin,
        method: &Method,
        resource: &PathAndQuery,
        policy: Option<Policy<'_>>,
    ) -> Result<Self> {
        if method == Method::CONNECT {
            return Err(Error::HttpRequestMethodInvalid);
        }
        let prefix = match &policy {
            Some(Policy::Restricted { path_prefix, .. }) => *path_prefix,
            _ => None,
        };
        check_path(resource.path(), prefix)?;
        let range = match policy.ok_or(Denied)? {
            Policy::Default { domain }
                if origin.scheme == Scheme::HTTPS
                    && origin.port == 443
                    && matches!(&origin.host, Host::Domain(d) if d == domain) =>
            {
                Range::Public
            }
            Policy::Restricted {
                origin: expected,
                address_range,
                method: required,
                ..
            } if &origin == expected && required.is_none_or(|m| method.as_str() == m) => {
                Range::parse(address_range)?
            }
            _ => return Err(Denied),
        };
        let mut authority = match &origin.host {
            Host::Domain(name) => name.clone(),
            Host::Ip(ip) => {
                if range != Range::Exact(*ip) {
                    return Err(Denied);
                }
                match ip {
                    IpAddr::V4(addr) => addr.to_string(),
                    IpAddr::V6(addr) => format!("[{addr}]"),
                }
            }
        };
        let default_port = if origin.scheme == Scheme::HTTPS {
            443
        } else {
            80
        };
        if origin.port != default_port {
            authority.push_str(&format!(":{}", origin.port));
        }
        let uri = Uri::builder()
            .scheme(origin.scheme.clone())
            .authority(authority)
            .path_and_query(resource.clone())
            .build()
            .map_err(|_| Invalid)?;
        Ok(Self {
            origin,
            range,
            method: method.clone(),
            uri,
        })
    }

    pub fn method(&self) -> &Method {
        &self.method
    }

    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    /// Credential checks start from the same encoded path, without the query.
    pub fn path(&self) -> &str {
        self.uri.path()
    }

    pub fn server_name(&self) -> Result<ServerName<'static>> {
        if self.origin.scheme != Scheme::HTTPS {
            return Err(Denied);
        }
        match &self.origin.host {
            Host::Domain(name) => name.clone().try_into().map_err(|_| Invalid),
            Host::Ip(ip) => Ok((*ip).into()),
        }
    }

    pub async fn resolve(&self, resolver: &impl Resolver) -> Result<Candidates> {
        let port = self.origin.port;
        let (addresses, until) = match &self.origin.host {
            Host::Ip(ip) => (vec![SocketAddr::new(*ip, port)], None),
            Host::Domain(name) => {
                let answer =
                    resolver
                        .lookup(name, port)
                        .await
                        .map_err(|error| match error.kind() {
                            ErrorKind::TimedOut => Error::DnsTimeout,
                            _ => Error::DnsError {
                                rcode: None,
                                info_code: None,
                            },
                        })?;
                let lifetime = answer.ttl.unwrap_or(MAX_AGE).min(MAX_AGE);
                (answer.addresses, Some(Instant::now() + lifetime))
            }
        };
        if addresses.is_empty() {
            return Err(Error::DestinationNotFound);
        }
        let mut seen = HashSet::new();
        let sockets: Vec<_> = addresses
            .into_iter()
            .filter_map(canonical_socket)
            .filter(|addr| {
                addr.port() == port && self.range.allows(addr.ip()) && seen.insert(*addr)
            })
            .collect();
        if sockets.is_empty() {
            return Err(Prohibited);
        }
        Ok(Candidates { sockets, until })
    }

    /// Only pre-HTTP TCP failures can try the next already checked address.
    /// A TLS, authorization or application failure never returns to this loop.
    pub async fn connect(
        &self,
        resolver: &impl Resolver,
        budget: Duration,
    ) -> Result<(TcpStream, Peer)> {
        let deadline = Instant::now()
            .checked_add(budget)
            .ok_or(Error::ConfigurationError)?;
        let candidates = timeout_at(deadline, self.resolve(resolver))
            .await
            .map_err(|_| Error::DnsTimeout)??;
        self.connect_approved(candidates, deadline).await
    }

    // A DNS refresh can already have selected replacements. A second lookup
    // would discard both the approved addresses and their original TTL.
    pub(super) async fn connect_approved(
        &self,
        candidates: Candidates,
        deadline: Instant,
    ) -> Result<(TcpStream, Peer)> {
        let mut last = Error::DestinationUnavailable;
        for (index, selected) in candidates.sockets.into_iter().enumerate() {
            if index > 0 && candidates.until.is_some_and(|end| Instant::now() >= end) {
                break;
            }
            let socket = match timeout_at(deadline, TcpStream::connect(selected))
                .await
                .map_err(|_| Error::ConnectionTimeout)?
            {
                Ok(socket) => socket,
                Err(error) => {
                    last = match error.kind() {
                        ErrorKind::ConnectionRefused => Error::ConnectionRefused,
                        ErrorKind::TimedOut => Error::ConnectionTimeout,
                        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => {
                            Error::DestinationIpUnroutable
                        }
                        _ => Error::Connect(error),
                    };
                    continue;
                }
            };
            if canonical_socket(socket.peer_addr().map_err(Error::Connect)?) != Some(selected) {
                return Err(Prohibited);
            }
            return Ok((
                socket,
                Peer {
                    origin: self.origin.clone(),
                    range: self.range,
                    selected,
                    until: candidates.until,
                    retired: false,
                },
            ));
        }
        Err(last)
    }
}

/// Each check starts from the wire path. Match the policy prefix against
/// decoded segments without feeding decoded text back into the URI parser.
pub(in crate::sandbox) fn check_path(raw: &str, prefix: Option<&str>) -> Result<()> {
    fn escape(tail: &str) -> Option<&str> {
        tail.get(..2)
            .filter(|code| code.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    if !raw.starts_with('/') || raw.contains("//") {
        return Err(Invalid);
    }
    // percent_decode_str leaves malformed escapes untouched. Reject them
    // before decoding so an escaped literal percent remains distinguishable.
    for tail in raw.split('%').skip(1) {
        let code = escape(tail).ok_or(Invalid)?;
        if code.eq_ignore_ascii_case("2e") || code.eq_ignore_ascii_case("2f") {
            return Err(Invalid);
        }
    }
    let decoded = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| Invalid)?;
    if decoded
        .split('%')
        .skip(1)
        .any(|tail| escape(tail).is_some())
        || decoded.contains(['\\', '?', '#'])
        || decoded.chars().any(char::is_control)
        || decoded.split('/').any(|segment| {
            // A server stripping path parameters must not uncover a dot segment.
            let name = segment.split_once(';').map_or(segment, |(name, _)| name);
            matches!(name.trim(), "." | "..")
        })
    {
        return Err(Invalid);
    }
    if prefix.is_some_and(|p| !under(&decoded, p)) {
        return Err(Denied);
    }
    Ok(())
}

fn under(path: &str, prefix: &str) -> bool {
    prefix.starts_with('/')
        && path
            .strip_prefix(prefix)
            .is_some_and(|tail| tail.is_empty() || prefix.ends_with('/') || tail.starts_with('/'))
}

pub struct Answer {
    pub addresses: Vec<SocketAddr>,
    pub ttl: Option<Duration>,
}

pub trait Resolver: Sync {
    fn lookup(&self, name: &str, port: u16) -> impl Future<Output = io::Result<Answer>> + Send;
}

pub struct System;
impl Resolver for System {
    async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
        Ok(Answer {
            addresses: lookup_host((name, port)).await?.collect(),
            ttl: None,
        })
    }
}

pub struct Candidates {
    pub sockets: Vec<SocketAddr>,
    until: Option<Instant>,
}

pub enum Recheck {
    Current,
    Renewed(Candidates),
    Rotated(Candidates),
}

/// One per physical connection, independent of ongoing exchanges. The pool
/// must separately partition by release, policy and credential snapshot.
pub struct Peer {
    origin: Origin,
    range: Range,
    selected: SocketAddr,
    until: Option<Instant>,
    retired: bool,
}

impl Peer {
    /// Before dispatching another request or HTTP/2 stream, supply fresh
    /// authorization and the connected transport's actual peer address.
    /// Failed or cancelled refresh permanently retires this pool entry.
    /// No socket handle is kept here that could terminate existing streams.
    pub async fn recheck(
        &mut self,
        current: &Checked,
        actual: SocketAddr,
        resolver: &impl Resolver,
        budget: Duration,
    ) -> Result<Recheck> {
        if self.retired || self.origin != current.origin || self.range != current.range {
            return Err(Denied);
        }
        if canonical_socket(actual) != Some(self.selected) {
            self.retired = true;
            return Err(Prohibited);
        }
        if self.until.is_some_and(|end| Instant::now() >= end) {
            self.retired = true;
            let fresh = timeout(budget, current.resolve(resolver))
                .await
                .map_err(|_| Error::DnsTimeout)??;
            if !fresh.sockets.contains(&self.selected) {
                return Ok(Recheck::Rotated(fresh));
            }
            self.until = fresh.until;
            self.retired = false;
            return Ok(Recheck::Renewed(fresh));
        }
        Ok(Recheck::Current)
    }
}
