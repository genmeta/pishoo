//! Preserve the exact declared origin through HTTP and HTTPS, without following
//! redirects, using proxies, or doing a second lookup when dialing.
use std::{
    collections::HashSet,
    io::{self, ErrorKind},
    net::SocketAddr,
    time::Duration,
};

use http::{Method, Uri, uri::PathAndQuery};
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
use address::canonical_socket;

mod address;

#[cfg(test)]
#[path = "../../../tests/unit/sandbox/host/dial_rotation.rs"]
mod rotation;

const MAX_AGE: Duration = Duration::from_secs(60);

/// The selected component supplies only the request. The declaration
/// belongs to the exact release the host loaded.
pub struct Checked {
    // Canonical declaration key, also checked in the installed catalog.
    domain: String,
    host: Host,
    port: u16,
    method: Method,
    uri: Uri,
}

impl Checked {
    pub fn new(
        origin: Origin,
        method: &Method,
        resource: &PathAndQuery,
        domains: &[String],
        on_undeclared: impl FnOnce(&str),
    ) -> Result<Self> {
        let default = match origin.scheme.as_str() {
            "https" => 443,
            "http" => 80,
            _ => return Err(Denied),
        };
        let host = match &origin.host {
            Host::Domain(name) => name.clone(),
            Host::Ip(std::net::IpAddr::V4(ip)) => ip.to_string(),
            Host::Ip(std::net::IpAddr::V6(ip)) => format!("[{ip}]"),
        };
        let authority = if origin.port == default {
            host
        } else {
            format!("{host}:{}", origin.port)
        };
        let origin_name = format!("{}://{authority}", origin.scheme);
        let domain = jade_waz::archive::network_target(&origin_name).map_err(|_| Denied)?;
        if !domains.contains(&domain) {
            on_undeclared(&origin_name);
            return Err(Denied);
        }
        if method == Method::CONNECT {
            return Err(Error::HttpRequestMethodInvalid);
        }
        check_path(resource.path())?;
        let uri = Uri::builder()
            .scheme(origin.scheme)
            .authority(authority)
            .path_and_query(resource.clone())
            .build()
            .map_err(|_| Invalid)?;
        Ok(Self {
            domain,
            host: origin.host,
            port: origin.port,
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

    pub(in crate::sandbox) fn declaration(&self) -> &str {
        &self.domain
    }

    pub fn server_name(&self) -> Result<ServerName<'static>> {
        match &self.host {
            Host::Domain(domain) => domain.clone().try_into().map_err(|_| Invalid),
            Host::Ip(ip) => Ok(ServerName::IpAddress((*ip).into())),
        }
    }

    pub async fn resolve(&self, resolver: &impl Resolver) -> Result<Candidates> {
        let name = match &self.host {
            Host::Domain(name) => name,
            Host::Ip(ip) => {
                if !address::allowed(*ip) {
                    return Err(Prohibited);
                }
                return Ok(Candidates {
                    sockets: vec![SocketAddr::new(*ip, self.port)],
                    until: Instant::now() + MAX_AGE,
                });
            }
        };
        let answer =
            resolver
                .lookup(name, self.port)
                .await
                .map_err(|error| match error.kind() {
                    ErrorKind::TimedOut => Error::DnsTimeout,
                    _ => Error::DnsError {
                        rcode: None,
                        info_code: None,
                    },
                })?;
        let until = Instant::now() + answer.ttl.unwrap_or(MAX_AGE).min(MAX_AGE);
        #[cfg(test)]
        if let Some(candidates) = rotation::test_peer(&answer, until) {
            return Ok(candidates);
        }
        if answer.addresses.is_empty() {
            return Err(Error::DestinationNotFound);
        }
        let mut seen = HashSet::new();
        let sockets: Vec<_> = answer
            .addresses
            .into_iter()
            .filter_map(canonical_socket)
            .filter(|addr| {
                let allowed = if name == "localhost" {
                    addr.ip().is_loopback()
                } else {
                    address::allowed(addr.ip())
                };
                addr.port() == self.port && allowed && seen.insert(*addr)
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
            if index > 0 && Instant::now() >= candidates.until {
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
                    domain: self.domain.clone(),
                    selected,
                    until: candidates.until,
                    retired: false,
                },
            ));
        }
        Err(last)
    }
}

// RFC 3986 §3.3. Validate pchar and slash in one pass. Escaped octets
// stay opaque to routing and the original PathAndQuery goes on the wire.
fn check_path(raw: &str) -> Result<()> {
    let mut bytes = raw.strip_prefix('/').ok_or(Invalid)?.bytes();
    let mut previous = 0;
    while let Some(byte) = bytes.next() {
        let octet = match byte {
            b'%' => {
                let hex = |c: Option<u8>| c.and_then(|c| char::from(c).to_digit(16)).ok_or(Invalid);
                (hex(bytes.next())? * 16 + hex(bytes.next())?) as u8
            }
            b if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&b) => b,
            _ => return Err(Invalid),
        };
        // Block ASCII controls and UTF-8 C1 controls without imposing
        // a text encoding on the upstream's other escaped octets.
        if octet.is_ascii_control() || (previous == 0xc2 && matches!(octet, 0x80..=0x9f)) {
            return Err(Invalid);
        }
        previous = octet;
    }
    Ok(())
}

pub struct Answer {
    pub addresses: Vec<SocketAddr>,
    pub ttl: Option<Duration>,
    #[cfg(test)]
    pub test_peer: Option<SocketAddr>,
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
            #[cfg(test)]
            test_peer: None,
        })
    }
}

pub struct Candidates {
    pub sockets: Vec<SocketAddr>,
    until: Instant,
}

pub enum Recheck {
    Current,
    Renewed(Candidates),
    Rotated(Candidates),
}

/// One per physical connection, independent of ongoing exchanges. The pool
/// must separately partition by release and local subject.
pub struct Peer {
    domain: String,
    selected: SocketAddr,
    until: Instant,
    retired: bool,
}

impl Peer {
    pub(super) fn current(&mut self, current: &Checked, actual: SocketAddr) -> Result<bool> {
        if self.retired || self.domain != current.domain {
            return Err(Denied);
        }
        if canonical_socket(actual) != Some(self.selected) {
            self.retired = true;
            return Err(Prohibited);
        }
        Ok(Instant::now() < self.until)
    }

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
        if !self.current(current, actual)? {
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
