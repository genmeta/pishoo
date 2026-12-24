//! Address restrictions apply equally to DNS answers and IP literals.
use std::net::{IpAddr, SocketAddr};

use wasmtime_wasi_http::{Error::HttpRequestDenied as Denied, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Range {
    Public,
    Exact(IpAddr),
    Network(IpAddr, u32),
}

impl Range {
    pub(super) fn parse(value: &str) -> Result<Self> {
        if value == "public" {
            return Ok(Self::Public);
        }
        let Some((base, prefix)) = value.split_once('/') else {
            return Ok(Self::Exact(canonical(value)?));
        };
        let base = canonical(base)?;
        let bits = prefix.parse::<u32>().map_err(|_| Denied)?;
        if bits.to_string() != prefix || base.is_loopback() || masked(base, bits) != Some(base) {
            return Err(Denied);
        }
        Ok(Self::Network(base, bits))
    }

    pub(super) fn allows(self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return self == Self::Exact(ip);
        }
        // Only private, shared and ULA space can be added to the ordinary
        // unicast set by an explicit policy. No range admits link-local,
        // multicast, translation and other special-purpose destinations.
        let private = match ip {
            IpAddr::V4(v4) => v4.is_private() || matches!(v4.octets(), [100, 64..=127, ..]),
            IpAddr::V6(v6) => v6.is_unique_local(),
        };
        if private {
            if self == Self::Public {
                return false;
            }
        } else if !ordinary_unicast(ip) {
            return false;
        }
        match self {
            Self::Public => true,
            Self::Exact(approved) => approved == ip,
            Self::Network(base, bits) => masked(ip, bits) == Some(base),
        }
    }
}

fn canonical(raw: &str) -> Result<IpAddr> {
    let ip = raw.parse::<IpAddr>().map_err(|_| Denied)?.to_canonical();
    (ip.to_string() == raw).then_some(ip).ok_or(Denied)
}

fn masked(ip: IpAddr, bits: u32) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(addr) if bits <= 32 => {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            Some(IpAddr::V4((addr.to_bits() & mask).into()))
        }
        IpAddr::V6(addr) if bits <= 128 => {
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            Some(IpAddr::V6((addr.to_bits() & mask).into()))
        }
        _ => None,
    }
}

pub(super) fn canonical_socket(socket: SocketAddr) -> Option<SocketAddr> {
    if let SocketAddr::V6(v6) = socket
        && v6.scope_id() != 0
    {
        return None;
    }
    Some(SocketAddr::new(socket.ip().to_canonical(), socket.port()))
}

// IANA IPv4/IPv6 Special-Purpose Address Registries. Private addresses and
// loopback are handled above. Exclude whole protocol-assignment blocks,
// including anycast exceptions. Restrict IPv6 to global unicast 2000::/3.
fn ordinary_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => !matches!(
            addr.octets(),
            [0 | 224..=255, ..]
                | [169, 254, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(addr) => {
            let [first, second, ..] = addr.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second),
                    (0x2001, 0x0000..=0x01ff | 0x0db8) | (0x2002, _) | (0x3fff, 0x0000..=0x0fff)
                )
        }
    }
}
