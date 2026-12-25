//! Address checks after IPv4-mapped address conversion.
use std::net::{IpAddr, SocketAddr};

pub(super) fn canonical_socket(socket: SocketAddr) -> Option<SocketAddr> {
    if let SocketAddr::V6(v6) = socket
        && v6.scope_id() != 0
    {
        return None;
    }
    Some(SocketAddr::new(socket.ip().to_canonical(), socket.port()))
}

// IANA IPv4/IPv6 Special-Purpose Address Registries. Exclude whole
// protocol-assignment blocks, including anycast exceptions. Restrict IPv6
// to global unicast 2000::/3.
pub(super) fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => {
            !addr.is_private()
                && !addr.is_loopback()
                && !matches!(
                    addr.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [169, 254, ..]
                        | [192, 0, 0 | 2, _]
                        | [192, 88, 99, _]
                        | [198, 18 | 19, ..]
                        | [198, 51, 100, _]
                        | [203, 0, 113, _]
                )
        }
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

// An exact IP origin can name a LAN or loopback service. Link-local,
// unspecified, broadcast and multicast addresses are never dialed.
pub(super) fn literal(ip: IpAddr) -> bool {
    public(ip)
        || ip.is_loopback()
        || match ip {
            IpAddr::V4(v4) => v4.is_private(),
            IpAddr::V6(v6) => v6.is_unique_local(),
        }
}
