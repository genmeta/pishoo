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

// DNS answers and IP literals share the same address policy, including
// loopback. Keep the other special-purpose exclusions after normalization.
pub(super) fn allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => !matches!(
            addr.octets(),
            [0 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(addr) if addr.is_loopback() || addr.is_unique_local() => true,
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
