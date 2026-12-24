//! Exercise non-loopback rotation in memory without allowing a loopback CIDR.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn rotation_returns_only_approved_replacements_and_permanently_retires_the_old_peer() {
    struct Rotating(AtomicUsize);
    impl Resolver for Rotating {
        async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
            assert_eq!(name, "api.invalid");
            assert_eq!(port, 8443);
            assert_eq!(self.0.fetch_add(1, Ordering::SeqCst), 0);
            Ok(Answer {
                addresses: [
                    "10.0.0.1:443",
                    "127.0.0.1:8443",
                    "192.168.1.1:8443",
                    "[::ffff:10.0.0.2]:8443",
                    "10.0.0.2:8443",
                    "10.0.0.3:8443",
                ]
                .map(|s| s.parse().unwrap())
                .into(),
                ttl: Some(Duration::from_secs(5)),
            })
        }
    }
    let origin = Origin {
        scheme: Scheme::HTTPS,
        host: Host::Domain("api.invalid".into()),
        port: 8443,
    };
    let checked = Checked::new(
        origin.clone(),
        &Method::POST,
        &"/request".parse().unwrap(),
        Some(Policy::Restricted {
            origin: &origin,
            address_range: "10.0.0.0/8",
            method: None,
            path_prefix: None,
        }),
    )
    .unwrap();
    let actual = "10.0.0.1:8443".parse().unwrap();
    let mut peer = Peer {
        origin,
        range: checked.range,
        selected: actual,
        until: Some(Instant::now()),
        retired: false,
    };
    let resolver = Rotating(AtomicUsize::new(0));
    let budget = Duration::from_secs(1);
    let Recheck::Rotated(candidates) = peer
        .recheck(&checked, actual, &resolver, budget)
        .await
        .unwrap()
    else {
        panic!("a removed IP must not be reused");
    };
    assert_eq!(
        candidates.sockets,
        ["10.0.0.2:8443", "10.0.0.3:8443"].map(|s| s.parse::<SocketAddr>().unwrap())
    );
    assert!(candidates.until.unwrap() <= Instant::now() + Duration::from_secs(5));
    assert!(matches!(
        peer.recheck(&checked, actual, &resolver, budget).await,
        Err(Denied)
    ));
    assert_eq!(resolver.0.load(Ordering::SeqCst), 1);
}
