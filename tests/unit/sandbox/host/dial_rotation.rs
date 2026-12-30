//! Only these isolated fixtures may replace a DNS answer with a local peer.
use super::*;
use http::uri::Scheme;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) fn test_peer(answer: &Answer, until: Instant) -> Option<Candidates> {
    let address = answer.test_peer?;
    assert!(answer.addresses.is_empty());
    assert!(address.ip().is_loopback() && address.port() != 0);
    Some(Candidates {
        sockets: vec![address],
        until,
    })
}

#[tokio::test]
async fn rotation_accepts_loopback_and_private_addresses_and_retires_the_old_peer() {
    struct Rotating(AtomicUsize);
    impl Resolver for Rotating {
        async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
            assert_eq!(name, "api.invalid");
            assert_eq!(port, 443);
            assert_eq!(self.0.fetch_add(1, Ordering::SeqCst), 0);
            Ok(Answer {
                addresses: [
                    "1.1.1.1:8443",
                    "127.0.0.1:443",
                    "[::1]:443",
                    "[::ffff:127.0.0.1]:443",
                    "169.254.1.1:443",
                    "192.168.1.1:443",
                    "[fd00::1]:443",
                    "[fe80::1]:443",
                    "[::ffff:8.8.8.8]:443",
                    "8.8.8.8:443",
                    "8.8.4.4:443",
                ]
                .map(|s| s.parse().unwrap())
                .into(),
                ttl: Some(Duration::from_secs(5)),
                test_peer: None,
            })
        }
    }
    let checked = Checked::new(
        Origin {
            scheme: Scheme::HTTPS,
            host: Host::Domain("api.invalid".into()),
            port: 443,
        },
        &Method::POST,
        &"/request".parse().unwrap(),
        &["api.invalid".into()],
        |_| {},
    )
    .unwrap();
    let actual = "1.1.1.1:443".parse().unwrap();
    let mut peer = Peer {
        domain: checked.domain.clone(),
        selected: actual,
        until: Instant::now(),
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
        [
            "127.0.0.1:443",
            "[::1]:443",
            "192.168.1.1:443",
            "[fd00::1]:443",
            "8.8.8.8:443",
            "8.8.4.4:443"
        ]
        .map(|s| s.parse::<SocketAddr>().unwrap())
    );
    assert!(candidates.until <= Instant::now() + Duration::from_secs(5));
    assert!(matches!(
        peer.recheck(&checked, actual, &resolver, budget).await,
        Err(Denied)
    ));
    assert_eq!(resolver.0.load(Ordering::SeqCst), 1);
}
