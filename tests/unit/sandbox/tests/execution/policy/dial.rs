//! Scripted DNS answers test address filtering in memory. Only
//! dedicated test-only loopback peers create actual sockets.
use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use http::{Method, Uri};
use jade_waz::archive::Network;
use tokio::{net::TcpListener, time::advance};
use wasmtime_wasi_http::{Error, Result};

use crate::sandbox::host::{
    dial::{Answer, Checked, Resolver},
    target::{Origin, Target, classify},
};

#[path = "dial/loopback.rs"]
mod loopback;

const LIMIT: Duration = Duration::from_secs(3);
fn origin(uri: &Uri) -> Origin {
    let mode = Network::V1 { domains: vec![] };
    let Target::Http(origin) = classify(uri, &mode, "alice.dhttp.net").unwrap() else {
        panic!("unexpected non-HTTP target");
    };
    origin
}

fn check(url: &str, method: Method, declared: &[String]) -> Result<Checked> {
    let uri: Uri = url.parse().unwrap();
    Checked::new(
        origin(&uri),
        &method,
        uri.path_and_query().unwrap(),
        declared,
        |_| {},
    )
}

fn approved(port: u16) -> Checked {
    let origin = format!("https://api.invalid:{port}");
    check(
        &format!("{origin}/exchange?a=1&a=%2F"),
        Method::POST,
        &[origin],
    )
    .unwrap()
}

struct Dns<F> {
    calls: AtomicUsize,
    answer: F,
}

fn dns<F: Fn(usize, u16) -> io::Result<Answer> + Sync>(answer: F) -> Dns<F> {
    Dns {
        calls: AtomicUsize::new(0),
        answer,
    }
}

impl<F: Fn(usize, u16) -> io::Result<Answer> + Sync> Resolver for Dns<F> {
    async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
        assert_eq!(name, "api.invalid");
        (self.answer)(self.calls.fetch_add(1, Ordering::SeqCst), port)
    }
}

fn answer(port: u16, ips: &[&str], ttl: Option<Duration>) -> Answer {
    Answer {
        addresses: ips
            .iter()
            .map(|ip| SocketAddr::new(ip.parse().unwrap(), port))
            .collect(),
        ttl,
        test_peer: None,
    }
}

fn local_dns(address: SocketAddr, ttl: Duration) -> impl Resolver {
    dns(move |call, port| {
        assert_eq!(port, address.port());
        match call {
            0 => Ok(Answer {
                addresses: vec![address],
                ttl: Some(ttl),
                test_peer: None,
            }),
            1 => Err(io::ErrorKind::NotFound.into()),
            _ => panic!("retired connection looked up again"),
        }
    })
}

#[tokio::test]
async fn denies_before_lookup_and_keeps_only_the_declared_resource() {
    let resolver = dns(|_, _| panic!("lookup before declaration"));
    let url = "https://api.invalid/exchange";
    let domains = ["api.invalid".into()];
    for (url, declared) in [
        (url, &[][..]),
        ("https://api.invalid:8443/exchange", &domains),
        ("https://sub.api.invalid/exchange", &domains),
        ("https://api.invalid.other/exchange", &domains),
        ("http://api.invalid/exchange", &domains),
        ("http://api.invalid:443/exchange", &domains),
        ("https://127.0.0.1/", &domains),
        ("https://8.8.8.8/", &domains),
        ("https://[::ffff:8.8.8.8]/", &domains),
        ("https://[2606:4700:4700::1111]/", &domains),
    ] {
        let result = async {
            check(url, Method::GET, declared)?
                .connect(&resolver, LIMIT)
                .await
        }
        .await;
        assert!(matches!(result, Err(Error::HttpRequestDenied)), "{url}");
    }
    assert!(matches!(
        check(url, Method::CONNECT, &domains),
        Err(Error::HttpRequestMethodInvalid)
    ));
    let valid = check(
        "https://API.invalid.:443/%65xchange/%E4%B8%AD%20%40%25?a=1&a=%2F",
        Method::POST,
        &domains,
    )
    .unwrap();
    assert_eq!(valid.uri().path(), "/%65xchange/%E4%B8%AD%20%40%25");
    assert_eq!(
        valid.uri(),
        "https://api.invalid/%65xchange/%E4%B8%AD%20%40%25?a=1&a=%2F"
    );
    assert_eq!(valid.server_name().unwrap().to_str(), "api.invalid");
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn explicit_origins_bind_scheme_address_and_port() {
    let resolver = dns(|_, port| {
        assert_eq!(port, 8443);
        Ok(answer(port, &["8.8.8.8", "192.168.1.1", "127.0.0.1"], None))
    });
    for (key, socket) in [
        ("http://192.168.1.20:8080", "192.168.1.20:8080"),
        ("http://10.0.0.12", "10.0.0.12:80"),
        ("https://172.16.0.1:80", "172.16.0.1:80"),
        ("http://[fd12::1]:65535", "[fd12::1]:65535"),
        ("http://127.0.0.1:8080", "127.0.0.1:8080"),
        ("https://[::1]", "[::1]:443"),
        ("https://8.8.8.8:443", "8.8.8.8:443"),
    ] {
        let canonical = jade_waz::archive::network_target(key).unwrap();
        let checked = check(
            &format!("{key}/files"),
            Method::GET,
            std::slice::from_ref(&canonical),
        )
        .unwrap();
        assert_eq!(checked.declaration(), canonical);
        let candidates = checked.resolve(&resolver).await.unwrap();
        assert_eq!(candidates.sockets, [socket.parse::<SocketAddr>().unwrap()]);
    }
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    for wrong in [
        "http://192.168.1.20",
        "https://192.168.1.20:8080",
        "http://192.168.1.21:8080",
    ] {
        assert!(matches!(
            check(
                &format!("{wrong}/"),
                Method::GET,
                &["http://192.168.1.20:8080".into()]
            ),
            Err(Error::HttpRequestDenied)
        ));
    }
    let checked = check(
        "http://api.invalid:8443/files",
        Method::GET,
        &["http://api.invalid:8443".into()],
    )
    .unwrap();
    assert_eq!(
        checked.resolve(&resolver).await.unwrap().sockets,
        ["8.8.8.8:8443", "192.168.1.1:8443", "127.0.0.1:8443"]
            .map(|s| s.parse::<SocketAddr>().unwrap())
    );
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn special_ip_ranges_are_never_dialed_even_for_declared_origins() {
    let resolver = dns(|_, _| panic!("literal address must never use DNS"));
    for ip in [
        "0.0.0.0",
        "169.254.169.254",
        "224.0.0.1",
        "255.255.255.255",
        "[::]",
        "[fe80::1]",
        "[ff02::1]",
    ] {
        let key = format!("http://{ip}");
        let checked = check(&format!("{key}/"), Method::GET, &[key]).unwrap();
        assert!(matches!(
            checked.resolve(&resolver).await,
            Err(Error::DestinationIpProhibited)
        ));
    }
}

#[test]
fn ordinary_paths_keep_rfc3986_segments_and_opaque_escapes() {
    let domains = ["api.invalid".into()];
    for resource in [
        "/api/v4/projects/group%2Frepo/releases",
        "/files/a%2Etxt",
        "/files/100%2520off.txt",
        "/%3f%23%5C%2f/%25%32%46/%ff",
        "//other.invalid//item;v=1?raw=%2f&v=1&v=%3F",
        "/./../%2e%2E/..;parameter/./",
        "/-._~!$&'()*+,;=:@/AZaz09",
    ] {
        let checked = check(
            &format!("https://api.invalid{resource}"),
            Method::GET,
            &domains,
        )
        .unwrap();
        assert_eq!(checked.uri().authority().unwrap(), "api.invalid");
        assert_eq!(checked.uri().path_and_query().unwrap().as_str(), resource);
    }
}

#[test]
fn ordinary_paths_reject_bad_escapes_controls_and_non_path_characters() {
    let domains = ["api.invalid".into()];
    for suffix in [
        "%", "%2", "%q0", "%+A", "%0g", "%2%2f", "%00", "%09", "%0d%0A", "%1F", "%7f", "%C2%85",
        "a\\b", "x[y]", "x|y", "{file}", "x^y", "é",
    ] {
        assert!(
            matches!(
                check(
                    &format!("https://api.invalid/files/{suffix}"),
                    Method::POST,
                    &domains
                ),
                Err(Error::HttpRequestUriInvalid)
            ),
            "{suffix}"
        );
    }
}

#[tokio::test]
async fn private_and_loopback_dns_answers_keep_the_declared_origin() {
    for (origin, port) in [
        ("https://api.invalid", 443),
        ("http://api.invalid:8080", 8080),
        ("https://api.invalid:8443", 8443),
    ] {
        let declaration = jade_waz::archive::network_target(origin).unwrap();
        let url = format!("{origin}/exchange");
        let request = check(&url, Method::POST, &[declaration]).unwrap();
        for (answer_ip, expected) in [
            ("10.43.12.8", "10.43.12.8"),
            ("172.16.0.1", "172.16.0.1"),
            ("192.168.1.20", "192.168.1.20"),
            ("::ffff:10.43.12.8", "10.43.12.8"),
            ("fc00::1", "fc00::1"),
            ("fdff::1", "fdff::1"),
            ("127.0.0.1", "127.0.0.1"),
            ("127.1.2.3", "127.1.2.3"),
            ("::1", "::1"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
        ] {
            let resolver = dns(|_, p| Ok(answer(p, &[answer_ip], None)));
            assert_eq!(
                request.resolve(&resolver).await.unwrap().sockets,
                [SocketAddr::new(expected.parse().unwrap(), port)],
                "{url} via {answer_ip}"
            );
        }
        assert_eq!(request.uri().to_string(), url);
        assert_eq!(request.server_name().unwrap().to_str(), "api.invalid");
    }
}

#[tokio::test]
async fn filters_each_dns_candidate_by_port_and_address_after_normalization() {
    let request = check("https://api.invalid/", Method::GET, &["api.invalid".into()]).unwrap();
    let mixed = dns(|_, port| {
        let mut result = answer(
            port,
            &[
                "0.1.2.3",
                "10.0.0.1",
                "100.64.0.1",
                "127.255.255.255",
                "169.254.169.254",
                "172.31.1.1",
                "192.0.0.1",
                "192.0.2.9",
                "192.88.99.2",
                "192.168.0.1",
                "198.18.0.1",
                "198.51.100.1",
                "203.0.113.1",
                "224.0.0.1",
                "255.255.255.255",
                "::",
                "::1",
                "::ffff:127.0.0.1",
                "127.0.0.1",
                "::ffff:10.0.0.1",
                "64:ff9b::7f00:1",
                "2001:db8::1",
                "2001:2::1",
                "2002:7f00:1::",
                "3fff:abc::1",
                "fc00::1",
                "fe80::1",
                "ff02::1",
                "::ffff:8.8.8.8",
                "8.8.8.8",
                "2606:4700:4700::1111",
            ],
            None,
        );
        result.addresses.push("1.1.1.1:80".parse().unwrap());
        result.addresses.push("10.0.0.2:80".parse().unwrap());
        result.addresses.push("127.0.0.1:80".parse().unwrap());
        result.addresses.push("[fd00::1%2]:443".parse().unwrap());
        result
            .addresses
            .push("[2001:4860:4860::8888%2]:443".parse().unwrap());
        Ok(result)
    });
    let approved = request.resolve(&mixed).await.unwrap();
    assert_eq!(
        approved.sockets,
        [
            "10.0.0.1:443",
            "127.255.255.255:443",
            "172.31.1.1:443",
            "192.168.0.1:443",
            "[::1]:443",
            "127.0.0.1:443",
            "[fc00::1]:443",
            "8.8.8.8:443",
            "[2606:4700:4700::1111]:443"
        ]
        .map(|addr| addr.parse::<SocketAddr>().unwrap())
    );
    let denied = dns(|_, port| Ok(answer(port, &["::ffff:169.254.1.1", "::", "fe80::1"], None)));
    assert!(matches!(
        request.resolve(&denied).await,
        Err(Error::DestinationIpProhibited)
    ));
    let empty = dns(|_, port| Ok(answer(port, &[], None)));
    assert!(matches!(
        request.resolve(&empty).await,
        Err(Error::DestinationNotFound)
    ));
}

#[tokio::test]
async fn bare_and_explicit_localhost_only_accept_loopback() {
    struct Local(&'static [&'static str]);
    impl Resolver for Local {
        async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
            assert_eq!(name, "localhost");
            Ok(answer(port, self.0, None))
        }
    }
    let mixed = Local(&[
        "10.0.0.1",
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "fd00::1",
        "8.8.8.8",
    ]);
    let remote = Local(&["10.0.0.1", "fd00::1", "8.8.8.8", "::ffff:192.168.0.1"]);
    for (declared, url, port) in [
        ("localhost", "https://LOCALHOST./", 443),
        ("https://localhost", "https://localhost/", 443),
        ("https://localhost:443", "https://localhost:443/", 443),
        ("http://localhost", "http://localhost/", 80),
        ("http://localhost:8080", "http://localhost:8080/", 8080),
        ("https://localhost:8443", "https://localhost:8443/", 8443),
    ] {
        let target = jade_waz::archive::network_target(declared).unwrap();
        let checked = check(url, Method::GET, &[target]).unwrap();
        assert_eq!(
            checked.resolve(&mixed).await.unwrap().sockets,
            ["127.0.0.1", "::1"].map(|ip| SocketAddr::new(ip.parse().unwrap(), port)),
            "{declared}"
        );
        assert!(matches!(
            checked.resolve(&remote).await,
            Err(Error::DestinationIpProhibited)
        ));
    }
}

#[tokio::test]
async fn reuse_does_not_extend_the_window_and_rebinding_retires_the_peer() {
    for (ttl, expiry) in [(None, 60), (Some(120), 60), (Some(5), 5)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let resolver = dns(move |count, port| {
            let ttl = ttl.map(Duration::from_secs);
            match count {
                0 | 1 => Ok(answer(port, &["127.0.0.1"], ttl)),
                2 => Ok(answer(port, &["169.254.1.1", "fe80::1"], ttl)),
                _ => panic!("resurrected old peer"),
            }
        });
        let request = approved(address.port());
        let (socket, mut peer) = request.connect(&resolver, LIMIT).await.unwrap();
        assert_eq!(socket.peer_addr().unwrap(), address);
        tokio::time::pause();
        advance(Duration::from_secs(expiry - 1)).await;
        peer.recheck(&request, address, &resolver, LIMIT)
            .await
            .unwrap();
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        advance(Duration::from_secs(1)).await;
        peer.recheck(&request, address, &resolver, LIMIT)
            .await
            .unwrap();
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
        advance(Duration::from_secs(expiry)).await;
        assert!(matches!(
            peer.recheck(&request, address, &resolver, LIMIT).await,
            Err(Error::DestinationIpProhibited)
        ));
        assert!(matches!(
            peer.recheck(&request, address, &resolver, LIMIT).await,
            Err(Error::HttpRequestDenied)
        ));
        tokio::time::resume();
    }
}

#[tokio::test]
async fn checks_the_actual_socket_on_every_use_and_fails_closed_on_dns_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let request = approved(address.port());
    for mismatch in [false, true] {
        let resolver = local_dns(address, Duration::ZERO);
        let (_socket, mut peer) = request.connect(&resolver, LIMIT).await.unwrap();
        if mismatch {
            let wrong = SocketAddr::new(address.ip(), 0);
            assert!(matches!(
                peer.recheck(&request, wrong, &resolver, LIMIT).await,
                Err(Error::DestinationIpProhibited)
            ));
        } else {
            assert!(matches!(
                peer.recheck(&request, address, &resolver, LIMIT).await,
                Err(Error::DnsError { .. })
            ));
        }
        assert!(matches!(
            peer.recheck(&request, address, &resolver, LIMIT).await,
            Err(Error::HttpRequestDenied)
        ));
    }
}

#[tokio::test]
async fn a_timed_out_or_cancelled_refresh_never_reopens_the_old_peer() {
    struct Stalled;
    impl Resolver for Stalled {
        async fn lookup(&self, _: &str, _: u16) -> io::Result<Answer> {
            std::future::pending().await
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let request = approved(address.port());
    for cancel in [true, false] {
        let resolver = local_dns(address, Duration::ZERO);
        let (_socket, mut peer) = request.connect(&resolver, LIMIT).await.unwrap();
        let refresh = peer.recheck(&request, address, &Stalled, Duration::from_millis(10));
        if cancel {
            let mut pending = Box::pin(refresh);
            assert!(futures::poll!(&mut pending).is_pending());
        } else {
            assert!(matches!(refresh.await, Err(Error::DnsTimeout)));
        }
        assert!(matches!(
            peer.recheck(&request, address, &resolver, LIMIT).await,
            Err(Error::HttpRequestDenied)
        ));
    }
}
