//! The resolver is scripted. Only explicitly approved test loopback sockets
//! are connected. Public and special-purpose IPs are compared in memory.
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use http::{Method, Uri};
use jade_waz::archive::Network;
use tokio::{net::TcpListener, time::advance};
use wasmtime_wasi_http::{Error, Result};

use crate::sandbox::host::{
    dial::{Answer, Checked, Policy, Resolver, System},
    target::{Origin, Target, classify},
};

#[path = "dial/loopback.rs"]
mod loopback;

const LIMIT: Duration = Duration::from_secs(3);
const DEFAULT: Policy = Policy::Default {
    domain: "api.invalid",
};

fn origin(uri: &Uri) -> Origin {
    let mode = Network::V1 { domains: vec![] };
    let Target::Http(origin) = classify(uri, &mode, "alice.dhttp.net").unwrap() else {
        panic!("unexpected non-HTTP target");
    };
    origin
}

fn check(url: &str, method: Method, policy: Option<Policy<'_>>) -> Result<Checked> {
    let uri: Uri = url.parse().unwrap();
    Checked::new(origin(&uri), &method, uri.path_and_query().unwrap(), policy)
}

fn restricted<'a>(target: &'a Origin, range: &'a str) -> Policy<'a> {
    Policy::Restricted {
        origin: target,
        address_range: range,
        method: Some("POST"),
        path_prefix: Some("/exchange"),
    }
}

fn approved(host: &str, port: u16, range: &str) -> Checked {
    let url = format!("https://{host}:{port}/exchange?a=1&a=%2F");
    let expected = origin(&url.parse().unwrap());
    check(&url, Method::POST, Some(restricted(&expected, range))).unwrap()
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
    }
}

fn local_dns(ttl: Duration) -> impl Resolver {
    dns(move |call, port| match call {
        0 => Ok(answer(port, &["::ffff:127.0.0.1"], Some(ttl))),
        1 => Err(io::ErrorKind::NotFound.into()),
        _ => panic!("retired connection looked up again"),
    })
}

#[tokio::test]
async fn denies_before_lookup_and_keeps_only_the_authorized_resource() {
    let resolver = dns(|_, _| panic!("lookup before permission"));
    let url = "https://api.invalid/exchange";
    let expected = origin(&url.parse().unwrap());
    let policy = || Some(restricted(&expected, "public"));
    for (url, method, grant) in [
        (url, Method::POST, None),
        (url, Method::GET, policy()),
        ("https://api.invalid:8443/exchange", Method::POST, policy()),
        ("https://sub.api.invalid/exchange", Method::POST, policy()),
        ("https://api.invalid/exchange-admin", Method::POST, policy()),
        (
            "https://api.invalid/other?/exchange",
            Method::POST,
            policy(),
        ),
        ("http://api.invalid/exchange", Method::POST, Some(DEFAULT)),
        ("https://api.invalid:8443/", Method::GET, Some(DEFAULT)),
        ("https://sub.api.invalid/", Method::GET, Some(DEFAULT)),
        ("https://127.0.0.1/", Method::GET, Some(DEFAULT)),
    ] {
        let result = async { check(url, method, grant)?.connect(&resolver, LIMIT).await }.await;
        assert!(matches!(result, Err(Error::HttpRequestDenied)), "{url}");
    }
    assert!(matches!(
        check(url, Method::CONNECT, policy()),
        Err(Error::HttpRequestMethodInvalid)
    ));
    for suffix in [
        "%",
        "%2",
        "%q0",
        "%+A",
        "%2f",
        "%2Fadmin",
        "%3F",
        "%23",
        "%5c",
        "%5C",
        "%00",
        "%ff",
        "../admin",
        "..%3Bv=1/admin",
        ".",
        "file%2Etxt",
        "%2e%2e",
        ".%2e/admin",
        "%252e%252e",
        "%25%32%46",
        "%25a%30",
        "/other",
        "a\\b",
    ] {
        assert!(
            matches!(
                check(&format!("{url}/{suffix}"), Method::POST, policy()),
                Err(Error::HttpRequestUriInvalid)
            ),
            "{suffix}"
        );
    }
    let valid = check(
        "https://API.invalid.:443/%65xchange/%E4%B8%AD%20%40%25?a=1&a=%2F",
        Method::POST,
        policy(),
    )
    .unwrap();
    assert_eq!(valid.path(), "/%65xchange/%E4%B8%AD%20%40%25");
    assert_eq!(
        valid.uri(),
        "https://api.invalid/%65xchange/%E4%B8%AD%20%40%25?a=1&a=%2F"
    );
    assert_eq!(valid.server_name().unwrap().to_str(), "api.invalid");
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn filters_each_candidate_by_port_family_and_global_unicast() {
    let request = check("https://api.invalid/", Method::GET, Some(DEFAULT)).unwrap();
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
        result
            .addresses
            .push("[2001:4860:4860::8888%2]:443".parse().unwrap());
        Ok(result)
    });
    let approved = request.resolve(&mixed).await.unwrap();
    assert_eq!(
        approved.sockets,
        ["8.8.8.8:443", "[2606:4700:4700::1111]:443"]
            .map(|addr| addr.parse::<SocketAddr>().unwrap())
    );
    let denied = dns(|_, port| Ok(answer(port, &["::ffff:127.0.0.1", "fc00::1"], None)));
    assert!(matches!(
        request.connect(&denied, LIMIT).await,
        Err(Error::DestinationIpProhibited)
    ));
    let empty = dns(|_, port| Ok(answer(port, &[], None)));
    assert!(matches!(
        request.resolve(&empty).await,
        Err(Error::DestinationNotFound)
    ));
}

#[tokio::test]
async fn special_ranges_require_canonical_matching_cidrs_and_exact_loopback() {
    let mixed = dns(|_, port| {
        Ok(answer(
            port,
            &[
                "8.8.8.8",
                "10.16.0.1",
                "::ffff:10.31.255.254",
                "10.32.0.1",
                "fd00:8::2",
                "fd00:9::2",
                "127.0.0.1",
                "::1",
                "fe80::1",
                "169.254.1.1",
            ],
            None,
        ))
    });
    for (range, allowed) in [
        ("10.16.0.0/12", &["10.16.0.1", "10.31.255.254"][..]),
        ("fd00:8::/32", &["fd00:8::2"]),
        ("127.0.0.1", &["127.0.0.1"]),
        ("::1", &["::1"]),
    ] {
        let request = approved("api.invalid", 8443, range);
        let candidates = request.resolve(&mixed).await.unwrap();
        assert_eq!(
            candidates.sockets,
            allowed
                .iter()
                .map(|v| SocketAddr::new(v.parse().unwrap(), 8443))
                .collect::<Vec<_>>()
        );
    }
    for range in ["169.254.1.1", "fe80::1", "10.2.0.0/16"] {
        let request = approved("api.invalid", 8443, range);
        assert!(matches!(
            request.resolve(&mixed).await,
            Err(Error::DestinationIpProhibited)
        ));
    }
    let url = "https://api.invalid/exchange";
    let expected = origin(&url.parse().unwrap());
    for range in [
        "127.0.0.0/8",
        "::1/128",
        "10.2.0.1/16",
        "10.0.0.0/33",
        "fd00::/129",
        "::ffff:127.0.0.1",
        "10.0.0.0/08",
        "private",
        "",
    ] {
        assert!(
            matches!(
                check(url, Method::POST, Some(restricted(&expected, range))),
                Err(Error::HttpRequestDenied)
            ),
            "{range}"
        );
    }
}

#[tokio::test]
async fn literals_require_an_independent_exact_policy_and_never_resolve() {
    let url = "http://[::ffff:127.0.0.1]:8080/exchange";
    let literal = origin(&url.parse().unwrap());
    let named = origin(&"http://api.invalid:8080/".parse().unwrap());
    for (expected, range) in [
        (&literal, "public"),
        (&literal, "127.0.0.2"),
        (&literal, "0.0.0.0/0"),
        (&named, "127.0.0.1"),
    ] {
        assert!(matches!(
            check(url, Method::POST, Some(restricted(expected, range))),
            Err(Error::HttpRequestDenied)
        ));
    }
    let http = check(url, Method::POST, Some(restricted(&literal, "127.0.0.1"))).unwrap();
    assert_eq!(http.uri(), "http://127.0.0.1:8080/exchange");
    assert!(http.server_name().is_err());
    let ipv6 = approved("[::1]", 8443, "::1");
    assert_eq!(ipv6.uri().authority().unwrap(), "[::1]:8443");
    assert_eq!(
        ipv6.server_name().unwrap(),
        rustls::pki_types::ServerName::from("::1".parse::<IpAddr>().unwrap())
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let direct = approved("127.0.0.1", addr.port(), "127.0.0.1");
    let (socket, mut peer) = direct.connect(&System, LIMIT).await.unwrap();
    assert_eq!(socket.peer_addr().unwrap(), addr);
    let never = dns(|_, _| panic!("unexpected DNS"));
    peer.recheck(&direct, addr, &never, LIMIT).await.unwrap();
    assert!(matches!(
        peer.recheck(
            &approved("api.invalid", addr.port(), "127.0.0.1"),
            addr,
            &never,
            LIMIT
        )
        .await,
        Err(Error::HttpRequestDenied)
    ));
}

#[tokio::test]
async fn reuse_does_not_extend_the_window_and_rebinding_retires_the_peer() {
    for (ttl, expiry) in [(None, 60), (Some(120), 60), (Some(5), 5)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let resolver = dns(move |count, port| {
            let ip = match count {
                0 => "::ffff:127.0.0.1",
                1 => "127.0.0.1",
                2 => "10.0.0.2",
                _ => panic!("resurrected old peer"),
            };
            Ok(answer(port, &[ip], ttl.map(Duration::from_secs)))
        });
        let request = approved("api.invalid", address.port(), "127.0.0.1");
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
    let request = approved("api.invalid", address.port(), "127.0.0.1");
    for mismatch in [false, true] {
        let resolver = local_dns(Duration::ZERO);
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
    let request = approved("api.invalid", address.port(), "127.0.0.1");
    for cancel in [true, false] {
        let resolver = local_dns(Duration::ZERO);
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
