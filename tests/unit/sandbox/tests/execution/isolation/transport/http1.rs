use http_body_util::Full;
use hyper::{server::conn::http1::Builder, service::service_fn};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;

use super::*;

#[tokio::test]
async fn direct_ip_uses_the_declared_port_and_separates_http_from_https() {
    let (_dir, original, listener) = setup().await;
    let address = listener.local_addr().unwrap();
    let profile = &original.source.profile;
    let pool = Pool::default();
    let tls = tls(&pool, &listener, "127.0.0.1", b"http/1.1");
    for scheme in ["http", "https"] {
        database(profile)
            .execute(
                "INSERT INTO package_network_domain(package_name,package_version,domain)
                 VALUES('agent','1.0.0',?1)",
                [format!("{scheme}://{address}")],
            )
            .unwrap();
    }
    let source = source(profile, "1.0.0");
    let service = |label: &'static str| {
        service_fn(move |request: Request<hyper::body::Incoming>| async move {
            assert_eq!(request.version(), Version::HTTP_11);
            assert_eq!(request.uri().to_string(), PATH);
            assert_eq!(request.headers()[header::HOST], address.to_string());
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                label.as_bytes(),
            ))))
        })
    };
    let upstream = async {
        let (plain, _) = listener.accept().await.unwrap();
        let http = Builder::new().serve_connection(TokioIo::new(plain), service("http"));
        let https = async {
            let secure = tls
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            assert_eq!(secure.get_ref().1.server_name(), None);
            Builder::new()
                .serve_connection(TokioIo::new(secure), service("https"))
                .await
        };
        tokio::try_join!(http, https).unwrap();
    };
    let client = async {
        let dns = Dns::new(&pool);
        for scheme in ["http", "https", "http", "https"] {
            let target = origin(&format!("{scheme}://{address}{PATH}"));
            let permit = source
                .prepare(OWNER, target, &Method::POST, &PATH.parse().unwrap())
                .unwrap();
            let response = send(&pool, &permit, empty(&permit), &dns).await.unwrap();
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                scheme
            );
        }
        assert_eq!(dns.calls.load(Ordering::SeqCst), 0);
        drop(pool);
    };
    timeout(LIMIT, async { tokio::join!(upstream, client) })
        .await
        .unwrap();
}

#[tokio::test]
async fn http1_reuses_only_checked_sockets_and_preserves_business_responses() {
    let (_dir, permit, listener) = setup().await;
    let pool = Pool::default();
    let tls = tls(&pool, &listener, HOST, b"http/1.1");
    let upstream = async {
        let (socket, _) = listener.accept().await.unwrap();
        let service = service_fn(|request: Request<hyper::body::Incoming>| async move {
            assert_eq!(request.version(), Version::HTTP_11);
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.uri().to_string(), PATH);
            assert_eq!(request.headers()[header::HOST], HOST);
            assert_eq!(request.headers()["signature"], "business");
            repeat(request.headers());
            let body = request.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, DATA);
            Ok::<_, Infallible>(
                Response::builder()
                    .status(403)
                    .header("x-repeat", "one")
                    .header("x-repeat", "two")
                    .header("Connection", "x-hop")
                    .header("x-hop", "remove")
                    .body(Full::new(body))
                    .unwrap(),
            )
        });
        let stream = tls.accept(socket).await.unwrap();
        assert_eq!(stream.get_ref().1.server_name(), Some(HOST));
        Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
    };
    let client = async {
        let dns = Dns::new(&pool);
        for _ in 0..2 {
            let request = request(&permit, Full::new(DATA).map_err(Error::from).boxed_unsync());
            let response = send(&pool, &permit, request, &dns).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            repeat(response.headers());
            assert!(!response.headers().contains_key("x-hop"));
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                DATA
            );
        }
        assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
        drop(pool);
    };
    timeout(LIMIT, async {
        tokio::join!(upstream, client);
    })
    .await
    .unwrap();
}

// Same authority, listener and subject, different releases or subjects.
// Keep all connections open concurrently so that isolation cannot pass by
// simply observing the first socket being closed by its peer.
#[tokio::test]
async fn pool_separates_identity_and_release() {
    let (_dir, permit, listener) = setup().await;
    let pool = Pool::default();
    let tls = tls(&pool, &listener, HOST, b"http/1.1");
    let profile = &permit.source.profile;
    let dev = destination(&source(profile, "1.1.0"));
    let other = permit
        .source
        .prepare(
            DEV,
            permit.origin.clone(),
            &Method::POST,
            &PATH.parse().unwrap(),
        )
        .unwrap();
    let client = async {
        let dns = Dns::new(&pool);
        async fn check(pool: &Pool, permit: &Destination, dns: &Dns) -> Bytes {
            send(pool, permit, empty(permit), dns)
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        }
        for (destination, serial) in [(&permit, "1"), (&dev, "2"), (&other, "3"), (&permit, "1")] {
            assert_eq!(check(&pool, destination, &dns).await, serial);
        }
        assert_eq!(dns.calls.load(Ordering::SeqCst), 3);
        drop(pool);
    };
    let server = async {
        let mut peers = tokio::task::JoinSet::new();
        for serial in 1..=3 {
            let tcp = tls
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            peers.spawn(async move {
                let service = service_fn(move |_| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(serial.to_string()))))
                });
                Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .await
                    .unwrap();
            });
        }
        while let Some(result) = peers.join_next().await {
            result.unwrap();
        }
    };
    timeout(LIMIT, async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http1_early_error_preserves_the_complete_response() {
    for status in [StatusCode::UNAUTHORIZED, StatusCode::PAYLOAD_TOO_LARGE] {
        let (_dir, permit, listener) = setup().await;
        let pool = Pool::default();
        let tls = tls(&pool, &listener, HOST, b"http/1.1");
        let server = async {
            let socket = tls
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let service = service_fn(|mut req: Request<hyper::body::Incoming>| async move {
                assert_eq!(
                    req.body_mut()
                        .frame()
                        .await
                        .unwrap()
                        .unwrap()
                        .into_data()
                        .unwrap(),
                    DATA
                );
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .header(header::CONNECTION, "close")
                        .body(Full::new(DATA))
                        .unwrap(),
                )
            });
            Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        };
        let client = async {
            let (tx, req) = upload(&permit);
            tx.send(Frame::data(DATA)).await.unwrap();
            let response = send(&pool, &permit, req, &Dns::new(&pool)).await.unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                DATA
            );
            tx.closed().await;
        };
        timeout(LIMIT, async {
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}
