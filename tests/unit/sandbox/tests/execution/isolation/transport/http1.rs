use http_body_util::Full;
use hyper::{server::conn::http1::Builder, service::service_fn};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;

use super::*;

async fn http1_exchange(scheme: &str) {
    let (_dir, permit, listener) = setup(scheme).await;
    let tls = (scheme == "https").then(|| tls(&permit, HOST, b"http/1.1"));
    let port = permit.origin.port;
    let upstream = async {
        let (socket, _) = listener.accept().await.unwrap();
        let service = service_fn(|request: Request<hyper::body::Incoming>| async move {
            assert_eq!(request.version(), Version::HTTP_11);
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.uri().to_string(), PATH);
            assert_eq!(request.headers()[header::HOST], format!("{HOST}:{port}"));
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
        if let Some(tls) = tls {
            let stream = tls.accept(socket).await.unwrap();
            assert_eq!(stream.get_ref().1.server_name(), Some(HOST));
            Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        } else {
            Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        }
    };
    let client = async {
        let pool = Pool::default();
        let dns = Dns::default();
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
    };
    timeout(LIMIT, async {
        tokio::join!(upstream, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http1_reuses_only_checked_sockets_and_preserves_business_responses() {
    http1_exchange("http").await;
    http1_exchange("https").await;
}

// Same authority, listener and subject, different release and authorization.
// Keep all connections open concurrently so that isolation cannot pass by
// simply observing the first socket being closed by its peer.
#[tokio::test]
async fn pool_separates_identity_release_channel_and_policy() {
    let (_dir, permit, listener) = setup("http").await;
    let profile = &permit.source.profile;
    let dev = grant(&source(profile, "1.1.0"), "http", permit.origin.port);
    let other = permit
        .source
        .authorize(
            DEV,
            permit.origin.clone(),
            &Method::POST,
            &PATH.parse().unwrap(),
        )
        .unwrap();
    let client = async {
        let pool = Pool::default();
        let dns = Dns::default();
        async fn check(pool: &Pool, permit: &Grant, dns: &Dns) -> Bytes {
            send(pool, permit, empty(permit), dns)
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        }
        for (grant, serial) in [(&permit, "1"), (&dev, "2"), (&other, "3"), (&permit, "1")] {
            assert_eq!(check(&pool, grant, &dns).await, serial);
        }
        database(profile)
            .execute(
                "UPDATE package_network_policy SET max_response_bytes=1234 WHERE id=1",
                [],
            )
            .unwrap();
        assert!(matches!(
            send(&pool, &permit, empty(&permit), &dns).await,
            Err(Error::HttpRequestDenied)
        ));
        let updated = grant(&permit.source, "http", permit.origin.port);
        assert_eq!(check(&pool, &updated, &dns).await, "4");
        assert_eq!(dns.calls.load(Ordering::SeqCst), 4);
    };
    let server = async {
        let mut peers = tokio::task::JoinSet::new();
        for serial in 1..=4 {
            let (tcp, _) = listener.accept().await.unwrap();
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
        let (_dir, permit, listener) = setup("http").await;
        let server = async {
            let socket = listener.accept().await.unwrap().0;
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
            let response = send(&Pool::default(), &permit, req, &Dns::default())
                .await
                .unwrap();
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
