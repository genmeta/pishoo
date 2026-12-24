use tokio::sync::oneshot;

use super::*;

async fn accept_h2(
    listener: &TcpListener,
    tls: &TlsAcceptor,
) -> h2::server::Connection<tokio_rustls::server::TlsStream<tokio::net::TcpStream>, Bytes> {
    let stream = tls
        .accept(listener.accept().await.unwrap().0)
        .await
        .unwrap();
    assert_eq!(stream.get_ref().1.server_name(), Some(HOST));
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    h2::server::handshake(stream).await.unwrap()
}

#[tokio::test]
async fn tls_duplex_keeps_upload_open_and_delivers_trailers() {
    let (_dir, permit, listener) = setup("https").await;
    let tls = tls(&permit, HOST, b"h2");
    let upstream = async {
        let mut server = accept_h2(&listener, &tls).await;
        let (mut request, mut respond) = server.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri(), permit.checked.uri());
        repeat(request.headers());
        let exchange = async {
            assert_eq!(request.body_mut().data().await.unwrap().unwrap(), DATA);
            let mut send = respond.send_response(Response::new(()), false).unwrap();
            send.send_data(Bytes::from_static(b"A"), false).unwrap();
            assert_eq!(request.body_mut().data().await.unwrap().unwrap(), "A+");
            assert!(request.body_mut().data().await.is_none());
            let fields = request.body_mut().trailers().await.unwrap().unwrap();
            repeat(&fields);
            send.send_data(DATA, false).unwrap();
            send.send_trailers(fields).unwrap();
        };
        tokio::select! {
            _ = server.accept() => panic!("unexpected retry or shutdown"),
            _ = exchange => (),
        }
        assert!(server.accept().await.is_none());
    };
    let client = async {
        let (tx, req) = upload(&permit);
        tx.send(Frame::data(DATA)).await.unwrap();
        let pool = Pool::default();
        let dns = Dns::default();
        let mut response = send(&pool, &permit, req, &dns).await.unwrap();
        assert_eq!(response.version(), Version::HTTP_2);
        let body = response.body_mut();
        let result = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let second = [result.as_ref(), b"+"].concat();
        tx.send(Frame::data(second.into())).await.unwrap();
        let mut trailers = HeaderMap::new();
        trailers.append("x-repeat", "one".parse().unwrap());
        trailers.append("x-repeat", "two".parse().unwrap());
        tx.send(Frame::trailers(trailers)).await.unwrap();
        let tail = body.collect().await.unwrap();
        repeat(tail.trailers().unwrap());
        assert_eq!(tail.to_bytes(), DATA);
        tx.closed().await;
    };
    timeout(LIMIT, async {
        tokio::join!(upstream, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_dns_retires_sender_without_interrupting_redirect_body() {
    let (_dir, permit, listener) = setup("https").await;
    let redirect = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("https://{}/other", redirect.local_addr().unwrap());
    let tls = tls(&permit, HOST, b"h2");
    bind(&permit, key(), b"test-placeholder");
    let (finish, checked) = oneshot::channel();
    let upstream = async {
        let mut server = accept_h2(&listener, &tls).await;
        let (request, mut respond) = server.accept().await.unwrap().unwrap();
        assert_eq!(request.headers()["x-service-key"], "test-placeholder");
        let response = Response::builder()
            .status(307)
            .header(header::LOCATION, &location)
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        send.send_data(DATA, false).unwrap();
        tokio::select! {
            _ = server.accept() => panic!("retired stream reused or prematurely closed"),
            result = checked => result.unwrap(),
        }
        send.send_data(Bytes::from_static(b"end"), true).unwrap();
        drop(send);
        drop(respond);
        drop(request);
        assert!(server.accept().await.is_none());
    };
    let client = async {
        let pool = Pool::default();
        let dns = Dns {
            expire: true,
            ..Default::default()
        };
        let mut response = send(&pool, &permit, empty(&permit), &dns).await.unwrap();
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(response.headers()[header::LOCATION], location);
        assert_eq!(
            response
                .body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            DATA
        );
        let next = grant(&permit.source, "https", permit.origin.port);
        assert!(matches!(
            send(&pool, &next, empty(&next), &dns).await,
            Err(Error::DnsError { .. })
        ));
        finish.send(()).unwrap();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "end"
        );
        assert_eq!(dns.calls.load(Ordering::SeqCst), 2);
    };
    timeout(LIMIT, async {
        tokio::select! {
            biased;
            _ = redirect.accept() => panic!("followed a redirect"),
            _ = async {tokio::join!(upstream, client);} => (),
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_reuses_a_connection_until_rotation_and_refuses_delegated_calls() {
    let (_dir, permit, listener) = setup("https").await;
    let tls = tls(&permit, HOST, b"h2");
    let values = ["first-placeholder", "next-placeholder"];
    let server = async {
        for value in values {
            let mut connection = accept_h2(&listener, &tls).await;
            for _ in 0..2 {
                let (req, mut tx) = connection.accept().await.unwrap().unwrap();
                assert_eq!(req.headers()["x-service-key"], value);
                tx.send_response(Response::new(()), true).unwrap();
            }
            assert!(
                connection.accept().await.is_none(),
                "old authenticated connection reused"
            );
        }
    };
    let client = async {
        let pool = Pool::default();
        let dns = Dns::default();
        for (index, value) in values.into_iter().enumerate() {
            bind(&permit, key(), value.as_bytes());
            for _ in 0..2 {
                let next = grant(&permit.source, "https", permit.origin.port);
                let response = send(&pool, &next, empty(&next), &dns).await.unwrap();
                assert!(response.status().is_success());
                response.into_body().collect().await.unwrap();
                let blocked = pool
                    .send(
                        &next,
                        &delegated_service(),
                        empty(&next),
                        &dns,
                        Default::default(),
                    )
                    .await;
                assert!(matches!(blocked, Err(Error::HttpRequestDenied)));
            }
            assert_eq!(dns.calls.load(Ordering::SeqCst), index + 1);
        }
    };
    timeout(LIMIT, async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forbidden_announcement_never_dials_and_late_trailers_abort_the_stream() {
    let (_dir, permit, listener) = setup("https").await;
    let tls = tls(&permit, HOST, b"h2");
    bind(&permit, key(), b"test-placeholder");
    let pool = Pool::default();
    let dns = Dns::default();
    let fields = ["pishoo-operation-proof", "x_service_key"];
    for name in fields {
        let mut req = empty(&permit);
        req.headers_mut()
            .append(header::TRAILER, name.parse().unwrap());
        assert!(matches!(
            send(&pool, &permit, req, &dns).await,
            Err(Error::HttpRequestDenied)
        ));
    }
    assert_eq!(dns.calls.load(Ordering::SeqCst), 0);
    let (notify, mut observed) = mpsc::unbounded_channel();
    let server = async {
        let mut server = accept_h2(&listener, &tls).await;
        for _ in fields {
            let (mut request, _response) = server.accept().await.unwrap().unwrap();
            let received = async {
                assert_eq!(request.body_mut().data().await.unwrap().unwrap(), DATA);
                notify.send(()).unwrap();
                let err = request.body_mut().data().await.unwrap().unwrap_err();
                assert_eq!(err.reason(), Some(h2::Reason::CANCEL));
                notify.send(()).unwrap();
            };
            tokio::select! {
                biased;
                _ = received => (),
                _ = server.accept() => panic!("unexpected second exchange"),
            }
        }
        assert!(server.accept().await.is_none());
    };
    let client = async move {
        for name in fields {
            let (tx, req) = upload(&permit);
            // Hold the writer in request-body cleanup after it triggers CANCEL.
            // A response error must not depend on the writer task having exited.
            let (resume, hold) = std::sync::mpsc::channel();
            let (dropping, dropped) = oneshot::channel();
            let req = req.map(|mut body| {
                let frames = async_stream::stream! {
                    let _cleanup = scopeguard::guard(hold, |hold| {
                        let _ = dropping.send(());
                        let _ = hold.recv_timeout(LIMIT);
                    });
                    while let Some(frame) = body.frame().await { yield frame; }
                };
                StreamBody::new(Box::pin(frames)).boxed_unsync()
            });
            let feed = async {
                tx.send(Frame::data(DATA)).await.unwrap();
                observed.recv().await.unwrap();
                let mut trailers = HeaderMap::new();
                trailers.append(name, "a".parse().unwrap());
                trailers.append(name, "b".parse().unwrap());
                tx.send(Frame::trailers(trailers)).await.unwrap();
                observed.recv().await.unwrap();
            };
            let call = async {
                let result = send(&pool, &permit, req, &dns).await;
                dropped.await.unwrap();
                resume.send(()).expect("response waited for writer cleanup");
                result
            };
            let ((), result) = tokio::join!(feed, call);
            assert!(
                matches!(result, Err(Error::HttpRequestDenied)),
                "{result:?}"
            );
        }
    };
    timeout(LIMIT, async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn late_forbidden_trailer_reports_denial_on_an_already_delivered_response() {
    let (_dir, permit, listener) = setup("https").await;
    let tls = tls(&permit, HOST, b"h2");
    let pool = Pool::default();
    let server = async {
        let mut conn = accept_h2(&listener, &tls).await;
        let (mut req, mut respond) = conn.accept().await.unwrap().unwrap();
        let exchange = async {
            assert_eq!(req.body_mut().data().await.unwrap().unwrap(), DATA);
            let mut response = respond.send_response(Response::new(()), false).unwrap();
            response.send_data(DATA, false).unwrap();
            let reset = req.body_mut().data().await.unwrap().unwrap_err();
            assert_eq!(reset.reason(), Some(h2::Reason::CANCEL));
        };
        tokio::select! {
            biased;
            _ = exchange => (),
            _ = conn.accept() => panic!("unexpected second exchange"),
        }
    };
    let client = async {
        let (tx, req) = upload(&permit);
        tx.send(Frame::data(DATA)).await.unwrap();
        let mut response = send(&pool, &permit, req, &Dns::default()).await.unwrap();
        assert_eq!(response.status(), 200);
        let body = response.body_mut();
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            DATA
        );
        let mut trailers = HeaderMap::new();
        trailers.insert("pishoo-as", "forbidden".parse().unwrap());
        tx.send(Frame::trailers(trailers)).await.unwrap();
        assert!(matches!(
            body.frame().await,
            Some(Err(Error::HttpRequestDenied))
        ));
    };
    timeout(LIMIT, async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn revocation_stops_multiplexed_upload_and_pending_response() {
    let (_dir, permit, listener) = setup("https").await;
    let tls = tls(&permit, HOST, b"h2");
    let (started, pending) = oneshot::channel();
    let server = async {
        let mut server = accept_h2(&listener, &tls).await;
        let (_request, mut first) = server.accept().await.unwrap().unwrap();
        let mut body = first.send_response(Response::new(()), false).unwrap();
        body.send_data(DATA, false).unwrap();
        let (_other, _second) = server.accept().await.unwrap().unwrap();
        started.send(()).unwrap();
        assert!(!matches!(server.accept().await, Some(Ok(_))));
    };
    let client = async {
        let pool = Pool::default();
        let dns = Dns::default();
        let (tx, req) = upload(&permit);
        let mut response = send(&pool, &permit, req, &dns).await.unwrap();
        assert_eq!(
            response
                .body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            DATA
        );
        let revoke = async {
            pending.await.unwrap();
            // Same signal fired by the management transaction after COMMIT.
            permit.cancelled.cancel();
        };
        let ((), second, next) = tokio::join!(
            revoke,
            send(&pool, &permit, empty(&permit), &dns),
            response.body_mut().frame()
        );
        assert!(matches!(second, Err(Error::HttpRequestDenied)));
        assert!(matches!(next, Some(Err(Error::HttpRequestDenied))));
        tx.closed().await;
        assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
    };
    timeout(LIMIT, async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}
