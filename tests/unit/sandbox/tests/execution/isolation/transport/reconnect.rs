//! Force an idle connection to close after checkout, during the DNS refresh.
//! The replacement must consume the already filtered answer, even at zero TTL.
use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Notify,
};

struct Refresh {
    address: SocketAddr,
    calls: AtomicUsize,
    checked_out: Notify,
    disconnected: Notify,
}

impl Refresh {
    fn new(pool: &Pool) -> Self {
        Self {
            address: pool.test_address(),
            calls: AtomicUsize::new(0),
            checked_out: Notify::new(),
            disconnected: Notify::new(),
        }
    }
}

impl Resolver for Refresh {
    async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
        assert_eq!(name, HOST);
        assert_eq!(port, 443);
        match self.calls.fetch_add(1, Ordering::SeqCst) {
            0 => (),
            1 => {
                self.checked_out.notify_one();
                self.disconnected.notified().await;
            }
            _ => panic!("unexpected second resolution for the same request"),
        }
        Ok(Answer {
            addresses: vec![],
            test_peer: Some(self.address),
            ttl: Some(Duration::ZERO),
        })
    }
}

async fn request_head(socket: &mut tokio_rustls::server::TlsStream<TcpStream>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 4096);
        head.push(socket.read_u8().await.unwrap());
    }
    assert!(head.starts_with(format!("POST {PATH} HTTP/1.1\r\n").as_bytes()));
}

async fn two_requests(permit: &Destination, dns: &Refresh, pool: Pool) {
    for status in [200, 201] {
        let response = pool
            .send(permit, empty(permit), dns, RequestOptions::default())
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        response.into_body().collect().await.unwrap();
    }
    assert_eq!(dns.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http1_idle_eof_during_refresh_opens_one_replacement() {
    let (_dir, permit, listener) = setup().await;
    let pool = Pool::default();
    let tls = tls(&pool, &listener, HOST, b"http/1.1");
    let dns = Refresh::new(&pool);
    let server = async {
        let mut first = tls
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        request_head(&mut first).await;
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        dns.checked_out.notified().await;
        first.shutdown().await.unwrap();
        // Check decoded application data. The client may send a TLS
        // close_notify before closing the underlying TCP connection.
        match first.read(&mut [0; 1]).await {
            Ok(0) => (),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
                ) => {}
            result => panic!("unexpected activity on the old connection: {result:?}"),
        }
        dns.disconnected.notify_one();
        let mut second = tls
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        request_head(&mut second).await;
        second
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    timeout(LIMIT, async {
        tokio::join!(server, two_requests(&permit, &dns, pool));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http2_graceful_close_during_refresh_opens_one_replacement() {
    let (_dir, permit, listener) = setup().await;
    let pool = Pool::default();
    let tls = tls(&pool, &listener, HOST, b"h2");
    let dns = Refresh::new(&pool);
    let server = async {
        for status in [200, 201] {
            let stream = tls
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            assert_eq!(stream.get_ref().1.server_name(), Some(HOST));
            let mut session = h2::server::handshake(stream).await.unwrap();
            let (request, mut reply) = session.accept().await.unwrap().unwrap();
            assert_eq!(reply.stream_id().as_u32(), 1);
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.uri(), permit.checked.uri());
            reply
                .send_response(Response::builder().status(status).body(()).unwrap(), true)
                .unwrap();
            drop(reply);
            drop(request);
            if status == 200 {
                tokio::select! {
                    _ = session.accept() => panic!("unexpected request on the old connection"),
                    _ = dns.checked_out.notified() => (),
                }
                session.graceful_shutdown();
            }
            // An idle client can close on the first GOAWAY while the server
            // is still flushing the last GOAWAY or TLS close_notify. Only
            // that teardown may race a socket close. Reject any new stream.
            match session.accept().await {
                None => (),
                Some(Err(error)) => assert!(
                    status == 200
                        && error.get_io().is_some_and(|e| {
                            matches!(
                                e.kind(),
                                io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::UnexpectedEof
                            )
                        }),
                    "HTTP/2 shutdown after {status}: {error:?}"
                ),
                Some(Ok((req, _))) => panic!("unexpected stream after {status}: {}", req.uri()),
            }
            if status == 200 {
                dns.disconnected.notify_one();
            }
        }
    };
    timeout(LIMIT, async {
        tokio::join!(server, two_requests(&permit, &dns, pool));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disconnect_after_dispatch_never_replays_the_request() {
    let (_dir, permit, listener) = setup().await;
    let pool = Pool::default();
    let tls = tls(&pool, &listener, HOST, b"http/1.1");
    let dns = Dns::new(&pool);
    let server = async {
        let mut first = tls
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        request_head(&mut first).await;
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        request_head(&mut first).await;
        drop(first);
    };
    let client = async {
        send(&pool, &permit, empty(&permit), &dns)
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap();
        assert!(send(&pool, &permit, empty(&permit), &dns).await.is_err());
        assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
    };
    timeout(LIMIT, async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn waiting_for_a_publisher_leaves_the_runtime_free_to_cancel() {
    use rustix::fs::FlockOperation;
    let (_dir, destination, listener) = setup().await;
    let pool = Pool::default();
    let _tls = tls(&pool, &listener, HOST, b"http/1.1");
    let dns = Dns::new(&pool);
    let lock =
        crate::package::identity_lock(&destination.source.profile, FlockOperation::LockExclusive)
            .unwrap();
    // The watchdog bounds a regression which blocks the only async worker.
    let (release, wait) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        let released = wait.recv_timeout(Duration::from_secs(4)).is_ok();
        drop(lock);
        released
    });
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        destination.source.retired.cancel();
    };
    let (result, ()) = tokio::join!(send(&pool, &destination, empty(&destination), &dns), cancel);
    let _ = release.send(());
    assert!(
        writer.join().unwrap(),
        "the identity lock blocked the Tokio worker"
    );
    assert!(matches!(result, Err(Error::HttpRequestDenied)));
    assert_eq!(dns.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn replacement_during_tls_does_not_dispatch_even_without_a_local_retirement() {
    use rustix::fs::FlockOperation;
    let (_dir, destination, listener) = setup().await;
    let pool = Pool::default();
    let tls = tls(&pool, &listener, HOST, b"http/1.1");
    let dns = Dns::new(&pool);
    let upstream = async {
        let (socket, _) = listener.accept().await.unwrap();
        // A different publisher process can commit while the handshake is
        // waiting. Neither a shared file lock nor a read transaction survives.
        {
            let profile = &destination.source.profile;
            let _writer =
                crate::package::identity_lock(profile, FlockOperation::NonBlockingLockExclusive)
                    .unwrap();
            assert_eq!(
                database(profile)
                    .execute(
                        "UPDATE package_release SET package_sha256=printf('%064x', 5)
                 WHERE name='agent' AND version='1.0.0'",
                        []
                    )
                    .unwrap(),
                1
            );
        }
        let mut stream = tls.accept(socket).await.unwrap();
        match stream.read(&mut [0; 1]).await {
            Ok(0) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) => {}
            result => panic!("unexpected bytes from the replaced release: {result:?}"),
        }
    };
    let ((), result) = timeout(LIMIT, async {
        tokio::join!(
            upstream,
            send(&pool, &destination, empty(&destination), &dns)
        )
    })
    .await
    .unwrap();
    assert!(
        matches!(result, Err(Error::HttpRequestDenied)),
        "{result:?}"
    );
    assert!(!destination.source.retired.is_cancelled());
    assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn registration_check_is_scoped_to_one_release_and_held_through_dispatch() {
    use rustix::fs::FlockOperation;
    let (_dir, destination, _) = setup().await;
    let profile = &destination.source.profile;
    let db = database(profile);
    // A broken sibling's metadata would fail a full catalog scan.
    db.execute(
        "UPDATE package_release SET meta_json='true' WHERE version='1.1.0'",
        [],
    )
    .unwrap();
    assert!(crate::package::catalog(&db).is_err());
    let lock = destination.lock_current(None).await.unwrap();
    assert!(
        crate::package::identity_lock(profile, FlockOperation::NonBlockingLockExclusive).is_err()
    );
    drop(lock);
    {
        let _writer =
            crate::package::identity_lock(profile, FlockOperation::NonBlockingLockExclusive)
                .unwrap();
        db.execute(
            "UPDATE package_release SET signer_fp=printf('%064x', 6) WHERE version='1.0.0'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(
        destination.lock_current(None).await,
        Err(Error::HttpRequestDenied)
    ));
}
