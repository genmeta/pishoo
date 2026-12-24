//! Force an idle connection to close after checkout, during the DNS refresh.
//! The replacement must consume the already filtered answer, even at zero TTL.
use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Notify,
};

#[derive(Default)]
struct Refresh {
    calls: AtomicUsize,
    checked_out: Notify,
    disconnected: Notify,
}

impl Resolver for Refresh {
    async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
        assert_eq!(name, HOST);
        match self.calls.fetch_add(1, Ordering::SeqCst) {
            0 => (),
            1 => {
                self.checked_out.notify_one();
                self.disconnected.notified().await;
            }
            _ => panic!("unexpected second resolution for the same request"),
        }
        Ok(Answer {
            addresses: vec![([127, 0, 0, 1], port).into()],
            ttl: Some(Duration::ZERO),
        })
    }
}

async fn request_head(socket: &mut TcpStream) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 4096);
        head.push(socket.read_u8().await.unwrap());
    }
    assert!(head.starts_with(format!("POST {PATH} HTTP/1.1\r\n").as_bytes()));
}

async fn two_requests(permit: &Grant, dns: &Refresh) {
    let pool = Pool::default();
    for status in [200, 201] {
        let response = pool
            .send(
                permit,
                &Caller::Anonymous,
                empty(permit),
                dns,
                RequestOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        response.into_body().collect().await.unwrap();
    }
    assert_eq!(dns.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http1_idle_eof_during_refresh_opens_one_replacement() {
    let (_dir, permit, listener) = setup("http").await;
    let dns = Refresh::default();
    let server = async {
        let mut first = listener.accept().await.unwrap().0;
        request_head(&mut first).await;
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        dns.checked_out.notified().await;
        first.shutdown().await.unwrap();
        assert_eq!(
            first.read(&mut [0; 1]).await.unwrap(),
            0,
            "old sender dispatched a request"
        );
        dns.disconnected.notify_one();
        let mut second = listener.accept().await.unwrap().0;
        request_head(&mut second).await;
        second
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    timeout(LIMIT, async {
        tokio::join!(server, two_requests(&permit, &dns));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http2_graceful_close_during_refresh_opens_one_replacement() {
    let (_dir, permit, listener) = setup("https").await;
    let tls = tls(&permit, HOST, b"h2");
    let dns = Refresh::default();
    let server = async {
        for status in [200, 201] {
            let stream = tls
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            assert_eq!(stream.get_ref().1.server_name(), Some(HOST));
            let mut session = h2::server::handshake(stream).await.unwrap();
            let (request, mut reply) = session.accept().await.unwrap().unwrap();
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
                assert!(session.accept().await.is_none());
                dns.disconnected.notify_one();
            } else {
                assert!(session.accept().await.is_none());
            }
        }
    };
    timeout(LIMIT, async {
        tokio::join!(server, two_requests(&permit, &dns));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disconnect_after_dispatch_never_replays_the_request() {
    let (_dir, permit, listener) = setup("http").await;
    let dns = Dns::default();
    let pool = Pool::default();
    let server = async {
        let mut first = listener.accept().await.unwrap().0;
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
