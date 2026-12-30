use super::*;
use crate::Body;
use bytes::Bytes;
use http_body::Frame;
use http_body_util::StreamBody;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};

const URI: &str = "https://receiver.dhttp.net/slow";
const LIMIT: Duration = Duration::from_secs(3);
type Pending = JoinHandle<crate::Result<http::Response<Body>>>;

fn upload(length: u64) -> (mpsc::Sender<Bytes>, Request<Body>) {
    let (tx, rx) = mpsc::channel(1);
    let frames = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|bytes| (Ok::<_, dhttp::BoxError>(Frame::data(bytes)), rx))
    });
    let request = Request::post(URI)
        .header(header::CONTENT_LENGTH, length)
        .body(StreamBody::new(frames).boxed_unsync())
        .unwrap();
    (tx, request)
}

async fn start(request: Request<Body>) -> (TcpStream, Pending) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route = ProxyLocation {
        location: "/".into(),
        proxy_pass: format!("http://{}", listener.local_addr().unwrap())
            .parse::<http::Uri>()
            .unwrap()
            .into_parts(),
    };
    let pending = tokio::spawn(proxy(route, request));
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.unwrap());
    }
    (socket, pending)
}

async fn advance(seconds: u64) {
    // Resume before awaiting real network I/O to avoid time auto-advancing.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
    tokio::task::yield_now().await;
}

async fn expired(pending: Pending) {
    let error = timeout(LIMIT, pending).await.unwrap().unwrap().unwrap_err();
    assert!(matches!(error, Error::Deadline));
    assert_eq!(error.status(), StatusCode::GATEWAY_TIMEOUT);
}

#[tokio::test]
async fn slow_headers_and_long_uploads_keep_their_original_requests() {
    for count in [0, 48] {
        let (tx, request) = upload(count);
        let (mut peer, pending) = start(if count == 0 {
            Request::get(URI).body(Body::default()).unwrap()
        } else {
            request
        })
        .await;
        for _ in 0..count {
            advance(10).await;
            tx.send(Bytes::from_static(b"x")).await.unwrap();
            assert_eq!(timeout(LIMIT, peer.read_u8()).await.unwrap().unwrap(), b'x');
        }
        drop(tx);
        advance(35).await;
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
            .await
            .unwrap();
        let response = timeout(LIMIT, pending).await.unwrap().unwrap().unwrap();
        assert_eq!(response.status(), 200);
        advance(301).await;
        peer.write_all(b"y").await.unwrap();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "y"
        );
    }
}

#[tokio::test]
async fn only_nonempty_data_extends_the_idle_deadline() {
    let (tx, request) = upload(2);
    let (mut peer, pending) = start(request).await;
    advance(290).await;
    tx.send(Bytes::from_static(b"x")).await.unwrap();
    assert_eq!(timeout(LIMIT, peer.read_u8()).await.unwrap().unwrap(), b'x');
    advance(11).await;
    assert!(!pending.is_finished());
    advance(200).await;
    peer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        .await
        .unwrap();
    for _ in 0..3 {
        timeout(LIMIT, tx.send(Bytes::new()))
            .await
            .unwrap()
            .unwrap();
    }
    advance(88).await;
    assert!(!pending.is_finished());
    advance(2).await;
    expired(pending).await;
    timeout(LIMIT, tx.closed()).await.unwrap();
    assert_eq!(
        timeout(LIMIT, peer.read(&mut [0])).await.unwrap().unwrap(),
        0
    );
}

#[tokio::test]
async fn websocket_and_idle_get_have_separate_deadlines() {
    let (_http, get) = start(Request::get(URI).body(Body::default()).unwrap()).await;
    let (_ws, upgrade) = start(websocket::ha_request(URI, Body::default())).await;
    advance(31).await;
    expired(upgrade).await;
    advance(268).await;
    assert!(!get.is_finished());
    advance(2).await;
    expired(get).await;
}

#[tokio::test]
async fn early_error_stops_the_upload_without_losing_the_response() {
    timeout(LIMIT, async {
        for status in [401, 403, 408, 413, 504] {
            let (tx, request) = upload(2);
            let (mut peer, pending) = start(request).await;
            tx.send(Bytes::from_static(b"x")).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), b'x');
            peer.write_all(
                format!("HTTP/1.1 {status} Error\r\nContent-Length: 4\r\nX-Test: yes\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let response = pending.await.unwrap().unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()["x-test"], "yes");
            tx.closed().await;
            peer.write_all(b"deny").await.unwrap();
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "deny"
            );
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_the_request_or_response_closes_the_upstream() {
    timeout(LIMIT, async {
        for stage in ["upload", "headers", "download"] {
            let (tx, request) = upload(1);
            let (mut peer, pending) = start(request).await;
            if stage == "headers" {
                tx.send(Bytes::from_static(b"x")).await.unwrap();
                assert_eq!(peer.read_u8().await.unwrap(), b'x');
            }
            if stage == "download" {
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                    .await
                    .unwrap();
                drop(pending.await.unwrap().unwrap());
            } else {
                pending.abort();
                assert!(pending.await.unwrap_err().is_cancelled());
            }
            tx.closed().await;
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn finishing_chunked_upload_with_trailers_does_not_restart_the_clock() {
    let (tx, rx) = mpsc::channel(1);
    let frames = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|frame| (Ok::<_, dhttp::BoxError>(frame), rx))
    });
    let request = Request::post(URI)
        .header(header::TRAILER, "x-end")
        .body(StreamBody::new(frames).boxed_unsync())
        .unwrap();
    let (mut peer, pending) = start(request).await;
    tx.send(Frame::data(Bytes::from_static(b"x")))
        .await
        .unwrap();
    let mut data = [0; 6];
    timeout(LIMIT, peer.read_exact(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&data, b"1\r\nx\r\n");
    advance(290).await;
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-end", "yes".parse().unwrap());
    tx.send(Frame::trailers(trailers)).await.unwrap();
    drop(tx);
    let mut end = Vec::new();
    timeout(LIMIT, async {
        while !end.ends_with(b"\r\n\r\n") {
            end.push(peer.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    assert!(String::from_utf8(end).unwrap().contains("x-end: yes"));
    advance(11).await;
    expired(pending).await;
}

async fn blocked_upload() -> (mpsc::Sender<Bytes>, TcpStream, Pending) {
    let (tx, request) = upload(1 << 31);
    let (peer, pending) = start(request).await;
    // The upstream never reads past the headers. Wait for the one-frame
    // channel to stop draining, without assuming a particular TCP buffer size.
    let chunk = Bytes::from_static(&[0; 65536]);
    timeout(LIMIT, async {
        while let Ok(result) = timeout(Duration::from_millis(100), tx.send(chunk.clone())).await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    (tx, peer, pending)
}

#[tokio::test]
async fn upstream_backpressure_expires_even_when_the_client_has_more_data() {
    let (tx, _peer, pending) = blocked_upload().await;
    advance(301).await;
    expired(pending).await;
    timeout(LIMIT, tx.closed()).await.unwrap();
}

#[tokio::test]
async fn rejection_releases_a_blocked_upload_before_the_response_body_arrives() {
    let (tx, mut peer, pending) = blocked_upload().await;
    timeout(LIMIT, async {
        peer.write_all(b"HTTP/1.1 413 Rejected\r\nContent-Length: 4\r\n\r\n")
            .await
            .unwrap();
        let response = pending.await.unwrap().unwrap();
        assert_eq!(response.status(), 413);
        // Do not drain the TCP receive buffer or finish the response first.
        tx.closed().await;
        peer.write_all(b"deny").await.unwrap();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "deny"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_diagnostics_distinguish_timeout_from_upstream_status_without_request_data() {
    use tracing::instrument::WithSubscriber;
    let dir = tempfile::tempdir().unwrap();
    for upstream in [true, false] {
        let log = dir.path().join("proxy.log");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let route = ProxyLocation {
            location: "/query/".into(),
            proxy_pass: format!("http://{}", listener.local_addr().unwrap())
                .parse::<http::Uri>()
                .unwrap()
                .into_parts(),
        };
        let request = Request::get("/query/secret-path?ticket=secret-query")
            .header("authorization", "Bearer secret-token")
            .body(AxumBody::empty())
            .unwrap();
        let pending = tokio::spawn(
            proxy_pass(vec![route], request)
                .with_subscriber(crate::test_support::diagnostics(&log)),
        );
        let (mut peer, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(peer.read_u8().await.unwrap());
        }
        if upstream {
            peer.write_all(b"HTTP/1.1 504 Timeout\r\nContent-Length: 12\r\n\r\nsecret-reply")
                .await
                .unwrap();
        } else {
            advance(301).await;
        }
        let response = timeout(LIMIT, pending).await.unwrap().unwrap();
        assert_eq!(response.status(), 504);
        assert_eq!(response.extensions().get::<Upstream>().is_some(), upstream);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let events = std::fs::read_to_string(&log).unwrap();
        assert!(
            events.contains("mount: /query/") && events.contains("status: 504"),
            "{events}"
        );
        assert!(!events.contains("secret-"));
        if upstream {
            assert_eq!(bytes, "secret-reply");
            assert!(events.contains("stage: upstream_response"));
            assert!(!events.contains("local proxy timeout"));
        } else {
            assert!(
                events.contains("stage: response_headers")
                    && events.contains("limit_ms: 300000")
                    && events.contains("idle_ms:")
            );
            let public = std::str::from_utf8(&bytes).unwrap();
            assert!(
                !public.contains("127.0.0.1")
                    && !public.contains("secret-")
                    && !public.contains("response_headers")
            );
        }
    }
}

#[tokio::test]
async fn completed_success_does_not_cancel_the_rest_of_the_upload() {
    timeout(LIMIT, async {
        for status in [200, 202, 204] {
            let (tx, request) = upload(2);
            let (mut peer, pending) = start(request).await;
            tx.send(Bytes::from_static(b"A")).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), b'A');
            if status == 204 {
                peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .unwrap();
            } else {
                peer.write_all(
                    format!("HTTP/1.1 {status} OK\r\nContent-Length: 2\r\n\r\nok").as_bytes(),
                )
                .await
                .unwrap();
            }
            let response = pending.await.unwrap().unwrap();
            assert_eq!(response.status(), status);
            if status == 204 {
                // A no-body response need never be polled.
                drop(response);
            } else {
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    "ok"
                );
            }
            tokio::task::yield_now().await;
            tx.send(Bytes::from_static(b"B")).await.unwrap();
            drop(tx);
            assert_eq!(peer.read_u8().await.unwrap(), b'B');
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}
