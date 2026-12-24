//! HTTP/2 early-response probes over in-memory streams and loopback TLS.
use std::{error::Error, future::poll_fn, time::Duration};

use bytes::Bytes;
use h2::Reason;
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::DuplexStream;

#[path = "http2_early/loopback.rs"]
pub(in crate::sandbox::tests::execution) mod loopback;

const TARGET: &str = "https://upload.invalid/test";
const FIRST: Bytes = Bytes::from_static(b"first");
const DENIED: Bytes = Bytes::from_static(b"denied");
const PART: Bytes = Bytes::from_static(b"den");

#[derive(Debug, Clone, Copy)]
enum Reply {
    Complete(StatusCode),
    Interrupted(Reason),
    NoHeaders,
}

impl Reply {
    fn reason(self) -> Reason {
        match self {
            Self::Interrupted(reason) => reason,
            _ => Reason::NO_ERROR,
        }
    }

    fn status(self) -> Option<StatusCode> {
        match self {
            Self::Complete(status) => Some(status),
            Self::Interrupted(_) => Some(StatusCode::PAYLOAD_TOO_LARGE),
            Self::NoHeaders => None,
        }
    }
}

async fn upstream(io: DuplexStream, reply: Reply) {
    let mut server = h2::server::handshake(io).await.unwrap();
    let (mut request, mut respond) = server.accept().await.unwrap().unwrap();
    let first = tokio::select! {
        _ = server.accept() => panic!("expected only the original upload"),
        first = request.body_mut().data() => first.unwrap().unwrap(),
    };
    assert_eq!(first, FIRST);
    assert!(!request.body().is_end_stream());
    eprintln!("peer received first DATA, upload open");

    if let Some(status) = reply.status() {
        let headers = Response::builder().status(status).body(()).unwrap();
        let mut send = respond.send_response(headers, false).unwrap();
        let complete = matches!(reply, Reply::Complete(_));
        let body = if complete { DENIED } else { PART };
        send.send_data(body, complete).unwrap();
        // Flush the small response into the in-memory pipe before resetting.
        // Otherwise h2 can discard queued HEADERS/DATA. No yield to the client.
        assert!(futures::poll!(poll_fn(|cx| server.poll_accept(cx))).is_pending());
        eprintln!("peer sent {status}, DATA end_stream={complete}");
        send.send_reset(reply.reason());
    } else {
        respond.send_reset(reply.reason());
    }
    assert!(futures::poll!(poll_fn(|cx| server.poll_accept(cx))).is_pending());
    eprintln!("peer sent RST_STREAM({:?})", reply.reason());
    // Keep the transport open until the client finishes both halves.
    assert!(server.accept().await.is_none(), "unexpected retry");
}

async fn hyper_client(io: DuplexStream, reply: Reply) {
    let (mut client, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io))
            .await
            .unwrap();
    let driver = tokio::spawn(conn);
    let (tx, body) = super::upload();
    let writer = tokio::spawn(async move {
        tx.send(Ok(Frame::data(FIRST))).await.unwrap();
        tx.closed().await;
        eprintln!("hyper upload closed");
    });
    eprintln!("hyper send_request");
    let result = client
        .send_request(Request::post(TARGET).body(body).unwrap())
        .await;
    if let Some(status) = reply.status() {
        let response = result.unwrap();
        assert_eq!(response.status(), status);
        eprintln!("hyper received {status}");
        let mut body = response.into_body();
        let bytes = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let tail = body.frame().await;
        match reply {
            Reply::Complete(_) => {
                assert_eq!(bytes, DENIED);
                assert!(tail.is_none());
                eprintln!("hyper complete body");
            }
            Reply::Interrupted(reason) => {
                assert_eq!(bytes, PART);
                // Characterize Incoming's handling of NO_ERROR without END_STREAM.
                // The direct h2 probe below must distinguish this from clean EOF.
                if reason == Reason::NO_ERROR && tail.is_none() {
                    eprintln!("hyper truncated body reported EOF");
                } else {
                    let error = tail.unwrap().unwrap_err();
                    let reset = error.source().unwrap().downcast_ref::<h2::Error>().unwrap();
                    assert_eq!(reset.reason(), Some(reason));
                    eprintln!("hyper body error: {error:?}");
                }
            }
            Reply::NoHeaders => unreachable!(),
        }
    } else {
        let error = result.unwrap_err();
        let reset = error.source().unwrap().downcast_ref::<h2::Error>().unwrap();
        assert_eq!(reset.reason(), Some(reply.reason()));
        eprintln!("hyper no final response: {error:?}");
    }
    writer.await.unwrap();
    eprintln!("hyper upload task joined");
    drop(client);
    driver.await.unwrap().unwrap();
}

async fn h2_client(io: DuplexStream, reply: Reply) {
    let (client, conn) = h2::client::handshake(io).await.unwrap();
    let driver = tokio::spawn(conn);
    let mut client = client.ready().await.unwrap();
    eprintln!("h2 send_request");
    let (response, mut send) = client
        .send_request(Request::post(TARGET).body(()).unwrap(), false)
        .unwrap();
    let writer = tokio::spawn(async move {
        send.send_data(FIRST, false).unwrap();
        let reset = poll_fn(|cx| send.poll_reset(cx)).await.unwrap();
        assert_eq!(reset, reply.reason());
        eprintln!("h2 upload reset: {reset:?}");
    });
    // Deliberately consume the upload termination first to stress this ordering.
    writer.await.unwrap();
    eprintln!("h2 upload task joined");
    check_response(response, reply).await;
    drop(client);
    driver.await.unwrap().unwrap();
}

async fn check_response(response: h2::client::ResponseFuture, reply: Reply) {
    if let Some(status) = reply.status() {
        let mut response = response.await.unwrap();
        assert_eq!(response.status(), status);
        eprintln!("h2 received {status}");
        let body = response.body_mut();
        let bytes = body.data().await.unwrap().unwrap();
        if matches!(reply, Reply::Complete(_)) {
            assert_eq!(bytes, DENIED);
            assert!(body.data().await.is_none());
            assert!(body.trailers().await.unwrap().is_none());
            eprintln!("h2 complete body");
        } else {
            assert_eq!(bytes, PART);
            let error = body.data().await.unwrap().unwrap_err();
            assert_eq!(error.reason(), Some(reply.reason()));
            eprintln!("h2 body error: {error:?}");
        }
    } else {
        assert_eq!(response.await.unwrap_err().reason(), Some(reply.reason()));
        eprintln!("h2 no final response");
    }
}

async fn probe(reply: Reply) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, peer) = tokio::io::duplex(16 * 1024);
        tokio::join!(hyper_client(client, reply), upstream(peer, reply));
        let (client, peer) = tokio::io::duplex(16 * 1024);
        tokio::join!(h2_client(client, reply), upstream(peer, reply));
    })
    .await
    .unwrap_or_else(|_| panic!("stalled HTTP/2 exchange: {reply:?}"));
}

#[tokio::test]
async fn complete_401_then_no_error() {
    probe(Reply::Complete(StatusCode::UNAUTHORIZED)).await;
}

#[tokio::test]
async fn complete_413_then_no_error() {
    probe(Reply::Complete(StatusCode::PAYLOAD_TOO_LARGE)).await;
}

#[tokio::test]
async fn interrupted_413_then_cancel() {
    probe(Reply::Interrupted(Reason::CANCEL)).await;
}

#[tokio::test]
async fn interrupted_413_then_no_error() {
    probe(Reply::Interrupted(Reason::NO_ERROR)).await;
}

#[tokio::test]
async fn no_error_without_final_response() {
    probe(Reply::NoHeaders).await;
}
