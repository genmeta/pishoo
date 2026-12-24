//! A fixed HTTP/2 peer avoids h2's server-side buffering of frames before reset.
use std::{io::Write, sync::Arc, task::Poll};

use rustls::{ClientConfig, RootCertStore, ServerConfig, crypto::ring, pki_types::PrivateKeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

use super::*;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const END_HEADERS: u8 = 4;
const ACK: u8 = 1;

async fn connect() -> (client::TlsStream<TcpStream>, server::TlsStream<TcpStream>) {
    let name = "upload.invalid";
    let key = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(key.cert.der().clone()).unwrap();
    let provider = Arc::new(ring::default_provider());
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            PrivateKeyDer::try_from(key.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
    client.alpn_protocols = vec![b"h2".to_vec()];
    server.alpn_protocols.clone_from(&client.alpn_protocols);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    let (client, server) = tokio::try_join!(
        TlsConnector::from(Arc::new(client)).connect(name.try_into().unwrap(), socket),
        TlsAcceptor::from(Arc::new(server)).accept(peer),
    )
    .unwrap();
    assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    (client, server)
}

pub(in crate::sandbox::tests::execution) fn append(
    bytes: &mut Vec<u8>,
    kind: u8,
    flags: u8,
    id: u32,
    payload: &[u8],
) {
    bytes.extend_from_slice(&[0, 0, u8::try_from(payload.len()).unwrap(), kind, flags]);
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(payload);
}

pub(in crate::sandbox::tests::execution) async fn read_frame(
    io: &mut server::TlsStream<TcpStream>,
) -> (u8, u8, u32, Vec<u8>) {
    let len = io.read_u32().await.unwrap();
    let kind = len as u8;
    let len = (len >> 8) as usize;
    assert!(len <= 16384);
    let flags = io.read_u8().await.unwrap();
    let id = io.read_u32().await.unwrap();
    let mut body = vec![0; len];
    io.read_exact(&mut body).await.unwrap();
    (kind, flags, id, body)
}

async fn exchange(
    reply: Reply,
    run: impl AsyncFnOnce(h2::client::SendRequest<Bytes>, Reply, mpsc::Sender<()>),
) {
    let (client, mut peer) = connect().await;
    let (ready, window) = oneshot::channel();
    let (waiting, mut blocked) = mpsc::channel(1);
    let server = async {
        let mut preface = [0; 24];
        peer.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        assert!(matches!(read_frame(&mut peer).await, (SETTINGS, 0, 0, _)));
        // SETTINGS_INITIAL_WINDOW_SIZE permits exactly the first DATA payload.
        let mut frames = Vec::new();
        append(
            &mut frames,
            SETTINGS,
            0,
            0,
            &[0, 4, 0, 0, 0, FIRST.len() as u8],
        );
        append(&mut frames, SETTINGS, ACK, 0, &[]);
        peer.write_all(&frames).await.unwrap();
        peer.flush().await.unwrap();
        assert_eq!(read_frame(&mut peer).await, (SETTINGS, ACK, 0, vec![]));
        ready.send(()).unwrap();
        assert!(matches!(
            read_frame(&mut peer).await,
            (HEADERS, END_HEADERS, 1, _)
        ));
        assert_eq!(read_frame(&mut peer).await, (DATA, 0, 1, FIRST.to_vec()));
        blocked
            .recv()
            .await
            .expect("upload never exhausted the window");

        frames.clear();
        if let Some(status) = reply.status() {
            // HPACK literal :status (static name index 8), three uncompressed digits.
            let mut headers = vec![8, 3];
            headers.extend_from_slice(status.as_str().as_bytes());
            append(&mut frames, HEADERS, END_HEADERS, 1, &headers);
            let complete = matches!(reply, Reply::Complete(_));
            let body = if complete { DENIED } else { PART };
            append(&mut frames, DATA, u8::from(complete), 1, &body);
        }
        append(
            &mut frames,
            RST_STREAM,
            0,
            1,
            &u32::from(reply.reason()).to_be_bytes(),
        );
        // Seal all frames in one TLS record and submit it in one TCP write.
        let (socket, tls) = peer.get_mut();
        tls.writer().write_all(&frames).unwrap();
        let mut record = Vec::new();
        tls.write_tls(&mut record).unwrap();
        assert!(!tls.wants_write());
        assert_eq!(
            record.len(),
            5 + u16::from_be_bytes([record[3], record[4]]) as usize
        );
        assert_eq!(socket.write(&record).await.unwrap(), record.len());
        eprintln!(
            "one TLS record: {reply:?}, RST_STREAM({:?})",
            reply.reason()
        );
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
        // Only a connection-level GOAWAY is allowed after the first DATA.
        assert!(
            rest.is_empty() || (rest.len() == 17 && rest[3] == 7),
            "{rest:?}"
        );
    };
    let upload = async {
        let (client, conn) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(conn);
        window.await.unwrap();
        run(client.ready().await.unwrap(), reply, waiting).await;
        driver.await.unwrap().unwrap();
    };
    tokio::join!(server, upload);
}

async fn direct(
    mut client: h2::client::SendRequest<Bytes>,
    reply: Reply,
    waiting: mpsc::Sender<()>,
) {
    let (response, mut send) = client
        .send_request(Request::post(TARGET).body(()).unwrap(), false)
        .unwrap();
    let writer = tokio::spawn(async move {
        send.send_data(FIRST, false).unwrap();
        send.reserve_capacity(1);
        let mut waiting = Some(waiting);
        let reset = poll_fn(|cx| {
            if let Poll::Ready(result) = send.poll_reset(cx) {
                return Poll::Ready(result);
            }
            assert!(send.poll_capacity(cx).is_pending());
            assert_eq!(send.capacity(), 0);
            if let Some(waiting) = waiting.take() {
                eprintln!("h2 upload waiting for capacity, window exhausted");
                waiting.try_send(()).unwrap();
            }
            Poll::Pending
        })
        .await
        .unwrap();
        assert_eq!(reset, Reason::NO_ERROR);
    });
    writer.await.unwrap();
    eprintln!("blocked writer joined after NO_ERROR");
    check_response(response, reply).await;
}

async fn probe(reply: Reply) {
    tokio::time::timeout(Duration::from_secs(5), exchange(reply, direct))
        .await
        .unwrap_or_else(|_| panic!("stalled TLS exchange: {reply:?}"));
}

#[tokio::test]
async fn blocked_upload_retains_complete_401_and_413() {
    probe(Reply::Complete(StatusCode::UNAUTHORIZED)).await;
    probe(Reply::Complete(StatusCode::PAYLOAD_TOO_LARGE)).await;
}

#[tokio::test]
async fn blocked_upload_detects_missing_end_stream() {
    probe(Reply::Interrupted(Reason::NO_ERROR)).await;
}

// Use the host's actual HTTP/2 dispatch and body adapter on the same TLS peer.
// The producer keeps its sending half open, so only the client can stop upload.
async fn ordinary(
    mut client: h2::client::SendRequest<Bytes>,
    reply: Reply,
    waiting: mpsc::Sender<()>,
) {
    use crate::sandbox::host::transport::http2::{Blocked, dispatch};
    use wasmtime_wasi_http::Error as HttpError;

    let (tx, body) = super::super::upload();
    let body = body
        .map_err(|_| HttpError::HttpProtocolError)
        .boxed_unsync();
    let mut request = Request::post(TARGET)
        .version(http::Version::HTTP_2)
        .body(body)
        .unwrap();
    request.extensions_mut().insert(Blocked(waiting));
    let response = dispatch(&mut client, request).unwrap();
    let feed = async {
        tx.send(Ok(Frame::data(FIRST))).await.unwrap();
        tx.send(Ok(Frame::data(Bytes::from_static(b"x"))))
            .await
            .unwrap();
    };
    let ((), result) = tokio::join!(feed, response);
    // Observe the blocked writer shutting down while the response is still live.
    tx.closed().await;
    eprintln!("host upload closed before reading the response body");
    let Some(status) = reply.status() else {
        assert!(matches!(result, Err(HttpError::HttpProtocolError)));
        return;
    };
    let mut response = result.unwrap();
    assert_eq!(response.status(), status);
    let body = response.body_mut();
    let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let tail = body.frame().await;
    match reply {
        Reply::Complete(_) => {
            assert_eq!(data, DENIED);
            assert!(tail.is_none());
            eprintln!("host retained {status} and complete DATA");
        }
        Reply::Interrupted(_) => {
            assert_eq!(data, PART);
            assert!(matches!(tail, Some(Err(HttpError::HttpProtocolError))));
            eprintln!("host retained {status} and reported incomplete DATA");
        }
        Reply::NoHeaders => unreachable!(),
    }
}

async fn ordinary_probe(reply: Reply) {
    tokio::time::timeout(Duration::from_secs(5), exchange(reply, ordinary))
        .await
        .unwrap_or_else(|_| panic!("stalled host TLS exchange: {reply:?}"));
}

#[tokio::test]
async fn ordinary_upload_retains_complete_401_and_413() {
    ordinary_probe(Reply::Complete(StatusCode::UNAUTHORIZED)).await;
    ordinary_probe(Reply::Complete(StatusCode::PAYLOAD_TOO_LARGE)).await;
}

#[tokio::test]
async fn ordinary_upload_reports_missing_end_stream() {
    ordinary_probe(Reply::Interrupted(Reason::NO_ERROR)).await;
}

#[tokio::test]
async fn ordinary_upload_fails_without_final_headers() {
    ordinary_probe(Reply::NoHeaders).await;
}
