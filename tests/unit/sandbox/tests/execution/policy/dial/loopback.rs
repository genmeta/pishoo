//! Check the approved socket and TLS identity against a real HTTP/2 peer.
use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use rustls::{ClientConfig, RootCertStore, ServerConfig, crypto::ring, pki_types::PrivateKeyDer};
use tokio::{net::TcpListener, sync::oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::*;

const NAME: &str = "api.invalid";
const LIMIT: Duration = Duration::from_secs(3);

fn tls() -> (TlsConnector, TlsAcceptor) {
    let key = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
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
    (
        TlsConnector::from(Arc::new(client)),
        TlsAcceptor::from(Arc::new(server)),
    )
}

async fn exchange() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("https://{}/other", redirect.local_addr().unwrap());
    let address = listener.local_addr().unwrap();
    let checked = approved(NAME, address.port(), "127.0.0.1");
    let dns = local_dns(Duration::ZERO);
    let (socket, mut peer) = checked.connect(&dns, LIMIT).await.unwrap();
    let actual = socket.peer_addr().unwrap();
    assert_eq!(actual, address);
    let (incoming, _) = listener.accept().await.unwrap();
    let (connector, acceptor) = tls();
    let (client, server) = tokio::try_join!(
        connector.connect(checked.server_name().unwrap(), socket),
        acceptor.accept(incoming),
    )
    .unwrap();
    assert_eq!(server.get_ref().1.server_name(), Some(NAME));
    assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let (release, rechecked) = oneshot::channel();
    let upstream = async {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().scheme_str(), Some("https"));
        assert_eq!(
            request.uri().authority().unwrap().as_str(),
            format!("{NAME}:{}", address.port())
        );
        assert_eq!(
            request.uri().path_and_query().unwrap().as_str(),
            "/exchange?a=1&a=%2F"
        );
        assert!(request.headers().contains_key(header::AUTHORIZATION));
        let response = Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(header::LOCATION, location.as_str())
            .body(())
            .unwrap();
        let mut body = respond.send_response(response, false).unwrap();
        body.send_data(Bytes::from_static(b"before"), false)
            .unwrap();
        // Do not queue the tail until the client has observed the DNS failure.
        tokio::select! {
            _ = connection.accept() => panic!("unexpected stream or premature shutdown"),
            result = rechecked => result.unwrap(),
        }
        body.send_data(Bytes::from_static(b"after"), true).unwrap();
        assert!(
            connection.accept().await.is_none(),
            "unexpected second request"
        );
    };
    let downstream = async {
        let (sender, driver) = h2::client::handshake(client).await.unwrap();
        let request = async {
            let mut sender = sender.ready().await.unwrap();
            let request = Request::builder()
                .method(checked.method().clone())
                .uri(checked.uri().clone())
                .header(header::AUTHORIZATION, "test-only")
                .body(())
                .unwrap();
            let (response, _) = sender.send_request(request, true).unwrap();
            let mut response = response.await.unwrap();
            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(response.headers()[header::LOCATION], location.as_str());
            let body = response.body_mut();
            assert_eq!(body.data().await.unwrap().unwrap(), "before");
            assert!(matches!(
                peer.recheck(&checked, actual, &dns, LIMIT).await,
                Err(wasmtime_wasi_http::Error::DnsError { .. })
            ));
            release.send(()).unwrap();
            assert_eq!(body.data().await.unwrap().unwrap(), "after");
            assert!(body.data().await.is_none());
            assert!(body.trailers().await.unwrap().is_none());
        };
        let ((), result) = tokio::join!(request, driver);
        result.unwrap();
    };
    tokio::select! {
        biased;
        _ = redirect.accept() => panic!("followed the 307"),
        _ = listener.accept() => panic!("redialed the original service"),
        _ = async { tokio::join!(upstream, downstream) } => {}
    }
}

#[tokio::test]
async fn tls_preserves_authority_and_failed_recheck_leaves_existing_stream_open() {
    tokio::time::timeout(Duration::from_secs(8), exchange())
        .await
        .expect("stalled HTTP/2 loopback");
}
