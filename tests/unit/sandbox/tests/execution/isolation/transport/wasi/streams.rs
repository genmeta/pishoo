use super::*;

#[tokio::test]
async fn duplex_second_chunk_depends_on_first_response_and_upload_finish_allows_tail() {
    duplex(Duration::ZERO).await;
}

#[tokio::test]
async fn duplex_waits_for_slow_response_headers_and_data_without_a_pending_write() {
    duplex(Duration::from_millis(240)).await;
}

async fn duplex(delay: Duration) {
    let host = HostTest::with(b"h2", |limits| {
        if !delay.is_zero() {
            limits.write_idle = Duration::from_millis(90);
            limits.first_byte = Duration::from_secs(2);
            limits.read_idle = Duration::from_secs(2);
        }
    })
    .await;
    timeout(LIMIT, async {
        let call = host.call("/network/duplex");
        let serve = async {
            let mut conn = host.server().await;
            let (mut req, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().path(), "/exchange");
            assert_eq!(req.method(), Method::POST);
            let exchange = async {
                assert_eq!(req.body_mut().data().await.unwrap().unwrap(), "first");
                tokio::time::sleep(delay).await;
                let mut send = respond.send_response(Response::new(()), false).unwrap();
                tokio::time::sleep(delay).await;
                send.send_data(Bytes::from_static(b"Z"), false).unwrap();
                assert_eq!(req.body_mut().data().await.unwrap().unwrap(), "Z+");
                while let Some(data) = req.body_mut().data().await {
                    assert!(data.unwrap().is_empty());
                }
                send.send_data(Bytes::from_static(b"last"), true).unwrap();
            };
            tokio::select! {
                _ = conn.accept() => panic!("unexpected stream"),
                _ = exchange => (),
            }
            assert!(conn.accept().await.is_none());
        };
        tokio::select! {
            _ = serve => panic!("unexpected connection close"),
            result = call => assert_eq!(result, "200:Zlast"),
        }
    })
    .await
    .unwrap();
    host.released(0).await;
}

#[tokio::test]
async fn blocked_wasi_upload_preserves_complete_rejections_and_reports_interrupted_body() {
    for (status, complete, expected) in [
        (401, true, "401:deny"),
        (413, true, "413:deny"),
        (413, false, "413:deny:body-error"),
    ] {
        let host = HostTest::new().await;
        timeout(LIMIT, async {
            let peer = async {
                let mut peer = host.tls.accept(host.listener.accept().await.unwrap().0).await.unwrap();
                let mut preface = [0; 24];
                peer.read_exact(&mut preface).await.unwrap();
                assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                assert_eq!(read_frame(&mut peer).await.0, 4);
                let mut settings = vec![];
                append(&mut settings, 4, 0, 0, &[]);
                append(&mut settings, 4, 1, 0, &[]);
                peer.write_all(&settings).await.unwrap();
                peer.flush().await.unwrap();
                let mut n = 0;
                while n < 65535 {
                    let (kind, flags, id, bytes) = read_frame(&mut peer).await;
                    match (kind, flags, id) {
                        (4,1,0) | (1,4,1) => (),
                        (0,0,1) => {
                            if n == 0 { assert!(bytes.starts_with(b"first")); }
                            n += bytes.len();
                        }
                        unexpected => panic!("unexpected HTTP/2 frame {unexpected:?}"),
                    }
                }
                assert_eq!(n, 65535);
                // Neither connection nor stream has any send window left.
                let mut frames = vec![];
                let mut headers = vec![8, 3];
                headers.extend_from_slice(status.to_string().as_bytes());
                append(&mut frames, 1, 4, 1, &headers);
                append(&mut frames, 0, u8::from(complete), 1, b"deny");
                append(&mut frames, 3, 0, 1, &[0; 4]);
                peer.write_all(&frames).await.unwrap();
                peer.flush().await.unwrap();
                std::future::pending::<()>().await;
            };
            tokio::select! {
                _ = peer => unreachable!(),
                result = host.call("/network/early") => {
                    assert_eq!(result, expected);
                    eprintln!("WASI blocked upload, 65535 bytes, status={status}, END_STREAM={complete}: {result:?}");
                }
            }
        }).await.unwrap();
        host.released(0).await;
    }
}
