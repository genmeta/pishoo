use super::*;

async fn marker(body: &mut crate::Body) -> Bytes {
    body.frame().await.unwrap().unwrap().into_data().unwrap()
}

async fn lifecycle(path: &str) {
    let host = HostTest::new().await;
    let invocation = host.invoke();
    let admission = Arc::downgrade(&invocation.admission);
    let (tx, body) = execution::upload();
    let advance = || tx.send(Ok(Frame::data(Bytes::from_static(b"+"))));
    let run = tokio::spawn(invocation.execute(execution::request(&host.url(path), body)));
    let (mut recv, mut respond, _driver) = accept(&host).await;
    assert_eq!(recv.data().await.unwrap().unwrap(), "x");
    assert_eq!(host.sandbox.runtime.network.exchanges(), 1);
    assert_eq!(
        host.call("/network").await,
        "ErrorCode::ConnectionLimitReached"
    );
    if path == "/exchange/cancel" {
        run.abort();
        assert!(run.await.unwrap_err().is_cancelled());
    } else if path == "/exchange/trap" {
        advance().await.unwrap();
        let Err(crate::Error::Guest(error)) = run.await.unwrap() else {
            panic!("expected guest trap")
        };
        assert_eq!(
            error.downcast_ref::<wasmtime::Trap>(),
            Some(&wasmtime::Trap::UnreachableCodeReached)
        );
    } else {
        let mut response = run.await.unwrap().unwrap();
        advance().await.unwrap();
        if path == "/exchange/future" {
            assert_eq!(marker(response.body_mut()).await, "future");
        } else {
            let mut send = respond.send_response(Response::new(()), false).unwrap();
            send.send_data(Bytes::from_static(b"a"), false).unwrap();
            let event = marker(response.body_mut()).await;
            match path {
                "/exchange/waitbody" => {
                    assert_eq!(event, "waiting");
                    host.revoke();
                    assert_eq!(marker(response.body_mut()).await, "interrupted");
                }
                "/exchange/stream" | "/exchange/trailers" => {
                    let trailers = path == "/exchange/trailers";
                    assert_eq!(event, if trailers { "trailers" } else { "stream" });
                    assert_eq!(recv.data().await.unwrap().unwrap(), "y");
                    assert_eq!(host.sandbox.runtime.network.exchanges(), 1);
                    advance().await.unwrap();
                    assert_eq!(
                        marker(response.body_mut()).await,
                        if trailers { "dropped" } else { "body" }
                    );
                }
                _ => unreachable!(),
            }
        }
        host.released(1).await;
        assert!(admission.upgrade().is_some());
        eprintln!("{path}: exchange released, guest still waiting with execution permit");
        advance().await.unwrap();
        response.into_body().collect().await.unwrap();
    }
    host.released(0).await;
    assert!(admission.upgrade().is_none());
    assert!(tx.is_closed());
    let reset = recv
        .data()
        .await
        .expect("upload unexpectedly reached clean EOF")
        .unwrap_err();
    eprintln!("{path}: upload stopped ({reset}), exchanges=0, executions=0");
}

#[tokio::test]
async fn pending_response_input_stream_parent_and_future_trailers_have_separate_lifetimes() {
    for path in ["/exchange/future", "/exchange/stream", "/exchange/trailers"] {
        timeout(LIMIT, lifecycle(path))
            .await
            .unwrap_or_else(|_| panic!("{path} stalled"));
    }
}

#[tokio::test]
async fn execution_cancellation_and_guest_trap_release_the_upload_without_grace() {
    for path in ["/exchange/cancel", "/exchange/trap"] {
        timeout(LIMIT, lifecycle(path))
            .await
            .unwrap_or_else(|_| panic!("{path} stalled"));
    }
}

#[tokio::test]
async fn revocation_wakes_a_blocked_response_reader_with_error() {
    timeout(LIMIT, lifecycle("/exchange/waitbody"))
        .await
        .unwrap();
}

#[tokio::test]
async fn retirement_and_revocation_wake_pending_response_and_deny_further_requests() {
    for retire in [false, true] {
        let host = HostTest::new().await;
        timeout(LIMIT, async {
            let call = host.call("/network/stall");
            tokio::pin!(call);
            let (mut recv, _respond, _driver) = tokio::select! {
                accepted = accept(&host) => accepted,
                received = &mut call => panic!("unexpected result: {received:?}"),
            };
            assert_eq!(recv.data().await.unwrap().unwrap(), "first");
            if retire {
                host.sandbox.lib(ID).unwrap().stream_retired.cancel();
            } else {
                host.revoke();
            }
            assert_eq!(
                timeout(Duration::from_secs(1), call).await.unwrap(),
                "HttpRequestDenied"
            );
            host.released(0).await;
            assert_eq!(host.call("/network").await, "HttpRequestDenied");
            assert!(
                timeout(Duration::from_millis(60), host.listener.accept())
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn downstream_drop_stops_an_unpolled_upload_before_execution_cleanup() {
    let host = HostTest::new().await;
    timeout(LIMIT, async {
        let (tx, body) = execution::upload();
        let advance = || tx.send(Ok(Frame::data(Bytes::from_static(b"+"))));
        let mut response = host
            .invoke()
            .execute(execution::request(&host.url("/exchange/stream"), body))
            .await
            .unwrap();
        let (mut recv, mut respond, _driver) = accept(&host).await;
        assert_eq!(recv.data().await.unwrap().unwrap(), "x");
        let mut send = respond.send_response(Response::new(()), false).unwrap();
        send.send_data(Bytes::from_static(b"a"), false).unwrap();
        advance().await.unwrap();
        assert_eq!(marker(response.body_mut()).await, "stream");
        assert_eq!(recv.data().await.unwrap().unwrap(), "y");
        drop(response);
        // The guest is blocked reading the inbound control, not the upstream.
        // No response poll or execution timeout can explain the reset.
        let reset = timeout(Duration::from_secs(1), recv.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(reset.reason(), Some(h2::Reason::CANCEL));
        host.released(1).await;
        assert!(!tx.is_closed());
        eprintln!("downstream drop: exchange released, peer saw CANCEL, guest still running");
        advance().await.unwrap();
        drop(tx);
        host.released(0).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http1_cancelled_execution_closes_the_active_socket_before_upload_eof() {
    let host = HostTest::new().await;
    database(&host.profile)
        .execute_batch(
            "DELETE FROM package_network_material;
        UPDATE package_network_policy SET scheme='http',http2_only=0",
        )
        .unwrap();
    let path = format!("/network/stall?http://localhost:{}/exchange", host.port);
    timeout(LIMIT, async {
        let run = tokio::spawn(
            host.invoke()
                .execute(execution::request(&path, execution::empty())),
        );
        let mut socket = host.listener.accept().await.unwrap().0;
        let mut buf = vec![];
        while !buf.windows(5).any(|w| w == b"first") {
            assert!(socket.read_buf(&mut buf).await.unwrap() > 0);
            assert!(buf.len() < 8192);
        }
        assert!(buf.starts_with(b"POST /exchange HTTP/1.1"));
        run.abort();
        assert!(run.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(1), socket.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(!buf.ends_with(b"0\r\n\r\n"));
        host.released(0).await;
    })
    .await
    .unwrap();
}
