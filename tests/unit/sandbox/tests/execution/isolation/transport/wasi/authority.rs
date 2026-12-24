use super::*;

#[tokio::test]
async fn only_matching_direct_callers_can_create_or_refresh_a_missing_grant_hint() {
    use crate::sandbox::{
        HttpInvocation,
        host::bindings::pishoo::host::identity::{Context, DelegatedCaller},
    };
    use wasmtime_wasi_http::WasiHttpHooks;
    let host = HostTest::new().await;
    host.revoke();
    let local = Principal {
        name: host.profile.name().to_owned(),
        subject: OWNER.into(),
    };
    let recent = || {
        let db = database(&host.profile);
        let rows = crate::package::catalog(&db).unwrap();
        let row = rows.registrations().next().unwrap();
        host.sandbox.network_summary(&db, row).unwrap().unwrap()["recent_denials"].clone()
    };
    let denied = async |caller: Caller, domain: &str, control: bool| {
        let mut outgoing = host.invoke().outgoing;
        let Outgoing::Granted { invocation, .. } = &mut outgoing else {
            unreachable!()
        };
        *invocation = Some(Arc::new(HttpInvocation {
            identity: Context {
                local: local.clone(),
                caller,
            },
            cancelled: CancellationToken::new(),
        }));
        let mut request = Request::post(format!("https://{domain}:{}/private?hidden", host.port));
        if control {
            request = request.header("Pishoo-Sign-Request", "1");
        }
        // Neither the stream nor its optional body needs to be ready.
        let (tx, req) = execution::upload();
        let request = request
            .body(req.map_err(|_| Error::HttpProtocolError).boxed_unsync())
            .unwrap();
        assert!(matches!(
            Box::into_pin(outgoing.send_request(request, None, Box::new(async { Ok(()) }))).await,
            Err(Error::HttpRequestDenied)
        ));
        assert!(tx.is_closed());
    };
    assert_eq!(host.call("/network").await, "HttpRequestDenied");
    denied(Caller::Direct(local.clone()), "localhost", true).await;
    assert_eq!(recent(), serde_json::json!([]));
    denied(Caller::Direct(local.clone()), "LoCaLhOsT.", false).await;
    let before = recent();
    assert_eq!(before[0]["domain"], "localhost");
    assert_eq!(before[0]["count"], 1);
    assert!(!before.to_string().contains("hidden"));
    for caller in [
        Caller::Anonymous,
        delegated_service(),
        Caller::Delegated(DelegatedCaller {
            agent: local.clone(),
            appointment_id: "delegated".into(),
        }),
        Caller::Direct(Principal {
            name: "someone.dhttp.net".into(),
            subject: OWNER.into(),
        }),
        Caller::Direct(Principal {
            name: local.name.clone(),
            subject: DEV.into(),
        }),
    ] {
        denied(caller.clone(), "localhost", false).await;
        denied(caller, "other.invalid", false).await;
        assert_eq!(recent(), before);
    }
    denied(Caller::Direct(local.clone()), "localhost", false).await;
    assert_eq!(recent()[0]["count"], 2);
    host.sandbox
        .change_network(
            ID,
            "1.0.0",
            &Host::Domain("localhost".into()),
            Action::Deny,
            |_, _| Ok(()),
        )
        .unwrap();
    denied(Caller::Direct(local.clone()), "localhost", false).await;
    assert_eq!(recent(), serde_json::json!([]));
    assert!(
        timeout(Duration::from_millis(60), host.listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn local_service_cannot_borrow_a_managed_connection_from_another_invocation() {
    let host = HostTest::new().await;
    let grant = host
        .sandbox
        .lib(ID)
        .unwrap()
        .network_source
        .as_ref()
        .unwrap()
        .authorize(
            OWNER,
            origin(&format!("https://localhost:{}/exchange", host.port)),
            &Method::GET,
            &"/exchange".parse().unwrap(),
        )
        .unwrap();
    bind(&grant, key(), b"local-test-only");
    let parent = tempfile::tempdir().unwrap();
    let mut lib = execution::load(execution::READ, parent.path());
    Arc::get_mut(&mut lib).unwrap().id = "alice.dhttp.net/another".into();
    let mut nested = execution::request(&host.url("/network"), execution::empty());
    nested.extensions_mut().insert(lib);
    timeout(LIMIT, async {
        let peer = async {
            let mut conn = host.server().await;
            let (request, mut send) = conn.accept().await.unwrap().unwrap();
            assert_eq!(request.headers()["x-service-key"], "local-test-only");
            send.send_response(Response::builder().status(204).body(()).unwrap(), true)
                .unwrap();
            assert!(
                conn.accept().await.is_none(),
                "unexpected stream on authenticated connection"
            );
        };
        let client = async {
            assert_eq!(host.call("/network").await, "204:");
            let response = host.invoke().execute(nested).await.unwrap();
            let received = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(received, "HttpRequestDenied");
            assert!(
                timeout(Duration::from_millis(60), host.listener.accept())
                    .await
                    .is_err()
            );
        };
        tokio::select! {
            _ = peer => panic!("unexpected close"),
            _ = client => (),
        }
    })
    .await
    .unwrap();
    host.released(0).await;
}

// Use the same locked import and connection pool as an Owner operation.
// The TLS fixture already bound a dedicated CA for this policy.
fn install_header(host: &HostTest, value: &[u8]) {
    use crate::sandbox::permissions::management::Owner;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let owner = Owner {
        name: host.profile.name().into(),
        subject: OWNER.into(),
    };
    let inspect = json!({"name":"test","version":"1.0.0","package_sha256":BUILD,
        "target":{"domain":"localhost"},"action":"replace_policies"});
    let mut change = host
        .sandbox
        .manage_network(
            &host.profile,
            &owner,
            false,
            &serde_json::to_vec(&inspect).unwrap(),
            None,
        )
        .unwrap();
    change["policies"] = change["confirmation"]["current"][0]["policies"].clone();
    let mut bytes = vec![3; 32];
    bytes.extend_from_slice(
        b"{\"policy\":0,\"purpose\":\"header\",\"header_name\":\"x-service-key\"}\n",
    );
    bytes.extend_from_slice(value);
    let hash = format!("{:x}", Sha256::digest(&bytes));
    let path = host
        .profile
        .join(".network-secrets")
        .join(format!("import-{hash}"));
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    host.sandbox
        .manage_network(
            &host.profile,
            &owner,
            true,
            &serde_json::to_vec(&change).unwrap(),
            Some(&hash),
        )
        .unwrap();
}

async fn open_authenticated_stream(
    host: &HostTest,
    expected: &str,
) -> (
    WasiBody,
    h2::SendStream<Bytes>,
    wasmtime_wasi::runtime::AbortOnDropJoinHandle<()>,
) {
    let source = host
        .sandbox
        .lib(ID)
        .unwrap()
        .network_source
        .as_ref()
        .unwrap();
    let permit = source
        .authorize(
            OWNER,
            origin(&format!("https://localhost:{}/exchange", host.port)),
            &Method::POST,
            &"/exchange".parse().unwrap(),
        )
        .unwrap();
    let client = host.sandbox.runtime.network.send(
        &permit,
        &Caller::Anonymous,
        empty(&permit),
        &crate::sandbox::host::dial::System,
        RequestOptions::default(),
    );
    let server = async {
        let mut conn = host.server().await;
        let (request, mut respond) = conn.accept().await.unwrap().unwrap();
        assert_eq!(request.headers()["x-service-key"], expected);
        let mut send = respond.send_response(Response::new(()), false).unwrap();
        send.send_data(Bytes::from_static(b"start"), false).unwrap();
        let driver = wasmtime_wasi::runtime::spawn(async move {
            assert!(
                conn.accept().await.is_none_or(|r| r.is_err()),
                "reused a rotated connection"
            );
        });
        (send, driver)
    };
    let (response, (send, driver)) = tokio::join!(client, server);
    let mut body = response.unwrap().into_body();
    assert_eq!(
        body.frame().await.unwrap().unwrap().into_data().unwrap(),
        "start"
    );
    (body, send, driver)
}

#[tokio::test]
async fn rotation_drains_prior_h2_streams_and_revoke_still_cancels_every_generation() {
    let host = HostTest::new().await;
    timeout(LIMIT, async {
        install_header(&host, b"first");
        let (first, mut tail, _first_driver) = open_authenticated_stream(&host, "first").await;
        install_header(&host, b"second");
        let (mut second, _second_tx, _second_driver) =
            open_authenticated_stream(&host, "second").await;
        tail.send_data(Bytes::from_static(b"end"), true).unwrap();
        assert_eq!(first.collect().await.unwrap().to_bytes(), "end");
        install_header(&host, b"third");
        let (mut third, _third_tx, _third_driver) = open_authenticated_stream(&host, "third").await;
        host.revoke();
        for body in [&mut second, &mut third] {
            assert!(matches!(
                body.frame().await,
                Some(Err(Error::HttpRequestDenied))
            ));
        }
    })
    .await
    .unwrap();
}
