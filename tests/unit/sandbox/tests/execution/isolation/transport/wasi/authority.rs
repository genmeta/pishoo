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
