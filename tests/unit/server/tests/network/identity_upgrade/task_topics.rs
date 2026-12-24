//! Opt-in integration test. Run independently with three built WAZ paths.
use super::*;
use tower::ServiceExt;

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "requires PISHOO_TASK_WAZ, PISHOO_GROUP_WAZ, PISHOO_MESSAGE_WAZ, local TLS and UDP"]
async fn joined_task_discussion_over_h3() {
    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[
            ("alice", "alice.dhttp.net"),
            ("bob", "bob.dhttp.net"),
            ("zero.ai", "zero.ai.dhttp.net"),
        ],
    );
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(socket.socket().address());

    qdns::NameService::add(Arc::new(PeerResolver(address)));
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let alice = load_server(profile(root.path(), "alice"), runtime.clone())
        .await
        .unwrap();
    let bob = load_server(profile(root.path(), "bob"), runtime.clone())
        .await
        .unwrap();
    let zero = load_server(profile(root.path(), "zero.ai"), runtime)
        .await
        .unwrap();
    let mut listeners = Vec::new();
    for server in [&alice, &bob, &zero] {
        for (id, env) in [
            ("std/comm/group", "PISHOO_GROUP_WAZ"),
            ("std/comm/message", "PISHOO_MESSAGE_WAZ"),
            ("std/task", "PISHOO_TASK_WAZ"),
        ] {
            let bytes = std::fs::read(std::env::var_os(env).expect(env)).unwrap();
            let files = jade_waz::archive::waz_read(&bytes).unwrap();
            load_guest(server, id, jade_waz::archive::waz_backend(&files).unwrap());
        }
        let router = server.router.clone();
        listeners.push(
            server
                .endpoint
                .listen(
                    dhttp::Scope::Loopback.into(),
                    tower::service_fn(move |req: Request<Body>| {
                        let router = router.clone();
                        async move { router.oneshot(req.map(AxumBody::new)).await }
                    }),
                )
                .unwrap(),
        );
    }
    let (subject, _) = approve_contacts(&alice, &bob).await;
    let (a, b) = (&alice.endpoint, &bob.endpoint);
    let group = "/std/comm/group/alice~%24login";
    let message = "/std/comm/message/alice~%24login";
    let invite = format!("{group}/member/bob");
    allow(&bob, &alice, Method::PUT, &invite).await;
    json_request(
        a,
        &alice,
        Method::PUT,
        group,
        json!({}),
        StatusCode::NOT_FOUND,
    )
    .await;
    json_request(
        a,
        &alice,
        Method::POST,
        "/std/task",
        json!({
            "slug":"login","title":"Login","description":"private","acceptance_criteria":"original"
        }),
        StatusCode::CREATED,
    )
    .await;
    for path in [
        group,
        &format!("{group}.internal"),
        "/std/comm/group/alice~%23login",
    ] {
        json_request(a, &alice, Method::PUT, path, json!({}), StatusCode::CREATED).await;
    }
    let member = json_request(a, &alice, Method::PUT, &invite, json!({}), StatusCode::OK).await;
    assert_eq!(member["status"], "active");
    let list = json_request(
        b,
        &bob,
        Method::GET,
        "/std/comm/group/list",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["group"], "alice~$login");
    let detail = json_request(b, &bob, Method::GET, group, Value::Null, StatusCode::OK).await;
    assert_eq!(
        detail["task"],
        json!({"id":"alice~$login","subject":subject,"title":"Login"})
    );
    assert_eq!(
        send(b, &alice, Method::GET, "/std/task/alice~%24login", &[], b"")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    // A result can be granted without exposing the rest of the task.
    let result = "/std/task/alice~%24login/result";
    allow(&alice, &bob, Method::GET, result).await;
    allow(&alice, &bob, Method::PUT, result).await;
    let empty = json_request(b, &alice, Method::GET, result, Value::Null, StatusCode::OK).await;
    assert_eq!(empty["version"], 1);
    assert!(empty.get("result").is_none());
    let saved = json_request(
        b,
        &alice,
        Method::PUT,
        result,
        json!({"version":1,"result":"report.pdf"}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(saved["version"], 2);
    assert_eq!(saved["result"], "report.pdf");
    let conflict = json_request(
        a,
        &alice,
        Method::PUT,
        result,
        json!({"version":1,"result":"stale"}),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(conflict["error"], "task_version_conflict");
    assert_eq!(
        json_request(b, &alice, Method::GET, result, Value::Null, StatusCode::OK).await,
        saved
    );
    assert_eq!(
        send(b, &alice, Method::GET, "/std/task/alice~%24login", &[], b"")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let payload = json!({"client_message_id":"reply","media_type":"text/plain","content":"ready"});
    for status in [StatusCode::CREATED, StatusCode::OK] {
        let saved = json_request(b, &bob, Method::PUT, message, payload.clone(), status).await;
        assert_eq!(saved["state"], "sent");
        assert_eq!(saved["seq"], 1);
    }
    let history = json_request(a, &alice, Method::GET, message, Value::Null, StatusCode::OK).await;
    assert_eq!(history["items"].as_array().unwrap().len(), 1);
    assert_eq!(history["items"][0]["speaker"], "bob.dhttp.net");
    // One atomic edit adopts the message, updates the plan and marks completion.
    let task = "/std/task/alice~%24login";
    allow(&alice, &bob, Method::PATCH, task).await;
    json_request(
        b, &alice, Method::PATCH, task,
        json!({"version":2,"description":history["items"][0]["content"],"acceptance_criteria":"tested","priority":"high","completed":true}),
        StatusCode::NO_CONTENT,
    ).await;
    let updated = json_request(
        a,
        &alice,
        Method::GET,
        "/std/task/alice~%24login",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(updated["description"], "ready");
    assert!(updated.get("initial_acceptance_criteria").is_none());
    assert!(updated.get("operator").is_none());
    assert_eq!(updated["priority"], "high");
    assert_eq!(updated["completed"], true);
    assert_eq!(updated["acceptance_criteria"], "tested");
    assert_eq!(updated["version"], 3);
    assert_eq!(updated["result"], "report.pdf");
    let ordinary = json_request(
        a,
        &alice,
        Method::GET,
        "/std/comm/message/alice~%23login",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(ordinary["items"], json!([]));
    // An ordinary participant can create a fresh sibling topic but cannot
    // use a guessed slug to join a topic which already exists.
    let collab = format!("{group}/task");
    let tag = detail["etag"].as_str().unwrap();
    let topic = json!({"action":"topic","topic":"qa"});
    collaborate(
        &bob,
        &collab,
        tag,
        json!({"action":"topic","topic":"internal"}),
        StatusCode::CONFLICT,
    )
    .await;
    let qa = collaborate(&bob, &collab, tag, topic.clone(), StatusCode::CREATED).await;
    assert_eq!(qa["group"], "alice~$login.qa");
    assert_eq!(qa["task"]["id"], "alice~$login");
    assert_eq!(qa["status"], "active");
    let same = collaborate(&bob, &collab, tag, topic, StatusCode::OK).await;
    assert_eq!(same["etag"], qa["etag"]);
    let post = json!({"client_message_id":"qa01","media_type":"text/plain","content":"check"});
    json_request(
        b,
        &bob,
        Method::PUT,
        &format!("{message}.qa"),
        post,
        StatusCode::CREATED,
    )
    .await;
    let msgs = json_request(
        a,
        &alice,
        Method::GET,
        &format!("{message}.qa"),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(msgs["items"][0]["content"], "check");
    // A third executor is not eligible before joining this exact topic.
    let (_, zsid) = approve_contacts(&alice, &zero).await;
    let unknown = json!({"action":"child","task":{"title":"denied","slug":"unassigned"},"assignee":{"name":zero.name(),"subject":zsid,"period":1,"revision":1}});
    collaborate(&bob, &collab, tag, unknown, StatusCode::NOT_FOUND).await;
    let zin = format!("{group}/member/zero.ai");
    allow(&zero, &alice, Method::PUT, &zin).await;
    json_request(a, &alice, Method::PUT, &zin, json!({}), StatusCode::OK).await;
    let roster = json_request(
        b,
        &bob,
        Method::GET,
        &format!("{group}/member/list"),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(roster["items"].as_array().unwrap().len(), 3);
    let member_for = |name: &str| {
        let m = roster["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"] == name)
            .unwrap();
        json!({"name":m["name"],"subject":m["owner_hash"],"period":m["period"],"revision":m["revision"]})
    };
    let mut changed = member_for(zero.name());
    changed["revision"] = json!(99);
    collaborate(
        &bob,
        &collab,
        tag,
        json!({"action":"child","assignee":changed,"task":{"slug":"stale","title":"Declined"}}),
        StatusCode::CONFLICT,
    )
    .await;
    collaborate(
        &bob,
        &collab,
        r#""stale""#,
        json!({"action":"topic","topic":"old"}),
        StatusCode::PRECONDITION_FAILED,
    )
    .await;
    for (dest, short) in [(&alice, "alice"), (&bob, "bob"), (&zero, "zero.ai")] {
        let target = member_for(dest.name());
        let action = json!({"action":"child","task":{"title":"Only on target","slug":"check","description":"note","priority":"high"},"assignee":target});
        let receipt = collaborate(&bob, &collab, tag, action.clone(), StatusCode::CREATED).await;
        assert_eq!(receipt["child"]["id"], format!("{short}~$check"));
        assert_eq!(receipt["child"]["subject"], target["subject"]);
        assert!(receipt.get("discussion_error").is_none(), "{receipt}");
        let doc = json_request(
            &dest.endpoint,
            dest,
            Method::GET,
            &format!("/std/task/{short}~%24check"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            doc["parent"],
            json!({"id":"alice~$login","subject":subject})
        );
        assert_eq!(doc["description"], "note");
        collaborate(&bob, &collab, tag, action, StatusCode::CONFLICT).await;
    }
    let own_tag = json_request(a, &alice, Method::GET, group, Value::Null, StatusCode::OK).await;
    let assigned=collaborate(&alice,&collab,own_tag["etag"].as_str().unwrap(),json!({"action":"child","task":{"title":"By Alice","slug":"by-parent"},"assignee":member_for(bob.name())}),StatusCode::CREATED).await;
    assert_eq!(assigned["child"]["id"], "bob~$by-parent");
    let parent = json_request(a, &alice, Method::GET, task, Value::Null, StatusCode::OK).await;
    assert_eq!(parent["children"].as_array().unwrap().len(), 4);
    assert_eq!(parent["version"], 7);
    let shared = json_request(b, &bob, Method::GET, group, Value::Null, StatusCode::OK).await;
    assert_eq!(shared["task"]["children"].as_array().unwrap().len(), 4);
    let isolated = json_request(
        b,
        &bob,
        Method::GET,
        &format!("{group}.qa"),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert!(isolated["task"].get("children").is_none());
    assert_eq!(
        send(
            b,
            &zero,
            Method::GET,
            "/std/task/zero.ai~%24check",
            &[],
            b""
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let stale = json!({"action":"child","task":{"slug":"extra","title":"extra"},"assignee":member_for(zero.name())});
    json_request(
        a,
        &alice,
        Method::DELETE,
        &zin,
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    collaborate(&bob, &collab, tag, stale, StatusCode::FORBIDDEN).await;
    let (status, _, _) = send(a, &alice, Method::DELETE, &invite, &[], b"").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Bob granted invitation PUT, not the optional end-notification PATCH.
    // His local list can be stale. GR02 must still revalidate with Alice.
    let (status, _, body) = send(b, &bob, Method::GET, group, &[], b"").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");
    assert!(
        serde_json::from_slice::<Value>(&body)
            .unwrap()
            .get("task")
            .is_none()
    );
    assert_eq!(
        send(b, &alice, Method::GET, message, &[], b"").await.0,
        StatusCode::FORBIDDEN
    );
}

async fn collaborate(
    server: &Server,
    path: &str,
    etag: &str,
    doc: Value,
    expected: StatusCode,
) -> Value {
    let (code, _, bytes) = send(
        &server.endpoint,
        server,
        Method::POST,
        path,
        &[("content-type", "application/json"), ("if-match", etag)],
        &doc.to_string().into_bytes(),
    )
    .await;
    assert_eq!(
        code,
        expected,
        "{path} {doc} => {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}
