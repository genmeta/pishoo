//! Opt-in integration test. Run independently with three built WAZ paths.
//! With PISHOO_RELEASE_FIXTURES, seed a volume using the verified store pair
//! from its new/ directory before exercising the current components.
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
    if let Some(fixtures) = std::env::var_os("PISHOO_RELEASE_FIXTURES") {
        let dir = Path::new(&fixtures).join("new");
        // Both upgrade orders must keep ordinary conversations usable.
        exercise_store_upgrade(&zero, &dir, false).await;
        exercise_store_upgrade(&alice, &dir, true).await;
    }
    let (subject, bob_subject) = approve_contacts(&alice, &bob).await;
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
    let workspace = json_request(
        b,
        &bob,
        Method::GET,
        "/std/comm/group/list?ended=1",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(workspace["items"], json!([]));
    let list = json_request(
        b,
        &bob,
        Method::GET,
        "/std/comm/group/list?task=self",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["group"], "alice~$login");
    let detail = json_request(b, &bob, Method::GET, group, Value::Null, StatusCode::OK).await;
    assert_eq!(
        detail["task"],
        json!({"id":"alice~$login","subject":subject,"title":"Login","completed":false})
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
    // A member-created topic includes the Task owner, not its executor as a person.
    assert!(
        send(a, &alice, Method::GET, &format!("{message}.qa"), &[], b"")
            .await
            .0
            .is_client_error()
    );
    let msgs = json_request(
        a,
        &alice,
        Method::GET,
        &format!("{message}.qa?task=alice~%24login"),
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
    assert_eq!(roster["items"].as_array().unwrap().len(), 4);
    assert_eq!(detail["group_owner_task"], "alice~$login");
    assert!(
        roster["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "alice~$login" && m["owner_hash"] == subject)
    );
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
    assert!(shared["task"].get("children").is_none());
    assert_eq!(shared["task"]["completed"], true);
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
    // A direct assignment is not a grant. Admit two children sharing an executor.
    let acting = |slug: &str| format!("{message}?task=bob~%24{slug}");
    let post =
        json!({"client_message_id":"shared-key","media_type":"text/plain","content":"report"});
    let denied = send(b, &bob, Method::GET, &acting("check"), &[], b"")
        .await
        .0;
    assert!(matches!(
        denied,
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ));
    for (index, slug) in ["check", "by-parent"].iter().enumerate() {
        let id = format!("bob~${slug}");
        let member = collaborate(
            &alice,
            &collab,
            own_tag["etag"].as_str().unwrap(),
            json!({"action":"join","child":{"id":id,"subject":bob_subject}}),
            StatusCode::OK,
        )
        .await;
        assert_eq!(member["name"], id);
        assert_eq!(member["status"], "active");
        assert_eq!(member["start_seq"], 1 + index);
        let reply = json_request(
            b,
            &bob,
            Method::PUT,
            &acting(slug),
            post.clone(),
            StatusCode::CREATED,
        )
        .await;
        assert_eq!(reply["speaker"], id);
        assert_eq!(reply["member_period"], member["period"]);
        assert_eq!(reply["seq"], 2 + index);
        let repeat = json_request(
            b,
            &bob,
            Method::PUT,
            &acting(slug),
            post.clone(),
            StatusCode::OK,
        )
        .await;
        assert_eq!(repeat["seq"], reply["seq"]);
    }
    let roster = json_request(
        b,
        &bob,
        Method::GET,
        &format!("{group}/member/list"),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let members = roster["items"].as_array().unwrap();
    for slug in ["check", "by-parent"] {
        let child = format!("bob~${slug}");
        let label = &members.iter().find(|m| m["name"] == child).unwrap()["task"];
        assert_eq!(label["id"], child);
        assert_eq!(label["subject"], bob_subject);
        assert!(label.get("description").is_none() && label.get("children").is_none());
    }
    let ordered = json_request(
        a,
        &alice,
        Method::GET,
        &format!("{message}?task=alice~%24login"),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(ordered["items"].as_array().unwrap().len(), 3);
    assert_eq!(ordered["items"][0]["speaker"], bob.name());
    assert_eq!(ordered["items"][1]["speaker"], "bob~$check");
    assert_eq!(ordered["items"][2]["speaker"], "bob~$by-parent");
    assert_eq!(
        json_request(a, &alice, Method::GET, task, Value::Null, StatusCode::OK).await,
        parent
    );

    // A separate permission opens a fixed person-to-Task conversation.
    let private_path = format!("{group}/private");
    allow(&alice, &bob, Method::POST, &private_path).await;
    let open = json!({"subject":subject});
    let pair = json_request(
        b,
        &bob,
        Method::POST,
        &private_path,
        open.clone(),
        StatusCode::CREATED,
    )
    .await;
    let same = json_request(b, &bob, Method::POST, &private_path, open, StatusCode::OK).await;
    assert_eq!(same["group"], pair["group"]);
    assert_ne!(pair["group"], "alice~$login");
    assert_eq!(pair["group_owner_task"], "alice~$login");
    assert_eq!(
        pair["private_peer"],
        json!({"name":bob.name(),"subject":bob_subject})
    );
    let address = pair["group"].as_str().unwrap().replace('$', "%24");
    let private_messages = format!("/std/comm/message/{address}");
    let private_post =
        json!({"client_message_id":"shared-key","media_type":"text/plain","content":"private"});
    let sent = json_request(
        b,
        &bob,
        Method::PUT,
        &private_messages,
        private_post,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(sent["seq"], 1);
    let secret = json_request(
        a,
        &alice,
        Method::GET,
        &format!("{private_messages}?task=alice~%24login"),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(secret["items"][0]["content"], "private");
    for denied in [
        format!("{private_messages}?task=alice~%24check"),
        private_messages.clone(),
    ] {
        assert!(
            send(a, &alice, Method::GET, &denied, &[], b"")
                .await
                .0
                .is_client_error()
        );
    }
    let public = json_request(a, &alice, Method::GET, message, Value::Null, StatusCode::OK).await;
    assert_eq!(public["items"].as_array().unwrap().len(), 3);
    let normal = json_request(
        a,
        &alice,
        Method::GET,
        "/std/comm/message/list",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert!(
        normal["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| !m["conversation"].as_str().unwrap().contains("~$"))
    );
    // An owner-side reply must be synchronized by a scoped SSE reader.
    // Both Tasks can read it, but only the first reader marks it as read.
    let posted=json_request(a,&alice,Method::PUT,&format!("{message}?task=alice~%24login"),
        json!({"client_message_id":"from-owner","media_type":"text/plain","content":"ack","reply_to_seq":2}),StatusCode::CREATED).await;
    assert_eq!(posted["seq"], 4);
    assert!(
        posted["reply_signature"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    let event = task_event(&bob, "bob~%24check", "from-owner").await;
    assert_eq!(event["recipient"], "bob~$check");
    assert_eq!(event["speaker"], "alice~$login");
    assert_eq!(event["reply_to_seq"], 2);
    let first = json_request(
        b,
        &bob,
        Method::GET,
        &acting("check"),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(first["items"].as_array().unwrap().len(), 3);
    for (reader, unread) in [("check", 0), ("by-parent", 1)] {
        let summary = json_request(
            b,
            &bob,
            Method::GET,
            &format!("/std/comm/message/list?task=bob~%24{reader}"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
        let items = summary["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["unread_hint"], unread);
        assert_eq!(items[0]["last_message"]["seq"], 4);
        if unread == 1 {
            assert!(items[0]["last_message"].get("reply_to_seq").is_none());
        }
    }
    // The message binding guards a private file even when its ID is known.
    let scope = "task=alice~%24login";
    let meta = json_request(
        a,
        &alice,
        Method::POST,
        &format!("{private_messages}/file?{scope}"),
        json!({"idempotency_key":"upload","name":"note.txt","media_type":"text/plain","size":5}),
        StatusCode::CREATED,
    )
    .await;
    let id = meta["id"].as_str().unwrap();
    let file_path = format!("{private_messages}/file/{id}");
    let upload = format!("{file_path}?{scope}");
    let (status, _, body) = send(
        a,
        &alice,
        Method::PATCH,
        &upload,
        &[
            ("content-type", "application/offset+octet-stream"),
            ("upload-offset", "0"),
        ],
        b"hello",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let ready: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ready["offset"], 5);
    let file = json!({"file_id":id,"name":"note.txt","media_type":"text/plain","size":5,"sha256":ready["sha256"],"source":alice.name(),"source_sid":subject});
    let saved=json_request(a,&alice,Method::PUT,&format!("{private_messages}?{scope}"),
        json!({"client_message_id":"file","media_type":"application/vnd.pishoo.file+json","content":file.to_string()}),StatusCode::CREATED).await;
    assert_eq!(saved["seq"], 2);
    assert!(
        send(
            a,
            &alice,
            Method::GET,
            &format!("{file_path}?task=alice~%24check"),
            &[],
            b""
        )
        .await
        .0
        .is_client_error()
    );
    let (code, _, data) = send(a, &alice, Method::GET, &upload, &[], b"").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(data.as_ref(), b"hello");
    let attachment = task_event(&bob, "self", "file").await;
    assert_eq!(attachment["conversation"], pair["group"]);
    let (code, _, bytes) = send(b, &bob, Method::GET, &file_path, &[], b"").await;
    assert_eq!(code, StatusCode::OK, "{bytes:?}");
    assert_eq!(bytes.as_ref(), b"hello");
    let wrong = send(
        b,
        &bob,
        Method::GET,
        &format!("{file_path}?task=bob~%24check"),
        &[],
        b"",
    )
    .await;
    assert!(wrong.0.is_client_error());
    let restricted = json_request(
        b,
        &alice,
        Method::GET,
        &format!("{message}?after=0&task=bob~%24by-parent"),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let history = restricted["items"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0]["seq"], 3);
    assert_eq!(history[1]["seq"], 4);
    assert!(
        history[1].get("reply_to_seq").is_none() && history[1].get("reply_signature").is_none(),
        "reply precedes the membership period"
    );
    for slug in ["check", "by-parent"] {
        let url = format!("{group}/member/bob~%24{slug}");
        let record = json_request(a, &alice, Method::GET, &url, Value::Null, StatusCode::OK).await;
        let code = send(
            a,
            &alice,
            Method::DELETE,
            &url,
            &[("if-match", record["etag"].as_str().unwrap())],
            b"",
        )
        .await
        .0;
        assert_eq!(code, StatusCode::NO_CONTENT);
        assert!(
            send(b, &bob, Method::GET, &acting(slug), &[], b"")
                .await
                .0
                .is_client_error()
        );
    }
    assert_eq!(
        json_request(a, &alice, Method::GET, task, Value::Null, StatusCode::OK).await,
        parent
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

// Seed a real released volume, switch only the components, then read the
// same history. A local Task development build is never the release baseline.
async fn exercise_store_upgrade(server: &Server, dir: &Path, message_first: bool) {
    for (id, files) in released::communication_files(dir) {
        load_guest(server, id, jade_waz::archive::waz_backend(&files).unwrap());
    }
    let own = &server.endpoint;
    let name = server.name().strip_suffix(".dhttp.net").unwrap();
    let group = &format!("/std/comm/group/{name}~%23archive");
    let path = &format!("/std/comm/message/{name}~%23archive");
    let room = json_request(
        own,
        server,
        Method::PUT,
        group,
        json!({}),
        StatusCode::CREATED,
    )
    .await;
    let draft =
        json!({"client_message_id":"store","media_type":"text/plain","content":"preserve order"});
    let original = json_request(
        own,
        server,
        Method::PUT,
        path,
        draft.clone(),
        StatusCode::CREATED,
    )
    .await;
    let previous = json_request(own, server, Method::GET, path, Value::Null, StatusCode::OK).await;
    assert_eq!(original["seq"], 1);
    let mut upgrades = [
        ("std/comm/group", "PISHOO_GROUP_WAZ"),
        ("std/comm/message", "PISHOO_MESSAGE_WAZ"),
    ];
    if message_first {
        upgrades.reverse();
    }
    for (i, (id, key)) in upgrades.into_iter().enumerate() {
        let waz = std::fs::read(std::env::var_os(key).unwrap()).unwrap();
        let files = jade_waz::archive::waz_read(&waz).unwrap();
        load_guest(server, id, jade_waz::archive::waz_backend(&files).unwrap());
        let upgraded =
            json_request(own, server, Method::GET, group, Value::Null, StatusCode::OK).await;
        assert_eq!(upgraded["etag"], room["etag"]);
        assert_eq!(
            json_request(own, server, Method::GET, path, Value::Null, StatusCode::OK).await,
            previous
        );
        let replay = json_request(
            own,
            server,
            Method::PUT,
            path,
            draft.clone(),
            StatusCode::OK,
        )
        .await;
        assert_eq!(replay, original);
        if message_first && i == 0 {
            // The base dependency admits the published Group, but the Task
            // operation must fail negotiation before the old list runs.
            let (status, _, _) = send(
                own,
                server,
                Method::GET,
                "/std/comm/message/list?task=self",
                &[],
                b"",
            )
            .await;
            assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
        }
    }
    let after = json_request(
        own,
        server,
        Method::PUT,
        path,
        json!({"client_message_id":"current","media_type":"text/plain","content":"next"}),
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(after["seq"], 2);
}

async fn task_event(server: &Server, reader: &str, key: &str) -> Value {
    let request = Request::get(format!(
        "https://{}/std/comm/message/list?task={reader}",
        server.name()
    ))
    .header(header::ACCEPT, "text/event-stream")
    .body(http_body_util::Full::new(Bytes::new()))
    .unwrap();
    // Include Group's remote verification budget, as in the ordinary
    // delivery test. A closed or denied stream is never a confirmation.
    tokio::time::timeout(Duration::from_secs(25), async {
        let response = server.endpoint.send(request).await.unwrap();
        if response.status() != StatusCode::OK {
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            panic!("subscription for {reader} returned {status}: {body:?}");
        }
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(frame) = body.frame().await {
            let Ok(bytes) = frame.unwrap().into_data() else {
                continue;
            };
            data.extend_from_slice(&bytes);
            while let Some(end) = data.iter().position(|c| *c == b'\n') {
                let line = data.drain(..=end).collect::<Vec<_>>();
                if let Some(raw) = line.strip_prefix(b"data:") {
                    let item: Value = serde_json::from_slice(raw).unwrap();
                    let recipient = if reader == "self" {
                        server.name().to_string()
                    } else {
                        reader.replace("%24", "$")
                    };
                    assert_eq!(item["recipient"], recipient);
                    if item["client_message_id"] == key {
                        return item;
                    }
                }
            }
        }
        panic!("scoped stream ended before {key}");
    })
    .await
    .expect("timed out waiting for Task synchronization")
}
