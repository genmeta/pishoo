//! Each step is a separate process. Only complete published dependency sets
//! are activated. Reopening v9 with a previous set tests data compatibility,
//! not simultaneous routing or a production rollback mechanism.
use super::*;
use crate::package::{STORE_NAME, STORE_OWNER, installed_packages};
use std::{fs, os::unix::fs::MetadataExt};

const DIRECT: &str = "/std/comm/message/bob";
const INBOX: &str = "/std/comm/message/alice";
const GROUP: &str = "/std/comm/group/alice~%23stage3";
const ATTACHMENT: &[u8] = b"stage-e signed attachment";

fn catalog(server: &Server) -> Value {
    installed_packages(&server.profile, None).unwrap()
}

fn install(server: &Server, fixtures: &Path, new: bool) {
    let (group, releases) = if new {
        ("new", released::UPDATE)
    } else {
        ("old", released::ORIGINAL)
    };
    released::install_archives(
        &server.profile,
        &mut server.sandbox.write().unwrap(),
        &fixtures.join(group),
        releases,
    )
    .unwrap();
}

fn database(server: &Server) -> Value {
    let path = server.profile.join(".volume/std/comm/message/database");
    let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let version: i64 = db
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 9);
    let check: String = db
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    let shape: String = db.query_row("SELECT group_concat(sql) FROM
        (SELECT sql FROM sqlite_schema WHERE name IN ('chat_message','message_cursor') ORDER BY name)",
        [], |r| r.get(0)).unwrap();
    let file = fs::metadata(path).unwrap();
    json!([
        file.dev(),
        file.ino(),
        version,
        format!("{:x}", Sha256::digest(shape))
    ])
}

async fn pinned(server: &Server, path: &str, version: &str) -> Value {
    let (status, headers, body) = send(
        &server.endpoint,
        server,
        Method::GET,
        path,
        &[(crate::test_support::SELECT_VERSION, version)],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{path}: {body:?}");
    assert_eq!(headers[crate::test_support::EXECUTED_VERSION], version);
    serde_json::from_slice(&body).unwrap()
}

async fn reject_single(alice: &Server) {
    let installed = catalog(alice);
    let before = database(alice);
    let old = alice.sandbox.read().unwrap().libs_snapshot();
    let history = pinned(alice, GROUP_MESSAGES, "0.3.8").await;
    let rejected = json_request(&alice.endpoint, alice, Method::POST, "/std/sys/pkg/install",
        json!({"author":"dev.genmeta.tech.dhttp.net", "name":"std/comm/message", "version":"0.3.9"}),
        StatusCode::CONFLICT).await;
    assert_eq!(rejected["error"], "dependency_version_conflict");
    assert_eq!(catalog(alice), installed);
    assert_eq!(database(alice), before);
    for (id, lib) in old {
        assert!(Arc::ptr_eq(
            &lib,
            alice.sandbox.read().unwrap().lib(&id).unwrap()
        ));
        assert!(!lib.stream_retired.is_cancelled());
    }
    assert_eq!(history, pinned(alice, GROUP_MESSAGES, "0.3.8").await);
    assert!(
        !alice
            .profile
            .join("lib/std/comm/message.wasm.0.3.9")
            .exists()
    );
    let (status, _, body) = send(
        &alice.endpoint,
        alice,
        Method::GET,
        GROUP_MESSAGES,
        &[(crate::test_support::SELECT_VERSION, "0.3.9")],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "package_version_unavailable"
    );
}

async fn establish(alice: &Server, bob: &Server) -> String {
    let (subject, _) = approve_contacts(alice, bob).await;
    let member = format!("{GROUP}/member/bob");
    allow(bob, alice, Method::PUT, &member).await;
    allow(alice, bob, Method::POST, GROUP_MESSAGES).await;
    allow(bob, alice, Method::POST, INBOX).await;
    allow(alice, bob, Method::POST, DIRECT).await;
    json_request(
        &alice.endpoint,
        alice,
        Method::PUT,
        GROUP,
        json!({}),
        StatusCode::CREATED,
    )
    .await;
    let first = json_request(
        &alice.endpoint,
        alice,
        Method::PUT,
        GROUP_MESSAGES,
        draft("seed"),
        StatusCode::CREATED,
    )
    .await;
    let invited = json_request(
        &alice.endpoint,
        alice,
        Method::PUT,
        &member,
        json!({}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(invited["start_seq"], first["seq"]);
    assert_eq!(invited["status"], "active");
    subject
}

fn draft(key: &str) -> Value {
    json!({"client_message_id":key,"media_type":"text/plain","content":key})
}

async fn upload(alice: &Server, key: &str, bytes: &[u8], start: usize, end: usize) -> Value {
    let file = json_request(&alice.endpoint, alice, Method::POST, &format!("{DIRECT}/file"),
        json!({"name":"note.txt","media_type":"text/plain","size":bytes.len(),"idempotency_key":key}),
        StatusCode::CREATED).await;
    assert_eq!(file["offset"], start);
    let path = format!("{DIRECT}/file/{}", file["id"].as_str().unwrap());
    let (status, _, body) = send(
        &alice.endpoint,
        alice,
        Method::PATCH,
        &path,
        &[
            ("upload-offset", &start.to_string()),
            ("content-type", "application/offset+octet-stream"),
        ],
        &bytes[start..end],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let result: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(result["id"], file["id"]);
    assert_eq!(result["offset"], end);
    result
}

async fn send_file(alice: &Server, bob: &Server, state: &Value, step: usize) -> Value {
    let mut bytes = ATTACHMENT.to_vec();
    bytes.push(b'0' + step as u8);
    let key = format!("file-{step}");
    let start = if step == 1 {
        state["partial"]["offset"].as_u64().unwrap() as usize
    } else {
        0
    };
    let file = upload(alice, &key, &bytes, start, bytes.len()).await;
    if step == 1 {
        assert_eq!(file["id"], state["partial"]["id"]);
    }
    let id = file["id"].as_str().unwrap();
    let hash = format!("{:x}", Sha256::digest(&bytes));
    assert_eq!(file["sha256"], hash);
    allow(alice, bob, Method::GET, &format!("{DIRECT}/file/{id}")).await;
    let descriptor = json!({"file_id":id,"name":"note.txt","media_type":"text/plain","size":bytes.len(),
        "sha256":hash,"source":alice.name(),"source_sid": state["subject"]});
    let value = json_request(&alice.endpoint, alice, Method::PUT, DIRECT, json!({
        "client_message_id":key,"media_type":"application/vnd.pishoo.file+json","content":descriptor.to_string()
    }), StatusCode::CREATED).await;
    assert_eq!(value["state"], "sent");
    value
}

fn unique<'a>(history: &'a Value, expected: &Value) -> &'a Value {
    let mut rows = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["client_message_id"] == expected["client_message_id"]);
    let row = rows.next().expect("missing committed message");
    assert!(rows.next().is_none(), "duplicate business key");
    assert!(row["sender_signature"].is_string());
    for key in [
        "speaker_sid",
        "sender_signature",
        "seq",
        "content",
        "media_type",
    ] {
        assert_eq!(row[key], expected[key], "{key}");
    }
    row
}

async fn verify_history(alice: &Server, bob: &Server, versions: [&str; 2], state: &Value) {
    let owner = pinned(alice, GROUP_MESSAGES, versions[0]).await;
    let member = pinned(bob, GROUP_MESSAGES, versions[1]).await;
    let mut last = 1;
    for receipt in state["group"].as_array().unwrap() {
        let seq = receipt["seq"].as_i64().unwrap();
        assert_eq!(seq, last + 1);
        last = seq;
        unique(&owner, receipt);
        let row = unique(&member, receipt);
        assert_eq!(row["id"], receipt["id"]);
        let replay = json_request(
            &bob.endpoint,
            bob,
            Method::PUT,
            GROUP_MESSAGES,
            draft(receipt["client_message_id"].as_str().unwrap()),
            StatusCode::OK,
        )
        .await;
        for key in ["id", "state", "seq", "sender_signature", "content"] {
            assert_eq!(replay[key], receipt[key], "{key}");
        }
    }
    let sent = pinned(alice, DIRECT, versions[0]).await;
    let received = pinned(bob, INBOX, versions[1]).await;
    for text in state["direct"].as_array().unwrap() {
        unique(&sent, text);
        unique(&received, text);
        let key = text["client_message_id"].as_str().unwrap();
        let replay = json_request(
            &bob.endpoint,
            bob,
            Method::PUT,
            INBOX,
            draft(key),
            StatusCode::OK,
        )
        .await;
        assert_eq!(replay["id"], text["id"]);
        assert_eq!(replay["sender_signature"], text["sender_signature"]);
    }
    for item in state["files"].as_array().unwrap() {
        unique(&sent, item);
        unique(&received, item);
        let doc: Value = serde_json::from_str(item["content"].as_str().unwrap()).unwrap();
        let path = format!("{INBOX}/file/{}", doc["file_id"].as_str().unwrap());
        let (status, headers, bytes) = send(
            &bob.endpoint,
            bob,
            Method::GET,
            &path,
            &[(crate::test_support::SELECT_VERSION, versions[1])],
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{bytes:?}");
        assert_eq!(headers[crate::test_support::EXECUTED_VERSION], versions[1]);
        assert_eq!(format!("{:x}", Sha256::digest(&bytes)), doc["sha256"]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stage E runs each step in its own process with temporary identities and signed archives"]
async fn signed_message_transition() {
    let fixtures = std::path::PathBuf::from(std::env::var_os("PISHOO_RELEASE_FIXTURES").unwrap());
    let step: usize = std::env::var("PISHOO_MESSAGE_STEP")
        .unwrap()
        .parse()
        .unwrap();
    let root = fixtures.join(if cfg!(feature = "compat-wire") {
        "compat"
    } else {
        "modern"
    });
    let saved = root.join("receipts.json");
    let mut state = if step == 0 {
        fs::create_dir(&root).unwrap();
        credentials::generate_with_owner(
            &root,
            &[
                ("alice", "alice.dhttp.net"),
                ("bob", "bob.dhttp.net"),
                ("store", STORE_NAME),
            ],
            Some((STORE_NAME, STORE_OWNER)),
        );
        json!({"group":[],"files":[],"direct":[]})
    } else {
        serde_json::from_slice(&fs::read(&saved).unwrap()).unwrap()
    };
    assert_eq!(state["next"].as_u64().unwrap_or_default(), step as u64);
    let mut binary = fs::File::open(std::env::current_exe().unwrap()).unwrap();
    let mut hasher = Sha256::new();
    std::io::copy(&mut binary, &mut hasher).unwrap();
    let digest = format!("{:x}", hasher.finalize());
    if step == 0 {
        state["host"] = json!(digest);
    }
    assert_eq!(state["host"], digest);
    println!("Test host SHA-256 {digest}");
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        fs::read(root.join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    qdns::NameService::add(Arc::new(PeerResolver(EndpointAddr::direct(
        socket.socket().address(),
    ))));
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let profile_for = |name: &str| {
        if step == 0 {
            profile(&root, name)
        } else {
            IdentityProfile::try_from(root.join(name)).unwrap()
        }
    };
    let alice = load_server(profile_for("alice"), runtime.clone())
        .await
        .unwrap();
    let bob = load_server(profile_for("bob"), runtime).await.unwrap();
    let store = IdentityProfile::try_from(root.join("store"))
        .unwrap()
        .load_endpoint()
        .await
        .unwrap();
    let files = Arc::new(released::store_files(&[
        ("new", "message"),
        ("new", "group"),
    ]));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = released::store_router(files.clone(), requests.clone());
    let deliveries = Deliveries::default();
    let mut listeners = Vec::new();
    for (endpoint, router, owner) in [
        (&store, app, false),
        (&alice.endpoint, alice.router.clone(), true),
        (&bob.endpoint, bob.router.clone(), false),
    ] {
        let deliveries = deliveries.clone();
        listeners.push(
            endpoint
                .listen(
                    dhttp::Scope::Loopback.into(),
                    tower::service_fn(move |req| {
                        released::with_archive_receipts(deliveries.clone().respond(
                            owner,
                            router.clone(),
                            req,
                        ))
                    }),
                )
                .unwrap(),
        );
    }
    let versions = match step {
        0 | 1 | 4 => ["0.3.8"; 2],
        2 => ["0.3.9", "0.3.8"],
        3 | 5 => ["0.3.9"; 2],
        _ => unreachable!(),
    };
    if step == 0 {
        install(&alice, &fixtures, false);
        install(&bob, &fixtures, false);
        state["subject"] = json!(establish(&alice, &bob).await);
        let mut bytes = ATTACHMENT.to_vec();
        bytes.push(b'1');
        state["partial"] = upload(&alice, "file-1", &bytes, 0, 7).await;
    } else {
        for (server, name) in [(&alice, "alice"), (&bob, "bob")] {
            assert_eq!(catalog(server), state[name]);
            assert_eq!(database(server), state[format!("{name}_db")]);
        }
        verify_history(&alice, &bob, versions, &state).await;
    }
    if step < 5 {
        let direct = json_request(
            &bob.endpoint,
            &bob,
            Method::PUT,
            INBOX,
            draft(&format!("direct-{step}")),
            StatusCode::CREATED,
        )
        .await;
        assert_eq!(direct["state"], "sent");
        state["direct"].as_array_mut().unwrap().push(direct);
        let loss = (step == 3).then_some(Loss::AfterCommit);
        let receipt = deliveries
            .submit(&alice, &bob, &draft(&format!("group-{step}")), loss)
            .await;
        state["group"].as_array_mut().unwrap().push(receipt);
    }
    if step == 0 {
        reject_single(&alice).await;
        let paths = requests.lock().unwrap();
        for release in [
            "message/versions/0.3.9/package.waz",
            "group/versions/0.1.6/package.waz",
        ] {
            assert_eq!(
                paths.iter().filter(|p| p.ends_with(release)).count(),
                1,
                "{paths:?}"
            );
        }
    }
    if matches!(step, 1..=3) {
        let receipt = send_file(&alice, &bob, &state, step).await;
        state["files"].as_array_mut().unwrap().push(receipt);
    }
    verify_history(&alice, &bob, versions, &state).await;
    // Reopen the registered files, including after the rejected store request.
    // A row that still claims the previous digest is not proof of its bytes.
    for (server, version) in [&alice, &bob].into_iter().zip(versions) {
        let active = server.sandbox.read().unwrap();
        let (folder, expected) = if version == "0.3.8" {
            ("old", released::ORIGINAL)
        } else {
            ("new", released::UPDATE)
        };
        released::check_archives(&server.profile, &active, &fixtures.join(folder), expected)
            .unwrap();
    }
    match step {
        1 => install(&alice, &fixtures, true),
        2 => install(&bob, &fixtures, true),
        3 | 4 => {
            for server in [&alice, &bob] {
                install(server, &fixtures, step == 4);
            }
        }
        5 => {
            let mut changed = draft("group-0");
            changed["content"] = json!("changed");
            json_request(
                &bob.endpoint,
                &bob,
                Method::PUT,
                GROUP_MESSAGES,
                changed,
                StatusCode::CONFLICT,
            )
            .await;
            verify_history(&alice, &bob, versions, &state).await;
        }
        _ => {}
    }
    for (server, name) in [(&alice, "alice"), (&bob, "bob")] {
        state[name] = catalog(server);
        let key = format!("{name}_db");
        let actual = database(server);
        if step == 0 {
            state[key] = actual;
        } else {
            assert_eq!(
                actual, state[key],
                "database changed while switching releases"
            );
        }
    }
    state["next"] = json!(step + 1);
    fs::write(saved, serde_json::to_vec(&state).unwrap()).unwrap();
    dhttp::shutdown().await.unwrap();
}

/// Unlike the archive run above this uses newly signed *test* requirements.
/// Hold the member on the old pair throughout the owner's single-package update.
pub(in super::super) async fn across_message_patch(
    alice: &Server,
    bob: &Server,
    upgrade: impl std::future::Future<Output = ()>,
) -> Value {
    let subject = establish(alice, bob).await;
    let deliveries = Deliveries::default();
    let mut bytes = ATTACHMENT.to_vec();
    bytes.push(b'1');
    let partial = upload(alice, "file-1", &bytes, 0, 7).await;
    let first = deliveries
        .submit(alice, bob, &draft("member-before"), None)
        .await;
    let mut state =
        json!({"subject": subject, "partial": partial, "group":[first], "direct":[], "files":[]});
    verify_history(alice, bob, ["0.3.8"; 2], &state).await;
    let original = database(alice);
    upgrade.await;
    let versions = ["0.3.9", "0.3.8"];
    assert_eq!(database(alice), original);
    verify_history(alice, bob, versions, &state).await;
    let direct = json_request(
        &bob.endpoint,
        bob,
        Method::PUT,
        INBOX,
        draft("direct-after"),
        StatusCode::CREATED,
    )
    .await;
    state["direct"] = json!([direct]);
    let receipt = deliveries
        .submit(alice, bob, &draft("member-after"), None)
        .await;
    state["group"].as_array_mut().unwrap().push(receipt);
    let attachment = send_file(alice, bob, &state, 1).await;
    state["files"] = json!([attachment]);
    verify_history(alice, bob, versions, &state).await;
    state["db"] = original;
    state["owner"] = catalog(alice);
    state["member"] = catalog(bob);
    state
}

pub(in super::super) async fn check_group_patch(
    alice: &Server,
    bob: &Server,
    key: &str,
    state: &mut Value,
) {
    let expected = if key == "member" { "0.1.5" } else { "0.1.6" };
    for (server, version) in [(alice, expected), (bob, "0.1.6")] {
        let groups = pinned(server, "/std/comm/group/list?ended=1", version).await;
        assert_eq!(groups["items"].as_array().unwrap().len(), 1);
    }
    let receipt = Deliveries::default()
        .submit(alice, bob, &draft(&format!("after-group-{key}")), None)
        .await;
    state["group"].as_array_mut().unwrap().push(receipt);
    let private = json_request(
        &bob.endpoint,
        bob,
        Method::PUT,
        INBOX,
        draft(&format!("direct-{key}")),
        StatusCode::CREATED,
    )
    .await;
    state["direct"].as_array_mut().unwrap().push(private);
    let attachment = send_file(alice, bob, state, if key == "member" { 2 } else { 3 }).await;
    state["files"].as_array_mut().unwrap().push(attachment);
    assert_eq!(database(alice), state["db"]);
    verify_history(alice, bob, ["0.3.9", "0.3.8"], state).await;
}

pub(in super::super) async fn verify_restarted_patch(alice: &Server, bob: &Server, state: Value) {
    for (server, name) in [(alice, "owner"), (bob, "member")] {
        assert!(server.sandbox.read().unwrap().no_failures());
        assert_eq!(catalog(server), state[name]);
    }
    assert_eq!(database(alice), state["db"]);
    verify_history(alice, bob, ["0.3.9", "0.3.8"], &state).await;
    println!(
        "LOCAL_STORE fresh host process verified both catalogs, mixed-version receipts, direct message, attachment and v9"
    );
}
