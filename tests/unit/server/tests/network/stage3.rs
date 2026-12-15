use axum::response::IntoResponse;
use std::{
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

use http::header;
use http_body_util::BodyExt;
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::package::tests::released;

#[path = "stage3/message_transition.rs"]
pub(super) mod message_transition;
#[path = "stage3/receipts.rs"]
mod receipts;
use receipts::{Deliveries, Loss};

const GROUP_MESSAGES: &str = "/std/comm/message/alice~%23stage3";

fn load_wave2(server: &Server, name: &str, project: &str) {
    let host = Path::new(env!("CARGO_MANIFEST_DIR"));
    let artifact = host.join(format!("target/wave2/wasm32-wasip2/debug/{name}.wasm"));
    let mut wasm = std::fs::read(&artifact).unwrap_or_else(|error| {
        panic!(
            "{}: {error}; run tests/build-stage3-components.sh",
            artifact.display()
        )
    });
    let openapi = std::fs::read(host.join(format!("../{project}/openapi.json"))).unwrap();
    if !wasmparser::Parser::new(0).parse_all(&wasm).any(|section| {
        matches!(section, Ok(wasmparser::Payload::CustomSection(section)) if section.name() == "pishoo:openapi")
    }) {
        append_openapi(&mut wasm, &openapi);
    }
    let package = match name {
        "group" | "message" => format!("std/comm/{name}"),
        "journal" => name.to_owned(),
        _ => format!("std/{name}"),
    };
    load_guest(server, &package, &wasm);
}

fn load_guest(server: &Server, package: &str, wasm: &[u8]) {
    let mut sandbox = server.sandbox.write().unwrap();
    let author = if package.starts_with("std/") {
        "dev.genmeta.tech.dhttp.net"
    } else {
        server.name()
    };
    let id = format!("{author}/{package}");
    let lib = crate::sandbox::Lib::load(
        sandbox.runtime.clone(),
        id.clone(),
        wasm,
        &server.profile.join(format!(".volume/{package}")),
    )
    .unwrap();
    sandbox.insert_lib(id, Arc::new(lib));
}

async fn send(
    client: &dhttp::Endpoint,
    target: &Server,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    content: &[u8],
) -> (StatusCode, http::HeaderMap, Bytes) {
    let request = Request::builder()
        .method(method)
        .uri(format!("https://{}{path}", target.name()))
        .header(header::CONTENT_LENGTH, content.len());
    let mut request = headers
        .iter()
        .fold(request, |request, (name, value)| {
            request.header(*name, *value)
        })
        .body(http_body_util::Full::new(Bytes::copy_from_slice(content)))
        .unwrap();
    request
        .headers_mut()
        .insert("if-reviewed", "break".parse().unwrap());
    let response = tokio::time::timeout(Duration::from_secs(20), client.send(request))
        .await
        .unwrap()
        .unwrap();
    let (parts, body) = response.into_parts();
    let data = body.collect().await.unwrap().to_bytes();
    (parts.status, parts.headers, data)
}

async fn json_request(
    client: &dhttp::Endpoint,
    target: &Server,
    method: Method,
    path: &str,
    data: Value,
    expected: StatusCode,
) -> Value {
    let bytes = if data.is_null() {
        Vec::new()
    } else {
        data.to_string().into_bytes()
    };
    let (status, _, body) = send(
        client,
        target,
        method,
        path,
        &[("content-type", "application/json")],
        &bytes,
    )
    .await;
    assert_eq!(status, expected, "{path}: {body:?}");
    if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    }
}

async fn allow(server: &Server, peer: &Server, method: Method, path: &str) {
    server
        .access
        .set_rule(
            access_control::Method::Specified(method),
            path,
            access_control::Effect::Allow,
            access_control::Grantee::One(peer.name().to_owned()),
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone with the Wave 2 artifacts; owns isolated QUIC listeners and process-wide TLS roots"]
async fn stage3_real_components_across_two_identities() {
    exercise_components(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run alone with PISHOO_RELEASE_FIXTURES; temporary identities, loopback QUIC and test TLS"]
async fn archived_packages_upgrade_over_loopback_between_two_identities() {
    let archives = std::path::PathBuf::from(std::env::var_os("PISHOO_RELEASE_FIXTURES").unwrap());
    exercise_components(Some(&archives)).await;
}

async fn approve_contacts(alice: &Server, bob: &Server) -> (String, String) {
    let (own, peer) = (&alice.endpoint, &bob.endpoint);
    // The peer's accepted delivery can still be awaiting approval on the peer.
    bob.access
        .set_rule(
            access_control::Method::Specified(Method::POST),
            "/std/contact/alice",
            access_control::Effect::Allow,
            access_control::Grantee::Named,
        )
        .await
        .unwrap();
    let outgoing = json_request(
        own,
        alice,
        Method::POST,
        "/std/contact/bob",
        json!({}),
        StatusCode::ACCEPTED,
    )
    .await;
    assert_eq!(outgoing["status"], "recipient");
    let incoming = json_request(
        peer,
        bob,
        Method::GET,
        "/std/contact/alice",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(incoming["status"], "applicant");
    json_request(
        peer,
        bob,
        Method::PATCH,
        "/std/contact/alice",
        json!({"action":"approve"}),
        StatusCode::OK,
    )
    .await;
    let alice_sid =
        crate::routes::agents::subject(&own.local_authority().unwrap().unwrap()).unwrap();
    let bob_sid =
        crate::routes::agents::subject(&peer.local_authority().unwrap().unwrap()).unwrap();
    let contact = json_request(
        own,
        alice,
        Method::GET,
        "/std/contact/bob",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(contact["status"], "active");
    assert_eq!(contact["subject_id"], bob_sid);

    (alice_sid, bob_sid)
}

async fn exercise_components(archives: Option<&Path>) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,pishoo=debug")
        .try_init();
    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[("alice", "alice.dhttp.net"), ("bob", "bob.dhttp.net")],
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
    let bob = load_server(profile(root.path(), "bob"), runtime)
        .await
        .unwrap();
    let own = &alice.endpoint;
    let peer = &bob.endpoint;
    let mut probe = include_bytes!("../../../../fixtures/pishoo-host-client.wasm").to_vec();
    append_openapi(
        &mut probe,
        br#"{"openapi":"3.1.0","info":{"title":"Host probe","version":"1.0.0"},"paths":{}}"#,
    );
    for server in [&alice, &bob] {
        load_guest(server, "host-probe", &probe);
        if let Some(dir) = archives {
            released::install_archives(
                &server.profile,
                &mut server.sandbox.write().unwrap(),
                &dir.join("old"),
                released::ORIGINAL,
            )
            .unwrap();
        } else {
            load_wave2(server, "group", "group/wasm");
            load_wave2(server, "message", "message");
            load_wave2(server, "profile", "profile");
        }
    }
    if let Some(dir) = archives {
        released::install_archives(
            &alice.profile,
            &mut alice.sandbox.write().unwrap(),
            &dir.join("old"),
            &released::OTHER[..2],
        )
        .unwrap();
    } else {
        load_wave2(&alice, "calendar", "calendar/lib");
        load_wave2(&alice, "journal", "journal");
    }
    let payload = b"host-owned response bytes";
    let large = Bytes::from(vec![42; 21 * 1024 * 1024]);
    let large_digest = format!("{:x}", Sha256::digest(&large));
    let large_size = large.len();
    let remote_reads = Arc::new(AtomicUsize::new(0));
    let deliveries = Deliveries::default();
    let remote_file = axum::Router::new()
        .route(
            "/stage3-remote-file",
            any(move |request: axum::extract::Request| async move {
                assert!(!request.headers().contains_key("pishoo-expect-subject"));
                assert!(!request.headers().contains_key("pishoo-stream-response"));
                match *request.method() {
                    Method::GET => payload.as_slice().into_response(),
                    Method::POST => {
                        assert_eq!(request.headers()[header::CONTENT_TYPE], "application/json");
                        let data = axum::body::to_bytes(request.into_body(), 64).await.unwrap();
                        assert_eq!(&data[..], b"{\"file\":1}");
                        payload.as_slice().into_response()
                    }
                    _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
                }
            }),
        )
        .route(
            "/stage3-large-file",
            any(move |request: axum::extract::Request| {
                assert!(!request.headers().contains_key("pishoo-expect-subject"));
                assert!(!request.headers().contains_key("pishoo-stream-response"));
                let large = large.clone();
                async move { large.into_response() }
            }),
        );
    let mut listeners = Vec::new();
    for (server, special) in [(&alice, Router::new()), (&bob, remote_file)] {
        let router = server.router.clone().merge(special);
        let remote_reads = remote_reads.clone();
        let owner = server.name() == alice.name();
        let deliveries = deliveries.clone();
        let listener = server
            .endpoint
            .listen(
                dhttp::Scope::Loopback.into(),
                tower::service_fn(move |request: Request<Body>| {
                    let path = request.uri().path();
                    if request.method() == Method::GET
                        && (path.starts_with("/std/comm/message/bob/file/")
                            || path.starts_with("/std/comm/message/bob.dhttp.net/file/"))
                    {
                        remote_reads.fetch_add(1, Ordering::Relaxed);
                    }
                    deliveries.clone().respond(owner, router.clone(), request)
                }),
            )
            .unwrap();
        listeners.push(listener);
    }

    let (alice_sid, bob_sid) = approve_contacts(&alice, &bob).await;

    let probe_identity = "/host-probe/identity";
    allow(&alice, &bob, Method::GET, probe_identity).await;
    let incoming = json_request(
        peer,
        &alice,
        Method::GET,
        probe_identity,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(incoming["caller"], json!([bob.name(), bob_sid]));
    assert_eq!(incoming["delegated"], false);
    json_request(
        own,
        &alice,
        Method::PUT,
        "/std/sys/identity/agent/bob",
        json!({"subject_id":bob_sid}),
        StatusCode::OK,
    )
    .await;
    let (mut parts, ()) = Request::get(format!("https://{}{probe_identity}", alice.name()))
        .body(())
        .unwrap()
        .into_parts();
    crate::routes::signatures::sign(
        &bob.profile,
        peer,
        &mut parts,
        b"",
        Some((alice.name(), &alice_sid)),
        None,
    )
    .unwrap();
    let response = peer
        .send(Request::from_parts(
            parts,
            http_body_util::Empty::<Bytes>::new(),
        ))
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(status, StatusCode::OK, "{bytes:?}");
    let delegated: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(delegated["caller"], json!([bob.name(), bob_sid]));
    assert_eq!(delegated["delegated"], true);

    let profile = "/std/profile";
    assert!(
        json_request(
            own,
            &alice,
            Method::GET,
            profile,
            Value::Null,
            StatusCode::OK
        )
        .await["nickname"]
            .is_null()
    );
    assert_eq!(
        json_request(
            own,
            &alice,
            Method::PATCH,
            profile,
            json!({"nickname":"Stage 3"}),
            StatusCode::OK
        )
        .await["nickname"],
        "Stage 3"
    );
    let avatar = "/std/profile/avatar";
    let photo = include_bytes!("../../../../fixtures/journal-photo.jpg");
    assert_eq!(
        send(
            own,
            &alice,
            Method::PUT,
            avatar,
            &[("content-type", "image/jpeg")],
            photo
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (status, headers, data) = send(own, &alice, Method::GET, avatar, &[], b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&data[..], photo);
    let (status, head, body) = send(own, &alice, Method::HEAD, avatar, &[], b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        head[header::CONTENT_LENGTH],
        headers[header::CONTENT_LENGTH]
    );
    assert_eq!(head[header::ETAG], headers[header::ETAG]);
    assert!(body.is_empty());
    let invalid_range = format!("bytes={}-", photo.len());
    let range = [("range", invalid_range.as_str())];
    let (status, headers_416, body) = send(own, &alice, Method::GET, avatar, &range, b"").await;
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(headers_416[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        headers_416[header::CONTENT_RANGE].to_str().unwrap(),
        format!("bytes */{}", photo.len())
    );
    let problem: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem["error"], "range_not_satisfiable");
    assert!(problem["message"].is_string());
    let (status, head_416, body) = send(own, &alice, Method::HEAD, avatar, &range, b"").await;
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        head_416[header::CONTENT_RANGE],
        headers_416[header::CONTENT_RANGE]
    );
    assert_eq!(
        head_416[header::CONTENT_LENGTH],
        headers_416[header::CONTENT_LENGTH]
    );
    assert!(body.is_empty());
    assert_eq!(
        send(
            own,
            &alice,
            Method::GET,
            avatar,
            &[("if-none-match", headers[header::ETAG].to_str().unwrap())],
            b""
        )
        .await
        .0,
        StatusCode::NOT_MODIFIED
    );
    assert_eq!(
        send(own, &alice, Method::DELETE, avatar, &[], b"").await.0,
        StatusCode::NO_CONTENT
    );

    let group_path = "/std/comm/group/alice~%23stage3";
    let message = GROUP_MESSAGES;
    allow(
        &bob,
        &alice,
        Method::PUT,
        &format!("{group_path}/member/bob"),
    )
    .await;
    allow(&alice, &bob, Method::POST, message).await;
    json_request(
        own,
        &alice,
        Method::PUT,
        group_path,
        json!({}),
        StatusCode::CREATED,
    )
    .await;
    // Seed the authority tail before inviting Bob, so start_seq exercises the nested Group → Message call.
    let group_avatar = format!("{group_path}/avatar");
    assert_eq!(
        send(
            own,
            &alice,
            Method::PUT,
            &group_avatar,
            &[("content-type", "image/jpeg")],
            photo
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (status, _, body) = send(own, &alice, Method::GET, &group_avatar, &[], b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], photo);
    assert_eq!(
        send(own, &alice, Method::DELETE, &group_avatar, &[], b"")
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    let seed = json_request(
        own,
        &alice,
        Method::PUT,
        message,
        json!({"client_message_id":"before-invite","media_type":"text/plain","content":"earlier"}),
        StatusCode::CREATED,
    )
    .await;
    assert!(
        seed["sender_signature"]
            .as_str()
            .is_some_and(|value| value.starts_with("v1:") && value.split(':').count() == 4)
    );
    let member = json_request(
        own,
        &alice,
        Method::PUT,
        &format!("{group_path}/member/bob"),
        json!({}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(member["status"], "active");
    assert_eq!(member["start_seq"], seed["seq"]);
    let from_member = json_request(peer, &bob, Method::PUT, message,
        json!({"client_message_id":"member-message","media_type":"text/plain","content":"from Bob"}), StatusCode::CREATED).await;
    assert_eq!(from_member["state"], "sent", "{from_member}");
    let history = json_request(
        own,
        &alice,
        Method::GET,
        message,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert!(
        history["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["client_message_id"] == "member-message"
                && item["speaker_sid"] == bob_sid)
    );

    if let Some(dir) = archives {
        // The owner keeps its old release while the member upgrades. Read
        // history again after a fresh load of the owner's new registration.
        let (status, headers, _) = send(
            own,
            &alice,
            Method::GET,
            message,
            &[(crate::test_support::SELECT_VERSION, "0.3.8")],
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[crate::test_support::EXECUTED_VERSION], "0.3.8");
        let upgrade = |server: &Server| {
            let dir = dir.join("new");
            let profile = server.profile.clone();
            let sandbox = server.sandbox.clone();
            // Like the store path, leave the listener workers available for
            // peer traffic while the test compiles and verifies the WAZs.
            tokio::task::spawn_blocking(move || {
                released::install_archives(
                    &profile,
                    &mut sandbox.write().unwrap(),
                    &dir,
                    released::UPDATE,
                )
                .unwrap();
            })
        };
        upgrade(&bob).await.unwrap();
        let draft = json!({
            "client_message_id":"member-while-mixed",
            "media_type":"text/plain",
            "content":"mixed release"
        });
        let sent = deliveries.submit(&alice, &bob, &draft, None).await;
        assert!(sent["seq"].as_i64().unwrap() > from_member["seq"].as_i64().unwrap());
        let mut sequence = sent["seq"].as_i64().unwrap();
        let mut recovered = Vec::new();
        for (key, failure) in [
            ("lost-group-request", Loss::BeforeDelivery),
            ("lost-group-receipt", Loss::AfterCommit),
        ] {
            let interrupted = json!({
                "client_message_id":key, "media_type":"text/plain", "content":key,
            });
            let result = deliveries
                .submit(&alice, &bob, &interrupted, Some(failure))
                .await;
            sequence += 1;
            assert_eq!(result["seq"], sequence);
            recovered.push(result);
        }
        let old_message = alice
            .sandbox
            .read()
            .unwrap()
            .lib("dev.genmeta.tech.dhttp.net/std/comm/message")
            .unwrap()
            .clone();
        upgrade(&alice).await.unwrap();
        assert!(old_message.stream_retired.is_cancelled());
        drop(old_message);
        alice
            .sandbox
            .write()
            .unwrap()
            .load_libs(&alice.profile)
            .unwrap();
        load_guest(&alice, "host-probe", &probe);
        let (status, _, _) = send(
            own,
            &alice,
            Method::GET,
            message,
            &[(crate::test_support::SELECT_VERSION, "0.3.8")],
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
        let (status, headers, bytes) = send(
            own,
            &alice,
            Method::GET,
            message,
            &[(crate::test_support::SELECT_VERSION, "0.3.9")],
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[crate::test_support::EXECUTED_VERSION], "0.3.9");
        // A caller that lost the reply retries the same key and exact bytes
        // after the owner upgrade. A changed payload cannot reuse that key.
        let replay = json_request(
            peer,
            &bob,
            Method::PUT,
            message,
            draft.clone(),
            StatusCode::OK,
        )
        .await;
        for field in ["id", "state", "seq", "sender_signature", "content"] {
            assert_eq!(sent[field], replay[field], "{field}");
        }
        assert_eq!(sent["content"], draft["content"]);
        let mut changed = draft;
        changed["content"] = json!("different");
        json_request(
            peer,
            &bob,
            Method::PUT,
            message,
            changed,
            StatusCode::CONFLICT,
        )
        .await;
        let history: Value = serde_json::from_slice(&bytes).unwrap();
        let after_replay = json_request(
            own,
            &alice,
            Method::GET,
            message,
            Value::Null,
            StatusCode::OK,
        )
        .await;
        assert_eq!(history["items"], after_replay["items"]);
        assert_eq!(sent["speaker_sid"], bob_sid);
        for expected in [&seed, &from_member, &sent].into_iter().chain(&recovered) {
            let key = &expected["client_message_id"];
            let mut found = history["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|message| &message["client_message_id"] == key);
            let actual = found.next().unwrap();
            assert!(found.next().is_none(), "duplicate {key}");
            for field in ["seq", "content", "sender_signature", "speaker_sid"] {
                assert_eq!(actual[field], expected[field], "{key} {field}");
            }
        }
        let (status, _, body) = send(own, &alice, Method::GET, "/app/workspace/", &[], b"").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.is_empty());
    }
    let upload = json_request(
        own,
        &alice,
        Method::POST,
        &format!("{message}/file"),
        json!({"name":"test.txt","media_type":"text/plain","size":6}),
        StatusCode::CREATED,
    )
    .await;
    let id = upload["id"].as_str().unwrap();
    let file = format!("{message}/file/{id}");
    for (offset, data) in [("0", b"abc"), ("3", b"def")] {
        let (status, _, body) = send(
            own,
            &alice,
            Method::PATCH,
            &file,
            &[
                ("upload-offset", offset),
                ("content-type", "application/offset+octet-stream"),
            ],
            data,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
    }
    let attachment = json!({"file_id":id,"name":"test.txt","media_type":"text/plain","size":6,
        "sha256":format!("{:x}",Sha256::digest(b"abcdef")),"source":alice.name(),"source_sid":alice_sid});
    json_request(own, &alice, Method::PUT, message, json!({
        "client_message_id":"attachment","media_type":"application/vnd.pishoo.file+json","content":attachment.to_string()
    }), StatusCode::CREATED).await;
    let (status, headers, data) = send(
        own,
        &alice,
        Method::GET,
        &file,
        &[("range", "bytes=1-3")],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(headers[header::CONTENT_RANGE], "bytes 1-3/6");
    assert_eq!(&data[..], b"bcd");

    #[cfg(feature = "compat-wire")]
    {
        allow(&alice, &bob, Method::POST, "/std/comm/message/bob").await;
        let received = json_request(peer, &alice, Method::POST, "/std/comm/message", json!({
            "from":bob.name(),"to":alice.name(),"type":"text","client_message_id":"released-private","content":"old private"
        }), StatusCode::CREATED).await;
        assert_eq!(received["from"], bob.name());
        assert!(received["index"].as_i64().is_some());
        let broadcast = json_request(peer, &alice, Method::POST, "/std/comm/group/stage3/broadcast", json!({
            "from":bob.name(),"to":"alice~#stage3","speaker":bob.name(),"member_period":member["period"],
            "media_type":"text/plain","client_message_id":"released-group","content":"old group"
        }), StatusCode::CREATED).await;
        assert!(broadcast["index"].as_i64().is_some());
        assert!(broadcast["seq"].as_i64().unwrap() > seed["seq"].as_i64().unwrap());
    }

    let private = "/std/comm/message/bob";
    let inbox = "/std/comm/message/alice";
    allow(&bob, &alice, Method::POST, inbox).await;
    let payload_sha = format!("{:x}", Sha256::digest(payload));
    let upload = json_request(
        own, &alice, Method::POST, &format!("{private}/file"),
        json!({"name":"private.txt","media_type":"text/plain","size":payload.len(),"idempotency_key":"private-upload"}),
        StatusCode::CREATED,
    ).await;
    let id = upload["id"].as_str().unwrap();
    let origin = format!("{private}/file/{id}");
    let received = format!("{inbox}/file/{id}");
    allow(&alice, &bob, Method::GET, &origin).await;
    assert_eq!(
        send(
            own,
            &alice,
            Method::PATCH,
            &origin,
            &[
                ("upload-offset", "0"),
                ("content-type", "application/offset+octet-stream")
            ],
            payload
        )
        .await
        .0,
        StatusCode::OK
    );
    let descriptor = json!({"file_id":id,"name":"private.txt","media_type":"text/plain","size":payload.len(),
        "sha256":payload_sha,"source":alice.name(),"source_sid":alice_sid});
    json_request(own, &alice, Method::PUT, private, json!({
        "client_message_id":"private-attachment","media_type":"application/vnd.pishoo.file+json","content":descriptor.to_string()
    }), StatusCode::CREATED).await;
    let before = remote_reads.load(Ordering::Relaxed);
    for _ in 0..2 {
        let (status, headers, bytes) = send(
            peer,
            &bob,
            Method::GET,
            &received,
            &[("range", "bytes=1-3")],
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT, "{bytes:?}");
        assert_eq!(
            headers[header::CONTENT_RANGE],
            format!("bytes 1-3/{}", payload.len())
        );
        assert_eq!(&bytes[..], &payload[1..4]);
    }
    assert_eq!(remote_reads.load(Ordering::Relaxed), before + 1);

    #[cfg(feature = "compat-wire")]
    {
        let alias = &payload_sha[..32];
        let legacy_origin = format!("{private}/file/{alias}");
        allow(&alice, &bob, Method::HEAD, &legacy_origin).await;
        allow(&alice, &bob, Method::GET, &legacy_origin).await;
        let info = json_request(
            peer,
            &alice,
            Method::POST,
            "/std/comm/message",
            json!({"type":"file_info","id":alias}),
            StatusCode::OK,
        )
        .await;
        assert_eq!(info["digest"], blake3::hash(payload).to_hex().to_string());
        let old_read = json!({"type":"file_read","id":alias}).to_string();
        let validator = format!("\"blake3-{}\"", blake3::hash(payload).to_hex());
        let (status, headers, bytes) = send(
            peer,
            &alice,
            Method::POST,
            "/std/comm/message",
            &[
                ("content-type", "application/json"),
                ("range", "bytes=1-3"),
                ("if-match", &validator),
            ],
            old_read.as_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(headers[header::ETAG], validator);
        assert_eq!(&bytes[..], &payload[1..4]);
        assert_eq!(
            send(
                peer,
                &alice,
                Method::POST,
                "/std/comm/message",
                &[
                    ("content-type", "application/json"),
                    ("if-match", "\"wrong\"")
                ],
                old_read.as_bytes()
            )
            .await
            .0,
            StatusCode::PRECONDITION_FAILED
        );

        let old_upload = json_request(
            peer,
            &bob,
            Method::POST,
            &format!("{inbox}/file"),
            json!({"name":"legacy.txt","media_type":"text/plain","size":payload.len()}),
            StatusCode::CREATED,
        )
        .await;
        let old_id = old_upload["id"].as_str().unwrap();
        allow(&bob, &alice, Method::GET, &format!("{inbox}/file/{old_id}")).await;
        assert_eq!(
            send(
                peer,
                &bob,
                Method::PATCH,
                &format!("{inbox}/file/{old_id}"),
                &[
                    ("upload-offset", "0"),
                    ("content-type", "application/offset+octet-stream")
                ],
                payload
            )
            .await
            .0,
            StatusCode::OK
        );
        let source = json!({"file_id":old_id,"name":"legacy.txt","media_type":"text/plain","size":payload.len(),
            "sha256":payload_sha,"source":bob.name(),"source_sid":bob_sid});
        allow(&alice, &bob, Method::POST, private).await;
        json_request(peer, &bob, Method::PUT, inbox, json!({
            "client_message_id":"legacy-source","media_type":"application/vnd.pishoo.file+json","content":source.to_string()
        }), StatusCode::CREATED).await;
        let legacy = json!({"version":2,"name":"legacy.txt","type":"text/plain","size":payload.len(),
            "day":"2026-12-07","blake3":blake3::hash(payload).to_hex().to_string(),"source_id":old_id});
        let wire = json!({"type":"file","from":bob.name(),"to":alice.name(),
            "client_message_id":"legacy-wire-attachment","content":legacy.to_string()});
        json_request(
            peer,
            &alice,
            Method::POST,
            "/std/comm/message",
            wire,
            StatusCode::CREATED,
        )
        .await;
        let history = json_request(
            own,
            &alice,
            Method::GET,
            private,
            Value::Null,
            StatusCode::OK,
        )
        .await;
        let imported = history["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["client_message_id"] == "legacy-wire-attachment")
            .unwrap();
        let imported: Value = serde_json::from_str(imported["content"].as_str().unwrap()).unwrap();
        assert_eq!(imported["sha256"], payload_sha);
        assert_eq!(imported["source"], alice.name());
        let (_, _, bytes) = send(
            own,
            &alice,
            Method::GET,
            &format!("{private}/file/{}", imported["file_id"].as_str().unwrap()),
            &[],
            b"",
        )
        .await;
        assert_eq!(&bytes[..], payload);
    }

    let remote = format!("https://{}/stage3-remote-file", bob.name());
    for (subject, digest, body, expected) in [
        (
            bob_sid.clone(),
            format!("{:x}", Sha256::digest(payload)),
            b"".as_slice(),
            StatusCode::OK,
        ),
        (
            bob_sid.clone(),
            format!("blake3:{}", blake3::hash(payload).to_hex()),
            b"{\"file\":1}".as_slice(),
            StatusCode::OK,
        ),
        (
            bob_sid.clone(),
            format!("sha256:{}", "0".repeat(64)),
            b"".as_slice(),
            StatusCode::CONFLICT,
        ),
        (
            "0".repeat(64),
            format!("{:x}", Sha256::digest(payload)),
            b"".as_slice(),
            StatusCode::CONFLICT,
        ),
    ] {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("url", &remote)
            .append_pair("subject", &subject)
            .append_pair("digest", &digest)
            .append_pair("size", &payload.len().to_string())
            .finish();
        let (status, _, data) = send(
            own,
            &alice,
            Method::POST,
            &format!("/host-probe/file/pull?{query}"),
            &[],
            body,
        )
        .await;
        assert_eq!(status, expected, "{data:?}");
        if status.is_success() {
            let meta: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(meta["sha256"], format!("{:x}", Sha256::digest(payload)));
            let id = meta["id"].as_str().unwrap();
            let (status, _, data) = send(
                own,
                &alice,
                Method::GET,
                &format!("/host-probe/file/respond?id={id}"),
                &[],
                b"",
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(&data[..], payload);
        }
    }

    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("url", &format!("https://{}/stage3-large-file", bob.name()))
        .append_pair("subject", &bob_sid)
        .append_pair("digest", &large_digest)
        .append_pair("size", &large_size.to_string())
        .finish();
    let (status, _, body) = send(
        own,
        &alice,
        Method::POST,
        &format!("/host-probe/file/pull?{query}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let transfer: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(transfer["sha256"], large_digest);
    assert_eq!(transfer["size"], large_size);
    assert_eq!(transfer["ready"], true);

    json_request(
        own,
        &alice,
        Method::GET,
        "/std/calendar/event/list?from=1796601600000&to=1796688000000",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    json_request(
        own,
        &alice,
        Method::GET,
        "/journal/entry/list",
        Value::Null,
        StatusCode::OK,
    )
    .await;

    let entry_id = "a".repeat(32);
    let entry = json!({"id":entry_id,"title":"Photo entry","body":"Stage 3"});
    let (status, headers, bytes) = send(
        own,
        &alice,
        Method::POST,
        "/journal/entry",
        &[
            ("content-type", "application/json"),
            ("x-journal-write", "1"),
        ],
        entry.to_string().as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{bytes:?}");
    let version = headers[header::ETAG].to_str().unwrap();
    let photo_path = format!("/journal/entry/{entry_id}/photo");
    let (status, headers, bytes) = send(
        own,
        &alice,
        Method::PUT,
        &photo_path,
        &[
            ("content-type", "image/jpeg"),
            ("x-journal-write", "1"),
            ("if-match", version),
        ],
        photo,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bytes:?}");
    let version = headers[header::ETAG].to_str().unwrap();
    let (status, _, bytes) = send(own, &alice, Method::GET, &photo_path, &[], b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&bytes[..], photo);
    let (status, deleted, body) = send(
        own,
        &alice,
        Method::DELETE,
        &photo_path,
        &[("x-journal-write", "1"), ("if-match", version)],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!deleted.contains_key(header::CONTENT_TYPE));
    assert_ne!(deleted[header::ETAG], version);
    assert!(body.is_empty());

    {
        let mut sandbox = bob.sandbox.write().unwrap();
        let key = "dev.genmeta.tech.dhttp.net/std/comm/message";
        let lib = sandbox.remove_lib(key).unwrap();
        lib.stream_retired.cancel();
    }
    let volume = bob.profile.join(".volume/std/comm/message");
    std::fs::rename(&volume, volume.with_extension("new")).unwrap();
    let content = b"released attachment";
    let legacy_dir = volume.join(".file/alice.dhttp.net/2026-12-07");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    std::fs::write(legacy_dir.join("released.txt"), content).unwrap();
    let db_path = volume.join("database");
    let db = Connection::open(&db_path).unwrap();
    db.execute_batch(include_str!(
        "../../../../fixtures/message/released-v8/schema.sql"
    ))
    .unwrap();
    let bob_sid =
        crate::routes::agents::subject(&peer.local_authority().unwrap().unwrap()).unwrap();
    db.execute("INSERT INTO chat_messages(client_message_id,contact_name,contact_subject,speaker,speaker_subject,media_type,content,created_at,state)
        VALUES ('released-v8','alice.dhttp.net',?1,'bob.dhttp.net',?2,'application/vnd.pishoo.file+json',?3,1796600000,'sent')",
        params![alice_sid, bob_sid, json!({"version":1,"name":"released.txt","type":"text/plain",
            "size":content.len(),"day":"2026-12-07","blake3":blake3::hash(content).to_hex().to_string()}).to_string()]).unwrap();
    drop(db);
    if archives.is_some() {
        bob.sandbox
            .write()
            .unwrap()
            .load_libs(&bob.profile)
            .unwrap();
    } else {
        load_wave2(&bob, "message", "message");
    }
    let history = json_request(
        peer,
        &bob,
        Method::GET,
        "/std/comm/message/alice",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let descriptor: Value =
        serde_json::from_str(history["items"][0]["content"].as_str().unwrap()).unwrap();
    let legacy_file = format!(
        "/std/comm/message/alice/file/{}",
        descriptor["file_id"].as_str().unwrap()
    );
    let (status, _, data) = send(peer, &bob, Method::GET, &legacy_file, &[], b"").await;
    assert_eq!(status, StatusCode::OK, "{data:?}");
    assert_eq!(&data[..], content);
    assert!(volume.join(".legacy-backup/.file").is_dir());
    let db = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let schema: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(schema, 9, "real Wave 2 Message component is required");
    dhttp::shutdown().await.unwrap();
}

#[cfg(not(feature = "compat-wire"))]
#[tokio::test]
#[ignore = "requires a pinned, isolated migrated identity and stripped Message and Group components"]
async fn stripped_host_reads_the_migrated_workspace_and_attachment() {
    let fixture = std::path::PathBuf::from(std::env::var_os("PISHOO_MIGRATED_FIXTURE").unwrap());
    let identity = std::env::var("PISHOO_MIGRATED_IDENTITY").unwrap();
    let group = std::env::var("PISHOO_MIGRATED_GROUP")
        .unwrap()
        .replace('#', "%23");
    let key = std::env::var("PISHOO_MIGRATED_ATTACHMENT_KEY").unwrap();
    let expected = std::fs::read(std::env::var_os("PISHOO_MIGRATED_ATTACHMENT").unwrap()).unwrap();
    let workspace_digest = std::env::var("PISHOO_MIGRATED_WORKSPACE_SHA256").unwrap();
    assert!(fixture.is_absolute());
    assert!(
        fixture
            .join(&identity)
            .join(".volume/sys/database")
            .is_file()
    );

    dhttp::init().await.unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    qdns::NameService::add(Arc::new(PeerResolver(EndpointAddr::direct(
        socket.socket().address(),
    ))));
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let server = load_server(profile(&fixture, &identity), runtime)
        .await
        .unwrap();
    let router = server.router.clone();
    let _listener = server
        .endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |request: Request<Body>| {
                router.clone().oneshot(request.map(AxumBody::new))
            }),
        )
        .unwrap();

    let own = &server.endpoint;
    let (status, _, workspace) = send(own, &server, Method::GET, "/app/workspace/", &[], b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(format!("{:x}", Sha256::digest(workspace)), workspace_digest);
    let qualified = json_request(
        own,
        &server,
        Method::GET,
        "/std/comm/group/list",
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert!(
        qualified["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["group"] == group.replace("%23", "#") && item["status"] == "active")
    );
    let path = format!("/std/comm/message/{group}");
    let history = json_request(
        own,
        &server,
        Method::GET,
        &path,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let item = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["client_message_id"] == key)
        .unwrap();
    let descriptor: Value = serde_json::from_str(item["content"].as_str().unwrap()).unwrap();
    assert_eq!(
        descriptor["sha256"],
        format!("{:x}", Sha256::digest(&expected))
    );
    let path = format!("{path}/file/{}", descriptor["file_id"].as_str().unwrap());
    let (status, headers, body) = send(own, &server, Method::GET, &path, &[], b"").await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.contains_key(header::ETAG));
    assert_eq!(body.as_ref(), expected);
    let (status, headers, partial) = send(
        own,
        &server,
        Method::GET,
        &path,
        &[("range", "bytes=1-3")],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        headers[header::CONTENT_RANGE],
        format!("bytes 1-3/{}", expected.len())
    );
    assert_eq!(partial.as_ref(), &expected[1..4]);
}
