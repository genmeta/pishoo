use http::{Method, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;

async fn call(
    lib: &Arc<Lib>,
    tasks: &TaskTracker,
    path: &str,
    content: &'static [u8],
) -> http::Response<Body> {
    let mut inbound = request(
        path,
        Full::new(Bytes::from_static(content))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    if path.starts_with("/file/respond?") {
        *inbound.method_mut() = Method::GET;
    }
    invoke(lib.clone(), tasks)
        .await
        .execute(inbound)
        .await
        .unwrap_or_else(|error| panic!("{path}: {error:?}"))
}

async fn json_body(response: http::Response<Body>) -> Value {
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap_or_else(|error| panic!("{status} {body:?}: {error}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_component_uses_wal_and_rolls_back_on_explicit_drop_trap_and_cancellation() {
    let temp = tempfile::tempdir().unwrap();
    let lib = host_client::host_lib(temp.path());
    let tasks = TaskTracker::new();
    assert_eq!(
        json_body(call(&lib, &tasks, "/db/init", b"").await).await["rows"],
        1
    );
    let mut peer = rusqlite::Connection::open(temp.path().join("database")).unwrap();
    peer.busy_timeout(std::time::Duration::ZERO).unwrap();
    let snapshot = peer.transaction().unwrap();
    let count = |db: &rusqlite::Connection| {
        db.query_row("SELECT count(*) FROM event", [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(count(&snapshot), 1);
    assert_eq!(
        json_body(call(&lib, &tasks, "/db/write", b"").await).await,
        json!({"id":2,"rows":1})
    );
    assert_eq!(count(&snapshot), 1);
    snapshot.commit().unwrap();
    for operation in ["rollback", "drop", "commit"] {
        assert_eq!(
            json_body(call(&lib, &tasks, &format!("/db/{operation}"), b"").await).await["rows"],
            2
        );
        assert_eq!(count(&peer), if operation == "commit" { 4 } else { 2 });
    }
    assert!(
        invoke(lib.clone(), &tasks)
            .await
            .execute(request("/db/trap", empty()))
            .await
            .is_err()
    );
    assert_eq!(count(&peer), 4);

    let (sender, body) = upload();
    let invocation = invoke(lib.clone(), &tasks).await;
    let call_task = tokio::spawn(invocation.execute(request("/db/wait", body)));
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            if peer.execute_batch("BEGIN IMMEDIATE").is_err() {
                break;
            }
            peer.execute_batch("ROLLBACK").unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    call_task.abort();
    drop(sender);
    reaped(&tasks).await;
    let active = TaskTracker::new();
    assert_eq!(
        json_body(call(&lib, &active, "/db/read", b"").await).await,
        json!({"values":[1,2,10,20], "wal":"wal", "foreign_keys":1, "timeout":3000, "synchronous":1})
    );
    reaped(&active).await;
}

#[tokio::test]
async fn managed_stream_has_resumable_offsets_namespace_isolation_and_http_conditionals() {
    let root = tempfile::tempdir().unwrap();
    let profile = crate::identity::IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let lib = host_client::host_lib(&profile.join(".volume/probe"));
    let other = Arc::new(
        Lib::load(
            lib.runtime.clone(),
            "other".into(),
            &component(include_bytes!(
                "../../../../fixtures/pishoo-host-client.wasm"
            )),
            &profile.join(".volume/other"),
        )
        .unwrap(),
    );
    let tasks = TaskTracker::new();
    assert_eq!(
        json_body(call(&other, &tasks, "/db/init", b"").await).await["rows"],
        1
    );
    let missing = "/file/stat?id=00000000000000000000000000000000";
    assert_eq!(
        call(&other, &tasks, missing, b"").await.status(),
        StatusCode::NOT_FOUND
    );
    assert!(!profile.join(".volume/other/.files").exists());
    let meta = json_body(call(&lib, &tasks, "/file/create?size=6&key=keep", b"").await).await;
    let id = meta["id"].as_str().unwrap_or_else(|| panic!("{meta}"));
    assert_eq!(id.len(), 32);
    assert_eq!(
        json_body(call(&lib, &tasks, "/file/create?size=6&key=keep", b"").await).await,
        meta
    );
    let path = |operation: &str| format!("/file/{operation}?id={id}");
    assert_eq!(
        call(&lib, &tasks, "/file/create?size=7&key=keep", b"")
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&lib, &tasks, &format!("{}&scope=other", path("stat")), b"")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let empty_file = json_body(call(&lib, &tasks, "/file/create?size=0", b"").await).await;
    assert_eq!(empty_file["ready"], true);
    assert_eq!(empty_file["sha256"], format!("{:x}", Sha256::digest(b"")));
    assert_ne!(
        empty_file["id"],
        json_body(call(&lib, &tasks, "/file/create?size=0", b"").await).await["id"]
    );
    assert_eq!(
        call(&other, &tasks, &path("stat"), b"").await.status(),
        StatusCode::NOT_FOUND
    );
    let upload_path = |offset| format!("{}&offset={offset}", path("receive"));
    assert_eq!(
        call(&lib, &tasks, &upload_path(1), b"a").await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&lib, &tasks, &upload_path(0), b"abcdefg")
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        json_body(call(&lib, &tasks, &upload_path(0), b"abc").await).await["offset"],
        3
    );
    assert_eq!(
        call(&lib, &tasks, &path("respond"), b"").await.status(),
        StatusCode::CONFLICT
    );
    // The transport fails after delivering the first frame. The durable
    // offset and the backing length must both stay at the confirmed position.
    let interrupted = futures::stream::iter([
        Ok(http_body::Frame::data(Bytes::from_static(b"d"))),
        Err::<http_body::Frame<Bytes>, dhttp::BoxError>(
            std::io::Error::other("interrupted stream").into(),
        ),
    ]);
    let response = invoke(lib.clone(), &tasks)
        .await
        .execute(request(
            &upload_path(3),
            http_body_util::StreamBody::new(interrupted).boxed_unsync(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        std::fs::metadata(profile.join(format!(".volume/probe/.files/{id}")))
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        json_body(call(&lib, &tasks, &path("stat"), b"").await).await["offset"],
        3
    );

    let (sender, body) = upload();
    let invocation = invoke(lib.clone(), &tasks).await;
    let pending = tokio::spawn(invocation.execute(request(&upload_path(3), body)));
    sender
        .send(Ok(http_body::Frame::data(Bytes::from_static(b"d"))))
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let path = profile.join(format!(".volume/probe/.files/{id}"));
        while std::fs::metadata(&path).unwrap().len() != 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        call(&lib, &tasks, &upload_path(3), b"f").await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&lib, &tasks, &path("delete"), b"").await.status(),
        StatusCode::CONFLICT
    );
    sender
        .send(Ok(http_body::Frame::data(Bytes::from_static(b"ef"))))
        .await
        .unwrap();
    drop(sender);
    let complete = json_body(pending.await.unwrap().unwrap()).await;
    let sha256 = format!("{:x}", Sha256::digest(b"abcdef"));
    assert_eq!(complete["sha256"], sha256);
    assert_eq!(complete["ready"], true);
    let lookup = format!("/file/lookup?digest={sha256}");
    assert_eq!(
        json_body(call(&lib, &tasks, &lookup, b"").await).await["id"],
        id
    );
    assert_eq!(
        json_body(call(&lib, &tasks, "/file/create?size=6&key=keep", b"").await).await,
        complete
    );
    for (algorithm, digest) in [
        ("sha256", sha256.clone()),
        ("blake3", blake3::hash(b"abcdef").to_hex().to_string()),
    ] {
        assert_eq!(
            json_body(
                call(
                    &lib,
                    &tasks,
                    &format!("{}&algorithm={algorithm}", path("digest")),
                    b""
                )
                .await
            )
            .await["digest"],
            digest
        );
    }
    for (headers, status, expected) in [
        (vec![], StatusCode::OK, b"abcdef".as_slice()),
        (
            vec![(header::RANGE, "bytes=1-3".to_owned())],
            StatusCode::PARTIAL_CONTENT,
            b"bcd".as_slice(),
        ),
        (
            vec![(header::IF_NONE_MATCH, format!("\"{sha256}\""))],
            StatusCode::NOT_MODIFIED,
            b"".as_slice(),
        ),
    ] {
        let url = format!("https://alice.dhttp.net{}", path("respond"));
        let mut request = Request::get(url);
        for (key, value) in headers {
            request = request.header(key, value);
        }
        let response = invoke(lib.clone(), &tasks)
            .await
            .execute(request.body(empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::ETAG], format!("\"{sha256}\""));
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        if status == StatusCode::PARTIAL_CONTENT {
            assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 1-3/6");
            assert_eq!(response.headers()[header::CONTENT_LENGTH], "3");
        }
        assert_eq!(
            &response.into_body().collect().await.unwrap().to_bytes()[..],
            expected
        );
    }
    assert_eq!(
        call(&lib, &tasks, &path("export"), b"").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&lib, &tasks, &path("delete"), b"").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        call(&lib, &tasks, &path("stat"), b"").await.status(),
        StatusCode::NOT_FOUND
    );
    assert!(json_body(call(&lib, &tasks, &lookup, b"").await).await["id"].is_null());

    let expired = json_body(call(&lib, &tasks, "/file/create?size=6&key=expire", b"").await).await;
    let expired_id = expired["id"].as_str().unwrap();
    let db = rusqlite::Connection::open(profile.join(".volume/probe/.files/database")).unwrap();
    assert!(!profile.join(".volume/other/.files").exists());
    db.execute("UPDATE file SET expires_at=1 WHERE id=?1", [expired_id])
        .unwrap();
    assert_eq!(
        call(&lib, &tasks, &format!("/file/stat?id={expired_id}"), b"")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let recreated =
        json_body(call(&lib, &tasks, "/file/create?size=6&key=expire", b"").await).await;
    assert_ne!(recreated["id"], expired_id);
    assert!(
        !profile
            .join(format!(".volume/probe/.files/{expired_id}"))
            .exists()
    );
    let orphan = json_body(call(&lib, &tasks, "/file/create?size=0", b"").await).await;
    let orphan_id = orphan["id"].as_str().unwrap();
    std::fs::remove_file(profile.join(format!(".volume/probe/.files/{orphan_id}"))).unwrap();
    assert_eq!(
        call(&lib, &tasks, &format!("/file/delete?id={orphan_id}"), b"")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        call(&lib, &tasks, &format!("/file/stat?id={orphan_id}"), b"")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    reaped(&tasks).await;
}

#[tokio::test]
async fn temporary_files_are_private_until_commit_and_reaped_on_drop_and_trap() {
    let root = tempfile::tempdir().unwrap();
    let profile = crate::identity::IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let lib = host_client::host_lib(&profile.join(".volume/probe"));
    let tasks = TaskTracker::new();
    let tmp = profile.join(".volume/probe/.files/.tmp");
    let dropped = json_body(call(&lib, &tasks, "/file/temp?size=3", b"abc").await).await;
    let hidden = format!("/file/stat?id={}", dropped["id"].as_str().unwrap());
    assert_eq!(
        call(&lib, &tasks, &hidden, b"").await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);

    assert_eq!(
        call(&lib, &tasks, "/file/temp?size=4&action=commit", b"abc")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert!(
        invoke(lib.clone(), &tasks)
            .await
            .execute(request("/file/temp?size=0&action=trap", empty(),))
            .await
            .is_err()
    );
    assert_eq!(
        call(&lib, &tasks, "/file/quota", b"").await.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
    let committed =
        json_body(call(&lib, &tasks, "/file/temp?size=3&action=commit", b"abc").await).await;
    let id = committed["id"].as_str().unwrap();
    assert_eq!(committed["sha256"], format!("{:x}", Sha256::digest(b"abc")));
    assert_eq!(
        std::fs::read(profile.join(format!(".volume/probe/.files/{id}"))).unwrap(),
        b"abc"
    );
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
    reaped(&tasks).await;
}

fn stored_probe(profile: &crate::identity::IdentityProfile, package: &str) -> Arc<Lib> {
    Arc::new(
        Lib::load(
            Arc::new(WasmRuntime::new().unwrap()),
            format!("dev.genmeta.tech.dhttp.net/{package}"),
            &component(include_bytes!(
                "../../../../fixtures/pishoo-host-client.wasm"
            )),
            &profile.join(format!(".volume/{package}")),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn released_v8_message_native_index_and_body_are_imported_before_guest_execution() {
    let temp = tempfile::tempdir().unwrap();
    let profile = crate::identity::IdentityProfile::try_from(temp.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let id = "ab".repeat(16);
    let peer = "bob.dhttp.net";
    let subject = "b".repeat(64);
    let day = "2026-12-07";
    let bytes = b"native attachment";
    let digest = blake3::hash(bytes).to_hex().to_string();
    let volume = profile.join(".volume/std/comm/message");
    let legacy = volume.join(format!(".file/{peer}/{day}"));
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("name.txt"), bytes).unwrap();
    let db = rusqlite::Connection::open(volume.join("database")).unwrap();
    db.execute_batch(include_str!(
        "../../../../fixtures/message/released-v8/schema.sql"
    ))
    .unwrap();
    db.execute_batch(
        "CREATE TABLE native_files (id TEXT PRIMARY KEY, directory TEXT, name TEXT,
        media_type TEXT, size INTEGER, offset INTEGER, digest TEXT, storage_name TEXT, created_at INTEGER);
         CREATE TABLE attachment_uploads (request_id TEXT, peer TEXT, peer_hash TEXT,
             owner_name TEXT, owner_hash TEXT, cancelled_at INTEGER, file_id TEXT);",
    )
    .unwrap();
    db.execute(
        "INSERT INTO native_files VALUES (?1,?2,'name.txt','text/plain',?3,?3,?4,'name.txt',unixepoch())",
        rusqlite::params![id, format!("{peer}/{day}"), bytes.len(), digest],
    )
    .unwrap();
    let old = json!({"version":2,"name":"name.txt","type":"text/plain","day":day,"blake3":digest,
        "size":bytes.len(),"source_id":id});
    db.execute("INSERT INTO chat_messages(client_message_id,contact_name,contact_subject,speaker,speaker_subject,media_type,content,created_at,state)
        VALUES ('released-v8',?1,?2,'alice.dhttp.net',?3,'application/vnd.pishoo.file+json',?4,1,'sent')",
        rusqlite::params![peer, subject, "a".repeat(64), old.to_string()]).unwrap();
    let mut remote_reference = old.clone();
    remote_reference["source_id"] = json!("cd".repeat(16));
    db.execute("INSERT INTO chat_messages(client_message_id,contact_name,contact_subject,speaker,speaker_subject,media_type,content,created_at,state)
        VALUES ('released-v8-undownloaded',?1,?2,?1,?2,'application/vnd.pishoo.file+json',?3,1,'received')",
        rusqlite::params![peer, subject, remote_reference.to_string()]).unwrap();
    db.execute("INSERT INTO chat_messages(client_message_id,contact_name,contact_subject,speaker,speaker_subject,media_type,content,created_at,seq,state)
        VALUES ('released-v8-uncopied-group-file','alice~#team',?1,?2,?3,'application/vnd.pishoo.file+json',?4,1,3,'sent')",
        rusqlite::params!["a".repeat(64), peer, subject, remote_reference.to_string()]).unwrap();
    let partial_id = "ef".repeat(16);
    std::fs::write(legacy.join("partial.txt"), b"hello ").unwrap();
    db.execute(
        "INSERT INTO native_files VALUES (?1,?2,'partial.txt','text/plain',11,6,NULL,'partial.txt',unixepoch())",
        rusqlite::params![partial_id, format!("{peer}/{day}")],
    ).unwrap();
    db.execute(
        "INSERT INTO attachment_uploads VALUES ('released-upload-key',?1,?2,'alice.dhttp.net',?3,NULL,?4)",
        rusqlite::params![peer, subject, "a".repeat(64), partial_id],
    ).unwrap();
    let lib = stored_probe(&profile, "std/comm/message");
    let tasks = TaskTracker::new();
    let path = format!("/file/respond?id={id}&scope={peer}%40{subject}");
    for _ in 0..2 {
        let reply = call(&lib, &tasks, &path, b"").await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(
            &reply.into_body().collect().await.unwrap().to_bytes()[..],
            bytes
        );
    }
    let content: String = db
        .query_row(
            "SELECT content FROM chat_messages WHERE client_message_id='released-v8'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let content: Value = serde_json::from_str(&content).unwrap();
    assert_eq!(
        content,
        json!({"file_id":id,"name":"name.txt","media_type":"text/plain","size":bytes.len(),
        "sha256":format!("{:x}",Sha256::digest(bytes)),"source":"alice.dhttp.net","source_sid":"a".repeat(64),
        "released_wire":old.to_string()})
    );
    assert!(
        volume
            .join(format!(".legacy-backup/.file/{peer}/{day}/name.txt"))
            .is_file()
    );
    assert!(!volume.join(".file").exists());
    let index = rusqlite::Connection::open(volume.join(".files/database")).unwrap();
    let (scope, state): (String, String) = index
        .query_row("SELECT scope,state FROM file WHERE id=?1", [&id], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(
        (scope, state),
        (format!("{peer}@{subject}"), "ready".into())
    );
    assert_eq!(
        std::fs::read(volume.join(".files").join(id)).unwrap(),
        bytes
    );
    for key in [
        "released-v8-undownloaded",
        "released-v8-uncopied-group-file",
    ] {
        let retained: String = db
            .query_row(
                "SELECT content FROM chat_messages WHERE client_message_id=?1",
                [key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&retained).unwrap(),
            remote_reference
        );
    }
    let partial: (String, u64, u64, String) = index
        .query_row(
            "SELECT scope,offset,size,idempotency_key FROM file WHERE id=?1 AND state='uploading'",
            [&partial_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        partial,
        (
            format!("{peer}@{subject}"),
            6,
            11,
            "released-upload-key".into()
        )
    );
    reaped(&tasks).await;
}

#[tokio::test]
async fn released_avatars_are_readable_in_their_new_scopes() {
    let temp = tempfile::tempdir().unwrap();
    let profile = crate::identity::IdentityProfile::try_from(temp.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let old = profile.join(".volume/std/profile");
    std::fs::create_dir_all(old.join(".file")).unwrap();
    let bytes = include_bytes!("../../../../fixtures/journal-photo.jpg");
    let name = format!("{:x}.jpg", Sha256::digest(bytes));
    std::fs::write(old.join(".file").join(&name), bytes).unwrap();
    let old_db = rusqlite::Connection::open(old.join("profile.db")).unwrap();
    old_db.execute_batch("PRAGMA user_version=2; CREATE TABLE profile_fields(key TEXT PRIMARY KEY,value TEXT,updated_at INTEGER);").unwrap();
    old_db
        .execute(
            "INSERT INTO profile_fields VALUES ('group-avatar/dev',?1,1000),('avatar',?1,1000)",
            [&name],
        )
        .unwrap();
    drop(old_db);
    let lib = stored_probe(&profile, "std/comm/group");
    let tasks = TaskTracker::new();
    call(&lib, &tasks, "/identity", b"")
        .await
        .into_body()
        .collect()
        .await
        .unwrap();
    let group =
        rusqlite::Connection::open(profile.join(".volume/std/comm/group/database")).unwrap();
    let id: String = group
        .query_row(
            "SELECT avatar_file_id FROM group_meta WHERE group_name='alice~#dev'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let response = call(
        &lib,
        &tasks,
        &format!("/file/respond?id={id}&scope=group%3Adev"),
        b"",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "image/jpeg");
    assert_eq!(
        &response.into_body().collect().await.unwrap().to_bytes()[..],
        bytes
    );
    let group_files = profile.join(".volume/std/comm/group/.files");
    assert_eq!(std::fs::read(group_files.join(&id)).unwrap(), bytes);
    let index = rusqlite::Connection::open(group_files.join("database")).unwrap();
    let scope: String = index
        .query_row("SELECT scope FROM file WHERE id=?1", [&id], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(scope, "group:dev");

    let profile_lib = stored_probe(&profile, "std/profile");
    assert!(!old.join("profile.db").exists());
    let old_db = rusqlite::Connection::open(old.join("database")).unwrap();
    let original: String = old_db
        .query_row(
            "SELECT value FROM profile_fields WHERE key='avatar'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(original, name);
    call(&profile_lib, &tasks, "/identity", b"")
        .await
        .into_body()
        .collect()
        .await
        .unwrap();
    let id: String = old_db
        .query_row(
            "SELECT value FROM profile_fields WHERE key='avatar_file_id'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let response = call(
        &profile_lib,
        &tasks,
        &format!("/file/respond?id={id}&scope=avatar"),
        b"",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        &response.into_body().collect().await.unwrap().to_bytes()[..],
        bytes
    );
    assert!(old.join(".file").join(name).is_file());
    assert_eq!(std::fs::read(old.join(".files").join(&id)).unwrap(), bytes);
    let index = rusqlite::Connection::open(old.join(".files/database")).unwrap();
    let scope: String = index
        .query_row("SELECT scope FROM file WHERE id=?1", [&id], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(scope, "avatar");
    reaped(&tasks).await;
}
