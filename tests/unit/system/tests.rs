use base64::Engine;
use http_body_util::BodyExt;
use tower::ServiceExt;

use super::*;

#[path = "../../common/system.rs"]
mod common;
use common::*;

fn assert_clean_system(home: &IdentityHome) {
    let system = std::fs::read_dir(home.join(".system"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert!(system.iter().any(|name| name == "database"));
    assert!(system.iter().all(|name| matches!(
        name.to_str(),
        Some("database" | "database-wal" | "database-shm")
    )));
    assert!(std::fs::read_dir(home.as_path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".pishoo-user-")
    }));
}

async fn create_user(
    home: &IdentityHome,
    db: &mut Connection,
    body: Value,
    root: &[u8],
) -> Result<Value> {
    let user = users::NewUser::parse(home, &body, root)?;
    if user.existing(home, db)? {
        return Ok(user.result(false));
    }
    let staged = user.stage(home, root).await?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    user.publish(home, tx, staged)
}

#[tokio::test]
async fn names_are_canonical_and_owner_changes_cannot_replace_an_administrator() {
    let (_root, _home, db) = database();
    let db = db.lock().await;
    let name = storage::canonical(" ADMIN.Name~ ").unwrap();
    storage::put_admin(&db, &name, &"a".repeat(64)).unwrap();
    storage::put_admin(
        &db,
        &storage::canonical("admin.name.dhttp.net").unwrap(),
        &"a".repeat(64),
    )
    .unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM administrator", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(storage::put_admin(&db, &name, &"b".repeat(64)).is_err());
}

#[tokio::test]
async fn administrator_authorization_uses_only_identity_bindings() {
    let (_root, _home, db) = database();
    let local = visitor("local.name", b'a');
    let remote = visitor("external.name", b'e');
    let stranger = visitor("stranger.name", b'b');
    let db = db.lock().await;
    storage::put_admin(&db, local.name(), local.subject_id().as_str()).unwrap();
    storage::put_admin(&db, remote.name(), remote.subject_id().as_str()).unwrap();
    storage::authorize(&db, &local, &remote).unwrap();
    storage::authorize(&db, &remote, &local).unwrap();
    for (target, caller) in [
        (&stranger, &remote),
        (&local, &stranger),
        (&local, &visitor("external.name", b'c')),
    ] {
        assert!(matches!(
            storage::authorize(&db, target, caller),
            Err(Error::Denied)
        ));
    }
    db.execute("DELETE FROM administrator WHERE name=?1", [remote.name()])
        .unwrap();
    assert!(matches!(
        storage::authorize(&db, &local, &remote),
        Err(Error::Denied)
    ));
}

#[tokio::test]
async fn http_routes_require_a_registered_administrator_and_validate_native_requests() {
    let (_root, home, db) = database();
    let endpoint = crate::test_support::identity::endpoint("owner.name");
    let local = endpoint.local_authority().unwrap().unwrap();
    let owner = identity(local.name(), local.certificates()).unwrap();
    let (commands, mut receiver) = mpsc::channel(8);
    let app = router(home.clone(), db.clone(), commands, Arc::new(Notify::new()))
        .with_state(axum::Router::new())
        .layer(axum::Extension(endpoint.clone()));
    for anonymous in [true, false] {
        assert_eq!(
            app.clone()
                .oneshot(request(
                    &endpoint,
                    Method::GET,
                    "/sys/info",
                    Body::empty(),
                    anonymous
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        db.lock()
            .await
            .query_row("SELECT count(*) FROM administrator", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    register_host(
        &db,
        &users::profile(&home, endpoint.name().unwrap()),
        &endpoint,
    )
    .await
    .unwrap();
    for (method, path, anonymous, status) in [
        (Method::GET, "/sys/info", false, StatusCode::OK),
        (Method::GET, "/sys", false, StatusCode::NOT_FOUND),
        (Method::GET, "/sys/info", true, StatusCode::FORBIDDEN),
        (Method::GET, "/sys/admin", true, StatusCode::FORBIDDEN),
        (Method::POST, "/sys/user", true, StatusCode::FORBIDDEN),
        (Method::POST, "/sys/restart", true, StatusCode::FORBIDDEN),
        (
            Method::PATCH,
            "/sys/info",
            false,
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (Method::GET, "/sys/unknown", false, StatusCode::NOT_FOUND),
        (
            Method::GET,
            "/sys/version?extra=1",
            false,
            StatusCode::BAD_REQUEST,
        ),
        (
            Method::DELETE,
            "/sys/admin?name=a&name=b",
            false,
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(request(&endpoint, method, path, Body::empty(), anonymous))
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
    let mut forged = Request::builder()
        .uri("/sys/version")
        .header("pishoo-viewer-name", owner.name())
        .body(Body::empty())
        .unwrap();
    forged.extensions_mut().insert(owner);
    assert_eq!(
        app.clone().oneshot(forged).await.unwrap().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    for command in ["reload", "restart"] {
        let response = app
            .clone()
            .oneshot(request(
                &endpoint,
                Method::POST,
                &format!("/sys/{command}"),
                Body::empty(),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert!(receiver.try_recv().is_err());
        response.into_body().collect().await.unwrap();
        assert_eq!(receiver.recv().await, Some(command));
    }
    db.lock()
        .await
        .execute("DELETE FROM administrator", [])
        .unwrap();
    register_host(
        &db,
        &users::profile(&home, endpoint.name().unwrap()),
        &endpoint,
    )
    .await
    .unwrap();
    assert_eq!(
        app.oneshot(request(
            &endpoint,
            Method::GET,
            "/sys/info",
            Body::empty(),
            false
        ))
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn imported_users_keep_device_administration_separate_from_identity_access() {
    let (root, home, database) = database();
    let fixtures = tempfile::tempdir().unwrap();
    crate::test_support::credentials::generate(
        fixtures.path(),
        &[
            ("first.name", "first.name.dhttp.net"),
            ("second.name", "second.name.dhttp.net"),
        ],
    );
    let trust = std::fs::read(fixtures.path().join("ca.der")).unwrap();
    let remote = visitor("remote.name", b'a');
    let mut db = database.lock().await;
    storage::put_admin(&db, "support.name.dhttp.net", &"f".repeat(64)).unwrap();
    storage::put_admin(&db, remote.name(), remote.subject_id().as_str()).unwrap();
    let result = create_user(
        &home,
        &mut db,
        imported_body(fixtures.path(), "first.name"),
        &trust,
    )
    .await
    .unwrap();
    assert_eq!(result["created"], true);
    let first = users::profile(&home, "first.name.dhttp.net");
    let certs = first.load_certificates().await.unwrap();
    let owner = identity(first.name(), &certs).unwrap();
    assert!(!storage::administrator(&db, &owner).unwrap());
    storage::put_admin(&db, owner.name(), owner.subject_id().as_str()).unwrap();
    let access = crate::server::access_for_system(&first, owner.subject_id())
        .await
        .unwrap();
    assert!(
        crate::contact::bound_subject(&first, remote.name())
            .unwrap()
            .is_none()
    );
    assert!(
        crate::contact::bound_subject(&first, "support.name.dhttp.net")
            .unwrap()
            .is_none()
    );
    assert!(
        crate::contact::bound_subject(&first, owner.name())
            .unwrap()
            .is_none()
    );
    let authorization = access
        .auth(
            access_control::Headers {
                method: Method::DELETE,
                path: "/anything".into(),
                fields: Default::default(),
            },
            Some(&remote),
        )
        .await
        .unwrap();
    assert!(matches!(authorization, access_control::AuthResult::Denied));
    assert!(matches!(
        access
            .auth(
                access_control::Headers {
                    method: Method::DELETE,
                    path: "/anything".into(),
                    fields: Default::default(),
                },
                Some(&owner),
            )
            .await
            .unwrap(),
        access_control::AuthResult::Allowed
    ));
    let second_body = imported_body(fixtures.path(), "second.name");
    create_user(&home, &mut db, second_body.clone(), &trust)
        .await
        .unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM administrator", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        3
    );
    let second = users::profile(&home, "second.name.dhttp.net");
    let second_subject =
        identity(second.name(), &second.load_certificates().await.unwrap()).unwrap();
    assert!(
        crate::contact::bound_subject(&second, owner.name())
            .unwrap()
            .is_none()
    );
    assert!(
        crate::contact::bound_subject(&second, remote.name())
            .unwrap()
            .is_none()
    );
    assert!(!storage::administrator(&db, &second_subject).unwrap());
    let key_before = std::fs::read(second.key_path()).unwrap();
    let retry = create_user(&home, &mut db, second_body, &trust)
        .await
        .unwrap();
    assert_eq!(retry["created"], false);
    assert_eq!(std::fs::read(second.key_path()).unwrap(), key_before);
    users::delete(&home, &mut db, second.name()).await.unwrap();
    assert!(!second.path().exists());
    assert!(first.path().exists());
    assert!(root.path().join(".system/database").exists());
    assert_clean_system(&home);
}

#[tokio::test]
async fn importing_an_existing_administrator_preserves_membership_without_creating_contacts() {
    let (_root, home, database) = database();
    let fixtures = tempfile::tempdir().unwrap();
    crate::test_support::credentials::generate(
        fixtures.path(),
        &[("admin.name", "admin.name.dhttp.net")],
    );
    let trust = std::fs::read(fixtures.path().join("ca.der")).unwrap();
    let original = users::profile(
        &IdentityHome::new(fixtures.path().into()),
        "admin.name.dhttp.net",
    );
    let owner = identity(
        original.name(),
        &original.load_certificates().await.unwrap(),
    )
    .unwrap();
    let mut db = database.lock().await;
    storage::put_admin(&db, owner.name(), owner.subject_id().as_str()).unwrap();
    create_user(
        &home,
        &mut db,
        imported_body(fixtures.path(), "admin.name"),
        &trust,
    )
    .await
    .unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM administrator", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    let profile = users::profile(&home, owner.name());
    assert!(
        crate::contact::bound_subject(&profile, owner.name())
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn invalid_imports_preserve_device_authority_and_existing_material() {
    let (_root, home, database) = database();
    let fixtures = tempfile::tempdir().unwrap();
    crate::test_support::credentials::generate(
        fixtures.path(),
        &[
            ("first.name", "first.name.dhttp.net"),
            ("other.name", "other.name.dhttp.net"),
        ],
    );
    let trust = std::fs::read(fixtures.path().join("ca.der")).unwrap();
    let body = imported_body(fixtures.path(), "first.name");
    let mut db = database.lock().await;
    for field in ["name", "private_key", "ocsp", "certificate", "unknown"] {
        let mut invalid = body.clone();
        invalid[field] = if field == "private_key" {
            imported_body(fixtures.path(), "other.name")["private_key"].clone()
        } else {
            "invalid".into()
        };
        assert!(
            create_user(&home, &mut db, invalid, &trust).await.is_err(),
            "{field}"
        );
        assert!(!home.join("first.name").exists());
    }
    std::fs::create_dir(home.join("first.name")).unwrap();
    std::fs::write(home.join("first.name/marker"), "untouched").unwrap();
    assert!(matches!(
        create_user(&home, &mut db, body.clone(), &trust).await,
        Err(Error::PackagePolicy {
            code: "identity_path_already_exists",
            ..
        })
    ));
    assert_eq!(
        std::fs::read_to_string(home.join("first.name/marker")).unwrap(),
        "untouched"
    );
    assert_clean_system(&home);
    std::fs::remove_dir_all(home.join("first.name")).unwrap();
    db.execute_batch(
        "CREATE TEMP TRIGGER reject_import BEFORE INSERT ON managed_user
         BEGIN SELECT RAISE(ABORT, 'test import failure'); END;",
    )
    .unwrap();
    assert!(
        create_user(&home, &mut db, body.clone(), &trust)
            .await
            .is_err()
    );
    assert!(!home.join("first.name").exists());
    assert_clean_system(&home);
    assert!(
        create_user(&home, &mut db, body, dhttp::DHTTP_ROOT_CA_DER)
            .await
            .is_err()
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM managed_user", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn historical_phases_reconcile_without_opening_pending_or_trash_directories() {
    let (_root, home, database) = database();
    let mut db = database.lock().await;
    let pending = home.join("alice.name");
    std::fs::create_dir_all(pending.join("ssl")).unwrap();
    let endpoint = crate::test_support::identity::endpoint("alice.name");
    let local = endpoint.local_authority().unwrap().unwrap();
    let pem = local
        .certificates()
        .iter()
        .map(|cert| {
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                base64::engine::general_purpose::STANDARD.encode(cert.as_ref())
            )
        })
        .collect::<String>();
    std::fs::write(pending.join("ssl/fullchain.crt"), pem).unwrap();
    std::fs::write(pending.join("marker"), "original").unwrap();
    db.execute(
        "INSERT INTO managed_user(name,subject_id,profile_path,phase) VALUES('alice.name.dhttp.net',?1,?2,'pending')",
        rusqlite::params!["a".repeat(64),home.join("alice.name").to_string_lossy()],
    )
    .unwrap();
    users::recover(&mut db).unwrap();
    users::recover(&mut db).unwrap();
    assert_eq!(
        std::fs::read_to_string(home.join("alice.name/marker")).unwrap(),
        "original"
    );
    db.execute("UPDATE managed_user SET phase='deleting'", [])
        .unwrap();
    users::recover(&mut db).unwrap();
    users::recover(&mut db).unwrap();
    assert!(!pending.exists());
    db.execute(
        "INSERT INTO managed_user(name,subject_id,profile_path,phase) VALUES('alice.name.dhttp.net',?1,?2,'pending')",
        rusqlite::params!["a".repeat(64),pending.to_string_lossy()],
    ).unwrap();
    users::recover(&mut db).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM managed_user", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    std::fs::create_dir_all(home.join("alice.name")).unwrap();
    std::fs::write(home.join("alice.name/replacement"), "keep").unwrap();
    db.execute(
        "INSERT INTO managed_user(name,subject_id,profile_path,phase) VALUES('alice.name.dhttp.net',?1,?2,'removed')",
        rusqlite::params!["a".repeat(64),home.join("alice.name").to_string_lossy()],
    )
    .unwrap();
    users::recover(&mut db).unwrap();
    assert!(home.join("alice.name/replacement").exists());
    assert_clean_system(&home);
}

#[test]
fn corrupted_system_database_is_preserved() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().into());
    std::fs::create_dir(home.join(".system")).unwrap();
    std::fs::write(home.join(".system/database"), b"invalid sqlite").unwrap();
    assert!(open(&home).is_err());
    assert_eq!(
        std::fs::read(home.join(".system/database")).unwrap(),
        b"invalid sqlite"
    );
    assert!(crate::routes::reserved("/sys"));
    assert!(crate::routes::reserved("/sys/user"));
    assert!(!crate::routes::reserved("/system"));
}

#[tokio::test]
async fn administrator_membership_survives_credential_directory_deletion() {
    let (_root, home, database) = database();
    for name in ["admin.name", "client.name"] {
        let profile = users::profile(&home, &storage::canonical(name).unwrap());
        std::fs::create_dir_all(profile.ssl_dir()).unwrap();
        let endpoint = crate::test_support::identity::endpoint(name);
        let local = endpoint.local_authority().unwrap().unwrap();
        let pem = local
            .certificates()
            .iter()
            .map(|cert| {
                format!(
                    "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                    base64::engine::general_purpose::STANDARD.encode(cert.as_ref())
                )
            })
            .collect::<String>();
        std::fs::write(profile.cert_path(), pem).unwrap();
    }
    storage::put_admin(
        &*database.lock().await,
        "admin.name.dhttp.net",
        &"a".repeat(64),
    )
    .unwrap();
    let count: i64 = database
        .lock()
        .await
        .query_row("SELECT count(*) FROM administrator", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
    std::fs::remove_dir_all(home.join("admin.name")).unwrap();
    let reopened = open(&home).unwrap();
    assert!(storage::administrator(&*reopened.lock().await, &visitor("admin.name", b'a')).unwrap());
    let mut db = database.lock().await;
    let deleted = users::delete(&home, &mut db, "client.name").await.unwrap();
    assert_eq!(deleted["deleted"], true);
    assert!(!home.join("client.name").exists());
}

#[tokio::test]
async fn native_system_api_uses_only_builtin_routes() {
    let (_root, home, database) = database();
    let endpoint = crate::test_support::identity::endpoint("device.name");
    let authority = endpoint.local_authority().unwrap().unwrap();
    let owner = identity(authority.name(), authority.certificates()).unwrap();
    storage::put_admin(
        &*database.lock().await,
        owner.name(),
        owner.subject_id().as_str(),
    )
    .unwrap();
    std::fs::create_dir_all(home.join("lib/sys")).unwrap();
    std::fs::write(home.join("lib/sys/version.wasm"), b"invalid component").unwrap();
    std::fs::write(home.join("lib/sys/extra.wasm"), b"invalid component").unwrap();
    let (commands, _receiver) = mpsc::channel(8);
    let app = router(
        home.clone(),
        database.clone(),
        commands,
        Arc::new(Notify::new()),
    )
    .with_state(axum::Router::new())
    .layer(axum::Extension(endpoint.clone()));
    for (path, status) in [
        ("/sys/version", StatusCode::OK),
        ("/sys/info", StatusCode::OK),
        ("/sys/admin/list", StatusCode::OK),
        ("/sys/user/list", StatusCode::OK),
        ("/sys/extra", StatusCode::NOT_FOUND),
    ] {
        let response = app
            .clone()
            .oneshot(request(&endpoint, Method::GET, path, Body::empty(), false))
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{path}");
    }
    assert_eq!(
        database
            .lock()
            .await
            .query_row("SELECT count(*) FROM administrator", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn first_enabled_host_is_registered_once_and_revocation_survives_reopening() {
    let (_root, home, database) = database();
    let first = crate::test_support::identity::endpoint("first.name");
    let second = crate::test_support::identity::endpoint("second.name");
    register_host(
        &database,
        &users::profile(&home, first.name().unwrap()),
        &first,
    )
    .await
    .unwrap();
    register_host(
        &database,
        &users::profile(&home, second.name().unwrap()),
        &second,
    )
    .await
    .unwrap();
    {
        let db = database.lock().await;
        let first_owner = identity(
            first.name().unwrap(),
            first.local_authority().unwrap().unwrap().certificates(),
        )
        .unwrap();
        let second_owner = identity(
            second.name().unwrap(),
            second.local_authority().unwrap().unwrap().certificates(),
        )
        .unwrap();
        assert!(storage::administrator(&db, &first_owner).unwrap());
        assert!(!storage::administrator(&db, &second_owner).unwrap());
        assert_eq!(
            db.query_row("SELECT first_administrator FROM device", [], |row| row
                .get::<_, String>(
                0
            ))
            .unwrap(),
            first.name().unwrap()
        );
        db.execute("DELETE FROM administrator", []).unwrap();
    }
    let reopened = open(&home).unwrap();
    register_host(
        &reopened,
        &users::profile(&home, first.name().unwrap()),
        &first,
    )
    .await
    .unwrap();
    register_host(
        &reopened,
        &users::profile(&home, second.name().unwrap()),
        &second,
    )
    .await
    .unwrap();
    assert_eq!(
        reopened
            .lock()
            .await
            .query_row("SELECT count(*) FROM administrator", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn first_host_registration_preserves_existing_administrators() {
    let (_root, home, database) = database();
    storage::put_admin(
        &*database.lock().await,
        "configured.name.dhttp.net",
        &"a".repeat(64),
    )
    .unwrap();
    let candidate = crate::test_support::identity::endpoint("ordinary.name");
    register_host(
        &database,
        &users::profile(&home, candidate.name().unwrap()),
        &candidate,
    )
    .await
    .unwrap();
    let db = database.lock().await;
    assert_eq!(
        db.query_row("SELECT first_administrator FROM device", [], |row| row
            .get::<_, String>(
            0
        ))
        .unwrap(),
        "configured.name.dhttp.net"
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM administrator", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn administrator_api_uses_only_name_and_subject_id() {
    let (_root, home, database) = database();
    let endpoint = crate::test_support::identity::endpoint("owner.name");
    register_host(
        &database,
        &users::profile(&home, endpoint.name().unwrap()),
        &endpoint,
    )
    .await
    .unwrap();
    let (commands, _receiver) = mpsc::channel(8);
    let app = router(home, database.clone(), commands, Arc::new(Notify::new()))
        .with_state(axum::Router::new())
        .layer(axum::Extension(endpoint.clone()));
    let final_delete = app
        .clone()
        .oneshot(request(
            &endpoint,
            Method::DELETE,
            "/sys/admin/owner.name",
            Body::empty(),
            false,
        ))
        .await
        .unwrap();
    assert_eq!(final_delete.status(), StatusCode::CONFLICT);
    let error: Value =
        serde_json::from_slice(&final_delete.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(error["error"], "last_administrator_required");
    let body = json!({"subject_id":"b".repeat(64)});
    for field in ["kind", "location", "local_path"] {
        let mut invalid = body.clone();
        invalid[field] = "unused".into();
        let response = app
            .clone()
            .oneshot(request(
                &endpoint,
                Method::PUT,
                "/sys/admin/member.name",
                Body::from(invalid.to_string()),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
    }
    for name in ["member.name", "member.name~", "member.name.dhttp.net"] {
        let path = format!("/sys/admin/{name}");
        let response = app
            .clone()
            .oneshot(request(
                &endpoint,
                Method::PUT,
                &path,
                Body::from(body.to_string()),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let response = app
        .oneshot(request(
            &endpoint,
            Method::GET,
            "/sys/admin/list",
            Body::empty(),
            false,
        ))
        .await
        .unwrap();
    let administrators: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(administrators["items"].as_array().unwrap().len(), 2);
    for administrator in administrators["items"].as_array().unwrap() {
        let fields = administrator.as_object().unwrap();
        assert_eq!(fields.len(), 2);
        assert!(fields.contains_key("name"));
        assert!(fields.contains_key("subject_id"));
    }
}

#[tokio::test]
async fn administrator_schema_contains_only_identity_bindings() {
    let (_root, _home, database) = database();
    let db = database.lock().await;
    let fields = db
        .prepare("PRAGMA table_info(administrator)")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(fields, ["name", "subject_id"]);
}

#[test]
fn unpublished_device_schema_is_rejected_without_rewriting_administrators() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().into());
    std::fs::create_dir(home.join(".system")).unwrap();
    let db = Connection::open(home.join(".system/database")).unwrap();
    db.execute_batch(include_str!("../../fixtures/system/v1/schema.sql"))
        .unwrap();
    db.execute(
        "INSERT INTO administrator VALUES('admin',zeroblob(32),'/admin','regular')",
        [],
    )
    .unwrap();
    assert!(
        matches!(open(&home), Err(Error::InvalidConfig(reason)) if reason.contains("unsupported system database version 1"))
    );
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT local_path FROM administrator", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "/admin"
    );
}

#[tokio::test]
async fn database_upgrade_preserves_all_administrators_and_first_registration() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().into());
    std::fs::create_dir(home.join(".system")).unwrap();
    let db = Connection::open(home.join(".system/database")).unwrap();
    db.execute_batch(include_str!("../../fixtures/system/v2/schema.sql"))
        .unwrap();
    db.execute(
        "INSERT INTO administrator VALUES('first.name.dhttp.net',?1)",
        [vec![b'a'; 64]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO administrator VALUES('second.name.dhttp.net',?1)",
        [vec![b'b'; 64]],
    )
    .unwrap();
    db.execute("INSERT INTO device VALUES(1,'first.name.dhttp.net')", [])
        .unwrap();
    db.execute(
        "INSERT INTO managed_user VALUES('child.name.dhttp.net',?1,'/device/child.name','pending')",
        [vec![0xab; 32]],
    )
    .unwrap();
    drop(db);
    let database = open(&home).unwrap();
    let db = database.lock().await;
    assert!(storage::administrator(&db, &visitor("first.name", b'a')).unwrap());
    assert!(storage::administrator(&db, &visitor("second.name", b'b')).unwrap());
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        3
    );
    assert_eq!(
        db.query_row("SELECT first_administrator FROM device", [], |row| row
            .get::<_, String>(
            0
        ))
        .unwrap(),
        "first.name.dhttp.net"
    );
    assert_eq!(
        db.query_row("SELECT phase FROM managed_user", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "pending"
    );
    assert_eq!(
        db.query_row("SELECT subject_id FROM managed_user", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "ab".repeat(32)
    );
    storage::put_admin(&db, "third.name.dhttp.net", &"c".repeat(64)).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM administrator", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        3
    );
}

#[test]
fn database_upgrade_rejects_ambiguous_subjects_without_changing_the_source() {
    use rusqlite::types::Value as Sql;

    for (table, invalid) in [
        ("administrator", Sql::Text("a".repeat(32))),
        ("managed_user", Sql::Text("a".repeat(32))),
        ("administrator", Sql::Blob(vec![0xff; 64])),
        ("managed_user", Sql::Blob(vec![0xab; 31])),
        ("administrator", Sql::Text("x".repeat(64))),
        (
            "managed_user",
            Sql::Text(format!("{}\0extra", "a".repeat(64))),
        ),
        ("administrator", Sql::Integer(123)),
    ] {
        let root = tempfile::tempdir().unwrap();
        let home = IdentityHome::new(root.path().into());
        std::fs::create_dir(home.join(".system")).unwrap();
        let path = home.join(".system/database");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(include_str!("../../fixtures/system/v2/schema.sql"))
            .unwrap();
        db.execute_batch(
            "INSERT INTO device VALUES(1,'admin');
             INSERT INTO administrator VALUES('admin',zeroblob(32));
             INSERT INTO managed_user VALUES('child',zeroblob(32),'/child','deleting');",
        )
        .unwrap();
        db.execute(&format!("UPDATE {table} SET subject_id=?1"), [&invalid])
            .unwrap();
        drop(db);

        let error = open(&home).unwrap_err();
        assert!(
            matches!(error, Error::InvalidConfig(ref reason)
            if reason.contains(table) && reason.contains("subject_id")),
            "{error:?}"
        );
        let db = Connection::open(path).unwrap();
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            db.query_row(&format!("SELECT subject_id FROM {table}"), [], |r| r
                .get::<_, Sql>(0))
                .unwrap(),
            invalid
        );
        assert_eq!(
            db.query_row("SELECT phase FROM managed_user", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "deleting"
        );
    }
}

#[test]
fn database_upgrade_distinguishes_raw_bytes_from_hex_text_and_binary_hex() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().into());
    std::fs::create_dir(home.join(".system")).unwrap();
    let db = Connection::open(home.join(".system/database")).unwrap();
    db.execute_batch(include_str!("../../fixtures/system/v2/schema.sql"))
        .unwrap();
    db.execute(
        "INSERT INTO administrator VALUES('admin',?1)",
        [vec![b'a'; 32]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO administrator VALUES('other',?1)",
        ["AB".repeat(32)],
    )
    .unwrap();
    db.execute(
        "INSERT INTO managed_user VALUES('child',?1,'/child','active')",
        ["CD".repeat(32).into_bytes()],
    )
    .unwrap();
    db.execute("INSERT INTO device VALUES(1,'admin')", [])
        .unwrap();
    drop(db);

    for _ in 0..2 {
        let database = open(&home).unwrap();
        let db = database.blocking_lock();
        let subject = |sql| db.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
        assert_eq!(
            subject("SELECT subject_id FROM administrator WHERE name='admin'"),
            "61".repeat(32)
        );
        assert_eq!(
            subject("SELECT subject_id FROM administrator WHERE name='other'"),
            "ab".repeat(32)
        );
        assert_eq!(
            subject(
                "SELECT subject_id FROM managed_user WHERE profile_path='/child' AND phase='active'"
            ),
            "cd".repeat(32)
        );
    }
}
