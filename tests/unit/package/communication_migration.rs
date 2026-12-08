use super::*;

#[test]
fn changed_acl_rejects_the_saved_plan_and_new_plan_keeps_concrete_sources() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("ATTACH ':memory:' AS acl;
        CREATE TABLE acl.contacts(name TEXT PRIMARY KEY,subject_id BLOB NOT NULL,status INTEGER);
        CREATE TABLE acl.access_rules(id INTEGER PRIMARY KEY,method TEXT,api TEXT,effect TEXT,grantee_type INTEGER,grantee TEXT);
        INSERT INTO acl.contacts VALUES('member.dhttp.net',x'61',2);
        INSERT INTO acl.access_rules VALUES(1,'POST','/std/comm/group','allow',0,'member.dhttp.net');
        INSERT INTO acl.access_rules VALUES(2,'POST','/std/comm/group/dev/broadcast','review',0,'member.dhttp.net');").unwrap();
    let plan = revision(&db).unwrap();
    db.execute("UPDATE acl.access_rules SET effect='deny' WHERE id=2", [])
        .unwrap();
    let group = format!("{AUTHOR}/std/comm/group");
    assert_eq!(
        transition(&db, &group, "0.1.4", "0.1.5", Some(&plan))
            .unwrap_err()
            .status(),
        http::StatusCode::CONFLICT
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM acl.sqlite_master WHERE name='communication_grant'",
            [],
            |r| r.get::<_, usize>(0)
        )
        .unwrap(),
        0
    );
    let plan = revision(&db).unwrap();
    transition(&db, &group, "0.1.4", "0.1.5", Some(&plan)).unwrap();
    let contribution = |source: i64| {
        db.query_row("SELECT pattern,effect,subject FROM acl.communication_grant WHERE operation='/std/comm/message/{own_group}' AND source_id=?",[source],
        |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?))).optional().unwrap()
    };
    assert_eq!(
        contribution(1),
        Some((
            "/std/comm/message/{own_group}".into(),
            "allow".into(),
            b"a".to_vec()
        ))
    );
    assert_eq!(
        contribution(2),
        Some((
            "/std/comm/message/{owner}~%23dev".into(),
            "deny".into(),
            b"a".to_vec()
        ))
    );
    db.execute("DELETE FROM acl.access_rules WHERE id=1", [])
        .unwrap();
    assert_eq!(contribution(1), None);
    assert!(contribution(2).is_some());
    db.execute("UPDATE acl.access_rules SET effect='review' WHERE id=2", [])
        .unwrap();
    assert_eq!(contribution(2).unwrap().1, "review");
}

#[tokio::test]
#[ignore = "requires a second, offline copy of the verified published acceptance profile"]
async fn published_acl_edit_rejects_the_frozen_plan_and_preserves_active_data() {
    use axum::{Json, Router, body::Body, response::IntoResponse};
    use http::{Method, Request, StatusCode};
    use serde_json::json;
    use tower::ServiceExt;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../.runtime/admin-http-20261130/acl-plan-recheck")
        .canonicalize()
        .unwrap();
    let directory = std::path::PathBuf::from(std::env::var_os("PISHOO_ACL_PLAN_COPY").unwrap())
        .canonicalize()
        .unwrap();
    assert!(directory.starts_with(root));
    let profile = crate::identity::IdentityProfile::try_from(directory).unwrap();
    assert_eq!(profile.name(), "zero.ai.dhttp.net");
    let endpoint = profile.load_endpoint().await.unwrap();
    let owner = endpoint.local_authority().unwrap().unwrap();
    let owner_subject =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(owner.certificates())
            .unwrap()
            .owner_hash()
            .as_str()
            .to_owned();
    let access = crate::server::access_for_system(
        &profile,
        &access_control::SubjectId::parse(&owner_subject).unwrap(),
    )
    .await
    .unwrap();
    let config = || {
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap()
    };
    let current = || {
        config().query_row("SELECT a.version,p.package_sha256 FROM pkg_registry.package_active a JOIN pkg_registry.package p USING(name,version) WHERE a.name='std/comm/group'",[], |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).unwrap()
    };
    let baseline = current();
    assert_eq!(baseline.0, "0.1.4");
    let original = std::fs::read(profile.join(".volume/sys/pkg/std/comm/group-0.1.4.waz")).unwrap();
    use sha2::Digest;
    assert_eq!(format!("{:x}", sha2::Sha256::digest(original)), baseline.1);
    let planned = revision(&config()).unwrap();
    let manager = crate::routes::access_router(access.clone())
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            crate::routes::authorize,
        ))
        .layer(axum::Extension(endpoint))
        .layer(axum::middleware::from_fn(crate::routes::normalize_uri));
    let member = "sky.lee.dhttp.net";
    let sid = config()
        .query_row(
            "SELECT subject_id FROM acl.contacts WHERE name=? AND status=2",
            [member],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .unwrap();
    let sid = access_control::SubjectId::parse(std::str::from_utf8(&sid).unwrap()).unwrap();
    let page = "/std/profile/nickname";
    let effective = || {
        access.auth(
            access_control::Headers {
                method: Method::GET,
                path: page.into(),
                fields: Default::default(),
            },
            Some(member),
            Some(&sid),
        )
    };
    assert!(matches!(
        effective().await.unwrap(),
        access_control::AuthResult::Allowed
    ));
    let target = "/std/acl/allow?name=sky.lee.dhttp.net";
    let edited = manager
        .clone()
        .oneshot(
            Request::patch(target)
                .extension(owner.clone())
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"method":"GET","api":page,"effect":"deny"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(edited.status(), StatusCode::NO_CONTENT);
    let verified = manager
        .oneshot(
            Request::get("/std/acl/rule/list")
                .extension(owner)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verified.status(), StatusCode::OK);
    let document: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(verified.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        document[member][page]["deny"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "GET")
    );
    let new_revision = revision(&config()).unwrap();
    assert_ne!(planned, new_revision);

    // The local HTTP fixture supplies the saved plan at the installer commit
    // boundary. The production transition verifies the snapshot inside its
    // immediate transaction. No test author, release receipt or new active
    // package registration is substituted for the published registry.
    let target_profile = profile.clone();
    let commit = Router::new().route(
        "/fixture/commit-group-acl-plan",
        axum::routing::post(move |Json(wanted): Json<String>| {
            let profile = target_profile.clone();
            async move {
                let mut db = crate::setup::open_config(
                    &profile,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
                )
                .unwrap();
                let tx = db
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .unwrap();
                match transition(
                    &tx,
                    &format!("{AUTHOR}/std/comm/group"),
                    "0.1.4",
                    "0.1.5",
                    Some(&wanted),
                ) {
                    Ok(()) => {
                        tx.commit().unwrap();
                        StatusCode::NO_CONTENT.into_response()
                    }
                    Err(e) => (e.status(), Json(json!({"error":e.to_string()}))).into_response(),
                }
            }
        }),
    );
    let submit = |revision: &str| {
        Request::post("/fixture/commit-group-acl-plan")
            .header("content-type", "application/json")
            .body(Body::from(json!(revision).to_string()))
            .unwrap()
    };
    let refused = commit.clone().oneshot(submit(&planned)).await.unwrap();
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    let error: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(refused.into_body(), 2048)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(error["error"], "acl_revision_changed");
    assert_eq!(current(), baseline);
    assert!(matches!(
        effective().await.unwrap(),
        access_control::AuthResult::Denied
    ));
    assert!(
        config()
            .query_row(
                "SELECT 1 FROM acl.sqlite_master WHERE name='communication_contract'",
                [],
                |_| Ok(())
            )
            .optional()
            .unwrap()
            .is_none()
    );
    let accepted = commit.oneshot(submit(&new_revision)).await.unwrap();
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);
    let target: String = config()
        .query_row(
            "SELECT version FROM acl.communication_contract WHERE package='std/comm/group'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(target, "0.1.5");
    assert!(matches!(
        effective().await.unwrap(),
        access_control::AuthResult::Denied
    ));
    println!(
        "{}",
        json!({"owner":profile.name(),"owner_subject":owner_subject,"source_profile_copy":profile.path(),"source_package":"std/comm/group",
        "active_version_before_and_after_conflict":baseline.0,"active_waz_sha256":baseline.1,"acl_write":{"method":"PATCH","path":"/std/acl/allow?name=sky.lee.dhttp.net","status":edited.status().as_u16(),"grantee":member,"method_granted":"GET","resource":page,"effect":"deny"},
        "plan_revision":planned,"changed_revision":new_revision,"stale_commit":{"status":409,"error":error["error"],"grant_unchanged":true},
        "fresh_commit":{"status":204,"converted_target":target,"effective_permission":"denied"},"registry_activation":"not attempted; no published candidate receipt"})
    );
}
