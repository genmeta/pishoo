#[tokio::test]
async fn removing_a_contact_retires_its_independent_capability_sources() {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("authorization.sqlite");
    let access = crate::test_support::access(
        &format!("sqlite://{}?mode=rwc", path.display()),
        "alice.dhttp.net",
        &access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
    )
    .await
    .unwrap();
    let config = rusqlite::Connection::open_in_memory().unwrap();
    config
        .execute("ATTACH ? AS acl", [path.to_str().unwrap()])
        .unwrap();
    config
        .execute_batch(include_str!(
            "../../../src/setup/sql/communication_grants.sql"
        ))
        .unwrap();
    let insert = "INSERT INTO contacts(name,subject_id,status,created_at,updated_at,expired_after) VALUES('bob.dhttp.net',X'61',2,1,2,3)";
    access.database().execute_unprepared(insert).await.unwrap();
    let cap = serde_json::json!({"id":"profile","endpoints":[{"method":"GET","path":"/std/profile/preset"}]});
    for id in ["first", "second"] {
        crate::routes::grants::grant_capability(access.database(), id, "bob.dhttp.net", b"a", &cap)
            .await
            .unwrap();
    }
    let actor = access_control::Visitor::new(
        "bob.dhttp.net",
        access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
    );
    let admitted = || async {
        super::decide(
            &access,
            &http::Method::GET,
            "/std/profile/preset",
            Some(&actor),
            Some("alice.dhttp.net"),
        )
        .await
        .unwrap()
        .is_some_and(|d| d.effect == access_control::Effect::Allow)
    };
    assert!(admitted().await);
    access
        .database()
        .execute_unprepared("UPDATE contacts SET status=5 WHERE name='bob.dhttp.net'")
        .await
        .unwrap();
    assert!(!admitted().await);
    access
        .database()
        .execute_unprepared("UPDATE contacts SET status=2 WHERE name='bob.dhttp.net'")
        .await
        .unwrap();
    assert!(admitted().await);
    access
        .database()
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "DELETE FROM communication_grant WHERE source_id=?",
            ["application:first:profile".into()],
        ))
        .await
        .unwrap();
    assert!(admitted().await);
    access
        .delete_contacts(&["bob.dhttp.net".into()])
        .await
        .unwrap();
    access.database().execute_unprepared(insert).await.unwrap();
    assert!(!admitted().await);
}
