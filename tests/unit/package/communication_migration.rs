use super::*;

#[test]
fn transition_rewrites_published_grants_and_preserves_effects() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("ATTACH ':memory:' AS acl;
        CREATE TABLE acl.contacts(name TEXT PRIMARY KEY,subject_id BLOB NOT NULL,status INTEGER);
        CREATE TABLE acl.access_rules(grantee TEXT,method TEXT,api TEXT,effect TEXT,
            grantee_subject BLOB,created_at INTEGER,updated_at INTEGER,PRIMARY KEY(grantee,method,api));
        INSERT INTO acl.contacts VALUES('member.dhttp.net',x'61',2);
        INSERT INTO acl.access_rules VALUES('member.dhttp.net','POST','/std/comm/group','allow',x'61',1,1);
        INSERT INTO acl.access_rules VALUES('member.dhttp.net','POST','/std/comm/group/dev/broadcast','deny',x'61',1,1);").unwrap();
    let group = format!("{AUTHOR}/std/comm/group");
    transition(&db, &group, "0.1.4", "0.1.5").unwrap();
    let rule = |path: &str| {
        db.query_row(
            "SELECT effect,grantee_subject FROM acl.access_rules WHERE method='POST' AND api=?",
            [path],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )
        .unwrap()
    };
    assert_eq!(
        rule("/std/comm/message/{own_group}"),
        ("allow".into(), b"a".to_vec())
    );
    assert_eq!(
        rule("/std/comm/message/{owner}~%23dev"),
        ("deny".into(), b"a".to_vec())
    );
}
