use rusqlite::params;

use super::*;

fn profile() -> (tempfile::TempDir, IdentityProfile) {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    (root, profile)
}

#[test]
fn identity_schema_enables_wal_and_readers_keep_their_snapshot_during_writes() {
    let (_root, profile) = profile();
    initialize_config(&profile).unwrap();
    let mut reader = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let writer = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    for (pragma, expected) in [
        ("user_version", 5),
        ("foreign_keys", 1),
        ("busy_timeout", 3000),
    ] {
        assert_eq!(
            reader
                .pragma_query_value(None, pragma, |row| row.get::<_, i64>(0))
                .unwrap(),
            expected,
            "{pragma}"
        );
    }
    assert_eq!(
        reader
            .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    let tables = reader.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap()
        .query_map([], |row| row.get::<_, String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    assert_eq!(
        tables,
        [
            "access_review",
            "access_rule",
            "code_signing_crl",
            "contact",
            "identity_delegation",
            "package",
            "package_dependency",
            "package_release",
            "proxy_location",
            "setting",
            "signed_http_operation",
        ]
    );
    let read = |conn: &Connection| {
        conn.query_row("SELECT count(*) FROM setting", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    let snapshot = reader.transaction().unwrap();
    assert_eq!(read(&snapshot), 0);
    writer
        .execute("INSERT INTO setting VALUES ('listen','internal')", [])
        .unwrap();
    assert_eq!(read(&snapshot), 0);
    snapshot.commit().unwrap();
    assert_eq!(read(&reader), 1);
}

#[test]
fn experimental_identity_database_is_left_on_disk_and_ignored() {
    let (_root, profile) = profile();
    let path = profile.join(".volume/sys/identity.db");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"experimental data").unwrap();
    initialize_config(&profile).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"experimental data");
    let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert!(
        !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='file')",
            [],
            |row| row.get::<_, bool>(0)
        )
        .unwrap()
    );
}

fn old_db(profile: &IdentityProfile, name: &str, sql: &str) -> Connection {
    let path = profile.join(format!(".volume/sys/{name}"));
    std::fs::create_dir_all(&path).unwrap();
    let db = Connection::open(path.join("database")).unwrap();
    db.execute_batch(sql).unwrap();
    db
}

#[test]
fn catalog_migration_preserves_modern_rules_and_runs_once() {
    let (_root, profile) = profile();
    let old = "/std/acl/permissions";
    let new = "/std/acl/permission/list";
    old_db(
        &profile,
        "setting",
        "CREATE TABLE setting(key,value); CREATE TABLE proxy_location(location,proxy_pass);",
    );
    old_db(&profile, "access",
        "CREATE TABLE contacts(id INTEGER PRIMARY KEY,name,subject_id,alias,description,status,requests,offers,expired_after,created_at,updated_at);
         CREATE TABLE access_rules(id,grantee,method,api,effect,created_at,updated_at);
         CREATE TABLE access_reviews(id,visitor,visitor_sid,method,api,stage,reason,expired_after,created_at,updated_at,remember,decided_at,grant_expires_at,consumed_at,invalidated_at);
         INSERT INTO access_rules VALUES
         (1,'*?','GET','/std/acl/permissions','allow',1,2),
         (2,'**','GET','/std/acl/permission/list','deny',3,4),
         (3,'alice.dhttp.net','GET','/std/acl/permissions','allow',1,2),
         (4,'alice.dhttp.net','GET','/std/acl/permission/list','deny',3,4),
         (5,'bob.dhttp.net','GET','/std/acl/permissions','deny',1,2),
         (6,'bob.dhttp.net','PUT','/std/acl/permissions','allow',1,2),
         (7,'bob.dhttp.net','GET','/std/acl/permissions/other','allow',1,2);
         INSERT INTO access_reviews
           (id,visitor,visitor_sid,method,api,stage,reason,expired_after,created_at,updated_at)
         VALUES
           (1,'alice.dhttp.net',printf('%064x',1),'GET','/std/acl/permissions',0,'old',9,1,2),
           (2,'alice.dhttp.net',printf('%064x',1),'GET','/std/acl/permission/list',0,'new',9,3,4),
           (3,'bob.dhttp.net',printf('%064x',2),'GET','/std/acl/permissions',1,'old',9,1,2);",
    );
    initialize_config(&profile).unwrap();
    let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    assert_eq!(schema_version(&db).unwrap(), 5);
    let rule = |id| {
        db.query_row(
            "SELECT api,effect,created_at,updated_at FROM access_rule WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
    };
    assert_eq!(rule(1), (old.to_owned(), "allow".to_owned(), 1, 2));
    assert_eq!(rule(2), (new.to_owned(), "deny".to_owned(), 3, 4));
    assert_eq!(rule(3), (old.to_owned(), "allow".to_owned(), 1, 2));
    assert_eq!(rule(4), (new.to_owned(), "deny".to_owned(), 3, 4));
    assert_eq!(rule(5), (new.to_owned(), "deny".to_owned(), 1, 2));
    assert_eq!(rule(6), (old.to_owned(), "allow".to_owned(), 1, 2));
    assert_eq!(rule(7).0, format!("{old}/other"));

    let review = |id| {
        db.query_row(
            "SELECT api,stage,visitor_sid FROM access_review WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };
    assert_eq!(
        review(1),
        (old.to_owned(), "pending".to_owned(), format!("{:064x}", 1))
    );
    assert_eq!(
        review(2),
        (new.to_owned(), "pending".to_owned(), format!("{:064x}", 1))
    );
    assert_eq!(
        review(3),
        (new.to_owned(), "allowed".to_owned(), format!("{:064x}", 2))
    );

    db.execute("DELETE FROM access_rule WHERE api=?1", [new])
        .unwrap();
    initialize_config(&profile).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM access_rule WHERE api=?1",
            [new],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn unpublished_identity_schemas_are_rejected_without_changing_data() {
    for version in 1..=3 {
        let (_root, profile) = profile();
        let db = crate::test_support::v4_database(&profile);
        db.pragma_update(None, "user_version", version).unwrap();
        db.execute(
            "INSERT INTO contact (name,subject_id,status,created_at,updated_at)
                    VALUES ('alice.dhttp.net',printf('%064x',1),'recipient',123,345)",
            [],
        )
        .unwrap();
        assert!(
            matches!(initialize_config(&profile), Err(Error::InvalidConfig(reason))
            if reason == format!("unsupported identity database schema {version}"))
        );
        assert_eq!(schema_version(&db).unwrap(), version);
        assert_eq!(
            db.query_row("SELECT status FROM contact", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "recipient"
        );
    }
}

#[test]
fn released_outbound_only_contact_database_is_archived() {
    let (_root, profile) = profile();
    old_db(
        &profile,
        "setting",
        "CREATE TABLE setting(key,value); CREATE TABLE proxy_location(location,proxy_pass);",
    );
    old_db(
        &profile,
        "contact",
        "PRAGMA user_version=5; CREATE TABLE outbound_contact_request(id); INSERT INTO outbound_contact_request VALUES (1);",
    );
    initialize_config(&profile).unwrap();
    let archived = std::fs::read_dir(profile.join(".volume/sys"))
        .unwrap()
        .find_map(|entry| {
            let path = entry.ok()?.path().join("contact/database");
            path.is_file().then_some(path)
        })
        .unwrap();
    let archived = Connection::open(archived).unwrap();
    let preserved: i64 = archived
        .query_row("SELECT id FROM outbound_contact_request", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(preserved, 1);
}

#[test]
fn legacy_identity_imports_active_packages_and_acl_once_then_archives_the_four_databases() {
    let (_root, profile) = profile();
    let _settings = old_db(&profile, "setting",
        "CREATE TABLE setting(key,value); INSERT INTO setting VALUES ('listen','internal');
         CREATE TABLE proxy_location(location,proxy_pass); INSERT INTO proxy_location VALUES('/local','http://127.0.0.1:80');");
    let _packages = old_db(&profile, "pkg",
        "CREATE TABLE package(name,author,version,has_lib,has_app,title,description,license,repository,installed_at,upgraded_at,author_owner_hash,package_sha256,signer_leaf_fingerprint_sha256);
         CREATE TABLE package_active(name,version);
         CREATE TABLE package_root(name,version);
         CREATE TABLE package_dependency(package_name,package_version,dependency_name,version,expected_author);
         INSERT INTO package VALUES ('notes','alice.dhttp.net','1.0.0',0,1,'Old',NULL,NULL,NULL,1,NULL,NULL,NULL,NULL),
            ('notes','alice.dhttp.net','2.0.0',0,1,'Notes',NULL,NULL,NULL,1,2,NULL,NULL,NULL),
            ('reading','alice.dhttp.net','1.0.0',1,0,'Reading',NULL,NULL,NULL,1,NULL,NULL,NULL,NULL);
         INSERT INTO package_active VALUES ('notes','2.0.0'),('reading','1.0.0');
         INSERT INTO package_root VALUES ('notes','2.0.0');
         INSERT INTO package_dependency VALUES ('notes','2.0.0','reading','1.0.0','alice.dhttp.net');");
    let access = old_db(&profile, "access",
        "PRAGMA journal_mode=WAL;
         CREATE TABLE contacts(name,subject_id,alias,description,status,requests,offers,expired_after,created_at,updated_at);
         CREATE TABLE access_rules(id,grantee,method,api,effect,created_at,updated_at);
         CREATE TABLE access_reviews(id,request_id,visitor,visitor_sid,method,api,stage,reason,expired_after,created_at,updated_at,remember,decided_at,grant_expires_at,consumed_at,invalidated_at);
         INSERT INTO access_rules VALUES
           (1,'alice.dhttp.net','POST','/notes','allow',1,2),
           (2,'*?','GET','/std/acl/permissions/','allow',3,4);");
    let sid = "a".repeat(64);
    access.execute("INSERT INTO contacts VALUES ('alice.dhttp.net',?1,'Alice','member',2,'{}','{}',999,1,2)", [sid.as_bytes()]).unwrap();
    for group in ["alice~#general", "alice~#project"] {
        access
            .execute(
                "INSERT INTO contacts VALUES (?1,?2,'Team','',2,'{}','{}',999,1,2)",
                params![group, sid.as_bytes()],
            )
            .unwrap();
    }
    for stage in 0..4 {
        access.execute("INSERT INTO access_reviews VALUES (?1,'request','alice.dhttp.net',?2,'POST','/notes',?3,'matched rule',999,1,2,NULL,NULL,NULL,NULL,NULL)", params![stage+1, sid.as_bytes(), stage]).unwrap();
    }
    let contact = old_db(
        &profile,
        "contact",
        "PRAGMA user_version=7; CREATE TABLE outbound_contact_request(state);
         CREATE TABLE contact_entries(name,bound_subject,alias,avatar,profile_updated_at,created_at,updated_at);",
    );
    contact
        .execute(
            "INSERT INTO contact_entries VALUES ('carol.dhttp.net',?1,'Carol',NULL,NULL,1,2)",
            ["B".repeat(64)],
        )
        .unwrap();
    access
        .execute(
            "INSERT INTO contacts VALUES ('dave.dhttp.net',?1,NULL,NULL,2,NULL,NULL,NULL,1,2)",
            ["C".repeat(64)],
        )
        .unwrap();

    initialize_config(&profile).unwrap();
    let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    for (name, subject) in [("carol.dhttp.net", "b"), ("dave.dhttp.net", "c")] {
        let actual = db.query_row(
            "SELECT subject_id,description,requests_json,offers_json FROM contact WHERE name=?1",
            [name],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?)),
        ).unwrap();
        assert_eq!(
            actual,
            (subject.repeat(64), String::new(), "{}".into(), "{}".into())
        );
    }
    let fact = db.query_row("SELECT version,is_root,json_extract(meta_json,'$.title') FROM package JOIN package_release USING(name) WHERE name='notes'", [],
        |row| Ok((row.get::<_,String>(0)?,row.get::<_,bool>(1)?,row.get::<_,String>(2)?))).unwrap();
    assert_eq!(fact, ("2.0.0".into(), true, "Notes".into()));
    assert!(
        db.query_row(
            "SELECT author_subject IS NULL FROM package WHERE name='reading'",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM package", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        db.query_row(
            "SELECT dependency_name FROM package_dependency",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "reading"
    );
    assert_eq!(
        db.query_row(
            "SELECT alias FROM contact WHERE name='alice.dhttp.net'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "Alice"
    );
    let preserved_aliases = db
        .prepare("SELECT name,alias FROM contact WHERE name LIKE 'alice~#%' ORDER BY name")
        .unwrap()
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        preserved_aliases,
        [
            ("alice~#general".into(), "Team".into()),
            ("alice~#project".into(), "Team".into())
        ]
    );
    assert_eq!(
        db.query_row(
            "SELECT group_concat(stage) FROM (SELECT stage FROM access_review ORDER BY id)",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "pending,allowed,denied,expired"
    );
    assert_eq!(
        db.query_row(
            "SELECT visitor_sid FROM access_review WHERE id=1",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        sid
    );
    db.execute("DELETE FROM contact WHERE name='alice.dhttp.net'", [])
        .unwrap();
    // Removing a contact via the HTTP handler revokes ACL first. A raw
    // migration-fixture mutation cannot bypass the in-memory ACL cache.
    assert_eq!(
        db.query_row("SELECT count(*) FROM access_rule", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        db.query_row(
            "SELECT grantee,method,api,effect FROM access_rule WHERE id=2",
            [],
            |r| { Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)) }
        )
        .unwrap(),
        (
            "*?".to_owned(),
            "GET".to_owned(),
            "/std/acl/permission/list".to_owned(),
            "allow".to_owned()
        )
    );
    assert!(
        db.prepare("SELECT * FROM outbound_contact_request")
            .is_err()
    );

    let system = profile.join(".volume/sys");
    let archives = std::fs::read_dir(&system)
        .unwrap()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".legacy-backup-")
        })
        .collect::<Vec<_>>();
    assert_eq!(archives.len(), 1);
    for name in ["setting", "pkg", "access", "contact"] {
        assert!(!system.join(name).exists());
        assert!(archives[0].path().join(name).join("database").is_file());
    }
    initialize_config(&profile).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM contact", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        4
    );
}

#[test]
fn invalid_legacy_data_does_not_publish_or_move_the_source() {
    let (_root, profile) = profile();
    old_db(
        &profile,
        "setting",
        "CREATE TABLE setting(key,value); INSERT INTO setting VALUES ('listen',NULL);",
    );
    assert!(initialize_config(&profile).is_err());
    assert!(profile.join(LEGACY_SETTING).is_file());
    assert!(!profile.join(IDENTITY_DATABASE).exists());
}

#[test]
fn migration_archives_retired_files_and_normalizes_the_active_legacy_filename() {
    let (_root, profile) = profile();
    let _setting = old_db(
        &profile,
        "setting",
        "CREATE TABLE setting(key,value); CREATE TABLE proxy_location(location,proxy_pass);",
    );
    let _package = old_db(&profile, "pkg",
        "CREATE TABLE package(name,author,version,has_lib,has_app,title,description,license,repository,installed_at,upgraded_at,author_owner_hash,package_sha256,signer_leaf_fingerprint_sha256);
         CREATE TABLE package_active(name,version);
         CREATE TABLE package_root(name,version);
         CREATE TABLE package_dependency(package_name,package_version,dependency_name,version,expected_author);
         INSERT INTO package VALUES ('comm/message','std.dhttp.net','1.0.0',1,0,'Old',NULL,NULL,NULL,1,NULL,NULL,NULL,NULL),
            ('comm/message','std.dhttp.net','2.0.0',1,0,'Message',NULL,NULL,NULL,1,2,NULL,NULL,NULL),
            ('comm/message','std.dhttp.net','3.0.0',1,0,'Other',NULL,NULL,NULL,1,NULL,NULL,NULL,NULL);
         INSERT INTO package_active VALUES ('comm/message','2.0.0');
         INSERT INTO package_root VALUES ('comm/message','2.0.0');");
    let root = profile.join("lib/std/comm");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("message.wasm.1.0.0"), b"retired").unwrap();
    std::fs::write(root.join("message_2.0.0.wasm"), b"active").unwrap();
    std::fs::write(root.join("message.wasm.3.0.0"), b"other").unwrap();
    let archive = profile.join(".volume/sys/.legacy-backup-identity-v1");
    let occupied = archive.join("runtime/lib/std/comm/message.wasm.3.0.0");
    std::fs::create_dir_all(occupied.parent().unwrap()).unwrap();
    std::fs::write(&occupied, b"occupied").unwrap();

    // Fail after publication and two completed moves, then retry on startup.
    assert!(initialize_config(&profile).is_err());
    assert!(profile.join(IDENTITY_DATABASE).is_file());
    assert!(root.join("message.wasm.2.0.0").is_file());
    assert!(!root.join("message.wasm.1.0.0").exists());
    assert!(profile.join(".volume/sys/pkg/database").is_file());
    std::fs::remove_file(&occupied).unwrap();
    initialize_config(&profile).unwrap();
    initialize_config(&profile).unwrap();
    assert_eq!(std::fs::read(occupied).unwrap(), b"other");
    assert!(archive.join("pkg/database").is_file());
    assert_eq!(
        std::fs::read(root.join("message.wasm.2.0.0")).unwrap(),
        b"active"
    );
    assert!(!root.join("message.wasm.1.0.0").exists());
    let backup = std::fs::read_dir(profile.join(".volume/sys"))
        .unwrap()
        .flatten()
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".legacy-backup-")
        })
        .unwrap();
    assert_eq!(
        std::fs::read(
            backup
                .path()
                .join("runtime/lib/std/comm/message.wasm.1.0.0")
        )
        .unwrap(),
        b"retired"
    );
}

#[test]
fn v4_keeps_a_released_inactive_pin_isolated_across_restarts() {
    let (_root, profile) = profile();
    let db = crate::test_support::v4_database(&profile);
    db.execute_batch(
        "INSERT INTO setting VALUES ('listen','internal');
         INSERT INTO package(name,author,version,has_lib,has_app,author_subject,installed_at,updated_at)
         VALUES ('introduction','std.dhttp.net','0.1.4',0,1,printf('%064x',1),10,11),
                ('std/profile','std.dhttp.net','0.3.2',0,1,printf('%064x',1),12,13);
         INSERT INTO package_dependency VALUES ('introduction','std/profile','0.3.1','std.dhttp.net');",
    ).unwrap();
    for (pin, author) in [
        ("0.3.1", "other.dhttp.net"),
        ("bad", "std.dhttp.net"),
        ("^0.4.0", "std.dhttp.net"),
    ] {
        db.execute(
            "UPDATE package_dependency SET version=?1,expected_author=?2",
            [pin, author],
        )
        .unwrap();
        assert!(matches!(
            initialize_config(&profile),
            Err(Error::PackagePolicy {
                code: "dependency_version_conflict",
                ..
            })
        ));
        assert_eq!(schema_version(&db).unwrap(), 4);
    }
    db.execute("UPDATE package_dependency SET version='0.3.1'", [])
        .unwrap();
    for name in ["introduction.0.1.4", "profile.0.3.2"] {
        let app = profile.join(format!("app/{name}"));
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("index.html"), name).unwrap();
    }
    let runtime = std::sync::Arc::new(crate::WasmRuntime::new().unwrap());
    for _ in 0..2 {
        let config = crate::setup::load_enabled_config(&profile)
            .unwrap()
            .unwrap();
        assert_eq!(config.listen, "internal");
        assert_eq!(schema_version(&db).unwrap(), 5);
        assert!(
            db.prepare(
                "SELECT 1 FROM package_dependency WHERE package_name='introduction'
             AND package_version='0.1.4' AND dependency_name='std/profile'
             AND version='=0.3.1' AND expected_author='std.dhttp.net'"
            )
            .unwrap()
            .exists([])
            .unwrap()
        );
        let mut sandbox = crate::sandbox::Sandbox::new(runtime.clone());
        sandbox.load_libs(&profile).unwrap();
        assert_eq!(sandbox.app("std.dhttp.net/std/profile").unwrap().0, "0.3.2");
        assert!(sandbox.app("std.dhttp.net/introduction").is_none());
        assert!(
            sandbox
                .load_errors("std.dhttp.net/introduction", "0.1.4")
                .unwrap()["app"]
                .contains("0.3.1; active version is 0.3.2")
        );
    }
}

#[test]
fn legacy_inactive_dependency_is_preserved_and_reported_without_rebinding() {
    use serde_json::{Value, json};

    for (historical_author, change) in [
        ("std.dhttp.net", ""),
        ("mallory.dhttp.net", ""),
        (
            "std.dhttp.net",
            "UPDATE package SET author_owner_hash=NULL WHERE version='0.3.1'",
        ),
        (
            "std.dhttp.net",
            "UPDATE package SET author_owner_hash=printf('%064x',7) WHERE version='0.3.2'",
        ),
        ("std.dhttp.net", "DELETE FROM package WHERE version='0.3.1'"),
        (
            "std.dhttp.net",
            "UPDATE package SET name='install' WHERE version='0.3.1'",
        ),
    ] {
        let (root, profile) = profile();
        old_db(
            &profile,
            "setting",
            "CREATE TABLE setting(key,value); CREATE TABLE proxy_location(location,proxy_pass);",
        );
        let legacy = old_db(&profile, "pkg",
            "CREATE TABLE package(name,author,version,has_lib,has_app,title,description,license,repository,installed_at,upgraded_at,author_owner_hash,package_sha256,signer_leaf_fingerprint_sha256);
             CREATE TABLE package_active(name,version);
             CREATE TABLE package_root(name,version);
             CREATE TABLE package_dependency(package_name,package_version,dependency_name,version,expected_author);
             INSERT INTO package VALUES
                ('std/profile','std.dhttp.net','0.3.1',1,0,NULL,NULL,NULL,NULL,1,NULL,NULL,NULL,NULL),
                ('std/profile','std.dhttp.net','0.3.2',1,0,NULL,NULL,NULL,NULL,1,NULL,NULL,NULL,NULL),
                ('introduction','std.dhttp.net','0.1.4',0,1,NULL,NULL,NULL,NULL,1,NULL,NULL,NULL,NULL),
                ('workspace','std.dhttp.net','0.3.14',0,1,NULL,NULL,NULL,NULL,1,NULL,NULL,NULL,NULL);
             INSERT INTO package_active VALUES ('std/profile','0.3.2'),('introduction','0.1.4'),('workspace','0.3.14');
             INSERT INTO package_root VALUES ('std/profile','0.3.2'),('workspace','0.3.14');
             INSERT INTO package_dependency VALUES
                ('introduction','0.1.4','std/profile','0.3.1','std.dhttp.net'),
                ('workspace','0.3.14','std/profile','0.3.2',NULL),
                ('workspace','0.3.14','introduction','0.1.4',NULL);");
        legacy
            .execute(
                "UPDATE package SET author=?1 WHERE name='std/profile' AND version='0.3.1'",
                [historical_author],
            )
            .unwrap();
        legacy
            .execute("UPDATE package SET author_owner_hash=?1", ["a".repeat(64)])
            .unwrap();
        if !change.is_empty() {
            legacy.execute(change, []).unwrap();
            let error = initialize_config(&profile).unwrap_err().to_string();
            assert!(
                error.contains(if change.contains("install") {
                    "legacy package install"
                } else {
                    "legacy dependency conflict"
                }),
                "{error}"
            );
            assert!(profile.join(".volume/sys/pkg/database").is_file());
            assert!(!profile.join(IDENTITY_DATABASE).exists());
            continue;
        }
        drop(legacy);

        if historical_author == "mallory.dhttp.net" {
            let error = initialize_config(&profile).unwrap_err().to_string();
            assert!(
                error.contains("introduction 0.1.4 by std.dhttp.net requires std/profile 0.3.1 by mallory.dhttp.net"),
                "{error}"
            );
            assert!(
                error.contains("active std/profile is 0.3.2 by std.dhttp.net"),
                "{error}"
            );
            assert!(profile.join(".volume/sys/pkg/database").is_file());
            assert!(!profile.join(".volume/sys/database").exists());
            continue;
        }
        let source = root.path().join("profile-wal-fixture");
        let live = Connection::open(&source).unwrap();
        live.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             CREATE TABLE retained(value); INSERT INTO retained VALUES ('from WAL');",
        )
        .unwrap();
        let data = profile.join(".volume/std/profile");
        std::fs::create_dir_all(&data).unwrap();
        let profile_db = data.join("profile.db");
        let profile_wal = data.join("profile.db-wal");
        std::fs::copy(source, &profile_db).unwrap();
        std::fs::copy(root.path().join("profile-wal-fixture-wal"), &profile_wal).unwrap();
        let original_db = std::fs::read(&profile_db).unwrap();
        let original_wal = std::fs::read(&profile_wal).unwrap();

        initialize_config(&profile).unwrap();
        let catalog = crate::package::installed_packages(&profile, None).unwrap();
        let items = catalog.as_array().unwrap();
        let find = |name| items.iter().find(|item| item["name"] == name).unwrap();
        assert_eq!(find("std/profile")["version"], "0.3.2");
        assert_eq!(find("introduction")["dependencies"][0]["version"], "=0.3.1");
        assert_eq!(find("workspace")["dependencies"][1]["version"], "=0.3.2");
        let archive = profile.join(".volume/sys/.legacy-backup-identity-v1/pkg/database");
        assert!(archive.is_file());
        let mut sandbox =
            crate::sandbox::Sandbox::new(std::sync::Arc::new(crate::WasmRuntime::new().unwrap()));
        sandbox.load_libs(&profile).unwrap();
        let introduction = find("introduction");
        assert!(
            sandbox
                .load_errors(
                    introduction["id"].as_str().unwrap(),
                    introduction["version"].as_str().unwrap()
                )
                .unwrap()["app"]
                .contains("0.3.1; active version is 0.3.2")
        );
        initialize_config(&profile).unwrap();
        assert_eq!(
            crate::package::installed_packages(&profile, None).unwrap(),
            catalog
        );
        assert!(sandbox.failed("std.dhttp.net/std/profile", "0.3.2"));

        let author = crate::package::tests::publisher("std.dhttp.net", 'a');
        let release = |name, version: &str, frontend, dependencies: &[Value]| {
            let spec = json!({
                "openapi":"3.1.0",
                "info":{"title":name,"version":version,"description":"Migration repair","license":{"name":"MIT"}},
                "x-pishoo":{"kind":if frontend {"app"} else {"lib"},"publisher":author.name(),
                            "name":name,"dependencies":dependencies},
                "paths":{"/profile":{"get":{"operationId":"readProfile","summary":"Read profile"}}}
            });
            let public = if frontend {
                std::collections::BTreeMap::from([(
                    "index.html".into(),
                    version.as_bytes().to_vec(),
                )])
            } else {
                std::collections::BTreeMap::new()
            };
            (
                format!("{}/{name}", author.name()),
                crate::package::tests::package_fixture(
                    &spec,
                    include_bytes!("../../fixtures/pishoo-host-client.wasm"),
                    public,
                    &author,
                ),
            )
        };
        let profile_update = release("std/profile", "0.3.3", false, &[]);
        let error = crate::package::tests::install_fixture_packages(
            &profile,
            std::slice::from_ref(&profile_update),
            &mut sandbox,
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                crate::Error::PackagePolicy {
                    code: "dependency_version_conflict",
                    status: http::StatusCode::CONFLICT,
                }
            ),
            "{error}"
        );
        assert_eq!(std::fs::read(&profile_db).unwrap(), original_db);
        assert_eq!(std::fs::read(&profile_wal).unwrap(), original_wal);
        assert!(!data.join("profile.db-shm").exists());
        assert!(!data.join("database").exists());
        assert_eq!(
            crate::package::installed_packages(&profile, None).unwrap(),
            catalog
        );
        assert!(sandbox.failed("std.dhttp.net/std/profile", "0.3.2"));
        assert!(sandbox.failed("std.dhttp.net/introduction", "0.1.4"));

        // A new release cannot rewrite the exact edge of a retained caller.
        // Restore the missing, independently signed release first.
        crate::package::tests::install_fixture_packages(
            &profile,
            &[release("std/profile", "0.3.1", false, &[])],
            &mut sandbox,
        )
        .unwrap();
        let profile_dep = json!({"name":"std/profile","version":"0.3.3","publisher":author.name()});
        let intro_dep = json!({"name":"introduction","version":"0.1.5","publisher":author.name()});
        crate::package::tests::install_fixture_packages(
            &profile,
            &[
                profile_update,
                release(
                    "introduction",
                    "0.1.5",
                    true,
                    std::slice::from_ref(&profile_dep),
                ),
                release("workspace", "0.3.15", true, &[profile_dep, intro_dep]),
            ],
            &mut sandbox,
        )
        .unwrap();
        assert!(sandbox.failed("std.dhttp.net/introduction", "0.1.4"));
        assert!(
            sandbox
                .lib_at("std.dhttp.net/std/profile", "0.3.1")
                .is_some()
        );
        assert_eq!(
            sandbox
                .lib("std.dhttp.net/std/profile")
                .unwrap()
                .openapi
                .info
                .version,
            "0.3.3"
        );
        assert_eq!(
            sandbox.app("std.dhttp.net/introduction").unwrap().0,
            "0.1.5"
        );
        assert_eq!(sandbox.app("std.dhttp.net/workspace").unwrap().0, "0.3.15");
        assert!(!profile_db.exists());
        let database =
            Connection::open_with_flags(data.join("database"), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        let retained: String = database
            .query_row("SELECT value FROM retained", [], |row| row.get(0))
            .unwrap();
        assert_eq!(retained, "from WAL");
    }
}

fn pending_legacy(profile: &IdentityProfile) -> (Connection, Connection) {
    old_db(
        profile,
        "setting",
        "CREATE TABLE setting(key,value); CREATE TABLE proxy_location(location,proxy_pass);",
    );
    let access = old_db(
        profile,
        "access",
        r#"
        CREATE TABLE contacts(id INTEGER PRIMARY KEY,name,subject_id,alias,description,status,requests,offers,expired_after,created_at,updated_at,class);
        CREATE TABLE contact_applications(application_id,applicant_name,applicant_sid,payload_hash,status,received_at,expired_after);
        CREATE TABLE access_rules(id,grantee,method,api,effect,created_at,updated_at);
        CREATE TABLE access_reviews(id,visitor,visitor_sid,method,api,stage,reason,expired_after,created_at,updated_at,remember,decided_at,grant_expires_at,consumed_at,invalidated_at);
        INSERT INTO contacts VALUES (7,'peer',zeroblob(32),NULL,'',0,'{"/read":["GET"]}','{"/notes":{"allow":["POST"],"review":[],"deny":[]}}',90,10,12,'Human');
    "#,
    );
    let contact = old_db(profile, "contact", include_str!("outbound_v092.sql"));
    contact.execute_batch(r#"
        INSERT INTO outbound_contact_request(target_name,application_id,contact_id,target_subject,description,requested,offered,state,local_deadline,remote_deadline,next_attempt_at,created_at,updated_at)
        VALUES ('peer',printf('%064x',1),7,printf('%064x',0),'hello','{"access":{"/read":["GET"]},"groups":[]}',
            '{"access":{"/notes":{"allow":["POST"],"deny":[],"review":[]}},"groups":[]}', 'pending',100,90,16,10,13);
        PRAGMA user_version=8;
    "#).unwrap();
    (access, contact)
}

#[test]
fn released_pending_application_requires_direction_and_generation_evidence() {
    for incoming in [false, true] {
        let (_root, profile) = profile();
        let (access, contact) = pending_legacy(&profile);
        if incoming {
            contact
                .execute("DELETE FROM outbound_contact_request", [])
                .unwrap();
            access.execute("INSERT INTO contact_applications VALUES(printf('%064x',2),'peer',zeroblob(32),'71859e65e8465e1496e7f4aec0fcc5b3972612e73c1d91fe18970329b18d7471','pending',10,90)",[]).unwrap();
        }
        drop((access, contact));
        initialize_config(&profile).unwrap();
        initialize_config(&profile).unwrap();
        let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let row: (String, String, String) = db
            .query_row(
                "SELECT status,description,offers_json FROM contact WHERE name='peer'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(row.0, if incoming { "applicant" } else { "recipient" });
        assert_eq!(row.1, if incoming { "" } else { "hello" });
        assert_eq!(row.2, r#"{"/notes":["POST"]}"#);
        assert_eq!(
            db.query_row("SELECT count(*) FROM access_rule", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[test]
fn terminal_outbound_receipts_supersede_a_pending_legacy_contact() {
    for (state, expected) in [("denied", "rejected"), ("expired", "expired")] {
        let (_root, profile) = profile();
        let (access, contact) = pending_legacy(&profile);
        contact.execute(
            "UPDATE outbound_contact_request SET state=?1,updated_at=CASE WHEN ?1='expired' THEN 100 ELSE 80 END", [state]
        ).unwrap();
        drop((access, contact));
        initialize_config(&profile).unwrap();
        initialize_config(&profile).unwrap();
        let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let (status, text, deadline): (String, String, i64) = db
            .query_row(
                "SELECT status,description,expired_after FROM contact WHERE name='peer'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            (status.as_str(), text.as_str(), deadline),
            (expected, "hello", 90)
        );
        assert!(
            !db.prepare("SELECT 1 FROM access_rule")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }
}

#[test]
fn unconfirmed_request_keeps_its_key_and_content_without_creating_a_relationship() {
    let (_root, profile) = profile();
    let (access, contact) = pending_legacy(&profile);
    access.execute("DELETE FROM contacts", []).unwrap();
    contact.execute("UPDATE outbound_contact_request SET state='queued',contact_id=NULL,remote_deadline=NULL",[]).unwrap();
    let read = |db: &Connection| {
        db.query_row("SELECT application_id,description,requested,offered,state FROM outbound_contact_request",[],|row| {
        Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?,row.get::<_,String>(3)?,row.get::<_,String>(4)?))
    }).unwrap()
    };
    let original = read(&contact);
    drop((access, contact));
    initialize_config(&profile).unwrap();
    let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert!(
        !db.prepare("SELECT 1 FROM contact")
            .unwrap()
            .exists([])
            .unwrap()
    );
    let backup = Connection::open_with_flags(
        profile.join(".volume/sys/.legacy-backup-identity-v1/contact/database"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    assert_eq!(read(&backup), original);
}

#[test]
fn ambiguous_legacy_contacts_never_publish_local_approval_authority() {
    for change in [
        "contact_id=8",
        "target_subject=printf('%064x',3)",
        "state='queued'",
        "state='failed'",
        "state='denied',contact_id=8",
        "state='expired',target_subject=printf('%064x',3)",
        "created_at=9",
        "remote_deadline=89",
        r#"requested='{"groups":[],"access":{}}'"#,
        r#"offered='{"groups":[],"access":{}}'"#,
        "missing",
        "both",
        "blocked",
        "transferred",
        "intermediate",
        "future",
        "not-an-allow",
        "wrong-hash",
    ] {
        let (_root, profile) = profile();
        let (access, contact) = pending_legacy(&profile);
        match change {
            "missing" => contact.execute("DELETE FROM outbound_contact_request",[]),
            "both" => access.execute("INSERT INTO contact_applications VALUES(printf('%064x',2),'peer',zeroblob(32),'71859e65e8465e1496e7f4aec0fcc5b3972612e73c1d91fe18970329b18d7471','pending',10,90)",[]),
            "intermediate" => contact.execute("PRAGMA user_version=6",[]),
            "future" => contact.execute("PRAGMA user_version=9",[]),
            "wrong-hash" => {
                contact.execute("DELETE FROM outbound_contact_request",[]).unwrap();
                access.execute("INSERT INTO contact_applications VALUES(printf('%064x',2),'peer',zeroblob(32),printf('%064x',3),'pending',10,90)",[])
            }
            "not-an-allow" => access.execute(r#"UPDATE contacts SET status=2,offers='{"/notes":{"allow":[],"review":["GET"],"deny":["POST"]}}'"#,[]),
            "blocked" => access.execute("UPDATE contacts SET status=5",[]),
            "transferred" => access.execute("UPDATE contacts SET status=3",[]),
            _ => contact.execute(&format!("UPDATE outbound_contact_request SET {change}"),[]),
        }.unwrap();
        assert!(initialize_config(&profile).is_err(), "{change}");
        assert!(!profile.join(IDENTITY_DATABASE).exists());
        assert!(profile.join(".volume/sys/access/database").exists());
        assert!(profile.join(".volume/sys/contact/database").exists());
    }
}

#[test]
#[ignore = "requires explicitly selected closed split-database archives via PISHOO_LEGACY_PROFILES"]
fn released_split_archives_import_only_into_temporary_identities() {
    let profiles = std::env::var_os("PISHOO_LEGACY_PROFILES").unwrap();
    let mut checked = 0;
    for base in std::env::split_paths(&profiles) {
        let archive = base.join(".volume/sys/.legacy-backup-identity-v1");
        let root = tempfile::tempdir().unwrap();
        let profile =
            IdentityProfile::try_from(root.path().join(base.file_name().unwrap())).unwrap();
        for name in ["setting", "pkg", "access", "contact"] {
            let source = archive.join(name);
            // Only closed archives are eligible for a physical copy. Never
            // use a bare main file as a snapshot of a running database.
            for suffix in ["-wal", "-shm", "-journal"] {
                assert!(
                    !source
                        .join(format!("database{suffix}"))
                        .try_exists()
                        .unwrap()
                );
            }
            let dir = profile.join(format!(".volume/sys/{name}"));
            std::fs::create_dir_all(&dir).unwrap();
            assert!(
                source
                    .join("database")
                    .symlink_metadata()
                    .unwrap()
                    .is_file()
            );
            std::fs::copy(source.join("database"), dir.join("database")).unwrap();
        }
        initialize_config(&profile).unwrap();
        initialize_config(&profile).unwrap();
        let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(schema_version(&db).unwrap(), 5);
        assert!(
            !db.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap()
        );
        let original = profile.join(".volume/sys/.legacy-backup-identity-v1/contact/database");
        let drafts =
            Connection::open_with_flags(original, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut pending=drafts.prepare("SELECT target_name,target_subject,created_at FROM outbound_contact_request WHERE state='pending'").unwrap();
        let mut rows = pending.query([]).unwrap();
        let mut matched = 0;
        while let Some(row) = rows.next().unwrap() {
            let status: String = db
                .query_row(
                    "SELECT status FROM contact WHERE name=?1 AND subject_id=?2 AND created_at=?3",
                    params![
                        row.get::<_, String>(0).unwrap(),
                        row.get::<_, String>(1).unwrap(),
                        row.get::<_, i64>(2).unwrap()
                    ],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(status, "recipient");
            matched += 1;
        }
        checked += 1;
        println!("archive {checked}: {matched} confirmed outbound pending applications");
    }
    assert!(checked > 0);
}
