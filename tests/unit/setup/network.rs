use super::*;

fn v5_database(profile: &IdentityProfile) -> Connection {
    let path = profile.join(IDENTITY_DATABASE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let db = Connection::open(path).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")
        .unwrap();
    db.execute_batch(include_str!(
        "../../../src/setup/sql/migrations/v4_access.sql"
    ))
    .unwrap();
    db.execute_batch(include_str!("../../../src/setup/sql/identity.sql"))
        .unwrap();
    db.execute_batch(include_str!("../../../src/setup/sql/package.sql"))
        .unwrap();
    assert_eq!(schema_version(&db).unwrap(), 5);
    db
}

fn rejected(db: &Connection, sql: &str) {
    let error = db.execute(sql, []).unwrap_err();
    assert_eq!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation),
        "{sql}: {error}"
    );
}

fn assert_legacy(db: &Connection, count: i64) {
    assert_eq!(schema_version(db).unwrap(), 6);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM package_release WHERE network_version=0
             AND component_sha256 IS NULL",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap(),
        count
    );
    assert!(
        !db.prepare("SELECT 1 FROM package_network_domain")
            .unwrap()
            .exists([])
            .unwrap()
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name LIKE 'package_network_%'", [], |row| row.get::<_, i64>(0)).unwrap(), 1
    );
    assert!(
        !db.prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[test]
fn v4_legacy_releases_keep_absent_and_present_digests() {
    let (_root, profile) = profile();
    let db = crate::test_support::v4_database(&profile);
    db.execute_batch(
        "INSERT INTO package(name,version,has_lib,has_app,package_sha256,installed_at,updated_at)
         VALUES('agent','1.0.0',1,0,NULL,10,11),('provider','2.0.0',1,0,printf('%064x',1),12,13);
         INSERT INTO package_dependency VALUES('agent','provider','2.0.0',NULL);",
    )
    .unwrap();
    initialize_config(&profile).unwrap();
    assert_legacy(&db, 2);
    assert!(
        db.prepare(
            "SELECT 1 FROM package_release a JOIN package_dependency d ON a.name=d.package_name
         JOIN package_release b ON b.name=d.dependency_name
         WHERE a.package_sha256 IS NULL AND b.package_sha256=printf('%064x',1)
           AND d.package_version='1.0.0' AND d.version='=2.0.0'"
        )
        .unwrap()
        .exists([])
        .unwrap()
    );
}

#[test]
fn v5_preserves_all_versions_and_only_migrates_on_activation() {
    let (_root, profile) = profile();
    let db = v5_database(&profile);
    db.execute_batch(
        "BEGIN;
         INSERT INTO package(name,installed_at,default_version)
         VALUES('agent',1,'1.1.0'),('provider',2,'2.0.0');
         INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at)
         VALUES('agent','1.0.0',1,0,1,2),('agent','1.1.0',1,0,3,4),('provider','2.0.0',1,0,2,5);
         UPDATE package_release SET package_sha256=printf('%064x',1) WHERE name='agent';
         INSERT INTO package_dependency VALUES('agent','1.0.0','provider','^2.0',NULL);
         COMMIT;",
    )
    .unwrap();
    assert_eq!(
        crate::configure(&profile, None, true).unwrap()["listen"],
        "off"
    );
    assert!(
        crate::setup::load_enabled_config(&profile)
            .unwrap()
            .is_none()
    );
    assert_eq!(schema_version(&db).unwrap(), 5);
    db.execute("INSERT INTO setting VALUES('listen','internal')", [])
        .unwrap();
    for _ in 0..2 {
        assert!(
            crate::setup::load_enabled_config(&profile)
                .unwrap()
                .is_some()
        );
        assert_legacy(&db, 3);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM package_release WHERE name='agent'
                 AND package_sha256=printf('%064x',1)",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            2
        );
        assert!(
            db.prepare(
                "SELECT 1 FROM package p JOIN package_dependency d ON p.name=d.package_name
             WHERE default_version='1.1.0' AND package_version='1.0.0' AND d.version='^2.0'"
            )
            .unwrap()
            .exists([])
            .unwrap()
        );
    }
}

#[test]
fn v5_failed_integrity_check_rolls_back_columns_tables_and_version() {
    let (_root, profile) = profile();
    let db = v5_database(&profile);
    db.execute_batch(
        "PRAGMA foreign_keys=OFF;
         INSERT INTO package(name,installed_at,default_version) VALUES('agent',3,'1.0.0');
         PRAGMA foreign_keys=ON;",
    )
    .unwrap();
    assert!(matches!(
        initialize_config(&profile),
        Err(Error::InvalidConfig(_))
    ));
    assert_eq!(schema_version(&db).unwrap(), 5);
    assert!(
        db.prepare("SELECT 1 FROM package WHERE name='agent' AND default_version='1.0.0'")
            .unwrap()
            .exists([])
            .unwrap()
    );
    assert!(
        !db.prepare(
            "SELECT 1 FROM sqlite_schema WHERE name LIKE 'package_network_%'
         UNION ALL SELECT 1 FROM pragma_table_xinfo('package_release')
         WHERE name IN ('component_sha256','network_version')"
        )
        .unwrap()
        .exists([])
        .unwrap()
    );
    db.execute(
        "INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at)
                VALUES('agent','1.0.0',1,0,1,2)",
        [],
    )
    .unwrap();
    db.execute("ALTER TABLE package_release ADD COLUMN extra TEXT", [])
        .unwrap();
    assert!(matches!(
        initialize_config(&profile),
        Err(Error::InvalidConfig(_))
    ));
    assert_eq!(schema_version(&db).unwrap(), 5);
}

#[test]
fn explicit_empty_requires_a_lib_and_two_exact_text_digests() {
    let (_root, profile) = profile();
    initialize_config(&profile).unwrap();
    let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch(
        "BEGIN;
         INSERT INTO package(name,installed_at,default_version) VALUES('agent',1,'1.0.0');
         INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at)
         VALUES('agent','1.0.0',1,1,1,2);
         COMMIT;",
    )
    .unwrap();
    let declare = "INSERT INTO package_network_domain VALUES('agent','1.0.0','api.example.com')";
    rejected(&db, declare);
    rejected(&db, "UPDATE package_release SET network_version=1");
    db.execute(
        "UPDATE package_release SET network_version=1, package_sha256=printf('%064x',1),
                component_sha256=printf('%064x',2)",
        [],
    )
    .unwrap();
    for column in ["package_sha256", "component_sha256"] {
        for bad in [
            "NULL",
            "''",
            "printf('%063x',1)",
            "printf('%065x',1)",
            "printf('%064X',15)",
            "printf('%063x',1)||'g'",
            "CAST(printf('%064x',1) AS BLOB)",
            "printf('%064x',1)||char(0)||'x'",
        ] {
            rejected(&db, &format!("UPDATE package_release SET {column}={bad}"));
        }
    }
    rejected(&db, "UPDATE package_release SET has_lib=0");
    rejected(&db, "UPDATE package_release SET network_version=2");
    rejected(&db, "UPDATE package_release SET network_version=NULL");
    initialize_config(&profile).unwrap();
    assert!(
        db.prepare(
            "SELECT 1 FROM package_release WHERE network_version=1
                     AND NOT EXISTS(SELECT 1 FROM package_network_domain)"
        )
        .unwrap()
        .exists([])
        .unwrap()
    );
    db.execute(declare, []).unwrap();
    rejected(&db, declare);
    rejected(&db, "UPDATE package_release SET network_version=0");
    db.execute("DELETE FROM package", []).unwrap();
    assert_legacy(&db, 0);
}

#[test]
fn declarations_require_canonical_ordinary_domains() {
    let (_root, profile) = profile();
    initialize_config(&profile).unwrap();
    let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch(
        "BEGIN;
         INSERT INTO package(name,installed_at,default_version) VALUES('agent',1,'1.0.0');
         INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at,
           network_version,package_sha256,component_sha256)
         VALUES('agent','1.0.0',1,0,1,2,1,printf('%064x',1),printf('%064x',2));
         COMMIT;",
    )
    .unwrap();
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    let insert = "INSERT INTO package_network_domain VALUES('agent','1.0.0',?1)";
    for domain in [
        "catalog",
        "notdhttp.net",
        "xn--bcher-kva.example",
        "0x7f000001.example",
        "api.0xhost",
        &longest,
    ] {
        db.execute(insert, [domain]).unwrap();
    }
    for domain in [
        "",
        "dhttp.net",
        "api.dhttp.net",
        "a..b",
        ".a",
        "a.",
        "-a",
        "a-",
        "a.-b",
        "a-.b",
        "API.example",
        "a\0b",
        "*.example",
        "127.0.0.1",
        "127.1",
        "2130706433",
        "0x7f000001",
        "0x7f.0x1",
        "api.012",
        "api.0xabc",
        &format!("a.{label}a.example"),
        &format!("{longest}b"),
    ] {
        let error = db.execute(insert, [domain]).unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation),
            "{insert}: {domain:?}: {error}"
        );
    }
}

#[test]
fn released_v4_acl_survives_permission_migration_and_restart() {
    let (_root, profile) = profile();
    let db = crate::test_support::v4_database(&profile);
    let has_permissions = || {
        db.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('access_operation_rule','access_review_permission')",
        [], |row| row.get::<_,i64>(0)).unwrap()
    };
    assert_eq!(has_permissions(), 0);
    db.execute_batch(
        "INSERT INTO access_rule(grantee,method,api,effect,created_at,updated_at)
         VALUES ('**','GET','/notes','review',1,1);
         INSERT INTO access_review(id,visitor,visitor_sid,method,api,stage,remember,reason,expired_after,created_at,updated_at,grant_expires_at)
         VALUES (42,'alice.dhttp.net',printf('%064x',1),'GET','/notes','allowed',0,'matched review rule: GET /notes **',100,1,2,99);"
    ).unwrap();
    for _ in 0..2 {
        initialize_config(&profile).unwrap();
        assert_eq!(schema_version(&db).unwrap(), 6);
        assert_eq!(has_permissions(), 2);
        assert!(
            db.prepare(
                "SELECT 1 FROM access_rule WHERE grantee='**' AND api='/notes' AND effect='review'"
            )
            .unwrap()
            .exists([])
            .unwrap()
        );
        assert!(db.prepare("SELECT 1 FROM access_review WHERE id=42 AND stage='allowed' AND grant_expires_at=99 AND invalidated_at IS NULL").unwrap().exists([]).unwrap());
    }
}
