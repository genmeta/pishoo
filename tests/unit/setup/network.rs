use super::*;

fn v5_database(profile: &IdentityProfile) -> Connection {
    let path = profile.join(IDENTITY_DATABASE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let db = Connection::open(path).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")
        .unwrap();
    access_control::init_schema(&db).unwrap();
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
    for table in ["domain", "rule", "policy", "material"] {
        assert!(
            !db.prepare(&format!("SELECT 1 FROM package_network_{table}"))
                .unwrap()
                .exists([])
                .unwrap()
        );
    }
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
                 AND package_sha256=printf('%064x',1) AND network_build_sha256 IS NULL",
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
         WHERE name IN ('component_sha256','network_version','network_build_sha256')"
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
fn declarations_and_rules_require_canonical_ordinary_domains() {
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
    for insert in [
        "INSERT INTO package_network_domain VALUES('agent','1.0.0',?1)",
        "INSERT INTO package_network_rule VALUES('agent','build',printf('%064x',1),?1,'allow')",
    ] {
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
}

#[test]
fn build_bindings_require_an_explicit_release_and_end_on_removal() {
    let (_root, profile) = profile();
    initialize_config(&profile).unwrap();
    let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch(
        "BEGIN;
         INSERT INTO package(name,installed_at,default_version) VALUES('agent',1,'1.0.0');
         INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at,
           network_version,package_sha256,component_sha256)
         VALUES('agent','1.0.0',1,0,1,2,0,printf('%064x',1),NULL),
               ('agent','1.1.0',1,0,3,4,1,printf('%064x',2),printf('%064x',3));
         COMMIT;",
    )
    .unwrap();
    // A legacy digest and an unknown digest cannot anchor either kind of grant.
    for key in [1, 4] {
        rejected(
            &db,
            &format!(
                "INSERT INTO package_network_rule
                 VALUES('agent','build',printf('%064x',{key}),'api.example','allow')"
            ),
        );
        rejected(
            &db,
            &format!(
                "INSERT INTO package_network_policy(package_name,scope,binding,ip,scheme,port,address_range)
                 VALUES('agent','build',printf('%064x',{key}),'::1','https',443,'::1')"
            ),
        );
    }
    db.execute_batch(
        "INSERT INTO package_network_rule
         VALUES('agent','build',printf('%064x',2),'api.example','allow');
         INSERT INTO package_network_policy(id,package_name,scope,binding,domain,ip,scheme,port,address_range)
         VALUES(1,'agent','build',printf('%064x',2),'api.example',NULL,'https',443,'10.0.0.0/8'),
               (2,'agent','build',printf('%064x',2),NULL,'::1','https',443,'::1');
         INSERT INTO package_network_material VALUES(1,'ca',NULL,printf('%064x',5),1),
           (2,'ca',NULL,printf('%064x',6),1);",
    )
    .unwrap();
    for statement in [
        "UPDATE package_release SET package_sha256=printf('%064x',4) WHERE version='1.1.0'",
        "UPDATE package_release SET network_version=0 WHERE version='1.1.0'",
        "UPDATE package_release SET network_version=1,package_sha256=printf('%064x',2),
           component_sha256=printf('%064x',3) WHERE version='1.0.0'",
    ] {
        rejected(&db, statement);
    }
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM package_network_policy p JOIN package_network_material m
             ON p.id=m.policy_id WHERE p.binding=printf('%064x',2)",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        2
    );
    db.execute(
        "DELETE FROM package_release WHERE name='agent' AND version='1.1.0'",
        [],
    )
    .unwrap();
    assert_legacy(&db, 1);
}

#[test]
fn special_policy_and_material_belong_to_the_exact_allow_or_build_ip() {
    let (_root, profile) = profile();
    initialize_config(&profile).unwrap();
    let db = open_config(&profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch(
        "BEGIN;
         INSERT INTO package(name,author_subject,installed_at,default_version)
         VALUES('agent',printf('%064x',1),1,'1.0.0');
         INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at,
           network_version,package_sha256,component_sha256,signer_fp)
         VALUES('agent','1.0.0',1,0,1,2,1,printf('%064x',2),printf('%064x',3),printf('%064x',4)),
               ('agent','1.1.0',1,0,1,2,1,printf('%064x',5),printf('%064x',6),NULL);
         INSERT INTO package_network_domain VALUES('agent','1.0.0','api.example.com');
         INSERT INTO package_network_rule VALUES('agent','publisher',printf('%064x',1),'api.example.com','allow'),
           ('agent','build',printf('%064x',5),'api.example.com','deny');
         INSERT INTO package_network_policy(id,package_name,scope,binding,domain,scheme,port,address_range,method,path_prefix)
         VALUES(1,'agent','publisher',printf('%064x',1),'api.example.com','https',8443,'10.0.0.0/8','POST','/exchange'),
               (2,'agent','publisher',printf('%064x',1),'api.example.com','https',8443,'10.0.0.0/8','GET','/status');
         INSERT INTO package_network_policy(id,package_name,scope,binding,ip,scheme,port,address_range)
         VALUES(3,'agent','build',printf('%064x',5),'::1','http',8080,'::1');
         INSERT INTO package_network_material VALUES(1,'ca',NULL,printf('%064x',7),1),
           (1,'mtls',NULL,printf('%064x',8),2),(1,'header','X-Token',printf('%064x',9),3);
         COMMIT;"
    ).unwrap();
    for column in [
        "connect_timeout_ms",
        "first_byte_timeout_ms",
        "read_idle_ms",
        "write_idle_ms",
        "max_request_bytes",
        "max_response_bytes",
        "max_concurrent",
    ] {
        let read = || {
            db.query_row(
                &format!("SELECT {column} FROM package_network_policy WHERE id=1"),
                [],
                |r| r.get::<_, Option<i64>>(0),
            )
            .unwrap()
        };
        assert_eq!(read(), None);
        let update =
            |value: &str| format!("UPDATE package_network_policy SET {column}={value} WHERE id=1");
        db.execute(&update("1"), []).unwrap();
        for invalid in ["0", "-1", "1.5", "'invalid'"] {
            rejected(&db, &update(invalid));
        }
        assert_eq!(read(), Some(1));
        db.execute(&update("NULL"), []).unwrap();
        assert_eq!(read(), None);
    }
    for sql in [
        "INSERT INTO package_network_policy(package_name,scope,binding,ip,scheme,port,address_range,max_concurrent)
         VALUES('agent','build',printf('%064x',5),'::1','http',8080,'::1',4)",
        "UPDATE package SET author_subject=NULL WHERE name='agent'",
        "UPDATE package_network_rule SET scope='publisher' WHERE scope='build'",
        "UPDATE package_network_policy SET scope='build',binding=printf('%064x',5) WHERE id=1",
        "UPDATE package_network_policy SET scope='publisher' WHERE id=3",
        "UPDATE package_network_policy SET address_range='::/0' WHERE id=3",
        "UPDATE package_network_policy SET port=65536 WHERE id=1",
        "UPDATE package_network_policy SET scheme='http' WHERE id=1",
        "UPDATE package_network_rule SET domain='127.0.0.1' WHERE scope='build'",
        "INSERT INTO package_network_material VALUES(3,'ca',NULL,printf('%064x',10),1)",
        "INSERT INTO package_network_material VALUES(1,'header','x-token',printf('%064x',11),1)",
        "UPDATE package_network_material SET material_ref='not-an-opaque-id'",
    ] {
        rejected(&db, sql);
    }
    db.execute(
        "DELETE FROM package_network_rule WHERE scope='publisher'",
        [],
    )
    .unwrap();
    assert!(
        !db.prepare("SELECT 1 FROM package_network_material")
            .unwrap()
            .exists([])
            .unwrap()
    );
    assert!(
        db.prepare("SELECT 1 FROM package_network_policy WHERE id=3")
            .unwrap()
            .exists([])
            .unwrap()
    );
    db.execute("DELETE FROM package", []).unwrap();
    assert_legacy(&db, 0);
}
