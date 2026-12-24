use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    sync::LazyLock,
};

use crate::{
    identity::IdentityProfile,
    sandbox::host::{
        bindings::pishoo::host::identity::{
            Caller, Origin as CallOrigin, Principal, ServiceCaller,
        },
        credentials::{Failure, Prepared, Purpose, Selection},
        target::{Origin, Target, classify},
    },
    setup::{IDENTITY_DATABASE, initialize_config, open_config},
};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use rusqlite::{Connection, OpenFlags};

const OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PUBLISHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BUILD: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const DEV: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn database(profile: &IdentityProfile) -> Connection {
    open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap()
}

fn fixture() -> (tempfile::TempDir, IdentityProfile) {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    initialize_config(&profile).unwrap();
    database(&profile).execute_batch(&format!("BEGIN;
        INSERT INTO package(name,author,author_subject,installed_at,default_version)
            VALUES('agent','dev.test.dhttp.net','{PUBLISHER}',1,'1.0.0');
        INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at,network_version,package_sha256,component_sha256,signer_fp)
            VALUES('agent','1.0.0',1,0,1,1,1,'{BUILD}','{OWNER}','{OWNER}'),
                  ('agent','1.1.0',1,0,1,1,1,'{DEV}','{OWNER}',NULL);
        INSERT INTO package_network_domain(package_name,package_version,domain)
            VALUES('agent','1.0.0','api.example.com'),('agent','1.1.0','api.example.com');
        INSERT INTO package_network_rule(package_name,scope,binding,domain,effect)
            VALUES('agent','publisher','{PUBLISHER}','api.example.com','allow'),
                  ('agent','build','{DEV}','api.example.com','allow');
        INSERT INTO package_network_policy(id,package_name,scope,binding,domain,scheme,port,address_range,method,path_prefix)
            VALUES(1,'agent','publisher','{PUBLISHER}','api.example.com','https',443,'public','POST','/exchange'),
                  (2,'agent','build','{DEV}','api.example.com','https',443,'public','POST','/exchange');
        COMMIT;")).unwrap();
    (root, profile)
}

fn origin(uri: &str) -> Origin {
    let mode = jade_waz::archive::Network::V1 { domains: vec![] };
    let Target::Http(origin) = classify(&uri.parse().unwrap(), &mode, "alice.dhttp.net").unwrap()
    else {
        panic!("expected ordinary origin")
    };
    origin
}

fn selection(profile: &IdentityProfile) -> Selection<'_> {
    static DESTINATION: LazyLock<Origin> =
        LazyLock::new(|| origin("https://API.example.com.:443/exchange"));
    Selection {
        profile,
        subject: OWNER,
        package: "agent",
        version: "1.0.0",
        archive: BUILD,
        publisher: Some(PUBLISHER),
        policy_id: 1,
        origin: &DESTINATION,
    }
}

fn delegated_service() -> Caller {
    Caller::LocalService(ServiceCaller {
        package: "caller".into(),
        origin: CallOrigin::Direct(Principal {
            name: "alice.dhttp.net".into(),
            subject: OWNER.into(),
        }),
    })
}

fn key() -> Purpose {
    Purpose::Header(HeaderName::from_static("x-service-key"))
}

fn prepare(target: &Selection, caller: &Caller) -> Result<Prepared, Failure> {
    target.prepare(caller, &Method::POST, "/exchange", &HeaderMap::new())
}

fn secret(profile: &IdentityProfile) -> std::path::PathBuf {
    let mut files = fs::read_dir(profile.join(".network-secrets")).unwrap();
    let path = files.next().unwrap().unwrap().path();
    assert!(files.next().is_none());
    path
}

#[test]
fn rotation_is_conditional_redacted_and_failure_atomic() {
    let (_root, profile) = fixture();
    let target = selection(&profile);
    let initial = target.inspect().unwrap();
    let first = target
        .change(&initial, key(), Some(b"test-only-token-one"))
        .unwrap();
    assert_eq!(
        serde_json::to_value(first.status()).unwrap(),
        serde_json::json!({"managed_headers":true,"private_ca":false,"client_certificate":false})
    );
    let original = secret(&profile);
    let old = prepare(&target, &Caller::Anonymous).unwrap();
    assert_eq!(
        fs::metadata(profile.join(".network-secrets"))
            .unwrap()
            .mode()
            & 0o7777,
        0o700
    );
    assert_eq!(original.metadata().unwrap().mode() & 0o7777, 0o600);
    for bad in [
        b"".as_slice(),
        b"key\r\nx-evil: 1",
        b"test-only-token-two\0",
        b" ",
    ] {
        assert!(matches!(
            target.change(&first, key(), Some(bad)),
            Err(Failure::Invalid)
        ));
    }
    assert!(matches!(
        target.change(&initial, key(), Some(b"another")),
        Err(Failure::Stale)
    ));
    let db = database(&profile);
    db.execute_batch(
        "CREATE TRIGGER unavailable BEFORE INSERT ON package_network_material
            BEGIN SELECT RAISE(ABORT,'write failure'); END;",
    )
    .unwrap();
    assert!(matches!(
        target.change(&first, key(), Some(b"test-only-token-two")),
        Err(Failure::Unavailable)
    ));
    db.execute_batch("DROP TRIGGER unavailable;").unwrap();
    assert_eq!(secret(&profile), original);
    let mut fields = HeaderMap::new();
    old.inject_after_tls(
        &target,
        &Caller::Anonymous,
        &Method::POST,
        "/exchange/sub",
        &mut fields,
    )
    .unwrap();
    assert_eq!(fields["x-service-key"], "test-only-token-one");
    assert!(fields["x-service-key"].is_sensitive());
    assert!(!format!("{fields:?}").contains("test-only-token"));
    let second = target
        .change(&first, key(), Some(b"test-only-token-two"))
        .unwrap();
    assert!(!original.exists());
    assert_eq!(
        db.query_row("SELECT revision FROM package_network_material", [], |r| r
            .get::<_, i64>(
            0
        ))
        .unwrap(),
        2
    );
    assert_eq!(
        old.recheck(&target, &Caller::Anonymous, &Method::POST, "/exchange"),
        Err(Failure::Denied)
    );
    let active = prepare(&target, &Caller::Anonymous).unwrap();
    let mut fresh = HeaderMap::new();
    active
        .inject_after_tls(
            &target,
            &Caller::Anonymous,
            &Method::POST,
            "/exchange",
            &mut fresh,
        )
        .unwrap();
    assert_eq!(fresh["x-service-key"], "test-only-token-two");
    let disabled = target.change(&second, key(), None).unwrap();
    assert!(!disabled.status().managed_headers);
    assert_eq!(
        active.recheck(&target, &Caller::Anonymous, &Method::POST, "/exchange"),
        Err(Failure::Denied)
    );
    for suffix in ["", "-wal", "-shm"] {
        if let Ok(bytes) = fs::read(profile.join(format!("{IDENTITY_DATABASE}{suffix}"))) {
            assert!(
                !bytes
                    .windows(b"test-only-token".len())
                    .any(|w| w == b"test-only-token")
            );
        }
    }
}

#[test]
fn credentials_require_exact_release_target_and_non_service_caller() {
    let (_root, profile) = fixture();
    let target = selection(&profile);
    let service = delegated_service();
    assert!(prepare(&target, &service).is_ok());
    target
        .change(&target.inspect().unwrap(), key(), Some(b"test-only-token"))
        .unwrap();
    let active = prepare(&target, &Caller::Anonymous).unwrap();
    assert!(matches!(prepare(&target, &service), Err(Failure::Denied)));
    assert_eq!(
        active.recheck(&target, &service, &Method::POST, "/exchange"),
        Err(Failure::Denied)
    );
    for (method, path) in [
        (Method::GET, "/exchange"),
        (Method::POST, "/exchanged"),
        (Method::POST, "/exchange/../admin"),
        (Method::POST, "/exchange/%2fadmin"),
    ] {
        assert_eq!(
            active.recheck(&target, &Caller::Anonymous, &method, path),
            Err(Failure::Denied)
        );
    }
    for raw in [
        "http://api.example.com:443/",
        "https://api.example.com:8443/",
        "https://sub.api.example.com/",
        "https://127.0.0.1/",
    ] {
        let other = Selection {
            origin: &origin(raw),
            ..target
        };
        assert!(matches!(
            prepare(&other, &Caller::Anonymous),
            Err(Failure::Denied)
        ));
    }
    let dev = Selection {
        archive: DEV,
        version: "1.1.0",
        publisher: None,
        ..target
    };
    for other in [
        dev,
        Selection {
            publisher: Some(PUBLISHER),
            ..dev
        },
        Selection {
            archive: DEV,
            ..target
        },
        Selection {
            publisher: None,
            ..target
        },
        Selection {
            package: "caller",
            ..target
        },
    ] {
        assert!(matches!(
            prepare(&other, &Caller::Anonymous),
            Err(Failure::Denied)
        ));
    }
    let dev = Selection {
        policy_id: 2,
        ..dev
    };
    assert!(!dev.inspect().unwrap().status().managed_headers);
    assert_eq!(
        active.recheck(&dev, &Caller::Anonymous, &Method::POST, "/exchange"),
        Err(Failure::Denied)
    );
    database(&profile).execute_batch("INSERT INTO package_network_material
        SELECT 2,purpose,header_name,material_ref,revision FROM package_network_material WHERE policy_id=1;").unwrap();
    assert!(matches!(
        prepare(&dev, &Caller::Anonymous),
        Err(Failure::Unavailable)
    ));
    assert!(matches!(
        prepare(
            &Selection {
                subject: DEV,
                ..target
            },
            &Caller::Anonymous
        ),
        Err(Failure::Unavailable)
    ));
    database(&profile)
        .execute_batch("DELETE FROM package_network_domain WHERE package_version='1.0.0';")
        .unwrap();
    assert!(matches!(
        prepare(&target, &Caller::Anonymous),
        Err(Failure::Denied)
    ));
}

#[test]
fn managed_header_collisions_and_trailers_fail_closed() {
    let (_root, profile) = fixture();
    let target = selection(&profile);
    let initial = target.inspect().unwrap();
    for name in [
        "host",
        "transfer-encoding",
        "if-reviewed",
        "x_forwarded_host",
        "pishoo-as",
        "content-length",
        "connection",
        "proxy-authorization",
    ] {
        assert!(matches!(
            target.change(
                &initial,
                Purpose::Header(name.parse().unwrap()),
                Some(b"key")
            ),
            Err(Failure::Invalid)
        ));
    }
    target
        .change(&initial, key(), Some(b"test-only-token"))
        .unwrap();
    let active = prepare(&target, &Caller::Anonymous).unwrap();
    for name in [
        "X-Service-Key",
        "x_service_key",
        "Authorization",
        "COOKIE",
        "x-api-key",
        "proxy-authorization",
    ] {
        let mut fields = HeaderMap::new();
        fields.append(name, HeaderValue::from_static("other"));
        fields.append(name, HeaderValue::from_static("second"));
        assert_eq!(active.check_fields(&fields), Err(Failure::Denied));
        assert!(matches!(
            target.prepare(&Caller::Anonymous, &Method::POST, "/exchange", &fields),
            Err(Failure::Denied)
        ));
    }
}

#[test]
fn protected_material_refuses_symlinks_hard_links_and_unsafe_permissions() {
    let (root, profile) = fixture();
    let target = selection(&profile);
    let initial = target.inspect().unwrap();
    let dir = profile.join(".network-secrets");
    symlink(root.path(), &dir).unwrap();
    assert!(matches!(
        target.change(&initial, key(), Some(b"test-key")),
        Err(Failure::Unavailable)
    ));
    fs::remove_file(&dir).unwrap();
    target.change(&initial, key(), Some(b"test-key")).unwrap();
    let active = prepare(&target, &Caller::Anonymous).unwrap();
    let file = secret(&profile);
    let other = root.path().join("other");
    let unavailable = || {
        assert!(matches!(
            prepare(&target, &Caller::Anonymous),
            Err(Failure::Unavailable)
        ))
    };
    for (resource, mode) in [(&dir, 0o755), (&file, 0o644)] {
        let old = resource.metadata().unwrap().permissions();
        fs::set_permissions(resource, fs::Permissions::from_mode(mode)).unwrap();
        unavailable();
        fs::set_permissions(resource, old).unwrap();
    }
    fs::hard_link(&file, &other).unwrap();
    unavailable();
    fs::remove_file(&other).unwrap();
    fs::rename(&file, &other).unwrap();
    symlink(&other, &file).unwrap();
    unavailable();
    fs::remove_file(&file).unwrap();
    unavailable();
    assert_eq!(
        active.recheck(&target, &Caller::Anonymous, &Method::POST, "/exchange"),
        Err(Failure::Unavailable)
    );
    fs::rename(&other, &file).unwrap();
    let mut raw = fs::read(&file).unwrap();
    *raw.last_mut().unwrap() ^= 1;
    fs::write(file, raw).unwrap();
    unavailable();
}

#[path = "tls.rs"]
mod tls;
#[path = "transport.rs"]
mod transport;

#[test]
fn changed_limits_and_explicit_denial_block_reuse_and_stale_rotation() {
    let (_root, profile) = fixture();
    let target = selection(&profile);
    let previous = target
        .change(&target.inspect().unwrap(), key(), Some(b"test-key"))
        .unwrap();
    let active = prepare(&target, &Caller::Anonymous).unwrap();
    let db = database(&profile);
    db.execute(
        "UPDATE package_network_policy SET max_request_bytes=1024 WHERE id=1",
        [],
    )
    .unwrap();
    assert_eq!(
        active.recheck(&target, &Caller::Anonymous, &Method::POST, "/exchange"),
        Err(Failure::Denied)
    );
    assert!(matches!(
        target.change(&previous, key(), Some(b"new-key")),
        Err(Failure::Stale)
    ));
    let refreshed = prepare(&target, &Caller::Anonymous).unwrap();
    db.execute(
        "INSERT INTO package_network_rule(package_name,scope,binding,domain,effect)
        VALUES('agent','build',?1,'api.example.com','deny')",
        [BUILD],
    )
    .unwrap();
    assert_eq!(
        refreshed.recheck(&target, &Caller::Anonymous, &Method::POST, "/exchange"),
        Err(Failure::Denied)
    );
    assert!(matches!(
        prepare(&target, &Caller::Anonymous),
        Err(Failure::Denied)
    ));
}

#[test]
fn credentials_recheck_the_original_encoded_path_with_or_without_a_prefix() {
    use crate::sandbox::host::dial::{Checked, Policy};

    for prefix in [Some("/exchange"), None] {
        let (_root, profile) = fixture();
        let target = selection(&profile);
        database(&profile)
            .execute(
                "UPDATE package_network_policy SET path_prefix=?1 WHERE id=1",
                [prefix],
            )
            .unwrap();
        target
            .change(&target.inspect().unwrap(), key(), Some(b"test-key"))
            .unwrap();
        let request = Checked::new(
            target.origin.clone(),
            &Method::POST,
            &"/%65xchange/my%20doc.pdf/%E4%B8%AD/a%40b/100%25?q=%2f"
                .parse()
                .unwrap(),
            Some(Policy::Restricted {
                origin: target.origin,
                address_range: "public",
                method: Some("POST"),
                path_prefix: prefix,
            }),
        )
        .unwrap();
        let mut fields = HeaderMap::new();
        let caller = &Caller::Anonymous;
        let active = target
            .prepare(caller, request.method(), request.path(), &fields)
            .unwrap();
        active
            .inject_after_tls(
                &target,
                caller,
                request.method(),
                request.path(),
                &mut fields,
            )
            .unwrap();
        assert_eq!(fields["x-service-key"], "test-key");
        assert_eq!(
            active.recheck(&target, caller, &Method::POST, "/%65xchange-admin"),
            if prefix.is_some() {
                Err(Failure::Denied)
            } else {
                Ok(())
            }
        );
        for suffix in [
            "%", "%0g", "%00", "%2F", "%5c", "a%2Eb", "%252e", "%25%32F", "..",
        ] {
            let path = format!("/exchange/{suffix}");
            assert_eq!(
                active.recheck(&target, caller, &Method::POST, &path),
                Err(Failure::Denied),
                "{path}"
            );
        }
    }
}

#[test]
fn restart_prunes_abandoned_files_and_preserves_live_and_untrusted_entries() {
    use crate::setup::network_secrets::{self, Store};

    let (_root, profile) = fixture();
    let target = selection(&profile);
    target
        .change(&target.inspect().unwrap(), key(), Some(b"live"))
        .unwrap();
    let live = secret(&profile);
    let dir = profile.join(".network-secrets");
    let store = Store::open(&profile, false).unwrap();
    let orphan = store.stage(b"test", b"unreferenced").unwrap();
    let unused = dir.join(orphan.id());
    orphan.commit(); // Simulate interruption between staging and publishing the row.
    let other = dir.join("keep");
    fs::write(&other, b"not a material").unwrap();
    let linked = dir.join("e".repeat(64));
    symlink(&live, &linked).unwrap();
    let hard = dir.join("d".repeat(64));
    fs::hard_link(&unused, &hard).unwrap();
    network_secrets::prune(&profile);
    assert!(hard.exists() && unused.exists());
    fs::remove_file(&hard).unwrap();
    initialize_config(&profile).unwrap();
    assert!(!unused.exists());
    assert!(linked.is_symlink() && other.exists() && live.exists());
    assert!(prepare(&target, &Caller::Anonymous).is_ok());
}
