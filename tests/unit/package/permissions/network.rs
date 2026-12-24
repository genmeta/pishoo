use super::*;
use crate::sandbox::{
    Sandbox,
    host::target::{Target, classify},
};
use change::Action::{self, *};

#[path = "replacement.rs"]
mod replacement;

const ID: &str = "alice.dhttp.net/agent";
const OWNER: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const REPLACE: Action<'static> = ReplacePolicies { subject: OWNER };
const OLD: &str = "1.0.0";
const NEW: &str = "1.1.0";
const EXTRA: &str = "1.2.0";
const DEV: &str = "1.3.0";
const API: &str = "https://api.example/";

struct Fixture {
    _dir: tempfile::TempDir,
    profile: IdentityProfile,
    sandbox: Sandbox,
    db: Connection,
}

impl Fixture {
    fn new() -> Self {
        let (dir, profile, mut sandbox, db) = crate::package::tests::permissions::network_fixture();
        for v in [OLD, NEW, EXTRA, DEV] {
            let lib = sandbox.new_lib(ID, v).unwrap();
            lib.release = network_binding(&db, ID, v)
                .unwrap()
                .with_component(lib.release.component_sha256.as_ref().unwrap())
                .unwrap();
            lib.network_source = Some(
                Source::new(
                    profile.clone(),
                    lib.id.clone(),
                    lib.openapi.info.version.clone(),
                    lib.release.clone(),
                    lib.stream_retired.clone(),
                )
                .unwrap(),
            );
        }
        Self {
            _dir: dir,
            profile,
            sandbox,
            db,
        }
    }

    fn source(&self, version: &str) -> &Arc<Source> {
        self.sandbox
            .lib_at(ID, version)
            .unwrap()
            .network_source
            .as_ref()
            .unwrap()
    }

    fn change(&self, version: &str, domain: &str, action: Action) -> Result<()> {
        self.sandbox
            .change_network(ID, version, &Host::Domain(domain.into()), action, |_, _| {
                Ok(())
            })
    }

    fn count(&self, table: &str) -> i64 {
        self.db
            .query_row(
                &format!("SELECT count(*) FROM package_network_{table}"),
                [],
                |r| r.get(0),
            )
            .unwrap()
    }
}

fn send(source: &Arc<Source>, method: Method, uri: &str) -> std::result::Result<Grant, Denial> {
    let uri = uri.parse::<http::Uri>().unwrap();
    let Target::Http(origin) =
        classify(&uri, &source.release.network, source.profile.name()).unwrap()
    else {
        panic!("ordinary target required");
    };
    source.authorize(OWNER, origin, &method, uri.path_and_query().unwrap())
}

fn get(source: &Arc<Source>) -> std::result::Result<Grant, Denial> {
    send(source, Method::GET, API)
}

#[test]
fn shared_decision_is_not_copied_and_revocation_survives_rollback_and_reload() {
    let f = Fixture::new();
    let old = f.source(OLD);
    let new = f.source(NEW);
    let extra = f.source(EXTRA);
    let dev = f.source(DEV);
    assert!(matches!(get(old), Err(Denial::Missing)));
    f.change(OLD, "api.example", Allow).unwrap();
    let first = get(old).unwrap();
    let second = get(new).unwrap();
    assert_eq!(first.policy_id, None);
    assert!(first.selection().is_none());
    assert_eq!(first.policy_key(), second.policy_key());
    assert_eq!(f.count("rule"), 1);
    assert!(matches!(get(extra), Err(Denial::Missing)));
    assert!(matches!(get(dev), Err(Denial::Missing)));
    assert!(matches!(
        send(new, Method::GET, "https://files.example/"),
        Err(Denial::Missing)
    ));
    for denied in [
        "http://api.example/",
        "https://api.example:444/",
        "https://x.api.example/",
    ] {
        assert!(send(old, Method::GET, denied).is_err());
    }
    f.change(DEV, "api.example", Allow).unwrap();
    f.change(EXTRA, "api.example", Allow).unwrap();
    let d = get(dev).unwrap();
    let e = get(extra).unwrap();
    f.change(DEV, "api.example", Revoke).unwrap();
    assert!(d.cancelled.is_cancelled());
    for g in [&first, &second, &e] {
        g.recheck().unwrap();
    }
    f.change(NEW, "api.example", Revoke).unwrap();
    assert_eq!(f.count("rule"), 0);
    for g in [&first, &second, &e] {
        assert!(g.cancelled.is_cancelled());
        assert!(g.recheck().is_err());
    }
    f.db.execute(
        "UPDATE package SET default_version=?1 WHERE name='agent'",
        [OLD],
    )
    .unwrap();
    let reloaded = Source::new(
        f.profile.clone(),
        ID.into(),
        OLD.into(),
        network_binding(&f.db, ID, OLD).unwrap(),
        CancellationToken::new(),
    )
    .unwrap();
    assert!(matches!(get(&reloaded), Err(Denial::Missing)));
    f.change(OLD, "api.example", Allow).unwrap();
    get(new).unwrap().recheck().unwrap();
    assert!(first.recheck().is_err());
}

#[test]
fn publisher_deny_overrides_store_build_but_never_grants_or_denies_development() {
    let f = Fixture::new();
    f.change(DEV, "api.example", Allow).unwrap();
    f.change(EXTRA, "api.example", Allow).unwrap();
    let d = get(f.source(DEV)).unwrap();
    f.change(NEW, "api.example", Deny).unwrap();
    assert!(d.cancelled.is_cancelled());
    assert_eq!(f.count("rule"), 1);
    assert!(matches!(get(f.source(DEV)), Err(Denial::Missing)));
    f.change(DEV, "api.example", Allow).unwrap();
    get(f.source(DEV)).unwrap();
    assert!(matches!(
        f.change(EXTRA, "api.example", Allow),
        Err(Error::Denied)
    ));
    assert_eq!(f.count("rule"), 2);
    // Even a conflicting row imported with an old database must not win.
    f.db.execute(
        "INSERT INTO package_network_rule VALUES('agent','build',?1,'api.example','allow')",
        [&f.source(EXTRA).archive],
    )
    .unwrap();
    for v in [OLD, NEW, EXTRA] {
        assert!(matches!(
            get(f.source(v)),
            Err(Denial::Error(HttpError::HttpRequestDenied))
        ));
    }
    f.change(OLD, "api.example", Revoke).unwrap();
    assert_eq!(f.count("rule"), 0);
    f.change(OLD, "api.example", Allow).unwrap();
    f.db.execute(
        "INSERT INTO package_network_rule VALUES('agent','build',?1,'api.example','deny')",
        [&f.source(OLD).archive],
    )
    .unwrap();
    assert!(matches!(
        get(f.source(OLD)),
        Err(Denial::Error(HttpError::HttpRequestDenied))
    ));
    get(f.source(NEW)).unwrap();
}

#[test]
fn complete_replacement_has_no_default_fallback_or_ambiguous_match() {
    let f = Fixture::new();
    let api = Host::Domain("api.example".into());
    let policy = |tx: &rusqlite::Transaction<'_>, scope: Scope<'_>| {
        tx.execute(
            "INSERT INTO package_network_policy(id,package_name,scope,binding,domain,scheme,port,
              address_range,method,path_prefix,http2_only,max_request_bytes,max_concurrent)
             VALUES(10,'agent',?1,?2,'api.example','https',8443,
                    '10.1.0.0/16','POST','/exchange',1,512,2)",
            params![scope.kind, scope.binding],
        )?;
        Ok(())
    };
    assert!(
        f.sandbox
            .change_network(ID, NEW, &api, REPLACE, policy)
            .is_err()
    );
    f.change(OLD, "api.example", Allow).unwrap();
    f.change(DEV, "api.example", Allow).unwrap();
    f.change(EXTRA, "api.example", Allow).unwrap();
    let before = get(f.source(OLD)).unwrap();
    let independent = get(f.source(EXTRA)).unwrap();
    let local = get(f.source(DEV)).unwrap();
    f.sandbox
        .change_network(ID, NEW, &api, REPLACE, policy)
        .unwrap();
    assert!(before.cancelled.is_cancelled());
    independent.recheck().unwrap();
    local.recheck().unwrap();
    let url = "https://API.example.:8443/exchange/v1?q=1&q=2";
    let permitted = send(f.source(OLD), Method::POST, url).unwrap();
    assert_eq!(permitted.policy_id, Some(10));
    assert_eq!(
        permitted.limits,
        [None, None, None, None, Some(512), None, Some(2)]
    );
    assert!(permitted.http2_only);
    assert_eq!(permitted.checked.uri().query(), Some("q=1&q=2"));
    assert_eq!(
        permitted.selection().unwrap().publisher,
        f.source(NEW).publisher.as_deref()
    );
    permitted.selection().unwrap().inspect().unwrap();
    // Repeated approval leaves the tighter range and current stream intact.
    f.change(OLD, "api.example", Allow).unwrap();
    permitted.recheck().unwrap();
    for (method, uri) in [
        (Method::GET, url),
        (Method::POST, "https://api.example:8443/exchange-more"),
        (Method::POST, "http://api.example:8443/exchange"),
        (Method::POST, "https://api.example/exchange"),
        (Method::POST, API),
    ] {
        assert!(matches!(
            send(f.source(NEW), method, uri),
            Err(Denial::Error(HttpError::HttpRequestDenied))
        ));
    }
    assert!(matches!(
        send(
            f.source(OLD),
            Method::POST,
            "https://api.example:8443/exchange/%2f"
        ),
        Err(Denial::Error(HttpError::HttpRequestUriInvalid))
    ));
    f.db.execute("UPDATE package_network_policy SET max_concurrent=1", [])
        .unwrap();
    assert!(permitted.recheck().is_err());
    f.db.execute_batch(
        "INSERT INTO package_network_policy(package_name,scope,binding,domain,scheme,port,address_range)
         SELECT package_name,scope,binding,domain,scheme,port,'public' FROM package_network_policy;"
    ).unwrap();
    assert!(matches!(
        send(f.source(OLD), Method::POST, url),
        Err(Denial::Error(HttpError::HttpRequestDenied))
    ));
    f.change(NEW, "api.example", Revoke).unwrap();
    assert_eq!(f.count("policy"), 0);
}

#[test]
fn direct_ip_and_undeclared_special_policy_are_exact_independent_build_decisions() {
    let f = Fixture::new();
    let ip = Host::Ip("127.0.0.1".parse().unwrap());
    let domain = Host::Domain("extra.example".into());
    let ip_url = "http://127.0.0.1:8000/";
    let url = "http://extra.example:8000/";
    let old = f.source(OLD);
    for action in [Allow, Deny, REPLACE] {
        assert!(
            f.sandbox
                .change_network(ID, OLD, &ip, action, |_, _| Ok(()))
                .is_err()
        );
    }
    f.sandbox.change_network(ID, OLD, &ip, REPLACE, |tx, scope| {
        assert_eq!(scope.kind, "build");
        tx.execute("INSERT INTO package_network_policy(package_name,scope,binding,ip,scheme,port,address_range)
                    VALUES('agent','build',?1,'127.0.0.1','http',8000,'127.0.0.1')", [scope.binding])?;
        Ok(())
    }).unwrap();
    assert_eq!(f.count("rule"), 0);
    let direct = send(old, Method::GET, ip_url).unwrap();
    assert!(direct.selection().is_none());
    assert!(send(old, Method::GET, "http://127.0.0.1:8001/").is_err());
    assert!(send(old, Method::GET, "https://127.0.0.1:8000/").is_err());
    assert!(send(old, Method::GET, "http://127.0.0.2:8000/").is_err());
    f.change(OLD, "extra.example", Allow).unwrap();
    assert!(send(old, Method::GET, url).is_err());
    f.sandbox.change_network(ID, OLD, &domain, REPLACE, |tx, scope| {
        assert_eq!(scope.kind, "build");
        tx.execute("INSERT INTO package_network_policy(package_name,scope,binding,domain,scheme,port,address_range)
                    VALUES('agent','build',?1,'extra.example','http',8000,'127.0.0.1')", [scope.binding])?;
        Ok(())
    }).unwrap();
    let extra = send(old, Method::GET, url).unwrap();
    for v in [NEW, EXTRA, DEV] {
        assert!(matches!(
            send(f.source(v), Method::GET, ip_url),
            Err(Denial::Error(HttpError::HttpRequestDenied))
        ));
        assert!(matches!(
            send(f.source(v), Method::GET, url),
            Err(Denial::Missing)
        ));
    }
    f.sandbox
        .change_network(ID, OLD, &ip, Revoke, |_, _| Ok(()))
        .unwrap();
    assert!(direct.cancelled.is_cancelled());
    assert!(send(old, Method::GET, ip_url).is_err());
    extra.recheck().unwrap();
    f.change(OLD, "extra.example", Revoke).unwrap();
    assert!(extra.cancelled.is_cancelled());
    assert_eq!(f.count("policy"), 0);
}

#[test]
fn failed_commit_preserves_live_grant_and_revocation_clears_sensitive_bindings() {
    let f = Fixture::new();
    f.change(OLD, "api.example", Allow).unwrap();
    f.change(DEV, "api.example", Allow).unwrap();
    f.db.execute_batch(
        "INSERT INTO package_network_policy(package_name,scope,binding,domain,scheme,port,address_range)
           SELECT package_name,scope,binding,domain,'https',443,'public' FROM package_network_rule;
         INSERT INTO package_network_material(policy_id,purpose,material_ref,revision)
           SELECT id,'ca',printf('%064x',id),1 FROM package_network_policy;
         CREATE TABLE fault(name TEXT REFERENCES package(name) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_commit AFTER DELETE ON package_network_rule
           BEGIN INSERT INTO fault VALUES('absent'); END;"
    ).unwrap();
    let previous = get(f.source(OLD)).unwrap();
    let dev = get(f.source(DEV)).unwrap();
    assert!(matches!(
        f.change(NEW, "api.example", Deny),
        Err(Error::ConfigDatabase(_))
    ));
    assert_eq!(
        [f.count("rule"), f.count("policy"), f.count("material")],
        [2, 2, 2]
    );
    previous.recheck().unwrap();
    dev.recheck().unwrap();
    f.db.execute_batch("DROP TRIGGER fail_commit").unwrap();
    f.change(NEW, "api.example", Deny).unwrap();
    assert!(previous.cancelled.is_cancelled());
    assert!(dev.cancelled.is_cancelled());
    assert_eq!(
        [f.count("rule"), f.count("policy"), f.count("material")],
        [1, 0, 0]
    );
    assert!(
        !f.db
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[test]
fn untrusted_legacy_retired_or_replaced_sources_cannot_use_a_live_rule() {
    let f = Fixture::new();
    f.change(OLD, "api.example", Allow).unwrap();
    let current = f.source(OLD);
    let grant = get(current).unwrap();
    let original = current.release.clone();
    for mutation in ["legacy", "origin", "archive", "component"] {
        let mut altered = original.clone();
        match mutation {
            "legacy" => altered.network = Network::Legacy,
            "origin" => altered.origin = ReleaseOrigin::Unverified,
            "archive" => altered.package_sha256 = None,
            _ => altered.component_sha256 = None,
        }
        assert!(
            Source::new(
                f.profile.clone(),
                ID.into(),
                OLD.into(),
                altered,
                CancellationToken::new()
            )
            .is_err()
        );
    }
    for (id, version, binding) in [
        ("other.dhttp.net/agent", OLD, original.clone()),
        (ID, NEW, original.clone()),
        (ID, DEV, original.clone()),
        (ID, OLD, f.source(DEV).release.clone()),
    ] {
        let forged = Source::new(
            f.profile.clone(),
            id.into(),
            version.into(),
            binding,
            CancellationToken::new(),
        )
        .unwrap();
        assert!(matches!(
            get(&forged),
            Err(Denial::Error(HttpError::HttpRequestDenied))
        ));
    }
    assert!(matches!(
        send(current, Method::CONNECT, API),
        Err(Denial::Error(HttpError::HttpRequestMethodInvalid))
    ));
    assert!(f.change(NEW, "dhttp.net", Allow).is_err());
    assert!(f.change(NEW, "api.dhttp.net", Allow).is_err());
    f.db.execute(
        "UPDATE package_release SET component_sha256=printf('%064x',0)
        WHERE name='agent' AND version=?1",
        [OLD],
    )
    .unwrap();
    assert!(grant.recheck().is_err());
    assert!(matches!(
        get(current),
        Err(Denial::Error(HttpError::HttpRequestDenied))
    ));
    assert!(f.change(OLD, "api.example", Revoke).is_err());
    get(f.source(NEW)).unwrap();
    f.db.execute(
        "UPDATE package_release SET component_sha256=?1
        WHERE name='agent' AND version=?2",
        params![original.component_sha256, OLD],
    )
    .unwrap();
    let retained = get(f.source(NEW)).unwrap();
    let mut sandbox = f.sandbox.clone();
    sandbox.update_packages(|next| next.remove_release(ID, OLD));
    assert!(grant.cancelled.is_cancelled());
    assert!(grant.recheck().is_err());
    assert!(get(current).is_err());
    retained.recheck().unwrap();
}

#[test]
fn concurrent_admissions_cannot_miss_a_committed_revocation() {
    let f = Fixture::new();
    f.change(OLD, "api.example", Allow).unwrap();
    let first = get(f.source(OLD)).unwrap();
    let gate = std::sync::Barrier::new(9);
    std::thread::scope(|workers| {
        let calls = [OLD, NEW]
            .into_iter()
            .cycle()
            .take(8)
            .map(|version| {
                let source = f.source(version);
                let gate = &gate;
                workers.spawn(move || {
                    gate.wait();
                    get(source)
                })
            })
            .collect::<Vec<_>>();
        gate.wait();
        f.sandbox
            .change_network(
                ID,
                NEW,
                &Host::Domain("api.example".into()),
                Revoke,
                |_, _| {
                    assert!(!first.cancelled.is_cancelled());
                    Ok(())
                },
            )
            .unwrap();
        assert!(first.cancelled.is_cancelled());
        for call in calls {
            match call.join().unwrap() {
                Ok(earlier) => assert!(earlier.cancelled.is_cancelled()),
                Err(Denial::Missing) => (),
                Err(other) => panic!("unexpected failure {other:?}"),
            }
        }
    });
    f.change(OLD, "api.example", Deny).unwrap();
    f.change(NEW, "api.example", Allow).unwrap();
    get(f.source(OLD)).unwrap().recheck().unwrap();
    assert!(first.recheck().is_err());
}

#[path = "management.rs"]
mod management_tests;
