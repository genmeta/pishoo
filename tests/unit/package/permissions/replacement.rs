use std::{collections::BTreeSet, fs, path::PathBuf};

use super::*;
use crate::sandbox::host::{
    bindings::pishoo::host::identity::Caller,
    credentials::{Failure, Purpose},
};
use http::HeaderMap;

const URL: &str = "https://api.example/exchange/v2";
const PATH: &str = "/exchange/v2";

fn edit(f: &Fixture, sql: &str) -> Result<()> {
    f.sandbox.change_network(
        ID,
        NEW,
        &Host::Domain("api.example".into()),
        REPLACE,
        |tx, _| Ok(tx.execute_batch(sql)?),
    )
}

fn bound() -> Fixture {
    let f = Fixture::new();
    f.change(OLD, "api.example", Allow).unwrap();
    edit(&f,
        "INSERT INTO package_network_policy(id,package_name,scope,binding,domain,scheme,port,address_range,method,path_prefix)
         SELECT 1,package_name,scope,binding,domain,'https',443,'public','POST','/exchange'
         FROM package_network_rule;"
    ).unwrap();
    let grant = send(f.source(OLD), Method::POST, URL).unwrap();
    let target = grant.selection().unwrap();
    target
        .change(
            &target.inspect().unwrap(),
            Purpose::Header("x-service-key".parse().unwrap()),
            Some(b"test-only-key"),
        )
        .unwrap();
    f
}

fn files(f: &Fixture) -> BTreeSet<PathBuf> {
    fs::read_dir(f.profile.join(".network-secrets"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}

fn revision(f: &Fixture) -> i64 {
    f.db.query_row("SELECT revision FROM package_network_material", [], |r| {
        r.get(0)
    })
    .unwrap()
}

#[test]
fn confirmed_edits_rebind_every_restriction_but_limits_only_invalidate_snapshots() {
    let f = bound();
    let caller = &Caller::Anonymous;
    let mut method = Method::POST;
    for (index, assignment) in [
        "max_request_bytes=1024",
        "path_prefix='/exchange/v2'",
        "address_range='192.0.2.1'",
        "http2_only=1",
        "method='PUT'",
    ]
    .into_iter()
    .enumerate()
    {
        let old = files(&f);
        let grant = send(f.source(OLD), method.clone(), URL).unwrap();
        let target = grant.selection().unwrap();
        let prepared = target
            .prepare(caller, &method, PATH, &HeaderMap::new())
            .unwrap();
        edit(
            &f,
            &format!("UPDATE package_network_policy SET {assignment} WHERE id=1"),
        )
        .unwrap();
        assert!(grant.cancelled.is_cancelled());
        assert_eq!(
            prepared.recheck(&target, caller, &method, PATH),
            Err(Failure::Denied)
        );
        assert_eq!(files(&f).len(), 1);
        assert_eq!(old == files(&f), index == 0);
        assert_eq!(revision(&f), index as i64 + 1);
        if assignment == "method='PUT'" {
            method = Method::PUT;
        }
        let mut fields = HeaderMap::new();
        let fresh = send(f.source(OLD), method.clone(), URL).unwrap();
        let selected = fresh.selection().unwrap();
        selected
            .prepare(caller, &method, PATH, &fields)
            .unwrap()
            .inject_after_tls(&selected, caller, &method, PATH, &mut fields)
            .unwrap();
        assert_eq!(fields["x-service-key"], "test-only-key");
    }

    let original = files(&f);
    let id: String =
        f.db.query_row(
            "SELECT material_ref FROM package_network_material",
            [],
            |r| r.get(0),
        )
        .unwrap();
    edit(&f, &format!(
        "DELETE FROM package_network_policy WHERE id=1;
         INSERT INTO package_network_policy(id,package_name,scope,binding,domain,scheme,port,
                address_range,method,path_prefix,http2_only,max_request_bytes)
         SELECT 3,package_name,scope,binding,domain,'https',443,'192.0.2.1','PUT','/exchange/v2',1,1024
         FROM package_network_rule;
         INSERT INTO package_network_material VALUES(3,'header','x-service-key','{id}',5);"
    )).unwrap();
    assert!(files(&f).is_disjoint(&original));
    assert_eq!(revision(&f), 6);
    let grant = send(f.source(NEW), method.clone(), URL).unwrap();
    let rebuilt = grant.selection().unwrap();
    assert_eq!(rebuilt.policy_id, 3);
    assert!(
        rebuilt
            .prepare(caller, &method, PATH, &HeaderMap::new())
            .is_ok()
    );
    assert!(matches!(
        rebuilt.prepare(caller, &method, "/exchange", &HeaderMap::new()),
        Err(Failure::Denied)
    ));
    // A direct database edit still cannot widen a bound policy.
    f.db.execute_batch("UPDATE package_network_policy SET path_prefix=NULL WHERE id=3")
        .unwrap();
    assert!(matches!(
        rebuilt.prepare(caller, &method, "/other", &HeaderMap::new()),
        Err(Failure::Unavailable)
    ));
}

#[test]
fn replacement_refuses_transfers_and_rolls_back_all_files_on_commit_failure() {
    let f = bound();
    let grant = send(f.source(NEW), Method::POST, URL).unwrap();
    let target = grant.selection().unwrap();
    let confirmed = target
        .change(
            &target.inspect().unwrap(),
            Purpose::Header("x-other".parse().unwrap()),
            Some(b"second"),
        )
        .unwrap();
    let original = files(&f);
    assert_eq!(original.len(), 2);
    for sql in [
        "UPDATE package_network_policy SET port=8443 WHERE id=1",
        "UPDATE package_network_material SET header_name='x-copy' WHERE header_name='x-service-key'",
        "UPDATE package_network_material SET revision=revision+1",
        "UPDATE package_network_material SET material_ref=printf('%064x',99) WHERE header_name='x-other'",
    ] {
        assert!(matches!(
            edit(&f, sql),
            Err(Error::PackagePolicy {
                code: "network_material_denied",
                ..
            })
        ));
    }
    f.db.execute_batch(
        "CREATE TABLE fault (name TEXT REFERENCES package(name) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_commit AFTER UPDATE ON package_network_material
         BEGIN INSERT INTO fault VALUES('absent'); END;",
    )
    .unwrap();
    assert!(matches!(
        edit(
            &f,
            "UPDATE package_network_policy SET http2_only=1 WHERE id=1"
        ),
        Err(Error::PackagePolicy {
            code: "network_material_unavailable",
            ..
        })
    ));
    assert_eq!(files(&f), original);
    assert!(target.inspect().unwrap() == confirmed);
    grant.recheck().unwrap();
    assert!(
        target
            .prepare(&Caller::Anonymous, &Method::POST, PATH, &HeaderMap::new())
            .is_ok()
    );
    f.change(OLD, "api.example", Revoke).unwrap();
    assert!(files(&f).is_empty());
    assert!(grant.cancelled.is_cancelled());
}
