use super::*;
use serde_json::{Value, json};

impl Fixture {
    fn manage(&self, write: bool, body: &Value, hash: Option<&str>) -> Result<Value> {
        self.sandbox.manage_network(
            &self.profile,
            &management::Owner {
                name: self.profile.name().into(),
                subject: OWNER.into(),
            },
            write,
            &serde_json::to_vec(body).unwrap(),
            hash,
        )
    }
    fn inspect(&self, version: &str, target: Value, action: &str) -> Value {
        self.manage(
            false,
            &json!({"name":"agent","version":version,"package_sha256":self.source(version).archive,
            "target":target,"action":action}),
            None,
        )
        .unwrap()
    }
    fn domain(&self, version: &str, action: &str) -> Value {
        self.inspect(version, json!({"domain":"API.EXAMPLE."}), action)
    }
    fn commit(&self, body: &Value) -> Value {
        self.manage(true, body, None).unwrap()
    }
    fn view(&self, v: &str) -> Value {
        let c = crate::package::catalog(&self.db).unwrap();
        let r = c.registrations().find(|r| r.version.as_str() == v).unwrap();
        self.sandbox.network_summary(&self.db, r).unwrap().unwrap()
    }
}

fn conflict(result: Result<Value>) {
    assert!(matches!(
        result,
        Err(Error::PackagePolicy {
            code: "network_confirmation_stale",
            ..
        })
    ));
}

#[test]
fn selected_build_decisions_and_affected_set_are_rechecked_under_lock() {
    let f = Fixture::new();
    let allow = f.domain(NEW, "allow");
    let c = &allow["confirmation"];
    assert_eq!(c["target"], json!({"domain":"api.example"}));
    assert_eq!(c["affected"].as_array().unwrap().len(), 2);
    assert_eq!(c["scope"], "publisher");
    assert_eq!(c["current"][0]["effect"], "undecided");
    let mut forged = allow.clone();
    forged["confirmation"]["release"]["package_sha256"] = "5".repeat(64).into();
    conflict(f.manage(true, &forged, None));
    f.commit(&allow);
    conflict(f.manage(true, &allow, None));
    let old = f.domain(NEW, "revoke");
    assert_eq!(old["confirmation"]["affected"].as_array().unwrap().len(), 4);
    let dev = f.domain(DEV, "allow");
    assert_eq!(dev["confirmation"]["scope"], "build");
    assert!(
        dev["confirmation"]["release"]
            .get("publisher_subject")
            .is_none()
    );
    f.commit(&dev);
    conflict(f.manage(true, &old, None));
    assert_eq!(f.count("rule"), 2);
    let dynamic = f.domain(EXTRA, "allow");
    assert_eq!(dynamic["confirmation"]["scope"], "build");
    f.commit(&dynamic);
    let result = f.commit(&f.domain(OLD, "deny"));
    assert_eq!(result["current"][0]["effect"], "deny");
    assert_eq!(f.view(EXTRA)["decisions"][0]["effect"], "deny");
    assert_eq!(f.view(DEV)["decisions"][0]["effect"], "undecided");
    assert_eq!(f.count("rule"), 1);
    f.commit(&f.domain(OLD, "revoke"));
    assert_eq!(f.count("rule"), 0);
}

#[test]
fn a_quarantined_sibling_cannot_block_deny_or_revocation_or_hide_an_allow() {
    let f = Fixture::new();
    f.commit(&f.domain(OLD, "allow"));
    f.commit(&f.domain(DEV, "allow"));
    f.commit(&f.domain(EXTRA, "deny"));
    let pending = get(f.source(OLD)).unwrap();
    let dev = get(f.source(DEV)).unwrap();
    let before = f.domain(OLD, "revoke");
    // One unverifiable publisher release, one broken development release.
    // The latter still owns an allow that the signed review must disclose.
    f.db.execute_batch(
        "PRAGMA ignore_check_constraints=ON;
         UPDATE package_release SET signer_fp='bad' WHERE version='1.1.0';
         UPDATE package_release SET component_sha256=NULL WHERE version='1.3.0';
         PRAGMA ignore_check_constraints=OFF;",
    )
    .unwrap();
    conflict(f.manage(true, &before, None));
    assert!(!pending.cancelled.is_cancelled());
    for version in [NEW, DEV] {
        let body = json!({"name":"agent","version":version,"package_sha256":f.source(version).archive,
                         "target":{"domain":"api.example"},"action":"revoke"});
        assert_eq!(f.manage(false, &body, None).unwrap_err().status(), 403);
    }
    for action in ["allow", "replace_policies"] {
        let body = json!({"name":"agent","version":OLD,"package_sha256":f.source(OLD).archive,
                         "target":{"domain":"api.example"},"action":action});
        assert_eq!(f.manage(false, &body, None).unwrap_err().status(), 403);
    }
    let revoke = f.domain(OLD, "revoke");
    let c = &revoke["confirmation"];
    assert_eq!(c["affected"].as_array().unwrap().len(), 2);
    assert!(
        c["current"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["scope"] == "build"
                && d["binding"] == f.source(DEV).archive
                && d["effect"] == "allow")
    );
    f.db.execute("INSERT INTO package_network_policy(package_name,scope,binding,domain,scheme,port,address_range)
        VALUES('agent','build',?1,'api.example','https',8443,'public')", [&f.source(DEV).archive]).unwrap();
    conflict(f.manage(true, &revoke, None));
    assert!(!pending.cancelled.is_cancelled());
    let result = f.commit(&f.domain(OLD, "revoke"));
    assert_eq!(result["current"][0]["effect"], "undecided");
    assert_eq!(f.count("policy"), 0);
    assert_eq!(f.count("rule"), 1); // independent build deny
    assert!(pending.cancelled.is_cancelled() && dev.cancelled.is_cancelled());
    assert!(matches!(get(f.source(OLD)), Err(Denial::Missing)));
    let result = f.commit(&f.domain(OLD, "deny"));
    assert_eq!(result["current"][0]["effect"], "deny");
    assert!(matches!(
        get(f.source(OLD)),
        Err(Denial::Error(HttpError::HttpRequestDenied))
    ));
}

fn policy() -> Value {
    json!({"scheme":"https","port":8443,"address_range":"10.0.0.0/8","http2_only":true,
           "method":"POST","path_prefix":"/exchange","limits":{"max_concurrent":2},"materials":[]})
}

#[test]
fn replacement_rejects_ambiguous_or_unsafe_ranges_and_stale_scope() {
    let f = Fixture::new();
    let mut request = f.domain(NEW, "replace_policies");
    request["policies"] = json!([policy()]);
    assert_eq!(f.manage(true, &request, None).unwrap_err().status(), 403);
    f.commit(&f.domain(NEW, "allow"));
    conflict(f.manage(true, &request, None));
    let mut change = f.domain(NEW, "replace_policies");
    for (field, bad) in [
        ("method", json!("CONNECT")),
        ("port", json!(0)),
        ("path_prefix", json!("/../escape")),
        ("limits", json!({"max_concurrent":129})),
        ("limits", json!({"max_request_bytes":0})),
        ("limits", json!({"read_idle_ms":null})),
        ("limits", json!({"idle":10})),
        ("address_range", json!("127.0.0.0/8")),
        ("address_range", json!("169.254.1.2")),
        ("scheme", json!("http")),
        ("extra", json!(false)),
        (
            "materials",
            json!([{"purpose":"ca","material_ref":"1".repeat(64),"revision":1}]),
        ),
    ] {
        let mut p = policy();
        p[field] = bad;
        change["policies"] = json!([p]);
        assert!(f.manage(true, &change, None).is_err(), "{field}");
        assert_eq!(f.count("policy"), 0);
    }
    change["policies"] = json!([policy(), policy()]);
    assert_eq!(f.manage(true, &change, None).unwrap_err().status(), 400);
    change["policies"] = json!([policy()]);
    assert_eq!(
        f.commit(&change)["current"][0]["policies"],
        change["policies"]
    );
    let view = f.view(NEW);
    assert!(view["decisions"][0]["restricted"].as_bool().unwrap());
    assert!(!view.to_string().contains("exchange"));
    assert!(get(f.source(NEW)).is_err());
    let mut restore = f.domain(OLD, "replace_policies");
    restore["policies"] = json!([]);
    f.commit(&restore);
    get(f.source(NEW)).unwrap();
}

#[test]
fn exact_ip_is_only_for_its_build_and_never_a_domain_grant() {
    let f = Fixture::new();
    let target = json!({"ip":"::1"});
    let mut change = f.inspect(OLD, target.clone(), "replace_policies");
    change["policies"] = json!([]);
    assert!(f.manage(true, &change, None).is_err());
    let mut p = policy();
    p["address_range"] = "::1".into();
    change["policies"] = json!([p]);
    assert_eq!(f.commit(&change)["current"][0]["effect"], "allow");
    assert_eq!(f.count("rule"), 0);
    assert!(send(f.source(OLD), Method::POST, "https://[::1]:8443/exchange").is_ok());
    assert!(send(f.source(NEW), Method::POST, "https://[::1]:8443/exchange").is_err());
    let r = f.commit(&f.inspect(OLD, target, "revoke"));
    assert_eq!(r["current"][0]["effect"], "undecided");
}

#[test]
fn hints_are_deduplicated_bounded_and_invalidated_across_versions() {
    let f = Fixture::new();
    let source = f.source(NEW);
    for n in 0..18 {
        source.record_missing(&format!("app{n}.example"));
    }
    f.source(OLD).record_missing("api.example");
    source.record_missing("api.example");
    source.record_missing("api.example");
    let hints = f.view(NEW)["recent_denials"].clone();
    assert_eq!(hints.as_array().unwrap().len(), 15);
    assert_eq!(hints[0]["count"], 2);
    assert_eq!(hints[14]["domain"], "app4.example");
    f.commit(&f.domain(OLD, "allow"));
    assert_eq!(f.source(OLD).recent(), json!([]));
    assert_eq!(source.recent().as_array().unwrap().len(), 14);
    f.commit(&f.domain(OLD, "deny"));
    source.record_missing("api.example");
    source.record_missing("dhttp.net");
    assert_eq!(source.recent().as_array().unwrap().len(), 14);
}

#[test]
fn local_import_revision_is_checked_and_never_leaks_into_the_catalog() {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let f = Fixture::new();
    f.commit(&f.domain(OLD, "allow"));
    let mut change = f.domain(OLD, "replace_policies");
    change["policies"] = json!([policy()]);
    f.commit(&change);
    let stage = |secret: &[u8]| {
        let _store = crate::setup::network_secrets::Store::open(&f.profile, true).unwrap();
        let mut bytes = vec![1; 32];
        bytes.extend_from_slice(
            b"{\"policy\":0,\"purpose\":\"header\",\"header_name\":\"x-auth\"}\n",
        );
        bytes.extend_from_slice(secret);
        let hash = format!("{:x}", Sha256::digest(&bytes));
        let path = f
            .profile
            .join(".network-secrets")
            .join(format!("import-{hash}"));
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        hash
    };
    let current = || {
        let mut c = f.domain(OLD, "replace_policies");
        c["policies"] = c["confirmation"]["current"][0]["policies"].clone();
        c
    };
    let first = f
        .manage(true, &current(), Some(&stage(b"example-token")))
        .unwrap();
    assert_eq!(
        first["current"][0]["policies"][0]["materials"][0]["revision"],
        1
    );
    let old = current();
    let result = f.manage(true, &old, Some(&stage(b"bad\nvalue")));
    assert_eq!(result.unwrap_err().status(), 400);
    assert_eq!(current(), old);
    let rotated = f
        .manage(true, &old, Some(&stage(b"rotated-token")))
        .unwrap();
    assert_eq!(
        rotated["current"][0]["policies"][0]["materials"][0]["revision"],
        2
    );
    conflict(f.manage(true, &old, None));
    let view = f.view(NEW);
    assert_eq!(view["decisions"][0]["managed"]["managed_headers"], true);
    for field in [
        "token",
        "x-auth",
        "material_ref",
        "header_name",
        "path_prefix",
        "/exchange",
        "10.0.0.0",
        "revision",
    ] {
        assert!(!view.to_string().contains(field));
    }
    f.commit(&f.domain(OLD, "revoke"));
    assert_eq!(f.count("material"), 0);
}
