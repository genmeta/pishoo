use super::*;
use serde_json::json;

const OWNER: &str = "owner.dhttp.net";
const ALICE: &str = "alice.dhttp.net";

fn database() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    access_control::init_schema(&db).unwrap();
    db.execute_batch(include_str!("../../../src/setup/sql/identity.sql"))
        .unwrap();
    db.execute(
        "INSERT INTO contact(name,subject_id,status,created_at,updated_at)
        VALUES (?1,printf('%064x',1),'active',1,1)",
        [ALICE],
    )
    .unwrap();
    db
}

fn rule(db: &Connection, selector: &str, method: &str, path: &str, effect: &str) -> i64 {
    db.execute("INSERT INTO access_rule(grantee,method,api,effect,created_at,updated_at) VALUES(?1,?2,?3,?4,1,1)",
        [selector,method,path,effect]).unwrap();
    db.last_insert_rowid()
}

fn op(method: &str, path: &str) -> Operation {
    Operation {
        method: method.into(),
        path: path.into(),
    }
}

fn api(path: &str, label: &str) -> oas3::OpenApiV3Spec {
    serde_json::from_value(json!({
        "openapi":"3.1.0","info":{"title":label,"version":"1.0.0"},
        "paths":{(path):{"get":{"summary":label,"operationId":label,"responses":{"200":{"description":"ok"}}}}}
    })).unwrap()
}

#[test]
fn changes_ignore_translation_ids_parameter_names_and_asset_churn_but_include_ungrouped_operations()
{
    let old = api("/entry/{id}", "Read");
    let translated = api("/entry/{entry}", "读取");
    let mut changes = Changes::default();
    let id = "author.dhttp.net/suite/notes";
    let installed = json!({"has_app":true,"has_lib":true});
    changes.record(id, Some(&old), Some(&installed), Some(&translated), true);
    assert!(changes.0.is_empty());
    let added = api("/entry/{entry}/private", "Private");
    changes.record(id, Some(&old), Some(&installed), Some(&added), true);
    assert_eq!(
        changes.0[id],
        BTreeSet::from([op("GET", "/suite/notes/entry/{}/private")])
    );
    let standard = "dev.genmeta.tech.dhttp.net/std/profile";
    changes.record(
        standard,
        None,
        None,
        Some(&api("/profile/secret", "New")),
        true,
    );
    assert_eq!(
        changes.0[standard],
        BTreeSet::from([op("GET", "/std/profile/secret"), op("GET", "/app/profile")])
    );
}

#[test]
fn unavailable_old_declarations_keep_the_app_root_and_check_all_candidate_operations() {
    let installed = json!({"has_app":true,"has_lib":true});
    let id = "alice.dhttp.net/notes";
    let mut changes = Changes::default();
    changes.record(
        id,
        None,
        Some(&installed),
        Some(&api("/list", "List")),
        true,
    );
    assert_eq!(changes.0[id], BTreeSet::from([op("GET", "/notes/list")]));
    let db = Connection::open_in_memory().unwrap();
    // Missing ACL state cannot trigger an initialization or block installation.
    db.pragma_update(None, "query_only", true).unwrap();
    changes.inspect(&db, OWNER);
    assert_eq!(db.total_changes(), 0);
}

#[test]
fn evaluates_the_matching_selector_method_and_closest_resource_without_consuming_reviews() {
    let db = database();
    rule(&db, OWNER, "*", "/", "allow");
    let parent = rule(&db, ALICE, "*", "/notes", "allow");
    rule(&db, ALICE, "GET", "/notes/confidential", "deny");
    rule(&db, "**", "POST", "/notes", "review");
    let direct = rule(&db, "?", "GET", "/public", "allow");
    let unbound = rule(&db, "other.dhttp.net", "POST", "/private", "allow");
    let before = db.total_changes();
    db.pragma_update(None, "query_only", true).unwrap();
    let policies = Rules::read(&db, OWNER).unwrap();
    for (method, path, expected) in [
        ("GET", "/notes/confidential/item", None),
        ("GET", "/notes/read", Some(Coverage::Rule(parent))),
        (
            "HEAD",
            "/notes/confidential/item",
            Some(Coverage::Rule(parent)),
        ),
        ("POST", "/notes/note", None),
        ("GET", "/notes-other", None),
        ("GET", "/public", Some(Coverage::Rule(direct))),
        ("HEAD", "/public", None),
        ("DELETE", "/owner-only", None),
        ("POST", "/private/new", Some(Coverage::Unbound(unbound))),
    ] {
        assert_eq!(
            policies.coverage(&op(method, path)),
            expected,
            "{method} {path}"
        );
    }
    assert_eq!(db.total_changes(), before);
    assert!(
        !db.prepare("SELECT 1 FROM access_review")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[test]
fn template_intersection_never_turns_a_bound_rule_into_a_general_grant() {
    let db = database();
    let child = rule(&db, "*?", "GET", "/notes/one/revisions", "allow");
    rule(&db, "*?", "GET", "/notes/one/revisions/secret", "deny");
    rule(&db, "*?", "GET", "/notes/one/revisions/too/deep", "allow");
    let policies = Rules::read(&db, OWNER).unwrap();
    assert_eq!(
        policies.coverage(&op("GET", "/notes/{}/revisions/{}")),
        Some(Coverage::Rule(child))
    );
    for path in [
        "/notes/two/revisions/{}",
        "/notes/{}/revisions/secret",
        "/notes/{}/revisions-old",
        "/notes/{}",
    ] {
        assert_eq!(policies.coverage(&op("GET", path)), None, "{path}");
    }
    assert_eq!(
        policies.coverage(&op("POST", "/notes/{}/revisions/{}")),
        None
    );
}

#[test]
fn one_time_grants_must_be_live_bound_and_exact_and_remain_unspent() {
    let db = database();
    rule(&db, "**", "GET", "/notes", "review");
    for (id, sid, seconds, consumed, invalidated) in [
        (1, 1, 600, None, None),
        (2, 2, 600, None, None),
        (3, 1, -1, None, None),
        (4, 1, 600, Some(2), None),
        (5, 1, 600, None, Some(2)),
    ] {
        db.execute("INSERT INTO access_review(id,visitor,visitor_sid,method,api,stage,remember,grant_expires_at,consumed_at,invalidated_at,reason,expired_after,created_at,updated_at)
         VALUES(?1,?2,printf('%064x',?3),'GET',?4,'allowed',0,unixepoch()+?5,?6,?7,'test',unixepoch()+600,1,1)",
         rusqlite::params![id,ALICE,sid,format!("/notes/{id}"),seconds,consumed,invalidated]).unwrap();
    }
    let before = db.total_changes();
    let rules = Rules::read(&db, OWNER).unwrap();
    assert_eq!(
        rules.coverage(&op("GET", "/notes/{}")),
        Some(Coverage::Temporary(1))
    );
    for path in [
        "/notes/1/child",
        "/notes/2",
        "/notes/3",
        "/notes/4",
        "/notes/5",
    ] {
        assert_eq!(rules.coverage(&op("GET", path)), None);
    }
    assert_eq!(db.total_changes(), before);
    assert!(
        db.query_row(
            "SELECT consumed_at IS NULL FROM access_review WHERE id=1",
            [],
            |row| row.get::<_, bool>(0)
        )
        .unwrap()
    );
}

#[test]
fn existing_grants_are_reported_without_blocking_an_upgrade_or_modifying_the_policy() {
    let root = tempfile::tempdir().unwrap();
    let profile = crate::identity::IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    let signer = crate::package::tests::publisher("alice.dhttp.net", 'a');
    let id = "alice.dhttp.net/notes";
    let runtime = std::sync::Arc::new(crate::WasmRuntime::new().unwrap());
    let mut sandbox = crate::sandbox::Sandbox::new(runtime);
    let release = |version: &str, path: &str| {
        let spec = json!({
            "openapi":"3.1.0","info":{"title":"test","version":version,"description":"ACL check","license":{"name":"MIT"}},
            "x-pishoo":{"kind":"lib","publisher":"alice.dhttp.net","name":"notes"},
            "paths":{(path):{"get":{"summary":"Read","operationId":"read","responses":{"200":{"description":"ok"}}}}}
        });
        (
            id.to_owned(),
            crate::package::tests::package_fixture(
                &spec,
                include_bytes!("../../fixtures/wasi-http-read-request-then-respond.wasm"),
                BTreeMap::new(),
                &signer,
            ),
        )
    };
    crate::package::tests::install_fixture_packages(
        &profile,
        &[release("1.0.0", "/list")],
        &mut sandbox,
    )
    .unwrap();
    let broad = rule(&db, "*?", "GET", "/notes", "allow");
    rule(&db, "*?", "GET", "/notes/blocked", "deny");
    let fingerprint = || {
        db.query_row("SELECT json_group_array(json_array(id,grantee,method,api,effect,created_at,updated_at)) FROM (SELECT * FROM access_rule ORDER BY id)",[],|r|r.get::<_,String>(0)).unwrap()
    };
    let original = fingerprint();
    let before = sandbox.lib(id).unwrap().clone();
    crate::package::tests::install_fixture_packages(
        &profile,
        &[release("2.0.0", "/private")],
        &mut sandbox,
    )
    .unwrap();
    let after = sandbox.lib(id).unwrap();
    assert_eq!(after.openapi.info.version, "2.0.0");
    let mut changes = Changes::default();
    changes.record(
        id,
        Some(&before.openapi),
        Some(&json!({"has_lib":true})),
        Some(&after.openapi),
        false,
    );
    let rules = Rules::read(&db, profile.name()).unwrap();
    assert_eq!(
        rules.coverage(changes.0[id].first().unwrap()),
        Some(Coverage::Rule(broad))
    );
    assert_eq!(fingerprint(), original);
    assert!(
        !db.prepare("SELECT 1 FROM access_review")
            .unwrap()
            .exists([])
            .unwrap()
    );
}
