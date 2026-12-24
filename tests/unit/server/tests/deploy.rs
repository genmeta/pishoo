use super::*;
use crate::package::{DEPLOY_PATH, ReleaseOrigin, release_snapshot};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;

#[path = "deploy_binding.rs"]
mod binding;

async fn fixture() -> (tempfile::TempDir, Server, dhttp::LocalAuthority) {
    let root = tempfile::tempdir().unwrap();
    let server = server(root.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    (root, server, owner)
}

fn delegate() -> dhttp::LocalAuthority {
    crate::test_support::identity::endpoint("bob.lee")
        .local_authority()
        .unwrap()
        .unwrap()
}

fn reload(profile: &IdentityProfile) -> Sandbox {
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(profile).unwrap();
    assert!(sandbox.no_failures());
    sandbox
}

async fn read_app(server: &Server, owner: &dhttp::LocalAuthority, path: &str) -> bytes::Bytes {
    let req = request(owner, Some(owner), Method::GET, path, "");
    let response = server.router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), 200);
    axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap()
}

async fn allow(server: &Server, method: AccessMethod, path: &str, who: Grantee) {
    server
        .access
        .set_rule(method, path, Effect::Allow, who)
        .await
        .unwrap();
}

async fn revoke(server: &Server, method: AccessMethod, path: &str, who: Grantee) {
    server.access.remove_rule(method, path, who).await.unwrap();
}

async fn bind(server: &Server, caller: &dhttp::LocalAuthority, digit: &str) {
    let subject = SubjectId::parse(&digit.repeat(64)).unwrap();
    server
        .access
        .set_subject(caller.name(), subject)
        .await
        .unwrap();
}

fn archive(manifest: &Value, content: &str) -> Vec<u8> {
    let mut files = BTreeMap::from([
        (
            "manifest.toml".to_owned(),
            toml::to_string_pretty(manifest).unwrap().into_bytes(),
        ),
        ("web/index.html".to_owned(), content.as_bytes().to_vec()),
    ]);
    if let Some(path) = manifest["wasm"].as_str() {
        let package = crate::package::tests::package_component(&component(
            manifest["package"]["version"].as_str().unwrap(),
        ));
        files.insert(
            path.into(),
            crate::package::tests::runtime_fixture(&package),
        );
    }
    jade_waz::archive::write_v2(&files).unwrap()
}

fn manifest() -> Value {
    json!({"format":"waz/2", "web":"web", "dependencies":[],
        "package":{"name":"demo/hello","author":"dev.carol.test","version":"1.0.0",
        "title":"Demo","description":"Deployment test","license":"MIT","release-notes":"First build"}})
}

fn upload(caller: &dhttp::LocalAuthority, bytes: Vec<u8>) -> Request<AxumBody> {
    Request::post(DEPLOY_PATH)
        .header("accept-version", ">=0.9.5")
        .header("content-type", "application/zip")
        .header("content-length", bytes.len())
        .extension(caller.clone())
        .body(AxumBody::from(bytes))
        .unwrap()
}

async fn check(server: &Server, req: Request<AxumBody>, expected: u16) -> Value {
    let response = server.router.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let data = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    assert_eq!(status, expected, "{data:?}");
    serde_json::from_slice(&data).unwrap()
}

#[tokio::test]
async fn deploy_needs_only_a_bound_named_post_grant_and_hot_reloads() {
    let (_root, server, owner) = fixture().await;
    let caller = delegate();
    let grant = Grantee::One(caller.name().into());
    let post = AccessMethod::Specified(Method::POST);
    let mut manifest = manifest();
    let bytes = archive(&manifest, "first");
    let attempt = || upload(&caller, bytes.clone());
    check(&server, attempt(), 403).await;
    allow(&server, post.clone(), DEPLOY_PATH, Grantee::All).await;
    check(&server, attempt(), 403).await;
    let mut anonymous = request(&owner, None, Method::POST, DEPLOY_PATH, "");
    anonymous.extensions_mut().insert(Visitor::new(
        owner.name(),
        SubjectId::parse(&"a".repeat(64)).unwrap(),
    ));
    check(&server, anonymous, 403).await;
    revoke(&server, post.clone(), DEPLOY_PATH, Grantee::All).await;
    bind(&server, &caller, "a").await;
    allow(&server, post.clone(), "/std/sys", grant.clone()).await;
    check(&server, attempt(), 403).await;
    revoke(&server, post.clone(), "/std/sys", grant.clone()).await;
    allow(&server, post.clone(), DEPLOY_PATH, grant.clone()).await;
    for (method, path) in [
        (Method::GET, "/std/sys/pkg/list"),
        (Method::POST, "/std/sys/pkg/install"),
    ] {
        check(
            &server,
            request(&owner, Some(&caller), method, path, ""),
            403,
        )
        .await;
    }
    let mut indirect = attempt();
    let source = server
        .sandbox
        .read()
        .unwrap()
        .lib_at("alice.dhttp.net/echo", "1.0.0")
        .unwrap()
        .clone();
    indirect.extensions_mut().insert(source);
    check(&server, indirect, 403).await;
    let receipt = check(&server, attempt(), 200).await;
    assert_eq!(
        receipt,
        json!({"id":"dev.carol.test.dhttp.net/demo/hello","version":"1.0.0",
        "package_sha256":format!("{:x}",Sha256::digest(&bytes))})
    );
    let read = || read_app(&server, &owner, "/app/demo/hello/");
    assert_eq!(read().await, "first");
    let redeploy = upload(&caller, archive(&manifest, "second"));
    check(&server, redeploy, 200).await;
    assert_eq!(read().await, "second");
    manifest["dependencies"] = json!([{"name":"helper","version":"=2.0.0"}]);
    let mut helper = manifest.clone();
    helper["package"]["name"] = "helper".into();
    helper["dependencies"] = json!([]);
    let failed = batch(
        &caller,
        &[archive(&manifest, "bad"), archive(&helper, "old")],
    );
    assert_eq!(
        check(&server, failed, 409).await["error"],
        "dependency_version_conflict"
    );
    assert_eq!(read().await, "second");
    manifest["dependencies"] = json!([]);
    manifest["package"]["version"] = "1.1.0".into();
    check(&server, upload(&caller, archive(&manifest, "third")), 200).await;
    assert_eq!(read().await, "third");
    assert!(!server.profile.join("app/demo/hello.1.0.0").exists());
    bind(&server, &caller, "b").await;
    check(&server, attempt(), 202).await;
    revoke(&server, post, DEPLOY_PATH, grant).await;
    check(&server, attempt(), 403).await;
    assert_eq!(read().await, "third");
}

#[tokio::test]
async fn deploy_rejects_bad_archives_incompatible_hosts_and_signed_overwrites() {
    let (_root, server, owner) = fixture().await;
    let post = |manifest: &Value| upload(&owner, archive(manifest, "test"));
    for (key, value, status) in [
        ("content-type", "text/plain", 415),
        ("content-length", "1", 400),
        (
            "content-length",
            &(jade_waz::archive::WAZ_LIMIT + 1).to_string(),
            413,
        ),
        ("accept-version", ">=99", 406),
    ] {
        let mut req = post(&manifest());
        req.headers_mut().insert(key, value.parse().unwrap());
        check(&server, req, status).await;
    }
    check(&server, upload(&owner, vec![0; 128]), 400).await;
    let mut incompatible = manifest();
    incompatible["package"]["pishoo-version"] = ">=99.0.0".into();
    assert_eq!(
        check(&server, post(&incompatible), 409).await["error"],
        "host_version_too_low"
    );
    let mut signed = manifest();
    signed["signature"] = json!({"value":"invalid"});
    assert_eq!(
        check(&server, post(&signed), 422).await["error"],
        "unsigned_build_required"
    );
    let mut shadow = manifest();
    shadow["package"]["author"] = "alice".into();
    shadow["package"]["name"] = "echo".into();
    let previous = fs::read(server.profile.join("lib/echo.wasm.1.0.0")).unwrap();
    check(&server, post(&shadow), 409).await;
    assert_eq!(
        fs::read(server.profile.join("lib/echo.wasm.1.0.0")).unwrap(),
        previous
    );
    assert!(!server.profile.join("app/echo.1.0.0").exists());
    assert!(!server.profile.join("app/demo/hello.1.0.0").exists());
}

#[tokio::test]
async fn deploy_loads_fullstack_and_preserves_data_on_rebuild() {
    let (_root, server, owner) = fixture().await;
    let mut manifest = manifest();
    manifest["wasm"] = "wasm/demo/hello.wasm".into();
    let post = |m: &Value| upload(&owner, archive(m, "web"));
    check(&server, post(&manifest), 200).await;
    let data = server.profile.join(".volume/demo/hello/keep");
    fs::write(&data, "data").unwrap();
    for version in ["1.0.0", "1.1.0"] {
        manifest["package"]["version"] = version.into();
        check(&server, post(&manifest), 200).await;
        assert_eq!(fs::read_to_string(&data).unwrap(), "data");
        let sandbox = server.sandbox.read().unwrap();
        assert!(
            sandbox
                .lib_at("dev.carol.test.dhttp.net/demo/hello", version)
                .is_some()
        );
    }
    assert!(!server.profile.join("lib/demo/hello.wasm.1.0.0").exists());
    assert!(!server.profile.join("app/demo/hello.1.0.0").exists());
    assert!(
        server
            .profile
            .join("app/demo/hello.1.1.0/index.html")
            .is_file()
    );
    manifest["package"]["author"] = "dev.genmeta.tech".into();
    manifest["package"]["name"] = "std/example".into();
    manifest["wasm"] = "wasm/std/example.wasm".into();
    assert_eq!(
        check(&server, post(&manifest), 403).await["error"],
        "standard_publisher_required"
    );
}

fn batch(caller: &dhttp::LocalAuthority, archives: &[Vec<u8>]) -> Request<AxumBody> {
    let mut bytes = Vec::new();
    for archive in archives {
        jade_waz::deploy::append(&mut bytes, archive).unwrap();
    }
    let mut req = upload(caller, bytes);
    req.headers_mut().insert(
        "content-type",
        jade_waz::deploy::BATCH_TYPE.parse().unwrap(),
    );
    req
}

#[tokio::test]
async fn network_deploy_rejection_keeps_previous_files_registration_and_runtime() {
    let (_root, server, owner) = fixture().await;
    let mut root = manifest();
    check(&server, upload(&owner, archive(&root, "old")), 200).await;
    let before = release_snapshot(&server.profile).unwrap();
    root["dependencies"] = json!([{"name":"helper","version":"^1"}]);
    let mut helper = manifest();
    helper["package"]["name"] = "helper".into();
    helper["wasm"] = "wasm/helper.wasm".into();
    for (requirement, network, expected) in [
        (">=0.9.4", json!({"version":1,"domains":[]}), 400),
        (
            ">=0.9.5-alpha",
            json!({"version":1,"domains":["api.example"]}),
            400,
        ),
        (">=0.9.5", json!({"version":2,"domains":[]}), 400),
        (
            ">=99.0.0",
            json!({"version":1,"domains":["api.example"]}),
            409,
        ),
    ] {
        helper["package"]["pishoo-version"] = requirement.into();
        helper["network"] = network;
        let dep = archive(&helper, "new");
        for request in [
            upload(&owner, dep.clone()),
            batch(&owner, &[archive(&root, "replacement"), dep]),
        ] {
            let rejection = check(&server, request, expected).await;
            if expected == 409 {
                assert_eq!(rejection["error"], "host_version_too_low");
            } else {
                assert!(
                    rejection["message"].as_str().unwrap().contains("network"),
                    "{rejection}"
                );
            }
            assert_eq!(release_snapshot(&server.profile).unwrap(), before);
            assert_eq!(read_app(&server, &owner, "/app/demo/hello/").await, "old");
            assert!(!server.profile.join("lib/helper.wasm.1.0.0").exists());
            assert!(!server.profile.join("app/helper.1.0.0").exists());
        }
    }
    // The same batch succeeds once every member has a compatible signed range.
    helper["package"]["pishoo-version"] = ">=0.9.5".into();
    let dep = archive(&helper, "network");
    check(
        &server,
        batch(&owner, &[archive(&root, "replacement"), dep]),
        200,
    )
    .await;
    let cold = reload(&server.profile);
    assert!(cold.mounted_app("demo/hello/").is_some());
    let lib = cold
        .lib_at("dev.carol.test.dhttp.net/helper", "1.0.0")
        .unwrap();
    assert_eq!(
        lib.release.network,
        jade_waz::archive::Network::V1 {
            domains: vec!["api.example".into()]
        }
    );
}

#[tokio::test]
async fn cold_start_isolates_an_explicit_release_without_a_signed_host_floor() {
    let (_root, server, owner) = fixture().await;
    let mut entry = manifest();
    entry["wasm"] = "wasm/demo/hello.wasm".into();
    check(&server, upload(&owner, archive(&entry, "old")), 200).await;
    let wasm = server.profile.join("lib/demo/hello.wasm.1.0.0");
    let bytes = fs::read(&wasm).unwrap();
    let db =
        crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    assert_eq!(db.execute(
        "UPDATE package_release SET network_version=1,component_sha256=?1 WHERE name='demo/hello'",
        [format!("{:x}", Sha256::digest(&bytes))],
    ).unwrap(), 1);
    db.execute_batch(
        "INSERT INTO package_network_rule
           SELECT name,'build',package_sha256,'api.example','allow'
           FROM package_release WHERE name='demo/hello';",
    )
    .unwrap();
    let mut cold = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    cold.load_libs(&server.profile).unwrap();
    let id = "dev.carol.test.dhttp.net/demo/hello";
    assert!(cold.lib_at(id, "1.0.0").is_none());
    // The failed mount must still reserve its path against proxy fallback.
    assert!(matches!(
        cold.mounted_app("demo/hello/"),
        Some((_, _, None))
    ));
    assert!(cold.lib_at("alice.dhttp.net/echo", "1.0.0").is_some());
    assert!(
        cold.load_errors(id, "1.0.0")
            .unwrap()
            .values()
            .all(|e| e == "package_network_unsupported")
    );
    *server.sandbox.write().unwrap() = cold;
    let get = request(&owner, Some(&owner), Method::GET, "/app/demo/hello/", "");
    check(&server, get, 503).await;
    check(&server, upload(&owner, archive(&entry, "new")), 409).await;
    assert!(
        db.prepare("SELECT 1 FROM package_network_rule WHERE package_name='demo/hello'")
            .unwrap()
            .exists([])
            .unwrap()
    );
    assert_eq!(fs::read(wasm).unwrap(), bytes);
    assert_eq!(
        fs::read(server.profile.join("app/demo/hello.1.0.0/index.html")).unwrap(),
        b"old"
    );
}

#[tokio::test]
async fn deploy_local_cycle_is_atomic_and_survives_a_cold_start() {
    let (_root, server, owner) = fixture().await;
    let mut app = manifest();
    let mut helper = manifest();
    helper["package"]["name"] = "helper".into();
    helper["wasm"] = "wasm/helper.wasm".into();
    helper["dependencies"] = json!([{"name":"demo/hello","version":"^1"}]);
    let dep = archive(&helper, "helper");
    let unrelated = batch(&owner, &[archive(&app, "first"), dep.clone()]);
    check(&server, unrelated, 400).await;
    app["dependencies"] = json!([{"name":"helper","version":"^1"}]);
    let root = archive(&app, "first");
    check(&server, batch(&owner, &[root.clone(), root.clone()]), 400).await;
    let receipt = check(&server, batch(&owner, &[root.clone(), dep.clone()]), 200).await;
    assert_eq!(
        receipt["package_sha256"],
        format!("{:x}", Sha256::digest(&root))
    );
    let mut body = Vec::new();
    jade_waz::deploy::append(&mut body, &root).unwrap();
    jade_waz::deploy::append(&mut body, &dep).unwrap();
    assert_eq!(
        receipt["batch_sha256"],
        format!("{:x}", Sha256::digest(body))
    );
    let current = || release_snapshot(&server.profile).unwrap();
    let snapshot = current();
    let mut blocked = manifest();
    blocked["package"]["name"] = "blocked/asset".into();
    let mut update = app.clone();
    update["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"blocked/asset","version":"^1"}));
    fs::write(server.profile.join("app/blocked"), "occupied").unwrap();
    check(
        &server,
        batch(
            &owner,
            &[
                archive(&update, "new"),
                dep.clone(),
                archive(&blocked, "asset"),
            ],
        ),
        409,
    )
    .await;
    assert_eq!(snapshot, current());
    assert_eq!(
        fs::read(server.profile.join("app/blocked")).unwrap(),
        b"occupied"
    );
    app["package"]["version"] = "2.0.0".into();
    check(&server, batch(&owner, &[archive(&app, "bad"), dep]), 409).await;
    assert_eq!(snapshot, current());
    assert_eq!(
        fs::read(server.profile.join("app/demo/hello.1.0.0/index.html")).unwrap(),
        b"first"
    );
    let profile = server.profile.clone();
    drop(server);
    let restarted = reload(&profile);
    assert!(
        restarted
            .lib_at("dev.carol.test.dhttp.net/helper", "1.0.0")
            .is_some()
    );
    assert!(restarted.mounted_app("demo/hello/").is_some());
    assert_eq!(snapshot, release_snapshot(&profile).unwrap());
}

fn deletion(caller: &dhttp::LocalAuthority, value: Value) -> Request<AxumBody> {
    let mut req = upload(caller, serde_json::to_vec(&value).unwrap());
    *req.method_mut() = Method::DELETE;
    req.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    req
}

#[tokio::test]
async fn undeploy_requires_a_separate_delete_grant_and_the_exact_development_release() {
    let (_root, server, owner) = fixture().await;
    let caller = delegate();
    let mut app = manifest();
    app["wasm"] = "wasm/demo/hello.wasm".into();
    app["dependencies"] = json!([{"name":"palette","version":"^1"}]);
    let mut dep = manifest();
    dep["package"]["name"] = "palette".into();
    let deploy = || batch(&caller, &[archive(&app, "main"), archive(&dep, "palette")]);
    let remove = |id: &str, version: &str| deletion(&caller, json!({"id":id,"version":version}));
    let id = "dev.carol.test.dhttp.net/demo/hello";
    let palette = "dev.carol.test.dhttp.net/palette";
    let grant = Grantee::One(caller.name().into());
    let post = AccessMethod::Specified(Method::POST);
    bind(&server, &caller, "a").await;
    check(&server, remove(id, "1.0.0"), 403).await;
    allow(&server, post.clone(), DEPLOY_PATH, grant.clone()).await;
    check(&server, deploy(), 200).await;
    // A POST-only grantee cannot use DELETE or submit a JSON command via POST.
    check(&server, remove(id, "1.0.0"), 403).await;
    let mut legacy = deletion(
        &caller,
        json!({"action":"undeploy","id":id,"version":"1.0.0"}),
    );
    *legacy.method_mut() = Method::POST;
    check(&server, legacy, 415).await;
    let delete = AccessMethod::Specified(Method::DELETE);
    allow(&server, delete.clone(), DEPLOY_PATH, Grantee::All).await;
    check(&server, remove(id, "1.0.0"), 403).await;
    revoke(&server, delete.clone(), DEPLOY_PATH, Grantee::All).await;
    allow(&server, delete.clone(), DEPLOY_PATH, grant.clone()).await;
    let mut wrong = deploy();
    *wrong.method_mut() = Method::DELETE;
    check(&server, wrong, 415).await;
    // The independent DELETE grant remains valid without a POST grant.
    revoke(&server, post, DEPLOY_PATH, grant.clone()).await;
    check(&server, deploy(), 403).await;
    let data = server.profile.join(".volume/demo/hello/keep");
    fs::write(&data, "kept").unwrap();
    let before = release_snapshot(&server.profile).unwrap();
    for invalid in [
        json!({"id":id}),
        json!({"id":id,"version":"^1"}),
        json!({"id":"hello","version":"1.0.0"}),
        json!({"id":id,"version":"1.0.0","force":true}),
        json!({"action":"remove","id":id,"version":"1.0.0"}),
    ] {
        check(&server, deletion(&caller, invalid), 400).await;
    }
    check(&server, remove(id, "1.0.1"), 404).await;
    check(
        &server,
        remove("bob.lee.dhttp.net/demo/hello", "1.0.0"),
        409,
    )
    .await;
    assert_eq!(
        check(&server, remove("alice.dhttp.net/echo", "1.0.0"), 409).await["error"],
        "development_package_required"
    );
    check(&server, remove(palette, "1.0.0"), 409).await;
    check(
        &server,
        request(
            &owner,
            Some(&caller),
            Method::DELETE,
            "/std/sys/pkg/demo/hello",
            "",
        ),
        403,
    )
    .await;
    assert_eq!(before, release_snapshot(&server.profile).unwrap());
    assert_eq!(
        check(&server, remove(id, "1.0.0"), 200).await,
        json!({"id":id,"version":"1.0.0","removed":true,"data_retained":true})
    );
    assert!(server.sandbox.read().unwrap().lib(id).is_none());
    assert!(!server.profile.join("app/demo/hello.1.0.0").exists());
    assert!(!server.profile.join("lib/demo/hello.wasm.1.0.0").exists());
    assert!(
        server
            .profile
            .join("app/palette.1.0.0/index.html")
            .is_file()
    );
    assert_eq!(fs::read(&data).unwrap(), b"kept");
    check(&server, remove(id, "1.0.0"), 404).await;
    revoke(&server, delete, DEPLOY_PATH, grant).await;
    check(&server, remove(palette, "1.0.0"), 403).await;
    assert!(
        server
            .profile
            .join("app/palette.1.0.0/index.html")
            .is_file()
    );
}

#[tokio::test]
#[ignore = "run via integration/database/verify_wasm.py with candidate WAZ files"]
async fn deploy_database_candidates() {
    let dir = std::path::PathBuf::from(std::env::var_os("PISHOO_DATABASE_TEST_WAZS").unwrap());
    let expected: Value =
        serde_json::from_slice(&fs::read(dir.join("expected.json")).unwrap()).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let server = server_fixture(temp.path(), "dev.genmeta.tech", false).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let waz = |name: &str| fs::read(dir.join(format!("{name}.waz"))).unwrap();
    // Profile is shared. Message and Group depend on each other.
    check(&server, upload(&owner, waz("profile")), 200).await;
    check(&server, batch(&owner, &[waz("message"), waz("group")]), 200).await;
    for name in ["calendar", "journal", "medical", "checkup"] {
        check(&server, upload(&owner, waz(name)), 200).await;
    }
    let profile = server.profile.clone();
    drop(server);
    let cold = reload(&profile);
    let catalog = release_snapshot(&profile).unwrap();
    let mut actual = json!({});
    for release in catalog.registrations() {
        let version = release.version.as_str();
        assert!(
            cold.lib_at(&release.id, version).is_some(),
            "{}",
            release.id
        );
        assert!(release.author_owner_hash.is_none());
        actual[&release.name] = json!([version, release.display.db_lib_versions]);
    }
    assert_eq!(
        catalog.registrations().count(),
        expected.as_object().unwrap().len()
    );
    assert_eq!(actual, expected);
    println!("Reloaded database candidates: {actual}");
}

fn store_notes(server: &Server, version: &str, compat: Option<&str>) -> crate::Result<()> {
    let mut wasm =
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm").to_vec();
    if let Some(req) = compat {
        let key = b"pishoo:db-lib-versions";
        wasm.extend([0, (1 + key.len() + req.len()) as u8, key.len() as u8]);
        wasm.extend(key);
        wasm.extend(req.as_bytes());
    }
    let doc = json!({
        "openapi":"3.1.0","info":{"title":"Notes","version":version,
            "description":"Signed notes","license":{"name":"MIT"}},
        "x-pishoo":{"publisher":"alice.dhttp.net","name":"notes","dependencies":[]},
        "paths":{}
    });
    let bytes = crate::package::tests::package_fixture(
        &doc,
        &wasm,
        BTreeMap::from([("index.html".into(), version.as_bytes().to_vec())]),
        &crate::package::tests::publisher("alice.dhttp.net", 'a'),
    );
    crate::package::tests::install_fixture_packages(
        &server.profile,
        &[("alice.dhttp.net/notes".into(), bytes)],
        &mut server.sandbox.write().unwrap(),
    )
}

fn notes(version: &str, text: &str) -> Vec<u8> {
    let mut m = manifest();
    m["package"]["author"] = "alice".into();
    m["package"]["name"] = "notes".into();
    m["package"]["version"] = version.into();
    m["wasm"] = "wasm/notes.wasm".into();
    archive(&m, text)
}

#[tokio::test]
async fn coexist_redeploy_restart_and_restore_preserve_the_selected_store_release() {
    let (_root, server, owner) = fixture().await;
    let id = "alice.dhttp.net/notes";
    // Intentionally select a release that is neither the newest nor the oldest.
    for version in ["1.0.0", "1.9.0", "1.2.0"] {
        store_notes(&server, version, None).unwrap();
    }
    let details = || {
        let req = request(
            &owner,
            Some(&owner),
            Method::GET,
            "/std/sys/pkg/notes?versions=all",
            "",
        );
        check(&server, req, 200)
    };
    let original = details().await;
    assert_eq!(original["default_version"], "1.2.0");
    let before = release_snapshot(&server.profile).unwrap();
    let db = server.profile.join(".volume/notes/keep");
    fs::write(&db, b"original").unwrap();
    let post = |version: &str, text: &str| upload(&owner, notes(version, text));
    let uninstall = |version: &str| deletion(&owner, json!({"id":id,"version":version}));
    let read = || read_app(&server, &owner, "/app/notes/");
    assert_eq!(read().await, "1.2.0");
    for (version, text) in [
        ("1.3.0", "first"),
        ("1.3.0", "changed"),
        ("1.1.0", "replacement"),
    ] {
        let receipt = check(&server, post(version, text), 200).await;
        assert_eq!(read().await, text);
        let info = details().await;
        assert_eq!(info["default_version"], version);
        assert_eq!(info["store_default_version"], "1.2.0");
        let versions = info["versions"].as_array().unwrap();
        assert_eq!(versions.len(), 4);
        let dev = versions.iter().find(|v| v["version"] == version).unwrap();
        assert_eq!(dev["development"], true);
        assert_eq!(dev["package_sha256"], receipt["package_sha256"]);
        assert!(dev.get("author_owner_hash").is_none());
        assert!(dev.get("signer_leaf_fingerprint_sha256").is_none());
        for signed in original["versions"].as_array().unwrap() {
            assert!(versions.contains(signed));
        }
        let list = crate::package::installed_packages(&server.profile, Some(id)).unwrap();
        assert_eq!(list["version"], version);
        assert_eq!(list["development"], true);
        assert_eq!(fs::read(&db).unwrap(), b"original");
        let sandbox = server.sandbox.read().unwrap();
        assert_eq!(sandbox.lib(id).unwrap().openapi.info.version, version);
        assert_eq!(
            sandbox.lib(id).unwrap().release.origin,
            ReleaseOrigin::Development
        );
        assert!(matches!(
            sandbox.lib_at(id, "1.2.0").unwrap().release.origin,
            ReleaseOrigin::Store { .. }
        ));
    }
    assert!(!server.profile.join("app/notes.1.3.0").exists());
    assert!(!server.profile.join("lib/notes.wasm.1.3.0").exists());
    let cold = reload(&server.profile);
    assert_eq!(cold.app(id).unwrap().0, "1.1.0");
    assert_eq!(cold.lib(id).unwrap().openapi.info.version, "1.1.0");
    assert_eq!(
        cold.lib(id).unwrap().release.origin,
        ReleaseOrigin::Development
    );
    *server.sandbox.write().unwrap() = cold;
    let deployed = details().await;
    for version in ["1.0.0", "1.2.0", "1.9.0"] {
        assert_eq!(
            check(&server, post(version, "collision"), 409).await["error"],
            "package_version_conflict"
        );
        assert_eq!(
            check(&server, uninstall(version), 409).await["error"],
            "development_package_required"
        );
    }
    let mut other = manifest();
    other["package"]["name"] = "notes".into();
    other["package"]["version"] = "1.4.0".into();
    assert_eq!(
        check(&server, upload(&owner, archive(&other, "wrong")), 409).await["error"],
        "publisher_ownership_conflict"
    );
    assert!(store_notes(&server, "1.1.0", None).is_err());
    assert_eq!(details().await, deployed);
    assert_eq!(read().await, "replacement");
    // An unavailable saved default must not silently fall back to the newest.
    let saved = server.profile.join("lib/notes.wasm.1.2.0");
    let moved = server.profile.join("lib/offline");
    fs::rename(&saved, &moved).unwrap();
    assert_eq!(
        check(&server, uninstall("1.1.0"), 503).await["error"],
        "package_load_failed"
    );
    assert_eq!(read().await, "replacement");
    assert_eq!(details().await, deployed);
    fs::rename(&moved, &saved).unwrap();
    // Restoring the file changes its ctime. Revalidate it as the running host does.
    server
        .sandbox
        .write()
        .unwrap()
        .refresh_packages(&server.profile)
        .unwrap();
    fs::write(&db, b"new data").unwrap();
    check(&server, uninstall("1.1.0"), 200).await;
    assert_eq!(read().await, "1.2.0");
    assert_eq!(details().await, original);
    assert_eq!(release_snapshot(&server.profile).unwrap(), before);
    assert_eq!(fs::read(&db).unwrap(), b"new data");
    let cold = reload(&server.profile);
    assert_eq!(cold.app(id).unwrap().0, "1.2.0");
    assert_eq!(cold.lib(id).unwrap().openapi.info.version, "1.2.0");
    assert!(cold.lib_at(id, "1.1.0").is_none());
}

#[tokio::test]
async fn coexist_rejects_incompatible_development_build_without_touching_the_volume() {
    let (_root, server, owner) = fixture().await;
    store_notes(&server, "1.0.0", Some("^1")).unwrap();
    check(&server, upload(&owner, notes("1.1.0", "first")), 200).await;
    let before = release_snapshot(&server.profile).unwrap();
    let db = server.profile.join(".volume/notes/database");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE note(id); INSERT INTO note VALUES (7); PRAGMA user_version=9;")
        .unwrap();
    let data = fs::read(&db).unwrap();
    let conflict = check(&server, upload(&owner, notes("2.0.0", "bad")), 409).await;
    assert!(
        conflict["message"]
            .as_str()
            .unwrap()
            .contains("shared database"),
        "{conflict}"
    );
    assert_eq!(before, release_snapshot(&server.profile).unwrap());
    assert_eq!(fs::read(&db).unwrap(), data);
    assert!(!server.profile.join("lib/notes.wasm.2.0.0").exists());
    assert_eq!(
        fs::read(server.profile.join("app/notes.1.1.0/index.html")).unwrap(),
        b"first"
    );
}

#[tokio::test]
async fn uninstall_prunes_only_obsolete_publisher_rules_before_unbinding_the_author() {
    let (_root, server, owner) = fixture().await;
    store_notes(&server, "1.0.0", None).unwrap();
    store_notes(&server, "1.1.0", None).unwrap();
    check(&server, upload(&owner, notes("1.2.0", "local")), 200).await;
    let mut db =
        crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    // Seed v6 records without enabling explicit packages in the deployment path.
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    for version in ["1.0.0", "1.1.0"] {
        let wasm = fs::read(server.profile.join(format!("lib/notes.wasm.{version}"))).unwrap();
        tx.execute(
            "UPDATE package_release SET network_version=1,component_sha256=?1
             WHERE name='notes' AND version=?2",
            rusqlite::params![format!("{:x}", Sha256::digest(wasm)), version],
        )
        .unwrap();
    }
    tx.execute_batch(
        "INSERT INTO package_network_domain VALUES
           ('notes','1.0.0','old.example'),('notes','1.0.0','shared.example'),
           ('notes','1.1.0','shared.example');
         INSERT INTO package_network_rule
           SELECT DISTINCT name,'publisher',author_subject,domain,'allow'
           FROM package JOIN package_network_domain ON name=package_name WHERE name='notes';
         INSERT INTO package_network_rule
           SELECT name,'publisher',author_subject,'denied.example','deny'
           FROM package WHERE name='notes';
         INSERT INTO package_network_policy(package_name,scope,binding,domain,scheme,port,address_range)
           SELECT package_name,scope,binding,domain,'https',443,'public'
           FROM package_network_rule WHERE package_name='notes' AND effect='allow';",
    )
    .unwrap();
    let store = crate::setup::network_secrets::Store::open(&server.profile, true).unwrap();
    let pending = ["old.example", "shared.example"].map(|domain| {
        let file = store.stage(domain.as_bytes(), b"test-only-token").unwrap();
        let inserted = tx
            .execute(
                "INSERT INTO package_network_material(policy_id,purpose,header_name,material_ref,revision)
                 SELECT id,'header','x-service-key',?1,1 FROM package_network_policy
                 WHERE package_name='notes' AND domain=?2",
                [file.id(), domain],
            )
            .unwrap();
        assert_eq!(inserted, 1);
        file
    });
    tx.commit().unwrap();
    let [old, shared] = pending.map(|file| {
        let path = server.profile.join(".network-secrets").join(file.id());
        file.commit();
        assert!(path.is_file());
        path
    });
    let rules = || {
        db.prepare(
            "SELECT domain FROM package_network_rule WHERE package_name='notes' ORDER BY domain",
        )
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    };
    let remove = |version: &str| {
        request(
            &owner,
            Some(&owner),
            Method::DELETE,
            "/std/sys/pkg",
            &json!({"packages":[{"id":"alice.dhttp.net/notes","version":version}]}).to_string(),
        )
    };
    assert_eq!(rules(), ["denied.example", "old.example", "shared.example"]);
    for version in ["1.0.0", "1.1.0"] {
        let response = server
            .router
            .clone()
            .oneshot(remove(version))
            .await
            .unwrap();
        assert_eq!(response.status(), 204);
        if version == "1.0.0" {
            assert_eq!(rules(), ["denied.example", "shared.example"]);
            assert!(!old.try_exists().unwrap());
            assert!(shared.is_file());
        }
    }
    assert!(rules().is_empty());
    assert!(!shared.try_exists().unwrap());
    assert!(
        db.prepare("SELECT 1 FROM package WHERE name='notes' AND author_subject IS NULL AND default_version='1.2.0'")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[tokio::test]
async fn coexist_store_can_arrive_after_deploy_and_be_removed_separately() {
    let (_root, server, owner) = fixture().await;
    let id = "alice.dhttp.net/notes";
    check(&server, upload(&owner, notes("1.1.0", "first")), 200).await;
    assert!(store_notes(&server, "1.1.0", None).is_err());
    store_notes(&server, "1.0.0", None).unwrap();
    assert_eq!(server.sandbox.read().unwrap().app(id).unwrap().0, "1.1.0");
    let remove = request(
        &owner,
        Some(&owner),
        Method::DELETE,
        "/std/sys/pkg",
        &json!({"packages":[{"id":id,"version":"1.0.0"}]}).to_string(),
    );
    let response = server.router.clone().oneshot(remove).await.unwrap();
    assert_eq!(response.status(), 204);
    let cold = reload(&server.profile);
    assert_eq!(
        cold.lib(id).unwrap().release.origin,
        ReleaseOrigin::Development
    );
    assert!(cold.lib_at(id, "1.0.0").is_none());
    check(
        &server,
        deletion(&owner, json!({"id":id,"version":"1.1.0"})),
        200,
    )
    .await;
    assert!(server.sandbox.read().unwrap().app(id).is_none());
}

#[tokio::test]
async fn coexist_legacy_bound_version_without_digest_never_becomes_a_development_package() {
    let (_root, server, owner) = fixture().await;
    let id = "alice.dhttp.net/notes";
    store_notes(&server, "1.0.0", None).unwrap();
    store_notes(&server, "1.2.0", None).unwrap();
    let db =
        crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    db.execute("UPDATE package_release SET package_sha256=NULL, signer_fp=NULL WHERE name='notes' AND version='1.0.0'",[]).unwrap();
    let before = release_snapshot(&server.profile).unwrap();
    assert!(
        before
            .registrations()
            .filter(|entry| entry.id == id)
            .all(|entry| entry.has_bound_publisher())
    );
    check(&server, upload(&owner, notes("1.3.0", "local")), 200).await;
    let remove = |version: &str| deletion(&owner, json!({"id":id,"version":version}));
    check(&server, remove("1.0.0"), 409).await;
    check(&server, remove("1.3.0"), 200).await;
    assert_eq!(before, release_snapshot(&server.profile).unwrap());
}
