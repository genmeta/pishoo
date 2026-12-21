use super::*;
use crate::package::DEPLOY_PATH;
use serde_json::Value;
use sha2::{Digest, Sha256};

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

async fn check(server: &Server, req: Request<AxumBody>, expected: StatusCode) -> Value {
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
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let caller = crate::test_support::identity::endpoint("bob.lee")
        .local_authority()
        .unwrap()
        .unwrap();
    let grant = Grantee::One(caller.name().into());
    let post = AccessMethod::Specified(Method::POST);
    let mut manifest = manifest();
    let bytes = archive(&manifest, "first");
    let attempt = || upload(&caller, bytes.clone());
    check(&server, attempt(), StatusCode::FORBIDDEN).await;
    server
        .access
        .set_rule(post.clone(), DEPLOY_PATH, Effect::Allow, Grantee::All)
        .await
        .unwrap();
    check(&server, attempt(), StatusCode::FORBIDDEN).await;
    let mut anonymous = request(&owner, None, Method::POST, DEPLOY_PATH, "");
    anonymous.extensions_mut().insert(Visitor::new(
        owner.name(),
        SubjectId::parse(&"a".repeat(64)).unwrap(),
    ));
    check(&server, anonymous, StatusCode::FORBIDDEN).await;
    server
        .access
        .remove_rule(post.clone(), DEPLOY_PATH, Grantee::All)
        .await
        .unwrap();
    server
        .access
        .set_subject(caller.name(), SubjectId::parse(&"a".repeat(64)).unwrap())
        .await
        .unwrap();
    server
        .access
        .set_rule(post.clone(), "/std/sys", Effect::Allow, grant.clone())
        .await
        .unwrap();
    check(&server, attempt(), StatusCode::FORBIDDEN).await;
    server
        .access
        .remove_rule(post.clone(), "/std/sys", grant.clone())
        .await
        .unwrap();
    server
        .access
        .set_rule(post.clone(), DEPLOY_PATH, Effect::Allow, grant.clone())
        .await
        .unwrap();
    for (method, path) in [
        (Method::GET, "/std/sys/pkg/list"),
        (Method::POST, "/std/sys/pkg/install"),
    ] {
        check(
            &server,
            request(&owner, Some(&caller), method, path, ""),
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    let mut indirect = attempt();
    indirect.extensions_mut().insert(
        server
            .sandbox
            .read()
            .unwrap()
            .lib_at("alice.dhttp.net/echo", "1.0.0")
            .unwrap()
            .clone(),
    );
    check(&server, indirect, StatusCode::FORBIDDEN).await;
    let receipt = check(&server, attempt(), StatusCode::OK).await;
    assert_eq!(
        receipt,
        json!({"id":"dev.carol.test.dhttp.net/demo/hello","version":"1.0.0",
        "package_sha256":format!("{:x}",Sha256::digest(&bytes))})
    );
    let read = || async {
        let response = server
            .router
            .clone()
            .oneshot(request(
                &owner,
                Some(&owner),
                Method::GET,
                "/app/demo/hello/",
                "",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap()
    };
    assert_eq!(read().await, "first");
    let redeploy = upload(&caller, archive(&manifest, "second"));
    check(&server, redeploy, StatusCode::OK).await;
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
        check(&server, failed, StatusCode::CONFLICT).await["error"],
        "dependency_version_conflict"
    );
    assert_eq!(read().await, "second");
    manifest["dependencies"] = json!([]);
    manifest["package"]["version"] = "1.1.0".into();
    check(
        &server,
        upload(&caller, archive(&manifest, "third")),
        StatusCode::OK,
    )
    .await;
    assert_eq!(read().await, "third");
    assert!(!server.profile.join("app/demo/hello.1.0.0").exists());
    server
        .access
        .set_subject(caller.name(), SubjectId::parse(&"b".repeat(64)).unwrap())
        .await
        .unwrap();
    check(&server, attempt(), StatusCode::ACCEPTED).await;
    server
        .access
        .remove_rule(post, DEPLOY_PATH, grant)
        .await
        .unwrap();
    check(&server, attempt(), StatusCode::FORBIDDEN).await;
    assert_eq!(read().await, "third");
}

#[tokio::test]
async fn deploy_rejects_bad_archives_incompatible_hosts_and_signed_overwrites() {
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let post = |manifest: &Value| upload(&owner, archive(manifest, "test"));
    let mut wrong_type = post(&manifest());
    wrong_type
        .headers_mut()
        .insert("content-type", "text/plain".parse().unwrap());
    check(&server, wrong_type, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
    let mut truncated = post(&manifest());
    truncated
        .headers_mut()
        .insert("content-length", "1".parse().unwrap());
    check(&server, truncated, StatusCode::BAD_REQUEST).await;
    check(
        &server,
        upload(&owner, vec![0; 128]),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let mut big = post(&manifest());
    big.headers_mut()
        .insert("content-length", (jade_waz::archive::WAZ_LIMIT + 1).into());
    check(&server, big, StatusCode::PAYLOAD_TOO_LARGE).await;
    let mut wrong = post(&manifest());
    wrong
        .headers_mut()
        .insert("accept-version", ">=99".parse().unwrap());
    check(&server, wrong, StatusCode::NOT_ACCEPTABLE).await;
    let mut incompatible = manifest();
    incompatible["package"]["pishoo-version"] = ">=99.0.0".into();
    assert_eq!(
        check(&server, post(&incompatible), StatusCode::CONFLICT).await["error"],
        "host_version_too_low"
    );
    let mut signed = manifest();
    signed["signature"] = json!({"value":"invalid"});
    assert_eq!(
        check(&server, post(&signed), StatusCode::UNPROCESSABLE_ENTITY).await["error"],
        "unsigned_build_required"
    );
    let mut shadow = manifest();
    shadow["package"]["author"] = "alice".into();
    shadow["package"]["name"] = "echo".into();
    let previous = std::fs::read(server.profile.join("lib/echo.wasm.1.0.0")).unwrap();
    check(&server, post(&shadow), StatusCode::CONFLICT).await;
    assert_eq!(
        std::fs::read(server.profile.join("lib/echo.wasm.1.0.0")).unwrap(),
        previous
    );
    assert!(!server.profile.join("app/echo.1.0.0").exists());
    assert!(!server.profile.join("app/demo/hello.1.0.0").exists());
}

#[tokio::test]
async fn deploy_loads_fullstack_and_preserves_data_on_rebuild() {
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let mut manifest = manifest();
    manifest["wasm"] = "wasm/demo/hello.wasm".into();
    let post = |m: &Value| upload(&owner, archive(m, "web"));
    check(&server, post(&manifest), StatusCode::OK).await;
    let data = server.profile.join(".volume/demo/hello/keep");
    std::fs::write(&data, "data").unwrap();
    check(&server, post(&manifest), StatusCode::OK).await;
    assert_eq!(std::fs::read_to_string(&data).unwrap(), "data");
    assert!(
        server
            .sandbox
            .read()
            .unwrap()
            .lib_at("dev.carol.test.dhttp.net/demo/hello", "1.0.0")
            .is_some()
    );
    manifest["package"]["version"] = "1.1.0".into();
    check(&server, post(&manifest), StatusCode::OK).await;
    assert_eq!(std::fs::read_to_string(&data).unwrap(), "data");
    assert!(!server.profile.join("lib/demo/hello.wasm.1.0.0").exists());
    assert!(!server.profile.join("app/demo/hello.1.0.0").exists());
    assert!(
        server
            .profile
            .join("app/demo/hello.1.1.0/index.html")
            .is_file()
    );
    assert!(
        server
            .sandbox
            .read()
            .unwrap()
            .lib_at("dev.carol.test.dhttp.net/demo/hello", "1.1.0")
            .is_some()
    );
    manifest["package"]["author"] = "dev.genmeta.tech".into();
    manifest["package"]["name"] = "std/example".into();
    manifest["wasm"] = "wasm/std/example.wasm".into();
    assert_eq!(
        check(&server, post(&manifest), StatusCode::FORBIDDEN).await["error"],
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
async fn deploy_local_cycle_is_atomic_and_survives_a_cold_start() {
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let mut app = manifest();
    let mut helper = manifest();
    helper["package"]["name"] = "helper".into();
    helper["wasm"] = "wasm/helper.wasm".into();
    helper["dependencies"] = json!([{"name":"demo/hello","version":"^1"}]);
    let dep = archive(&helper, "helper");
    let unrelated = batch(&owner, &[archive(&app, "first"), dep.clone()]);
    check(&server, unrelated, StatusCode::BAD_REQUEST).await;
    app["dependencies"] = json!([{"name":"helper","version":"^1"}]);
    let root = archive(&app, "first");
    check(
        &server,
        batch(&owner, &[root.clone(), root.clone()]),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let receipt = check(
        &server,
        batch(&owner, &[root.clone(), dep.clone()]),
        StatusCode::OK,
    )
    .await;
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
    let snapshot = crate::package::release_snapshot(&server.profile).unwrap();
    let current = || crate::package::release_snapshot(&server.profile).unwrap();
    let mut blocked = manifest();
    blocked["package"]["name"] = "blocked/asset".into();
    let mut update = app.clone();
    update["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"blocked/asset","version":"^1"}));
    std::fs::write(server.profile.join("app/blocked"), "occupied").unwrap();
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
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(snapshot, current());
    assert_eq!(
        std::fs::read(server.profile.join("app/blocked")).unwrap(),
        b"occupied"
    );
    app["package"]["version"] = "2.0.0".into();
    check(
        &server,
        batch(&owner, &[archive(&app, "bad"), dep]),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(snapshot, current());
    assert_eq!(
        std::fs::read(server.profile.join("app/demo/hello.1.0.0/index.html")).unwrap(),
        b"first"
    );
    let profile = server.profile.clone();
    drop(server);
    let mut restarted = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    restarted.load_libs(&profile).unwrap();
    assert!(
        restarted
            .lib_at("dev.carol.test.dhttp.net/helper", "1.0.0")
            .is_some()
    );
    assert!(restarted.mounted_app("demo/hello/").is_some());
    assert_eq!(
        snapshot,
        crate::package::release_snapshot(&profile).unwrap()
    );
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
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let caller = crate::test_support::identity::endpoint("bob.lee")
        .local_authority()
        .unwrap()
        .unwrap();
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
    server
        .access
        .set_subject(caller.name(), SubjectId::parse(&"a".repeat(64)).unwrap())
        .await
        .unwrap();
    check(&server, remove(id, "1.0.0"), StatusCode::FORBIDDEN).await;
    server
        .access
        .set_rule(post.clone(), DEPLOY_PATH, Effect::Allow, grant.clone())
        .await
        .unwrap();
    check(&server, deploy(), StatusCode::OK).await;
    // A POST-only grantee cannot use DELETE or submit a JSON command via POST.
    check(&server, remove(id, "1.0.0"), StatusCode::FORBIDDEN).await;
    let mut legacy = deletion(
        &caller,
        json!({"action":"undeploy","id":id,"version":"1.0.0"}),
    );
    *legacy.method_mut() = Method::POST;
    check(&server, legacy, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
    let delete = AccessMethod::Specified(Method::DELETE);
    server
        .access
        .set_rule(delete.clone(), DEPLOY_PATH, Effect::Allow, Grantee::All)
        .await
        .unwrap();
    check(&server, remove(id, "1.0.0"), StatusCode::FORBIDDEN).await;
    server
        .access
        .remove_rule(delete.clone(), DEPLOY_PATH, Grantee::All)
        .await
        .unwrap();
    server
        .access
        .set_rule(delete.clone(), DEPLOY_PATH, Effect::Allow, grant.clone())
        .await
        .unwrap();
    let mut wrong = deploy();
    *wrong.method_mut() = Method::DELETE;
    check(&server, wrong, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
    // The independent DELETE grant remains valid without a POST grant.
    server
        .access
        .remove_rule(post, DEPLOY_PATH, grant.clone())
        .await
        .unwrap();
    check(&server, deploy(), StatusCode::FORBIDDEN).await;
    let data = server.profile.join(".volume/demo/hello/keep");
    std::fs::write(&data, "kept").unwrap();
    let before = crate::package::release_snapshot(&server.profile).unwrap();
    for invalid in [
        json!({"id":id}),
        json!({"id":id,"version":"^1"}),
        json!({"id":"hello","version":"1.0.0"}),
        json!({"id":id,"version":"1.0.0","force":true}),
        json!({"action":"remove","id":id,"version":"1.0.0"}),
    ] {
        check(&server, deletion(&caller, invalid), StatusCode::BAD_REQUEST).await;
    }
    check(&server, remove(id, "1.0.1"), StatusCode::NOT_FOUND).await;
    check(
        &server,
        remove("bob.lee.dhttp.net/demo/hello", "1.0.0"),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(
        check(
            &server,
            remove("alice.dhttp.net/echo", "1.0.0"),
            StatusCode::CONFLICT
        )
        .await["error"],
        "development_package_required"
    );
    check(&server, remove(palette, "1.0.0"), StatusCode::CONFLICT).await;
    check(
        &server,
        request(
            &owner,
            Some(&caller),
            Method::DELETE,
            "/std/sys/pkg/demo/hello",
            "",
        ),
        StatusCode::FORBIDDEN,
    )
    .await;
    assert_eq!(
        before,
        crate::package::release_snapshot(&server.profile).unwrap()
    );
    assert_eq!(
        check(&server, remove(id, "1.0.0"), StatusCode::OK).await,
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
    assert_eq!(std::fs::read(&data).unwrap(), b"kept");
    check(&server, remove(id, "1.0.0"), StatusCode::NOT_FOUND).await;
    server
        .access
        .remove_rule(delete, DEPLOY_PATH, grant)
        .await
        .unwrap();
    check(&server, remove(palette, "1.0.0"), StatusCode::FORBIDDEN).await;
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
        serde_json::from_slice(&std::fs::read(dir.join("expected.json")).unwrap()).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let server = server_fixture(temp.path(), "dev.genmeta.tech", false).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let waz = |name: &str| std::fs::read(dir.join(format!("{name}.waz"))).unwrap();
    // Profile is shared. Message and Group depend on each other.
    check(&server, upload(&owner, waz("profile")), StatusCode::OK).await;
    check(
        &server,
        batch(&owner, &[waz("message"), waz("group")]),
        StatusCode::OK,
    )
    .await;
    for name in ["calendar", "journal", "medical", "checkup"] {
        check(&server, upload(&owner, waz(name)), StatusCode::OK).await;
    }
    let profile = server.profile.clone();
    drop(server);
    let mut cold = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    cold.load_libs(&profile).unwrap();
    assert!(cold.no_failures());
    let catalog = crate::package::release_snapshot(&profile).unwrap();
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
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let id = "alice.dhttp.net/notes";
    // Intentionally select a release that is neither the newest nor the oldest.
    for version in ["1.0.0", "1.9.0", "1.2.0"] {
        store_notes(&server, version, None).unwrap();
    }
    let details = || {
        check(
            &server,
            request(
                &owner,
                Some(&owner),
                Method::GET,
                "/std/sys/pkg/notes?versions=all",
                "",
            ),
            StatusCode::OK,
        )
    };
    let original = details().await;
    assert_eq!(original["default_version"], "1.2.0");
    let before = crate::package::release_snapshot(&server.profile).unwrap();
    let db = server.profile.join(".volume/notes/keep");
    std::fs::write(&db, b"original").unwrap();
    let post = |version: &str, text: &str| upload(&owner, notes(version, text));
    let uninstall = |version: &str| deletion(&owner, json!({"id":id,"version":version}));
    let read = || async {
        let res = server
            .router
            .clone()
            .oneshot(request(
                &owner,
                Some(&owner),
                Method::GET,
                "/app/notes/",
                "",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        axum::body::to_bytes(res.into_body(), 65536).await.unwrap()
    };
    assert_eq!(read().await, "1.2.0");
    for (version, text) in [
        ("1.3.0", "first"),
        ("1.3.0", "changed"),
        ("1.1.0", "replacement"),
    ] {
        let receipt = check(&server, post(version, text), StatusCode::OK).await;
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
        assert_eq!(std::fs::read(&db).unwrap(), b"original");
        let sandbox = server.sandbox.read().unwrap();
        assert_eq!(sandbox.lib(id).unwrap().openapi.info.version, version);
        assert!(sandbox.lib(id).unwrap().author_owner_hash.is_none());
        assert!(
            sandbox
                .lib_at(id, "1.2.0")
                .unwrap()
                .author_owner_hash
                .is_some()
        );
    }
    assert!(!server.profile.join("app/notes.1.3.0").exists());
    assert!(!server.profile.join("lib/notes.wasm.1.3.0").exists());
    let mut cold = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    cold.load_libs(&server.profile).unwrap();
    assert!(cold.no_failures());
    assert_eq!(cold.app(id).unwrap().0, "1.1.0");
    assert_eq!(cold.lib(id).unwrap().openapi.info.version, "1.1.0");
    assert!(cold.lib(id).unwrap().author_owner_hash.is_none());
    *server.sandbox.write().unwrap() = cold;
    let deployed = details().await;
    for version in ["1.0.0", "1.2.0", "1.9.0"] {
        assert_eq!(
            check(&server, post(version, "collision"), StatusCode::CONFLICT).await["error"],
            "package_version_conflict"
        );
        assert_eq!(
            check(&server, uninstall(version), StatusCode::CONFLICT).await["error"],
            "development_package_required"
        );
    }
    let mut other = manifest();
    other["package"]["name"] = "notes".into();
    other["package"]["version"] = "1.4.0".into();
    assert_eq!(
        check(
            &server,
            upload(&owner, archive(&other, "wrong")),
            StatusCode::CONFLICT
        )
        .await["error"],
        "publisher_ownership_conflict"
    );
    assert!(store_notes(&server, "1.1.0", None).is_err());
    assert_eq!(details().await, deployed);
    assert_eq!(read().await, "replacement");
    // An unavailable saved default must not silently fall back to the newest.
    let saved = server.profile.join("lib/notes.wasm.1.2.0");
    let moved = server.profile.join("lib/offline");
    std::fs::rename(&saved, &moved).unwrap();
    assert_eq!(
        check(&server, uninstall("1.1.0"), StatusCode::SERVICE_UNAVAILABLE).await["error"],
        "package_load_failed"
    );
    assert_eq!(read().await, "replacement");
    assert_eq!(details().await, deployed);
    std::fs::rename(&moved, &saved).unwrap();
    // Restoring the file changes its ctime. Revalidate it as the running host does.
    server
        .sandbox
        .write()
        .unwrap()
        .refresh_packages(&server.profile)
        .unwrap();
    std::fs::write(&db, b"new data").unwrap();
    check(&server, uninstall("1.1.0"), StatusCode::OK).await;
    assert_eq!(read().await, "1.2.0");
    assert_eq!(details().await, original);
    assert_eq!(
        crate::package::release_snapshot(&server.profile).unwrap(),
        before
    );
    assert_eq!(std::fs::read(&db).unwrap(), b"new data");
    let mut cold = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    cold.load_libs(&server.profile).unwrap();
    assert_eq!(cold.app(id).unwrap().0, "1.2.0");
    assert_eq!(cold.lib(id).unwrap().openapi.info.version, "1.2.0");
    assert!(cold.lib_at(id, "1.1.0").is_none());
}

#[tokio::test]
async fn coexist_rejects_incompatible_development_build_without_touching_the_volume() {
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    store_notes(&server, "1.0.0", Some("^1")).unwrap();
    check(
        &server,
        upload(&owner, notes("1.1.0", "first")),
        StatusCode::OK,
    )
    .await;
    let before = crate::package::release_snapshot(&server.profile).unwrap();
    let db = server.profile.join(".volume/notes/database");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE note(id); INSERT INTO note VALUES (7); PRAGMA user_version=9;")
        .unwrap();
    let data = std::fs::read(&db).unwrap();
    let conflict = check(
        &server,
        upload(&owner, notes("2.0.0", "bad")),
        StatusCode::CONFLICT,
    )
    .await;
    assert!(
        conflict["message"]
            .as_str()
            .unwrap()
            .contains("shared database"),
        "{conflict}"
    );
    assert_eq!(
        before,
        crate::package::release_snapshot(&server.profile).unwrap()
    );
    assert_eq!(std::fs::read(&db).unwrap(), data);
    assert!(!server.profile.join("lib/notes.wasm.2.0.0").exists());
    assert_eq!(
        std::fs::read(server.profile.join("app/notes.1.1.0/index.html")).unwrap(),
        b"first"
    );
}

#[tokio::test]
async fn coexist_store_can_arrive_after_deploy_and_be_removed_separately() {
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let id = "alice.dhttp.net/notes";
    check(
        &server,
        upload(&owner, notes("1.1.0", "first")),
        StatusCode::OK,
    )
    .await;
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
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let mut cold = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    cold.load_libs(&server.profile).unwrap();
    assert!(cold.lib(id).unwrap().author_owner_hash.is_none());
    assert!(cold.lib_at(id, "1.0.0").is_none());
    check(
        &server,
        deletion(&owner, json!({"id":id,"version":"1.1.0"})),
        StatusCode::OK,
    )
    .await;
    assert!(server.sandbox.read().unwrap().app(id).is_none());
}

#[tokio::test]
async fn coexist_legacy_bound_version_without_digest_never_becomes_a_development_package() {
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    let owner = server.endpoint.local_authority().unwrap().unwrap();
    let id = "alice.dhttp.net/notes";
    store_notes(&server, "1.0.0", None).unwrap();
    store_notes(&server, "1.2.0", None).unwrap();
    let db =
        crate::setup::open_config(&server.profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    db.execute("UPDATE package_release SET package_sha256=NULL, signer_fp=NULL WHERE name='notes' AND version='1.0.0'",[]).unwrap();
    let before = crate::package::release_snapshot(&server.profile).unwrap();
    assert!(
        before
            .registrations()
            .filter(|entry| entry.id == id)
            .all(|entry| entry.has_bound_publisher())
    );
    check(
        &server,
        upload(&owner, notes("1.3.0", "local")),
        StatusCode::OK,
    )
    .await;
    let remove = |version: &str| deletion(&owner, json!({"id":id,"version":version}));
    check(&server, remove("1.0.0"), StatusCode::CONFLICT).await;
    check(&server, remove("1.3.0"), StatusCode::OK).await;
    assert_eq!(
        before,
        crate::package::release_snapshot(&server.profile).unwrap()
    );
}
