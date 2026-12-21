use std::os::unix::fs::MetadataExt;

use axum::body::Body as AxumBody;
use http::{Method, StatusCode};
use serde_json::Value;
use tower::ServiceExt;

use super::*;

fn component(version: &str) -> Vec<u8> {
    let mut bytes =
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm").to_vec();
    let document = serde_json::json!({"openapi":"3.1.0","info":{"title":"Test","version":version},"x-pishoo":{"publisher":"alice.dhttp.net","name":"note"},"paths":{"/upload":{"post":{"operationId":"upload","summary":"Upload","responses":{"200":{"description":"ok"}}}}}}).to_string();
    let mut section = vec![14];
    section.extend_from_slice(b"pishoo:openapi");
    section.extend_from_slice(document.as_bytes());
    bytes.push(0);
    let mut n = section.len();
    loop {
        let b = (n & 127) as u8;
        n >>= 7;
        bytes.push(b | if n > 0 { 128 } else { 0 });
        if n == 0 {
            break;
        }
    }
    bytes.extend(section);
    package_component(&bytes)
}
fn profile(root: &Path) -> IdentityProfile {
    let profile = IdentityProfile::try_from(root.join("alice")).unwrap();
    std::fs::create_dir_all(profile.join("lib")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    profile
}
#[test]
fn install_checks_compatibility_and_preserves_loaded_versions_data_and_old_bytes() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let parent_mode = std::fs::metadata(profile.join("lib")).unwrap().mode() & 0o777;
    let saved = install_lib(&profile, "note", &component("1"), &runtime).unwrap();
    assert_eq!(saved["endpoints"][0]["path"], "/note/upload");
    assert_eq!(saved["endpoints"][0]["description"], "Upload");
    assert_eq!(
        saved["openapi"],
        serde_json::to_value(check_lib(&component("1"), &runtime).unwrap()).unwrap()
    );
    assert!(!profile.join("db/note").exists());
    assert_eq!(
        std::fs::metadata(profile.join("lib")).unwrap().mode() & 0o777,
        parent_mode
    );
    assert_eq!(
        std::fs::metadata(profile.join("lib/note.wasm.1.0.0"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    let mut sandbox = Sandbox::new(runtime.clone());
    sandbox.load_libs(&profile).unwrap();
    std::fs::write(profile.join(".volume/note/saved.db"), b"keep").unwrap();
    let before = std::fs::read(profile.join("lib/note.wasm.1.0.0")).unwrap();
    // A manifest-only component passes metadata validation, but has no incoming handler.
    let metadata_only = package_fixture(
        &serde_json::json!({"openapi":"3.1.0","info":{"title":"Test","version":"1.0.0","description":"Test","license":{"name":"MIT"}},"x-pishoo":{"publisher":"alice.dhttp.net","name":"note"},"paths":{"/upload":{"post":{"operationId":"upload","summary":"Upload","responses":{"200":{"description":"ok"}}}}}}),
        b"\0asm\x0d\0\x01\0",
        std::collections::BTreeMap::new(),
        &publisher("alice.dhttp.net", 'a'),
    );
    assert!(read_package(&metadata_only).is_ok());
    assert!(install_lib(&profile, "note", &metadata_only, &runtime).is_err());
    assert_eq!(
        std::fs::read(profile.join("lib/note.wasm.1.0.0")).unwrap(),
        before
    );
    install_lib(&profile, "note", &component("2"), &runtime).unwrap();
    assert_eq!(
        sandbox
            .lib("alice.dhttp.net/note")
            .unwrap()
            .openapi
            .info
            .version,
        "1.0.0"
    );
    assert_eq!(
        installed_libs(&profile, Some("note")).unwrap()["version"],
        "2.0.0"
    );
    assert_eq!(std::fs::read_dir(profile.join("lib")).unwrap().count(), 2);
    remove_lib(&profile, "note").unwrap();
    remove_lib(&profile, "note").unwrap();
    assert!(sandbox.lib("alice.dhttp.net/note").is_some());
    assert_eq!(
        std::fs::read(profile.join(".volume/note/saved.db")).unwrap(),
        b"keep"
    );
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.libs_count() == 0);
    install_lib(&profile, "note", &component("3"), &runtime).unwrap();
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(
        sandbox
            .lib("alice.dhttp.net/note")
            .unwrap()
            .openapi
            .info
            .version,
        "3.0.0"
    );
    assert_eq!(
        std::fs::read(profile.join(".volume/note/saved.db")).unwrap(),
        b"keep"
    );
}
#[test]
fn disk_catalog_reports_invalid_components_and_rejects_layout_escapes() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let runtime = WasmRuntime::new().unwrap();
    install_lib(&profile, "note", &component("1"), &runtime).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch(
        "BEGIN;
        INSERT INTO package(name,default_version,installed_at) VALUES('broken','1.0.0',1);
        INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at)
        VALUES('broken','1.0.0',1,0,1,1); COMMIT;",
    )
    .unwrap();
    let docs = installed_libs(&profile, None).unwrap();
    assert_eq!(docs[0]["title"], "broken");
    assert_eq!(docs[1]["id"], "alice.dhttp.net/note");
    let outside = root.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("content"), b"do not change").unwrap();
    let target = profile.join("lib/note.wasm.1.0.0");
    std::fs::remove_file(&target).unwrap();
    std::os::unix::fs::symlink(outside.join("content"), &target).unwrap();
    let mut sandbox = Sandbox::new(Arc::new(runtime));
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.libs_count() == 0);
    assert!(sandbox.failed("alice.dhttp.net/note", "1.0.0"));
    assert_eq!(
        std::fs::read(outside.join("content")).unwrap(),
        b"do not change"
    );
    for id in ["../outside", "A", "", "note.wasm", "%6Eote"] {
        assert!(valid_id(id).is_err());
    }
}

#[test]
fn concurrent_installs_queries_and_removal_publish_whole_files() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let runtime = WasmRuntime::new().unwrap();
    let releases = (1..=3)
        .map(|version| component(&format!("{version}.0.0")))
        .collect::<Vec<_>>();
    std::thread::scope(|scope| {
        for bytes in &releases {
            let profile = &profile;
            let runtime = &runtime;
            scope.spawn(move || install_lib(profile, "note", bytes, runtime).unwrap());
        }
    });
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..10 {
                let docs = installed_libs(&profile, None).unwrap();
                assert_eq!(docs.as_array().unwrap().len(), 1);
            }
        });
        scope.spawn(|| {
            for bytes in &releases {
                install_lib(&profile, "note", bytes, &runtime).unwrap();
            }
        });
    });
    assert!(std::fs::read_dir(profile.path()).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".pishoo-")
    }));
    let root_fd = lib_root(&profile).unwrap();
    assert!(validate_lib(&disk_bytes(&profile, &root_fd, "note").unwrap()).is_ok());
    assert_eq!(
        std::fs::read_dir(profile.join("lib")).unwrap().count(),
        releases.len()
    );
    remove_lib(&profile, "note").unwrap();
    assert_eq!(std::fs::read_dir(profile.join("lib")).unwrap().count(), 0);
}
fn endpoint() -> dhttp::Endpoint {
    let name = "alice.dhttp.net";
    let mut params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
    let ski = format!("0:0:{}", "a".repeat(64));
    let mut der = vec![4, ski.len() as u8];
    der.extend_from_slice(ski.as_bytes());
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 14],
            der,
        ));
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    dhttp::Endpoint::from(
        qbase::endpoint::Endpoint::new(
            name,
            vec![cert.der().clone()],
            qtls::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            vec![1],
        )
        .unwrap(),
    )
}
fn request(method: Method, path: &str, body: AxumBody) -> Request<AxumBody> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    request
        .extensions_mut()
        .insert(access_control::Visitor::new(
            "alice.dhttp.net",
            access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
        ));
    request
}

#[tokio::test]
async fn installed_catalog_and_delete_preserve_complete_identity_and_data() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    // Internal storage helpers seed already-installed resources. Public writes
    // accept only a desired exact store release, never these local bytes.
    install_lib(
        &profile,
        "alice.dhttp.net/note",
        &component("1.2.3"),
        &sandbox.runtime,
    )
    .unwrap();
    sandbox.load_libs(&profile).unwrap();
    let sandbox = Arc::new(RwLock::new(sandbox));
    let router = pkg_management_router(
        &mut Default::default(),
        profile.clone(),
        endpoint(),
        sandbox.clone(),
    );
    let path = "/std/sys/pkg/note";
    let head = router
        .clone()
        .oneshot(request(Method::HEAD, path, AxumBody::empty()))
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()["package-id"], "alice.dhttp.net/note");
    assert!(
        sandbox
            .read()
            .unwrap()
            .lib("alice.dhttp.net/note")
            .is_some()
    );
    let response = router
        .clone()
        .oneshot(request(Method::GET, path, AxumBody::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["package-id"], "alice.dhttp.net/note");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(!response.headers().contains_key("pishoo-signature-policy"));
    let value: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(value["id"], "alice.dhttp.net/note");
    assert_eq!(value["version"], "1.2.3");
    assert_eq!(
        value["endpoints"],
        serde_json::json!([
            {"method":"POST","path":"/note/upload","description":"Upload"}
        ])
    );
    assert_eq!(value["openapi"]["info"]["version"], "1.2.3");
    assert!(value["openapi"]["paths"].get("/upload").is_some());
    let response = router
        .clone()
        .oneshot(request(Method::GET, "/std/sys/pkg/list", AxumBody::empty()))
        .await
        .unwrap();
    let list: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(list[0]["endpoints"], serde_json::json!([]));
    assert!(list[0].get("openapi").is_none());
    let database =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    database
        .execute_batch("BEGIN; INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at)
            VALUES ('note','2.0.0',1,0,1,1);
            UPDATE package SET default_version='2.0.0' WHERE name='note'; COMMIT;")
        .unwrap();
    let response = router
        .clone()
        .oneshot(request(Method::GET, path, AxumBody::empty()))
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(value["version"], "2.0.0");
    assert_eq!(value["openapi"]["info"]["version"], "1.2.3");
    assert_eq!(value["endpoints"][0]["path"], "/note/upload");
    database
        .execute(
            "UPDATE package SET default_version='1.2.3' WHERE name='note'",
            [],
        )
        .unwrap();
    for old in [
        "/std/sys/package/list",
        "/std/sys/package/note",
        "/std/sys/pkg/lib",
        "/std/sys/pkg/lib/note",
        "/std/sys/pkg/store-install",
        "/std/sys/lib/openapi?name=note",
        "/std/sys/lib/check",
        "/std/sys/app/check",
        "/std/sys/lib/loaded",
        "/std/sys/app/loaded",
    ] {
        assert_eq!(
            router
                .clone()
                .oneshot(request(Method::GET, old, AxumBody::empty()))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    let mut wrong = request(Method::DELETE, path, AxumBody::empty());
    wrong
        .headers_mut()
        .insert("expected-package-id", "bob.dhttp.net/note".parse().unwrap());
    assert_eq!(
        router.clone().oneshot(wrong).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    std::fs::write(profile.join(".volume/note/keep.db"), b"keep").unwrap();
    std::fs::write(
        profile.join("lib/note.wasm.1.2.3"),
        b"corrupt runtime payload",
    )
    .unwrap();
    let mut removal = request(Method::DELETE, path, AxumBody::empty());
    removal.headers_mut().insert(
        "expected-package-id",
        "alice.dhttp.net/note".parse().unwrap(),
    );
    assert_eq!(
        router.clone().oneshot(removal).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert!(sandbox.read().unwrap().libs_count() == 0);
    assert_eq!(
        std::fs::read(profile.join(".volume/note/keep.db")).unwrap(),
        b"keep"
    );
    assert!(!profile.join("lib/note.wasm.1.2.3").exists());
    assert_eq!(
        router
            .clone()
            .oneshot(request(Method::GET, path, AxumBody::empty()))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let mut missing = request(Method::DELETE, path, AxumBody::empty());
    missing.headers_mut().insert(
        "expected-package-id",
        "alice.dhttp.net/note".parse().unwrap(),
    );
    assert_eq!(
        router.clone().oneshot(missing).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        router
            .oneshot(request(Method::DELETE, path, AxumBody::empty()))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn management_protocol_preserves_body_limits_and_closed_lifecycle() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let sandbox = Arc::new(RwLock::new(Sandbox::new(Arc::new(
        WasmRuntime::new().unwrap(),
    ))));
    let router = pkg_management_router(
        &mut Default::default(),
        profile.clone(),
        endpoint(),
        sandbox.clone(),
    );
    for (path, method, allow) in [
        ("/std/sys/pkg/list", Method::POST, "GET,HEAD"),
        ("/std/sys/pkg/install", Method::GET, "POST"),
        ("/std/sys/pkg/install", Method::DELETE, "POST"),
        ("/std/sys/pkg", Method::PUT, "GET,HEAD,POST,DELETE"),
        ("/std/sys/pkg/note", Method::PUT, "GET,HEAD,DELETE"),
    ] {
        let response = router
            .clone()
            .oneshot(request(method, path, AxumBody::empty()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response.headers()["allow"]
                .to_str()
                .unwrap()
                .replace(' ', ""),
            allow
        );
    }
    for (method, path) in [
        (Method::POST, "/std/sys/package"),
        (Method::PUT, "/std/sys/package/note"),
    ] {
        assert_eq!(
            router
                .clone()
                .oneshot(request(method, path, AxumBody::empty()))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
        );
    }
    for method in [Method::GET, Method::POST] {
        let mut req = request(
            method.clone(),
            if method == Method::POST {
                "/std/sys/pkg/install"
            } else {
                "/std/sys/pkg/note"
            },
            AxumBody::empty(),
        );
        req.headers_mut().insert(
            "expected-package-id",
            "alice.dhttp.net/note".parse().unwrap(),
        );
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
    let mut trailer = request(Method::POST, "/std/sys/pkg/install", AxumBody::from("{}"));
    trailer
        .headers_mut()
        .insert("trailer", "signature".parse().unwrap());
    assert_eq!(
        router.clone().oneshot(trailer).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let broken = futures::stream::iter([
        Ok(Bytes::from_static(b"{")),
        Err(std::io::Error::other("body interrupted")),
    ]);
    assert_eq!(
        router
            .clone()
            .oneshot(request(
                Method::POST,
                "/std/sys/pkg/install",
                AxumBody::from_stream(broken)
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        router
            .clone()
            .oneshot(request(
                Method::GET,
                "/std/sys/pkg/list",
                AxumBody::from("x")
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    sandbox.write().unwrap().close();
    assert_eq!(
        router
            .clone()
            .oneshot(request(Method::GET, "/std/sys/pkg/list", AxumBody::empty()))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        router
            .oneshot(request(
                Method::DELETE,
                "/std/sys/pkg/note",
                AxumBody::empty()
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn package_management_rejects_reserved_package_names() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let router = pkg_management_router(
        &mut Default::default(),
        profile,
        endpoint(),
        Arc::new(RwLock::new(Sandbox::new(runtime))),
    );
    for name in ["list", "install"] {
        assert!(valid_id(name).is_err());
        assert!(valid_id(&format!("alice.dhttp.net/{name}")).is_err());
        assert!(valid_id(&format!("tools/{name}")).is_ok());
        let release = serde_json::json!({"name":name,"version":"1.0.0"});
        for body in [release.clone(), serde_json::json!({"packages":[release]})] {
            let response = router
                .clone()
                .oneshot(request(
                    Method::POST,
                    "/std/sys/pkg/install",
                    AxumBody::from(body.to_string()),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
        }
        for path in [
            format!("/std/sys/pkg/{name}/"),
            format!("/std/sys/pkg/alice.dhttp.net/{name}"),
        ] {
            let response = router
                .clone()
                .oneshot(request(Method::GET, &path, AxumBody::empty()))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        }
    }
}

#[tokio::test]
async fn another_authors_same_name_install_preserves_legacy_data_before_store_resolution() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let id = "alice.dhttp.net/note";
    install_lib(&profile, id, &component("1.0.0"), &runtime).unwrap();
    let legacy = profile.join("db/alice.dhttp.net/note");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("keep.db"), b"existing business data").unwrap();
    let data_inode = std::fs::metadata(legacy.join("keep.db")).unwrap().ino();
    assert!(!profile.join("db/note").exists());

    let mut loaded = Sandbox::new(runtime.clone());
    loaded.load_libs(&profile).unwrap();
    let original = loaded.lib(id).unwrap().clone();
    assert!(!profile.join("db/note").exists());
    let sandbox = Arc::new(RwLock::new(loaded));
    let router = pkg_management_router(
        &mut Default::default(),
        profile.clone(),
        endpoint(),
        sandbox.clone(),
    );
    // No store network is initialized by this fixture. The installed-name
    // conflict must be recognized before resolving or downloading bob/note,
    // and before preparing a candidate's new db/note directory.
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        router.oneshot(request(
            Method::POST,
            "/std/sys/pkg/install",
            AxumBody::from(
                serde_json::json!({"author":"bob.dhttp.net","name":"note","version":"1.0.0"})
                    .to_string(),
            ),
        )),
    )
    .await
    .expect("same-name rejection must not wait for external store resolution")
    .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let error = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&error).contains("another author"));
    assert!(!profile.join("db/note").exists());
    assert!(Arc::ptr_eq(
        &original,
        sandbox.read().unwrap().lib(id).unwrap()
    ));
    assert_eq!(
        installed_libs(&profile, Some(id)).unwrap()["version"],
        "1.0.0"
    );

    let mut restarted = Sandbox::new(runtime);
    restarted.load_libs(&profile).unwrap();
    assert_eq!(restarted.lib(id).unwrap().openapi.info.version, "1.0.0");
    assert!(!profile.join("db/note").exists());
    assert_eq!(
        std::fs::read(legacy.join("keep.db")).unwrap(),
        b"existing business data"
    );
    assert_eq!(
        std::fs::metadata(legacy.join("keep.db")).unwrap().ino(),
        data_inode
    );
}

#[tokio::test]
async fn package_list_reports_the_host_version_without_a_capability_header() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let sandbox = Arc::new(RwLock::new(Sandbox::new(Arc::new(
        WasmRuntime::new().unwrap(),
    ))));
    let router = pkg_management_router(&mut Default::default(), profile, endpoint(), sandbox);
    for (selector, status) in [
        (None, 200),
        (Some("v1"), 400),
        (Some("v2, v1"), 400),
        (Some("v2"), 400),
    ] {
        let mut req = request(Method::GET, "/std/sys/pkg/list", AxumBody::empty());
        if let Some(value) = selector {
            req.headers_mut()
                .insert("accept-version", value.parse().unwrap());
        }
        let response = router.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), status, "{selector:?}");
        let headers = response.headers();
        assert_eq!(
            headers["server"],
            concat!("pishoo/", env!("CARGO_PKG_VERSION"))
        );
        assert!(!headers.contains_key("pishoo-capabilities"));
        assert!(!headers.contains_key("version"));
        assert!(!headers.contains_key("supported-version"));
        assert!(!headers.contains_key("supported-versions"));
        assert_eq!(
            headers.get("pishoo-version").map(|v| v.to_str().unwrap()),
            (cfg!(feature = "compat-wire") && selector.is_none())
                .then_some(env!("CARGO_PKG_VERSION"))
        );
        if status == 200 {
            assert_eq!(
                axum::body::to_bytes(response.into_body(), 16)
                    .await
                    .unwrap(),
                "[]"
            );
        }
    }
}

#[tokio::test]
async fn native_requests_check_the_running_host_before_reading_a_write_body() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let sandbox = Arc::new(RwLock::new(Sandbox::new(Arc::new(
        WasmRuntime::new().unwrap(),
    ))));
    let router = pkg_management_router(&mut Default::default(), profile, endpoint(), sandbox);
    for (raw, status) in [
        ("*", 200),
        (env!("CARGO_PKG_VERSION"), 200),
        (concat!("=", env!("CARGO_PKG_VERSION")), 200),
        (concat!("^", env!("CARGO_PKG_VERSION")), 200),
        (concat!("~", env!("CARGO_PKG_VERSION")), 200),
        (concat!(">=0, <=", env!("CARGO_PKG_VERSION")), 200),
        (concat!(">", env!("CARGO_PKG_VERSION")), 406),
        ("<0.0.0", 406),
        ("v1, >=999", 400),
        ("1 || 2", 400),
        ("", 400),
    ] {
        let mut req = request(Method::GET, "/std/sys/pkg/list", AxumBody::empty());
        req.headers_mut()
            .insert("accept-version", raw.parse().unwrap());
        let response = router.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), status, "{raw}");
        let headers = response.headers();
        assert_eq!(
            headers["server"],
            concat!("pishoo/", env!("CARGO_PKG_VERSION"))
        );
        assert!(!headers.contains_key("version"));
        assert!(!headers.contains_key("pishoo-version"));
        assert_eq!(
            headers
                .get("supported-version")
                .map(|v| v.to_str().unwrap()),
            (status == 406).then_some(env!("CARGO_PKG_VERSION"))
        );
        assert!(!headers.contains_key("pishoo-capabilities"));
    }
    for fields in [
        &[("accept-version", "v1")][..],
        &[("accept-version", "*"), ("accept-version", "<0.0.0")],
        &[("accept-versions", "<0.0.0")],
    ] {
        let mut req = request(Method::DELETE, "/std/sys/pkg/note", AxumBody::empty());
        for &(key, value) in fields {
            req.headers_mut().append(key, value.parse().unwrap());
        }
        let response = router.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), 400);
        let data = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&data).unwrap()["error"],
            "invalid_host_version"
        );
    }
    for (method, path) in [
        (Method::POST, "/std/sys/pkg/install"),
        (Method::DELETE, "/std/sys/pkg/note"),
    ] {
        let mut req = request(method, path, AxumBody::from("not json"));
        req.headers_mut()
            .insert("accept-version", "<0.0.0".parse().unwrap());
        let response = router.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), 406);
        let data = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&data).unwrap()["error"],
            "host_version_unavailable"
        );
    }
}

#[tokio::test]
async fn collection_reads_are_snapshot_only_and_replacement_requires_an_owner() {
    let root = tempfile::tempdir().unwrap();
    let profile = profile(root.path());
    let sandbox = Arc::new(RwLock::new(Sandbox::new(Arc::new(
        WasmRuntime::new().unwrap(),
    ))));
    let router = pkg_management_router(
        &mut Default::default(),
        profile.clone(),
        endpoint(),
        sandbox,
    );
    let before = registry::release_snapshot(&profile).unwrap();
    for path in ["/std/sys/pkg", "/std/sys/pkg?upgradable=true"] {
        let response = router
            .clone()
            .oneshot(request(Method::GET, path, AxumBody::empty()))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 100)
                .await
                .unwrap(),
            "[]"
        );
    }
    for path in [
        "/std/sys/pkg?upgradable=true&upgradable=true",
        "/std/sys/pkg/list?upgradable=true",
        "/std/sys/pkg/foo?upgradable=true",
        "/std/sys/pkg?upgradable=false",
    ] {
        assert_eq!(
            router
                .clone()
                .oneshot(request(Method::GET, path, AxumBody::empty()))
                .await
                .unwrap()
                .status(),
            400
        );
    }
    let upgrade = serde_json::json!({"name":"message","version":"2.0.0","from_version":"1.0.0"});
    let mut unauthorized = request(
        Method::POST,
        "/std/sys/pkg",
        AxumBody::from(upgrade.to_string()),
    );
    unauthorized
        .extensions_mut()
        .remove::<access_control::Visitor>();
    assert_eq!(
        router.clone().oneshot(unauthorized).await.unwrap().status(),
        403
    );
    for (path, invalid) in [
        ("/std/sys/pkg/install", upgrade.clone()),
        (
            "/std/sys/pkg",
            serde_json::json!({"packages":[upgrade,{"name":"group","version":"2.0.0"}]}),
        ),
        (
            "/std/sys/pkg",
            serde_json::json!({"name":"group","version":"2.0.0","from_version":null}),
        ),
    ] {
        assert_eq!(
            router
                .clone()
                .oneshot(request(
                    Method::POST,
                    path,
                    AxumBody::from(invalid.to_string())
                ))
                .await
                .unwrap()
                .status(),
            400
        );
    }
    assert_eq!(before, registry::release_snapshot(&profile).unwrap());
}
