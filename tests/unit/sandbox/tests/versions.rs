use std::os::unix::fs::MetadataExt;

use http::StatusCode;
use tower::ServiceExt;

use super::*;

fn library(sandbox: &Sandbox, directory: &Path, id: &str, version: &str) -> Arc<Lib> {
    let mut lib = super::api::load(sandbox, directory, r#"{"/comm/message":{"post":{}}}"#);
    let loaded = Arc::get_mut(&mut lib).unwrap();
    loaded.id = id.to_owned();
    loaded.openapi.info.version = version.to_owned();
    lib
}

fn request(version: Option<&str>) -> Request<axum::body::Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("https://alice.dhttp.net/std/comm/message");
    if let Some(version) = version {
        builder = builder.header(crate::test_support::SELECT_VERSION, version);
    }
    builder.body(axum::body::Body::empty()).unwrap()
}

#[tokio::test]
async fn range_bound_callers_must_still_honor_an_explicit_request_pin() {
    let directory = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let active = library(&sandbox, directory.path(), id, "0.3.9");
    sandbox.insert_lib(id.into(), active.clone());
    let mut caller = library(&sandbox, directory.path(), "alice.dhttp.net/a", "1.0.0");
    Arc::get_mut(&mut caller)
        .unwrap()
        .dependencies
        .insert("std/comm/message".into(), (id.into(), "^0.3.8".into()));
    let select = |pin: Option<&str>| {
        let mut query = request(pin);
        query.extensions_mut().insert(caller.clone());
        select_library(&sandbox, &query).map(|selection| selection.lib)
    };
    for pin in [
        None,
        Some("0.3.9"),
        Some("0.3.8"),
        Some("^0.3.8"),
        Some("~0.3.8"),
        Some(">=0.3.8, <0.4.0"),
    ] {
        assert!(Arc::ptr_eq(&active, &select(pin).unwrap()));
    }
    assert!(matches!(
        select(Some("=0.3.8")),
        Err(LibraryRejection::Unavailable(_))
    ));
    assert!(matches!(
        select(Some("0.4.0")),
        Err(LibraryRejection::DependencyConflict(versions)) if versions.len() == 1 && versions[0].to_string() == "0.3.9"
    ));
    assert!(matches!(
        select(Some("0.3 || 0.4")),
        Err(LibraryRejection::Other(Error::PackagePolicy {
            code: "invalid_package_version",
            ..
        }))
    ));
}

#[tokio::test]
async fn only_the_active_version_is_routable_but_inflight_self_calls_remain_bound() {
    let directory = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let old = library(&sandbox, directory.path(), id, "1.0.0");
    let new = library(&sandbox, directory.path(), id, "2.0.0");
    sandbox.insert_lib(id.to_owned(), old.clone());
    let mut caller = library(&sandbox, directory.path(), "alice.dhttp.net/a", "1.0.0");
    Arc::get_mut(&mut caller).unwrap().dependencies.insert(
        "std/comm/message".to_owned(),
        (old.id.clone(), old.openapi.info.version.clone()),
    );
    let mut pinned = request(None);
    pinned.extensions_mut().insert(caller.clone());
    assert!(Arc::ptr_eq(
        &select_library(&sandbox, &pinned).unwrap().lib,
        &old
    ));
    sandbox.update_packages(|next| {
        next.insert_lib(id.to_owned(), new.clone());
    });
    let mut own = request(Some("1.0.0"));
    own.extensions_mut().insert(old.clone());
    assert!(Arc::ptr_eq(
        &select_library(&sandbox, &own).unwrap().lib,
        &old
    ));
    assert!(Arc::ptr_eq(
        &select_library(&sandbox, &request(None)).unwrap().lib,
        &new
    ));
    for rejected in [pinned, request(Some("1.0.0")), request(Some("3.0.0"))] {
        assert!(matches!(
            select_library(&sandbox, &rejected),
            Err(LibraryRejection::Unavailable(_))
        ));
    }
    assert!(matches!(
        select_library(&sandbox, &request(Some("01.0"))),
        Err(LibraryRejection::Other(Error::PackagePolicy {
            code: "invalid_package_version",
            ..
        }))
    ));
    let mut conflicting = request(Some("2.0.0"));
    conflicting.extensions_mut().insert(caller);
    assert!(matches!(
        select_library(&sandbox, &conflicting),
        Err(LibraryRejection::DependencyConflict(versions)) if versions.is_empty()
    ));
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = super::api_router(&sandbox, endpoint.clone());
    let mut exact = request(Some("2.0.0"));
    exact.extensions_mut().insert(dhttp::HandshakeSummary {
        alpn: None,
        local: Some(endpoint.local_authority().unwrap().unwrap()),
        remote: None,
    });
    let response = router.oneshot(exact).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        response
            .headers()
            .get(crate::test_support::EXECUTED_VERSION)
            .and_then(|value| value.to_str().ok()),
        Some("2.0.0"),
        "unexpected response status {}",
        response.status()
    );
    assert!(
        response
            .headers()
            .get_all(http::header::VARY)
            .iter()
            .any(|value| value
                .to_str()
                .unwrap()
                .eq_ignore_ascii_case(crate::test_support::SELECT_VERSION))
    );
}

#[test]
fn replacement_and_retired_instance_share_the_business_volume_and_admission() {
    use wasmtime_wasi::p2::bindings::filesystem::preopens::Host;
    fn volume(lib: &Lib) -> std::fs::File {
        let mut filesystem = lib.filesystem.clone();
        let mut table = ResourceTable::new();
        let directories = wasmtime_wasi::filesystem::WasiFilesystemCtxView {
            ctx: &mut filesystem,
            table: &mut table,
        }
        .get_directories()
        .unwrap();
        let (descriptor, _) = directories
            .into_iter()
            .find(|(_, path)| path == "/db")
            .unwrap();
        let wasmtime_wasi::filesystem::Descriptor::Dir(directory) = table.get(&descriptor).unwrap()
        else {
            panic!("expected directory");
        };
        directory.dir.try_clone().unwrap()
    }
    let directory = tempfile::tempdir().unwrap();
    let sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let old = library(
        &sandbox,
        directory.path(),
        "dev.genmeta.tech.dhttp.net/std/comm/message",
        "1.0.0",
    );
    let new = library(
        &sandbox,
        directory.path(),
        "dev.genmeta.tech.dhttp.net/std/comm/message",
        "2.0.0",
    );
    assert!(Arc::ptr_eq(&old.database, &new.database));
    let old = volume(&old);
    let new = volume(&new);
    assert_eq!(old.metadata().unwrap().dev(), new.metadata().unwrap().dev());
    assert_eq!(old.metadata().unwrap().ino(), new.metadata().unwrap().ino());
    let old = cap_std::fs::Dir::from_std_file(old);
    let new = cap_std::fs::Dir::from_std_file(new);
    old.write("database", b"shared data").unwrap();
    assert_eq!(new.read("database").unwrap(), b"shared data");
}

#[tokio::test]
async fn negotiation_miss_reports_only_routable_versions_for_this_operation() {
    let directory = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    for (version, paths) in [
        ("0.4.9", r#"{"/comm/message/{id}":{"get":{}}}"#),
        ("0.4.10", r#"{"/comm/message/{id}":{"get":{}}}"#),
        ("0.5.0", r#"{"/comm/message/42":{"get":{}}}"#),
        ("0.5.1", r#"{"/comm/message/42":{"post":{}}}"#),
        ("0.5.2", r#"{"/comm/message/other":{"get":{}}}"#),
    ] {
        let mut lib = super::api::load(&sandbox, directory.path(), paths);
        let loaded = Arc::get_mut(&mut lib).unwrap();
        loaded.id = id.into();
        loaded.openapi.info.version = version.into();
        sandbox.put(
            id,
            version,
            "0.5.0",
            ReleaseSlot {
                lib: Some(lib),
                ..Default::default()
            },
        );
    }
    sandbox.put(
        id,
        "0.5.3",
        "0.5.0",
        ReleaseSlot {
            errors: BTreeMap::from([("lib", "cannot load".into())]),
            standard_paths: vec!["/comm/message/{id}".into()],
            ..Default::default()
        },
    );
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = super::api_router(&sandbox, endpoint.clone());
    let query = |version: &str| {
        Request::get("/std/comm/message/42")
            .header("accept-version", version)
            .extension(endpoint.local_authority().unwrap().unwrap())
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let response = router.clone().oneshot(query("0.6")).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
    let headers = response.headers();
    assert_eq!(headers["supported-version"], "0.5.0, 0.4.10, 0.4.9");
    assert_eq!(headers["cache-control"], "no-store");
    assert!(
        headers
            .get_all("vary")
            .iter()
            .any(|v| v == "accept-version")
    );
    assert_eq!(
        headers
            .get_all("vary")
            .iter()
            .any(|v| v == "pishoo-package-version"),
        cfg!(feature = "compat-wire")
    );
    assert!(!headers.contains_key("version"));
    assert!(!headers.contains_key("pishoo-package-version"));
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"],
        "package_version_unavailable"
    );
    for (input, status) in [("0.*.*.*", 400), ("=0.5.1", 405), ("=0.5.3", 503)] {
        let response = router.clone().oneshot(query(input)).await.unwrap();
        assert_eq!(response.status(), status);
        assert!(!response.headers().contains_key("supported-version"));
    }
    let mut unknown = query("0.6");
    *unknown.uri_mut() = "/std/unknown".parse().unwrap();
    let response = router.clone().oneshot(unknown).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(!response.headers().contains_key("supported-version"));
    {
        let _pause = sandbox.lib(id).unwrap().database.pause().unwrap();
        let response = router.oneshot(query("0.6")).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
        assert!(!response.headers().contains_key("supported-version"));
    }

    // A trusted GET may return directly from the authorization middleware.
    let mut caller = library(
        &sandbox,
        directory.path(),
        "dev.genmeta.tech.dhttp.net/std/client",
        "1.0.0",
    );
    Arc::get_mut(&mut caller)
        .unwrap()
        .dependencies
        .insert("std/comm/message".into(), (id.into(), "^0.4.9".into()));
    let access = crate::test_support::access(
        "sqlite::memory:",
        "alice.dhttp.net",
        &access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
    )
    .await
    .unwrap();
    let authorized = axum::Router::new()
        .fallback(|| async { StatusCode::NO_CONTENT })
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(access),
            crate::routes::authorize,
        ))
        .layer(axum::Extension(Arc::new(RwLock::new(sandbox))))
        .layer(axum::Extension(endpoint.clone()));
    for (input, status) in [("0.4.11", 406), ("0.5", 409)] {
        let mut req = query(input);
        req.extensions_mut().insert(caller.clone());
        let response = authorized.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), status);
        let headers = response.headers();
        assert_eq!(headers["supported-version"], "0.4.10, 0.4.9");
        assert_eq!(headers["cache-control"], "no-store");
        assert!(
            headers
                .get_all("vary")
                .iter()
                .any(|v| v == "accept-version")
        );
        assert!(!headers.contains_key("version"));
        assert!(!headers.contains_key("pishoo-package-version"));
    }
}

#[tokio::test]
async fn version_choice_uses_the_callers_edge_and_numeric_patch_order() {
    let directory = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let mut retained = Vec::new();
    for version in ["0.4.9", "0.4.10", "0.5.0"] {
        let lib = library(&sandbox, directory.path(), id, version);
        retained.push(lib.clone());
        sandbox.update_packages(|next| {
            next.put(
                id,
                version,
                version,
                ReleaseSlot {
                    lib: Some(lib),
                    ..ReleaseSlot::default()
                },
            );
        });
    }
    let mut caller = library(
        &sandbox,
        directory.path(),
        "alice.dhttp.net/client",
        "1.0.0",
    );
    Arc::get_mut(&mut caller)
        .unwrap()
        .dependencies
        .insert("std/comm/message".into(), (id.into(), "^0.4.9".into()));
    sandbox
        .fixture_slot("client".into(), "1.0.0")
        .app_dependencies = caller.dependencies.clone();
    assert_eq!(
        sandbox.app_versions("client").unwrap(),
        r#"{"std/comm/message":"0.4.10"}"#
    );
    let select = |versions: &[&str], source: Option<&Arc<Lib>>| {
        let mut query = request(None);
        for &version in versions {
            query
                .headers_mut()
                .append("accept-version", version.parse().unwrap());
        }
        if let Some(lib) = source {
            query.extensions_mut().insert(lib.clone());
        }
        select_library(&sandbox, &query).map(|s| s.lib)
    };
    for (headers, source, expected) in [
        (vec!["0.4"], None, 1),
        (vec!["0.4.9,0.4.10"], None, 1),
        (vec![">=0.4.9, <0.5"], Some(&caller), 1),
        (vec!["=0.4.9"], None, 0),
        (vec!["0.4.9"], None, 1),
        (vec!["~0.4.9"], None, 1),
        (vec!["*"], None, 2),
        (vec![], Some(&caller), 1),
        (vec!["0.4"], Some(&retained[0]), 0),
        (vec![], None, 2),
    ] {
        assert!(Arc::ptr_eq(
            &retained[expected],
            &select(&headers, source).unwrap()
        ));
    }
    for input in [
        vec!["0.4", "0.5"],
        vec!["0.4,"],
        vec!["0.04"],
        vec!["0.4 || 0.5"],
        vec![""],
    ] {
        assert!(matches!(
            select(&input, None),
            Err(LibraryRejection::Other(Error::PackagePolicy {
                status: StatusCode::BAD_REQUEST,
                ..
            }))
        ));
    }
    assert!(matches!(
        select(&["0.4, 0.5"], None),
        Err(LibraryRejection::Unavailable(_))
    ));
    for headers in [["0.5"], ["=0.4.8"], ["0.4, 0.5"], ["<0.4.9"]] {
        assert!(matches!(
            select(&headers, Some(&caller)),
            Err(LibraryRejection::DependencyConflict(_))
        ));
    }
    assert!(matches!(
        select(&["0.5"], Some(&retained[0])),
        Err(LibraryRejection::DependencyConflict(_))
    ));
}

#[test]
fn explicit_legacy_pin_never_falls_through_to_the_default() {
    let directory = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let lib = library(&sandbox, directory.path(), id, "0.3.9");
    sandbox.insert_lib(id.into(), lib);
    let select = |pins: &[&str], accept: Option<&str>| {
        let mut req = request(None);
        for pin in pins {
            req.headers_mut()
                .append("pishoo-package-version", pin.parse().unwrap());
        }
        if let Some(value) = accept {
            req.headers_mut()
                .insert("accept-version", value.parse().unwrap());
        }
        select_library(&sandbox, &req).map(|s| s.lib.openapi.info.version.clone())
    };
    for pins in [&["1.0"][..], &["0.3.9", "0.3.9"][..]] {
        assert!(matches!(
            select(pins, None),
            Err(LibraryRejection::Other(Error::PackagePolicy {
                code: "invalid_package_version",
                ..
            }))
        ));
    }
    if cfg!(feature = "compat-wire") {
        assert_eq!(select(&["0.3.9"], None).unwrap(), "0.3.9");
        assert_eq!(select(&["0.3.9"], Some(">=0.3, <0.4")).unwrap(), "0.3.9");
        assert!(matches!(
            select(&["0.3.8"], Some("0.3")),
            Err(LibraryRejection::Unavailable(_))
        ));
        assert!(matches!(
            select(&["0.3.9"], Some("0.4")),
            Err(LibraryRejection::Other(Error::PackagePolicy {
                code: "dependency_version_conflict",
                ..
            }))
        ));
    } else {
        for accept in [None, Some("0.3")] {
            assert!(matches!(
                select(&["0.3.9"], accept),
                Err(LibraryRejection::Other(Error::PackagePolicy {
                    code: "invalid_package_version",
                    ..
                }))
            ));
        }
    }
}

#[test]
fn declared_failed_lib_distinguishes_a_missing_version_from_a_failed_selection() {
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let failed = |paths: Vec<String>| ReleaseSlot {
        errors: BTreeMap::from([("lib", "cannot load".into())]),
        standard_paths: paths,
        ..Default::default()
    };
    sandbox.put(id, "0.3.9", "0.3.9", failed(vec!["/comm/message".into()]));
    // POST /comm/message is independently identified by the legacy adapter.
    let code = |s: &Sandbox, v| {
        let mut req = request(v);
        *req.method_mut() = http::Method::GET;
        select_library(s, &req)
            .err()
            .unwrap()
            .into_response()
            .status()
    };
    assert_eq!(code(&sandbox, Some("=0.3.8")), 406);
    assert_eq!(code(&sandbox, Some("0.3.8")), 503);
    assert_eq!(code(&sandbox, None), 503);
    assert_eq!(code(&sandbox, Some("0.3.9")), 503);
    sandbox.put(id, "0.3.9", "0.3.9", failed(Vec::new()));
    assert_eq!(code(&sandbox, Some("0.3.8")), 503);
    sandbox.put(
        id,
        "0.3.9",
        "0.3.9",
        failed(vec!["/comm/message/other".into()]),
    );
    assert_eq!(code(&sandbox, None), 404);
}

#[tokio::test]
async fn app_pins_do_not_downgrade_or_disappear_during_a_pause() {
    let directory = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let current = library(&sandbox, directory.path(), id, "0.4.0");
    sandbox.insert_lib(id.into(), current.clone());
    let app = sandbox.fixture_slot("client".into(), "1.0.0");
    app.app_dependencies
        .insert("bad".into(), (id.into(), "invalid".into()));
    assert!(sandbox.app_versions("client").is_none());
    sandbox
        .fixture_slot("client".into(), "1.0.0")
        .app_dependencies
        .insert("std/comm/message".into(), (id.into(), "^0.4".into()));
    {
        let _paused = current.database.pause().unwrap();
        assert_eq!(
            sandbox.app_versions("client").unwrap(),
            r#"{"std/comm/message":"0.4.0"}"#
        );
    }
    sandbox.put(
        id,
        "0.4.1",
        "0.4.0",
        ReleaseSlot {
            errors: BTreeMap::from([("lib", "cannot load".into())]),
            standard_paths: vec!["/comm/message".into()],
            ..ReleaseSlot::default()
        },
    );
    assert_eq!(
        sandbox.app_versions("client").unwrap(),
        r#"{"std/comm/message":"0.4.1"}"#
    );
    let mut req = request(None);
    req.headers_mut()
        .insert("accept-version", "=0.4.1".parse().unwrap());
    let Err(rejection) = select_library(&sandbox, &req) else {
        panic!("routed a failed release")
    };
    assert_eq!(
        rejection.into_response().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn app_entry_head_keeps_pins_on_revalidation_but_omits_them_on_redirect() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("index.html"), b"hello").unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let provider = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let lib = library(&sandbox, directory.path(), provider, "0.4.1");
    sandbox.insert_lib(provider.into(), lib);
    let client = "alice.dhttp.net/client";
    sandbox.insert_app(
        client.into(),
        (
            "1.0.0".into(),
            Arc::new(std::fs::File::open(directory.path()).unwrap()),
        ),
    );
    sandbox
        .fixture_slot(client.into(), "1.0.0")
        .app_dependencies
        .insert("std/comm/message".into(), (provider.into(), "^0.4".into()));
    let endpoint = crate::test_support::identity::endpoint("alice");
    let router = super::api_router(&sandbox, endpoint.clone());
    let head = |path: &str| {
        Request::head(path)
            .extension(endpoint.local_authority().unwrap().unwrap())
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let redirect = router.clone().oneshot(head("/app/client")).await.unwrap();
    assert_eq!(redirect.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(!redirect.headers().contains_key("pishoo-app-versions"));
    let first = router.clone().oneshot(head("/app/client/")).await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let mut conditional = head("/app/client/");
    conditional
        .headers_mut()
        .insert("if-none-match", first.headers()["etag"].clone());
    let cached = router.oneshot(conditional).await.unwrap();
    assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
    for response in [first, cached] {
        assert_eq!(
            response.headers()["pishoo-app-versions"],
            r#"{"std/comm/message":"0.4.1"}"#
        );
    }
}
