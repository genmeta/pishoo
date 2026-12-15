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
        builder = builder.header("pishoo-package-version", version);
    }
    builder.body(axum::body::Body::empty()).unwrap()
}

#[tokio::test]
async fn range_bound_callers_must_still_honor_an_explicit_request_pin() {
    let directory = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let active = library(&sandbox, directory.path(), id, "0.3.9");
    sandbox.libs.insert(id.into(), active.clone());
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
    for pin in [None, Some("0.3.9")] {
        assert!(Arc::ptr_eq(&active, &select(pin).unwrap()));
    }
    assert!(matches!(
        select(Some("0.3.8")),
        Err(Error::PackagePolicy {
            code: "package_version_unavailable",
            ..
        })
    ));
    assert!(matches!(
        select(Some("0.4.0")),
        Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            ..
        })
    ));
    assert!(matches!(
        select(Some("^0.3.8")),
        Err(Error::PackagePolicy {
            code: "invalid_package_version",
            ..
        })
    ));
}

#[tokio::test]
async fn only_the_active_version_is_routable_but_inflight_self_calls_remain_bound() {
    let directory = tempfile::tempdir().unwrap();
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    let id = "dev.genmeta.tech.dhttp.net/std/comm/message";
    let old = library(&sandbox, directory.path(), id, "1.0.0");
    let new = library(&sandbox, directory.path(), id, "2.0.0");
    sandbox.libs.insert(id.to_owned(), old.clone());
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
        next.libs.insert(id.to_owned(), new.clone());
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
            Err(Error::PackagePolicy {
                code: "package_version_unavailable",
                status: StatusCode::NOT_ACCEPTABLE
            })
        ));
    }
    assert!(matches!(
        select_library(&sandbox, &request(Some("1.0"))),
        Err(Error::PackagePolicy {
            code: "invalid_package_version",
            ..
        })
    ));
    let mut conflicting = request(Some("2.0.0"));
    conflicting.extensions_mut().insert(caller);
    assert!(matches!(
        select_library(&sandbox, &conflicting),
        Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            ..
        })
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
            .get("pishoo-package-version")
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
            .any(|value| value.to_str().unwrap().contains("Pishoo-Package-Version"))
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

#[cfg(feature = "multi-version")]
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
            next.promote(id, version);
            next.libs.insert(id.into(), lib);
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
        (vec!["0.4,0.5"], Some(&caller), 1),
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
        vec!["^0.4.9"],
        vec![""],
    ] {
        assert!(matches!(
            select(&input, None),
            Err(Error::PackagePolicy {
                status: StatusCode::BAD_REQUEST,
                ..
            })
        ));
    }
    for headers in [["0.5"], ["0.4.8"]] {
        assert!(matches!(
            select(&headers, Some(&caller)),
            Err(Error::PackagePolicy {
                status: StatusCode::CONFLICT,
                ..
            })
        ));
    }
    assert!(matches!(
        select(&["0.5"], Some(&retained[0])),
        Err(Error::PackagePolicy {
            status: StatusCode::CONFLICT,
            ..
        })
    ));
}
