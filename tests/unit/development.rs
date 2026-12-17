use axum::body::Body;
use http::Request;
use http_body_util::BodyExt;
use tower::ServiceExt;

use super::*;

#[tokio::test]
async fn registered_apps_follow_directory_replacement_and_serve_current_files() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch("BEGIN;
        INSERT INTO package(name,author,default_version,installed_at) VALUES ('hello','alice.dhttp.net','1.0.0',1);
        INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at)
        VALUES ('hello','1.0.0',0,1,1,1); COMMIT;").unwrap();
    std::fs::create_dir_all(profile.join("lib/stray.preview")).unwrap();
    std::fs::write(profile.join("lib/stray.wasm.1.0.0"), b"unregistered").unwrap();
    let app = profile.join("app/hello.1.0.0");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("index.html"), "first").unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let sandbox = Arc::new(RwLock::new(Sandbox::new(runtime)));
    sandbox.write().unwrap().refresh_packages(&profile).unwrap();
    let endpoint = crate::test_support::identity::endpoint(profile.name());
    let router = Sandbox::api_router(sandbox.clone(), endpoint.clone(), axum::Router::new());
    let request = || Request::get("/app/hello/").body(Body::empty()).unwrap();
    let get = || async {
        router
            .clone()
            .oneshot(request())
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
    };
    assert_eq!(get().await, "first");
    std::fs::write(app.join("index.html"), "edited").unwrap();
    assert_eq!(get().await, "edited");

    std::fs::rename(&app, profile.join("app/previous")).unwrap();
    std::fs::create_dir(&app).unwrap();
    std::fs::write(app.join("index.html"), "replacement").unwrap();
    sandbox.write().unwrap().refresh_packages(&profile).unwrap();
    assert_eq!(get().await, "replacement");

    db.execute("DELETE FROM package WHERE name='hello'", [])
        .unwrap();
    sandbox.write().unwrap().refresh_packages(&profile).unwrap();
    assert_eq!(
        router.oneshot(request()).await.unwrap().status(),
        http::StatusCode::NOT_FOUND
    );
    let state = sandbox.read().unwrap();
    assert!(state.libs_count() == 0);
    assert!(matches!(
        select_library(&state, &Request::get("/stray").body(Body::empty()).unwrap()),
        Err(LibraryRejection::Other(Error::RouteNotFound))
    ));
    assert!(profile.join("lib/stray.preview").is_dir());
}
