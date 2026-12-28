use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::identity::IdentityProfile;

#[tokio::test]
async fn permission_catalog_uses_openapi_from_the_active_release() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let runtime = Arc::new(crate::WasmRuntime::new().unwrap());
    let sandbox = Arc::new(std::sync::RwLock::new(crate::sandbox::Sandbox::new(
        runtime,
    )));
    let router = capabilities_router(&mut Default::default(), sandbox.clone());
    let apis = crate::routes::api::router(&mut Default::default(), sandbox.clone());
    let id = "alice.dhttp.net/notes";
    for version in ["1.0.0", "2.0.0"] {
        let document = json!({
            "openapi":"3.1.0",
            "info":{"title":"Notes","version":version,"description":"test","license":{"name":"MIT"}},
            "x-pishoo":{"kind":"lib","publisher":"alice.dhttp.net","name":"notes","dependencies":[]},
            "x-access-groups":{"read":{"title":format!("Read {version}"),"operations":["read"]}},
            "paths":{"/entry/list":{"get":{"operationId":"read","summary":"Read",
                "x-access-group":"read","responses":{"200":{"description":"ok"}}}}},
        });
        let bytes = crate::package::tests::package_fixture(
            &document,
            include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
            Default::default(),
            &crate::package::tests::publisher("alice.dhttp.net", 'a'),
        );
        let proof = crate::package::tests::packages::with_proof((id.to_owned(), bytes));
        crate::package::install::install_packages(
            &profile,
            &[proof],
            &mut sandbox.write().unwrap(),
        )
        .unwrap();
        let response = router
            .clone()
            .oneshot(
                Request::get("/std/acl/permission/list")
                    .body(AxumBody::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(body.as_object().unwrap().len(), 2);
        assert_eq!(
            body["pishoo · 应用部署 / Application deployment"]["endpoints"],
            json!({"/std/sys/deploy":["POST","DELETE"]})
        );
        let items = api_items(&apis).await;
        let reads = items
            .iter()
            .filter(|op| op["path"] == "/notes/entry/list")
            .collect::<Vec<_>>();
        assert_eq!(reads.len(), 1);
        assert_eq!(reads[0]["version"], version);
        assert_eq!(reads[0]["description"], "Read");
        let key = format!("{id} · Read {version}");
        assert_eq!(body[key]["endpoints"], json!({"/notes/entry/list":["GET"]}));
    }
    let response = router
        .oneshot(
            Request::put("/std/acl/permission/list")
                .body(AxumBody::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn catalog_keeps_full_mounts_and_reports_ambiguous_legacy_labels() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let sandbox = Arc::new(std::sync::RwLock::new(crate::sandbox::Sandbox::new(
        Arc::new(crate::WasmRuntime::new().unwrap()),
    )));
    let router = capabilities_router(&mut Default::default(), sandbox.clone());
    let apis = crate::routes::api::router(&mut Default::default(), sandbox.clone());
    let author = crate::package::tests::publisher("alice.dhttp.net", 'a');
    let id = "alice.dhttp.net/suite/notes";
    for (version, second_title) in [("1.0.0", "Write"), ("2.0.0", "阅读 / Read")] {
        let document = json!({
            "openapi":"3.1.0",
            "info":{"title":"Notes","version":version,"description":"test","license":{"name":"MIT"}},
            "x-pishoo":{"publisher":author.name(),"name":"suite/notes"},
            "x-access-groups":{
                "read":{"title":{"en":"Read","zh-CN":"阅读"},"app":true,"operations":["read","check"]},
                "write":{"title":second_title,"operations":["write"]}
            },
            "paths":{"/entry/{id}":{
                "get":{"operationId":"read","summary":"read","x-access-group":"read","responses":{"200":{"description":"ok"}}},
                "head":{"operationId":"check","summary":"check","x-pishoo":{"access-group":"read"},"responses":{"200":{"description":"ok"}}},
                "put":{"operationId":"write","summary":"write","x-access-group":"write","responses":{"200":{"description":"ok"}}},
                "delete":{"operationId":"delete","summary":"not grouped","responses":{"204":{"description":"deleted"}}}
            }}
        });
        let bytes = crate::package::tests::package_fixture(
            &document,
            include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
            std::collections::BTreeMap::from([("index.html".into(), b"Notes".to_vec())]),
            &author,
        );
        crate::package::tests::install_fixture_packages(
            &profile,
            &[(id.to_owned(), bytes)],
            &mut sandbox.write().unwrap(),
        )
        .unwrap();
        let response = router
            .clone()
            .oneshot(
                Request::get("/std/acl/permission/list?details=1")
                    .body(AxumBody::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(!response.headers().contains_key("Pishoo-Permission-Keys"));
        let status = response.status();
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        let operations = api_items(&apis).await;
        let app = operations
            .iter()
            .find(|item| item["source"] == "app")
            .unwrap();
        assert_eq!(app["package"], id);
        assert_eq!(app["version"], version);
        assert_eq!(app["path"], "/app/suite/notes");
        assert_eq!(app["method"], "GET");
        assert_eq!(app["description"], "test");
        let ungrouped = operations
            .iter()
            .find(|op| op["method"] == "DELETE")
            .unwrap();
        assert_eq!(ungrouped["path"], "/suite/notes/entry/{id}");
        assert_eq!(ungrouped["description"], "not grouped");
        assert_eq!(ungrouped["version"], version);
        if version == "1.0.0" {
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                body[format!("{id} · 阅读 / Read")]["endpoints"],
                json!({
                    "/app/suite/notes":["GET"],"/suite/notes/entry/{id}":["GET","HEAD"]
                })
            );
            assert_eq!(
                body[format!("{id} · Write")]["endpoints"],
                json!({"/suite/notes/entry/{id}":["PUT"]})
            );
        } else {
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(body["error"], "conflict");
            assert!(body.get(format!("{id} · 阅读 / Read")).is_none());
        }
    }
    sandbox
        .write()
        .unwrap()
        .update_packages(|all| all.remove(id));
    assert!(
        api_items(&apis)
            .await
            .iter()
            .all(|op| op["source"] == "native")
    );
}

async fn api_items(apis: &axum::Router) -> Vec<Value> {
    let response = apis
        .clone()
        .oneshot(
            Request::get("/std/acl/api/list")
                .body(AxumBody::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    body["items"].as_array().unwrap().clone()
}
