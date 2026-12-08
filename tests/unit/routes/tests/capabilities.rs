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
    let router = capabilities_router(sandbox.clone());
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
        let mut proof = crate::package::tests::packages::with_proof((id.to_owned(), bytes));
        proof.2["_requested"] = true.into();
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
        assert_eq!(body.as_object().unwrap().len(), 1);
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
