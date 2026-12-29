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

fn notes_package(author: &dhttp::LocalAuthority, version: &str, second_title: &str) -> Vec<u8> {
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
    crate::package::tests::package_fixture(
        &document,
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
        std::collections::BTreeMap::from([("index.html".into(), b"Notes".to_vec())]),
        author,
    )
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
        let bytes = notes_package(&author, version, second_title);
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

async fn friend_router(
    sandbox: crate::sandbox::Sandbox,
) -> (
    Router,
    Arc<AccessService>,
    dhttp::LocalAuthority,
    dhttp::LocalAuthority,
) {
    let authority = |name: &str| {
        crate::test_support::identity::endpoint(name)
            .local_authority()
            .unwrap()
            .unwrap()
            .clone()
    };
    let owner = authority("usopp.li.dhttp.net");
    let peer = authority("zero.ai.dhttp.net");
    let subject = |identity: &dhttp::LocalAuthority| {
        SubjectId::parse(&agents::subject(identity).unwrap()).unwrap()
    };
    let access = Arc::new(
        crate::test_support::access("sqlite::memory:", owner.name(), &subject(&owner))
            .await
            .unwrap(),
    );
    let peer_subject = subject(&peer);
    access
        .change_contact(peer.name(), |db| {
            db.execute(
                "INSERT INTO contact(name,subject_id,status,expired_after,created_at,updated_at)
                 VALUES(?1,?2,'active',1,1,1)",
                [peer.name(), peer_subject.as_str()],
            )?;
            Ok::<_, access_control::Error>(((), Some(peer_subject)))
        })
        .await
        .unwrap();
    let router = access_router(&mut Default::default(), access.clone())
        .fallback(|| async { StatusCode::OK })
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ))
        .layer(axum::Extension(Arc::new(std::sync::RwLock::new(sandbox))))
        .layer(axum::middleware::from_fn(normalize_uri));
    (router, access, owner, peer)
}

async fn send(
    router: &Router,
    who: &dhttp::LocalAuthority,
    method: Method,
    path: &str,
    body: Value,
) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .extension(who.clone())
        .header(header::CONTENT_TYPE, "application/json")
        .body(if body.is_null() {
            AxumBody::empty()
        } else {
            AxumBody::from(body.to_string())
        })
        .unwrap();
    router.clone().oneshot(request).await.unwrap()
}

#[tokio::test]
async fn friend_review_confirms_the_read_set_and_revokes_only_the_selected_operation() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let mut sandbox = crate::sandbox::Sandbox::new(Arc::new(crate::WasmRuntime::new().unwrap()));
    let author = crate::package::tests::publisher("alice.dhttp.net", 'a');
    let id = "alice.dhttp.net/suite/notes";
    crate::package::tests::install_fixture_packages(
        &profile,
        &[(id.to_owned(), notes_package(&author, "1.0.0", "Write"))],
        &mut sandbox,
    )
    .unwrap();

    let (router, access, owner, peer) = friend_router(sandbox).await;
    let visit = async |method, path: &str| send(&router, &peer, method, path, Value::Null).await;
    let app = "/app/suite/notes/";
    let entry = "/suite/notes/entry/42";
    let page = visit(Method::GET, app).await;
    let read = visit(Method::GET, entry).await;
    assert_eq!(page.status(), StatusCode::ACCEPTED);
    assert_eq!(read.status(), StatusCode::ACCEPTED);
    let location = page.headers()[header::LOCATION].to_str().unwrap();
    assert_ne!(location, read.headers()[header::LOCATION]);

    let response = send(
        &router,
        &owner,
        Method::GET,
        "/std/acl/review/list",
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let inbox: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let pending = inbox["pending"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    let row = &pending[0];
    assert_eq!(row["request_count"], 2);
    assert_eq!(row["permission"]["package"], id);
    assert_eq!(row["permission"]["key"], "read");
    assert_eq!(
        row["permission"]["endpoints"],
        json!([
            {"method":"GET","path":"/app/suite/notes"},
            {"method":"GET","path":"/suite/notes/entry/{id}"},
            {"method":"HEAD","path":"/suite/notes/entry/{id}"}
        ])
    );

    // A client that did not see this exact set cannot grant it persistently.
    for decision in [
        json!({"action":"allow","remember":true}),
        json!({"action":"allow","remember":true,"permission_hash":"stale"}),
    ] {
        let result = send(&router, &owner, Method::PATCH, location, decision).await;
        assert_eq!(result.status(), StatusCode::CONFLICT);
        assert!(
            access
                .list_rules_for_grantee(peer.name())
                .await
                .unwrap()
                .is_empty()
        );
    }
    let decision =
        json!({"action":"allow","remember":true,"permission_hash":row["permission_hash"]});
    let result = send(&router, &owner, Method::PATCH, location, decision).await;
    assert_eq!(result.status(), StatusCode::NO_CONTENT);
    assert!(access.list_pending_reviews().await.unwrap().is_empty());
    for path in [app, entry, "/suite/notes/entry/43"] {
        assert_eq!(visit(Method::GET, path).await.status(), StatusCode::OK);
    }
    assert_eq!(
        visit(Method::PUT, entry).await.status(),
        StatusCode::ACCEPTED
    );

    let rule = format!(
        "/std/acl/rule/{}/GET/suite/notes/entry/%7Bid%7D",
        peer.name()
    );
    let direct = send(
        &router,
        &owner,
        Method::PUT,
        &rule,
        json!({"effect":"allow"}),
    )
    .await;
    assert_eq!(direct.status(), StatusCode::BAD_REQUEST);
    let revoked = send(&router, &owner, Method::DELETE, &rule, Value::Null).await;
    assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        visit(Method::GET, entry).await.status(),
        StatusCode::ACCEPTED
    );
    for (method, path) in [(Method::HEAD, entry), (Method::GET, app)] {
        assert_eq!(visit(method, path).await.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn friend_attachment_reads_use_the_confirmed_message_set_and_respect_denials() {
    use access_control::{Effect, Grantee, Method as RuleMethod};
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let mut sandbox = crate::sandbox::Sandbox::new(Arc::new(crate::WasmRuntime::new().unwrap()));
    let author = crate::package::tests::publisher("dev.genmeta.tech.dhttp.net", 'a');
    let document = json!({
        "openapi":"3.1.0",
        "info":{"title":"Message","version":"1.0.0","description":"test","license":{"name":"MIT"}},
        "x-pishoo":{"publisher":author.name(),"name":"std/comm/message"},
        "x-access-groups":{"message":{"title":"Messaging","operations":["read","inspect","history"]}},
        "paths":{
        "/comm/message/{conversation}":{
            "get":{"operationId":"history","summary":"history","x-access-group":"message","responses":{"200":{"description":"ok"}}}
        },
        "/comm/message/{conversation}/file/{id}":{
            "get":{"operationId":"read","summary":"read","x-access-group":"message","responses":{"200":{"description":"ok"}}},
            "head":{"operationId":"inspect","summary":"inspect","x-access-group":"message","responses":{"200":{"description":"ok"}}}
        }}
    });
    let bytes = crate::package::tests::package_fixture(
        &document,
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
        Default::default(),
        &author,
    );
    crate::package::tests::install_fixture_packages(
        &profile,
        &[(format!("{}/std/comm/message", author.name()), bytes)],
        &mut sandbox,
    )
    .unwrap();
    let (router, access, owner, peer) = friend_router(sandbox).await;
    let path = "/std/comm/message/zero.ai/file/42";
    let visit = async |method| send(&router, &peer, method, path, Value::Null).await;
    #[cfg(feature = "compat-wire")]
    {
        // An old index alone cannot identify an attachment for review.
        let index = send(
            &router,
            &peer,
            Method::POST,
            "/std/comm/message",
            json!({"type":"file_read","index":1}),
        )
        .await;
        assert_eq!(index.status(), StatusCode::FORBIDDEN);
        assert!(access.list_pending_reviews().await.unwrap().is_empty());
    }
    let read = visit(Method::GET).await;
    assert_eq!(read.status(), StatusCode::ACCEPTED);
    let inbox = send(
        &router,
        &owner,
        Method::GET,
        "/std/acl/review/list",
        Value::Null,
    )
    .await;
    let body: Value =
        serde_json::from_slice(&inbox.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let row = &body["pending"][0];
    assert_eq!(row["api"], path);
    assert_eq!(row["permission"]["key"], "message");
    let decision =
        json!({"action":"allow","remember":true,"permission_hash":row["permission_hash"]});
    assert_eq!(
        send(
            &router,
            &owner,
            Method::PATCH,
            read.headers()[header::LOCATION].to_str().unwrap(),
            decision
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    for method in [Method::GET, Method::HEAD] {
        assert_eq!(visit(method).await.status(), StatusCode::OK);
    }
    #[cfg(feature = "compat-wire")]
    for kind in ["file_read", "file_info"] {
        let legacy = send(
            &router,
            &peer,
            Method::POST,
            "/std/comm/message",
            json!({"type":kind,"id":"42"}),
        )
        .await;
        assert_eq!(legacy.status(), StatusCode::OK);
    }
    assert_eq!(
        send(
            &router,
            &peer,
            Method::GET,
            "/std/comm/message/zero.ai~%23work?after=0",
            Value::Null
        )
        .await
        .status(),
        StatusCode::OK
    );
    access
        .set_rule(
            RuleMethod::Specified(Method::GET),
            path,
            Effect::Deny,
            Grantee::Named,
        )
        .await
        .unwrap();
    assert_eq!(visit(Method::GET).await.status(), StatusCode::FORBIDDEN);
    #[cfg(feature = "compat-wire")]
    {
        access
            .set_rule(
                RuleMethod::Specified(Method::POST),
                "/std/comm/message",
                Effect::Deny,
                Grantee::Named,
            )
            .await
            .unwrap();
        assert_eq!(visit(Method::HEAD).await.status(), StatusCode::FORBIDDEN);
    }
    assert!(access.list_pending_reviews().await.unwrap().is_empty());
}
