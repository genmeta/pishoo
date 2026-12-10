//! Real local Lib calls preserve foreground identity.
use std::path::Path;

use http_body_util::BodyExt;
use serde_json::{Value, json};

use super::*;

async fn call(endpoint: &dhttp::Endpoint, path: &str) -> (u16, Value) {
    let response = tokio::time::timeout(
        Duration::from_secs(15),
        endpoint.get(format!("https://alice.dhttp.net{path}").parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"body":String::from_utf8_lossy(&bytes)})),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "build tests/fixtures/lib-http-probe and profile-lib; run alone, owns TLS/DNS/home and UDP"]
async fn dependent_libs_use_standard_local_http_with_real_caller_identity() {
    let root = tempfile::tempdir().unwrap();
    credentials::generate(
        root.path(),
        &[("alice", "alice.dhttp.net"), ("bob", "bob.dhttp.net")],
    );
    let previous = std::env::var_os("DHTTP_HOME");
    unsafe {
        std::env::set_var("DHTTP_HOME", root.path());
    }
    let _environment = scopeguard::guard(previous, |previous| unsafe {
        match previous {
            Some(value) => std::env::set_var("DHTTP_HOME", value),
            None => std::env::remove_var("DHTTP_HOME"),
        }
    });
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(socket.socket().address());

    qdns::NameService::add(Arc::new(PeerResolver(address)));
    let project = Path::new(env!("CARGO_MANIFEST_DIR"));
    let profile_repo = std::path::PathBuf::from(
        std::env::var_os("PISHOO_PROFILE_REPO")
            .expect("set PISHOO_PROFILE_REPO to the independent Profile checkout"),
    );
    let mut profile_doc: Value =
        serde_json::from_slice(&std::fs::read(profile_repo.join("openapi.json")).unwrap()).unwrap();
    let publisher = "dev.genmeta.tech.dhttp.net";
    profile_doc["x-pishoo"] = json!({"kind":"lib","publisher":publisher,"name":"std/profile",
        "dependencies":[]});
    let profile_id = format!("{publisher}/std/profile");
    let probe_id = format!("{publisher}/std/http-probe");
    let authority = crate::package::tests::publisher(publisher, 'a');
    let profile_package = crate::package::tests::package_fixture(
        &profile_doc,
        &std::fs::read(
            std::env::var_os("PISHOO_PROFILE_COMPONENT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| profile_repo.join("dist/lib.wasm")),
        )
        .expect("build Profile with matching OpenAPI first"),
        std::collections::BTreeMap::new(),
        &authority,
    );
    let probe_path = std::env::var_os("PISHOO_LIB_HTTP_PROBE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            project.join(
                "tests/fixtures/lib-http-probe/target/wasm32-wasip2/release/lib_http_probe.wasm",
            )
        });
    let probe_wasm = std::fs::read(probe_path).expect("build lib-http-probe first");
    let inspector_doc = json!({
        "openapi":"3.1.0",
        "info":{"title":"HTTP inspector","description":"Report local service caller","version":"0.1.0","license":{"name":"MIT"}},
        "x-pishoo":{"kind":"lib","publisher":publisher,"name":"std/http-inspector","dependencies":[]},
        "paths":{"/http-inspector/identity":{"get":{"operationId":"inspect","summary":"Report caller"}}}
    });
    let inspector = crate::package::tests::package_fixture(
        &inspector_doc,
        &probe_wasm,
        std::collections::BTreeMap::new(),
        &authority,
    );
    let probe_doc = json!({
        "openapi":"3.1.0",
        "info":{"title":"HTTP probe","description":"Probe local Lib calls","version":"0.1.0","license":{"name":"MIT"}},
        "x-pishoo":{"kind":"lib","publisher":publisher,"name":"std/http-probe","dependencies":[
            {"publisher":publisher,"name":"std/profile","version":profile_doc["info"]["version"]},
            {"publisher":publisher,"name":"std/http-inspector","version":"0.1.0"}
        ]},
        "paths":{"/http-probe/call":{"get":{"operationId":"call","summary":"Call dependencies"}}}
    });
    let probe = crate::package::tests::package_fixture(
        &probe_doc,
        &probe_wasm,
        std::collections::BTreeMap::new(),
        &authority,
    );
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    std::fs::create_dir_all(profile.join("lib")).unwrap();
    load_server_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    crate::package::install_lib(
        &profile,
        &format!("{publisher}/std/http-inspector"),
        &inspector,
        &runtime,
    )
    .unwrap();
    crate::package::install_lib(&profile, &profile_id, &profile_package, &runtime).unwrap();
    crate::package::install_lib(&profile, &probe_id, &probe, &runtime).unwrap();
    let mut server = load_server(profile.clone(), runtime).await.unwrap();
    server
        .access
        .set_rule(
            access_control::Method::Specified(Method::GET),
            "/std/http-probe/call",
            access_control::Effect::Allow,
            access_control::Grantee::Named,
        )
        .await
        .unwrap();
    let router = server.router.clone();
    let listener = server
        .endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |request: http::Request<Body>| {
                let router = router.clone();
                async move { router.oneshot(request.map(AxumBody::new)).await }
            }),
        )
        .unwrap();
    let alice = server.endpoint.clone();
    let bob = crate::test_support::identity::load("bob").await.unwrap();
    for endpoint in [&alice, &bob] {
        let authority = endpoint.local_authority().unwrap().unwrap();
        let subject = dhttp_identity::identity::extract_dhttp_subject_key_identifier(
            authority.certificates(),
        )
        .unwrap();
        let origin = json!({"name":authority.name(),"subject":subject.owner_hash().as_str()});
        let (status, output) = call(endpoint, "/std/http-probe/call").await;
        assert_eq!(status, 200);
        assert_eq!(output["caller"], origin);
        assert_eq!(
            output["profile"],
            json!({"status":200,"body":{
                "nickname":null,"introduction":null,"updated_at":0,"has_avatar":false
            }}),
        );
        assert_eq!(
            output["inspector"],
            json!({"status":200,"body":{"service":"std/http-probe","origin":origin}}),
        );
    }
    server.close().await.unwrap();
    drop(listener);
}
