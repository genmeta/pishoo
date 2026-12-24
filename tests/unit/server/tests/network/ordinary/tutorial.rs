//! A local teaching fixture, deliberately limited to http-demo. No WAZ
//! leaves the test process. Do not use real identities or a running host.
use super::*;
use std::{fs, path::Path};

const DOMAIN: &str = "www.baidu.com";
const ENTRY: &str = "https://alice.dhttp.net/http-demo/fetch";

fn demo_archive(project: &Path) -> Vec<u8> {
    let mut doc: Value =
        toml::from_str(&fs::read_to_string(project.join("jade.toml")).unwrap()).unwrap();
    let package = doc["package"].as_object_mut().unwrap();
    assert_eq!(package["name"], "http-demo");
    assert_eq!(package["author"], "alice");
    assert_eq!(package["version"], "0.1.0");
    let requirement = package.remove("pishoo").expect("set package.pishoo");
    assert!(
        package
            .insert("pishoo-version".into(), requirement)
            .is_none()
    );
    let network = doc["network"].as_object_mut().expect("missing [network]");
    assert_eq!(network.len(), 1, "only network.domains is accepted");
    assert!(
        network["domains"] == json!([DOMAIN]) || network["domains"] == json!([]),
        "use [\"www.baidu.com\"] or [] in this demo"
    );
    network.insert("version".into(), 1.into());
    assert_eq!(
        doc.as_object().unwrap().len(),
        2,
        "this demo has no other project sections"
    );
    doc["format"] = "waz/2".into();
    doc["dependencies"] = json!([]);
    doc["wasm"] = "wasm/http-demo.wasm".into();

    let mut wasm =
        fs::read(project.join("wasm/target/wasm32-wasip2/release/http_demo.wasm")).unwrap();
    println!("Rust component SHA-256: {:x}", Sha256::digest(&wasm));
    append_openapi(
        &mut wasm,
        &fs::read(project.join("wasm/openapi.json")).unwrap(),
    );
    println!("With OpenAPI SHA-256: {:x}", Sha256::digest(&wasm));
    jade_waz::archive::write_v2(&BTreeMap::from([
        (
            "manifest.toml".into(),
            toml::to_string(&doc).unwrap().into_bytes(),
        ),
        ("wasm/http-demo.wasm".into(), wasm),
    ]))
    .unwrap()
}

async fn fetch(caller: &Caller, server: &Server) -> (u16, Bytes) {
    let request = Request::get(ENTRY)
        .header("accept-version", "=0.1.0")
        .body(AxumBody::empty())
        .unwrap();
    let (status, body) = caller.send(server, request, true).await;
    (status.as_u16(), body)
}

#[tokio::test]
#[ignore = "run tests/scripts/try-wasi-http.sh alone; sends a real HTTPS GET to www.baidu.com"]
async fn try_http_demo() {
    let project = std::path::PathBuf::from(
        std::env::var_os("PISHOO_HTTP_DEMO").expect("run tests/scripts/try-wasi-http.sh"),
    );
    let archive = demo_archive(&project);
    let digest = format!("{:x}", Sha256::digest(&archive));
    let home = tempfile::tempdir().unwrap();
    let caller = Caller::new(home.path()).await;
    let profile = profile(home.path(), "alice");
    let server = load_server(profile.clone(), Arc::new(WasmRuntime::new().unwrap()))
        .await
        .unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let schema: i64 = db
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    println!(
        "Pishoo {} | {} | temporary v{schema} DB {}",
        env!("CARGO_PKG_VERSION"),
        profile.name(),
        db.path().unwrap()
    );
    drop(db);

    let deploy = Request::post(crate::package::DEPLOY_PATH)
        .header("content-type", "application/zip")
        .body(AxumBody::from(archive))
        .unwrap();
    let receipt = caller.json(&server, deploy).await;
    assert_eq!(receipt["package_sha256"], digest);
    assert_eq!(receipt["id"], "alice.dhttp.net/http-demo");
    println!("Development WAZ SHA-256: {digest}");
    let facts = caller.get(&server, "/std/sys/pkg/http-demo").await;
    let domains = &facts["network"]["domains"];
    assert_eq!(facts["network"], json!({"version":1, "domains":domains}));
    println!("development | declared domains={domains}");
    tokio::time::timeout(Duration::from_secs(60), async {
        let (status, body) = fetch(&caller, &server).await;
        let report = std::str::from_utf8(&body).unwrap();
        println!("GET https://{DOMAIN}/ -> {status} {report}");
        if domains == &json!([]) {
            assert_eq!((status, report), (403, "host_denied"));
            return;
        }
        assert_eq!(domains, &json!([DOMAIN]));
        // A live response may vary in size. Require a complete nonempty page.
        assert_eq!(status, 200, "HTTPS GET failed: {report}");
        assert!(
            report
                .strip_prefix("upstream=200 bytes=")
                .and_then(|n| n.parse::<u64>().ok())
                .is_some_and(|n| n > 0),
            "expected a nonempty response, got {report}"
        );
    })
    .await
    .expect("timed out waiting for the Baidu HTTPS demo");
}
