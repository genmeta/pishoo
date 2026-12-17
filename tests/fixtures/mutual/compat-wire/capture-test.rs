// Included by the isolated local test host's mutual.rs only.
#[cfg(feature = "compat-wire")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires the signed Demo archives from the local store"]
async fn capture_old_demo_hops() {
    let input = std::path::PathBuf::from(std::env::var_os("PISHOO_DEMO_DIR").unwrap());
    let root = tempfile::tempdir().unwrap();
    let server = server(root.path()).await;
    crate::configure(&server.profile, None, true).unwrap();
    let install = |batch: &[(&'static str, &'static str, &'static str)]| {
        crate::package::tests::released::install_archives(
            &server.profile,
            &mut server.sandbox.write().unwrap(),
            &input,
            batch,
        )
        .unwrap();
    };
    install(&[MESSAGE, GROUP]);
    install(&[
        ("message-0.3.12", MESSAGE.1, "0.3.12"),
        ("group-0.1.8", GROUP.1, "0.1.8"),
    ]);
    let capture = |headers: http::HeaderMap| {
        serde_json::from_slice::<Value>(headers["demo-peer-request"].as_bytes()).unwrap()
    };
    let ((first, a), (second, b)) = tokio::join!(
        call(&server, "/std/demo/message", Some("=0.3.8"), 200),
        call(&server, "/std/demo/message?peer=0.1.5", Some("=0.3.12"), 200)
    );
    assert_eq!(
        capture(first),
        serde_json::json!({"method":"GET","url":"/std/demo/group/info","headers":{"If-Reviewed":"break"}})
    );
    assert_eq!(capture(second)["headers"]["Accept-Versions"], "0.1.5");
    assert_eq!(a["peer"]["version"], "0.1.8");
    assert_eq!(b["peer"]["version"], "0.1.8");
    let (headers, _) = call(&server, "/std/demo/group?peer=0.3.8", Some("=0.1.5"), 400).await;
    assert_eq!(capture(headers)["headers"]["Accept-Version"], "0.3.8");
    let (headers, _) = call(&server, "/std/demo/group?peer=0.4", Some("=0.1.8"), 409).await;
    assert_eq!(capture(headers)["url"], "/std/demo/message/info");
    let (headers, _) = call(&server, "/std/demo/message", Some("0.4"), 406).await;
    assert!(!headers.contains_key("demo-peer-request"));
    install(&[("message-0.3.13", MESSAGE.1, "0.3.13")]);
    let (headers, data) = call(&server, "/std/demo/message", Some("=0.3.13"), 200).await;
    assert!(!headers.contains_key("demo-peer-request"));
    assert_eq!(data["peer_request"]["url"], "/std/demo/group/info");
}
