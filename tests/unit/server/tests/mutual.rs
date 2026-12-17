//! Real local HTTP between two distinct Wasm components in a temporary identity.
use super::*;
use http_body_util::BodyExt;
use serde_json::Value;

const MESSAGE: (&str, &str, &str) = ("message-0.3.8", "std/demo/message", "0.3.8");
const GROUP: (&str, &str, &str) = ("group-0.1.5", "std/demo/group", "0.1.5");
const MESSAGE_PATCH: (&str, &str, &str) = ("message-0.3.15", "std/demo/message", "0.3.15");
const GROUP_PATCH: (&str, &str, &str) = ("group-0.1.10", "std/demo/group", "0.1.10");

const HOST: &str = concat!("pishoo/", env!("CARGO_PKG_VERSION"));

async fn call(
    server: &Server,
    path: &str,
    accept: Option<&str>,
    expected: u16,
) -> (http::HeaderMap, Value) {
    let mut req = Request::builder()
        .uri(format!("https://alice.dhttp.net{path}"))
        .extension(server.endpoint.local_authority().unwrap().unwrap());
    if let Some(choice) = accept {
        req = req.header("Accept-Versions", choice);
    }
    let response = server
        .router
        .clone()
        .oneshot(req.body(AxumBody::empty()).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    assert_eq!(parts.headers["server"], HOST);
    assert!(!parts.headers.contains_key("pishoo-version"));
    let bytes = body.collect().await.unwrap().to_bytes();
    assert_eq!(
        parts.status.as_u16(),
        expected,
        "{path} {accept:?}: {bytes:?}"
    );
    let data: Value = serde_json::from_slice(&bytes).unwrap();
    if let Some(version) = data["self"]["version"].as_str() {
        // A nested 406 is a result of executing this Lib, not a miss for this hop.
        assert!(!parts.headers.contains_key("supported-versions"));
        assert_eq!(parts.headers["version"], version);
        assert_eq!(
            parts.headers.get("pishoo-package-version"),
            cfg!(feature = "compat-wire").then(|| &parts.headers["version"])
        );
    } else {
        assert!(!parts.headers.contains_key("version"));
        assert!(!parts.headers.contains_key("pishoo-package-version"));
        if expected == 406 {
            assert_eq!(data["error"], "package_version_unavailable");
        }
    }
    (parts.headers, data)
}

async fn check(server: &Server, message: &str, group: &str) {
    for (from, own, to, peer) in [
        (MESSAGE.1, message, GROUP.1, group),
        (GROUP.1, group, MESSAGE.1, message),
    ] {
        let (_, data) = call(server, &format!("/{from}"), Some(&format!("={own}")), 200).await;
        assert_eq!(data["self"]["name"], from);
        assert_eq!(data["self"]["version"], own);
        assert_eq!(data["peer"]["name"], to);
        assert_eq!(data["peer"]["version"], peer);
        let headers = &data["peer"]["headers"];
        assert_eq!(headers["Version"], peer);
        if own == MESSAGE_PATCH.2 || own == GROUP_PATCH.2 {
            assert_eq!(
                data["peer_request"],
                serde_json::json!({"method":"GET","url":format!("/{to}/info"),"headers":{"If-Reviewed":"break"}})
            );
            assert_eq!(
                headers,
                &serde_json::json!({"Server": HOST, "Version": peer})
            );
        } else {
            // Original signed callers require and echo the legacy pin.
            assert_eq!(headers["Pishoo-Package-Version"], peer);
        }
        println!("verified {from} {own} -> {to} {peer}");
    }
}

#[cfg(feature = "compat-wire")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires two signed demo releases per package and their pinned local store receipts"]
async fn signed_pair_upgrades_in_either_order() {
    let input = std::path::PathBuf::from(std::env::var_os("PISHOO_DEMO_DIR").unwrap());
    for first_message in [true, false] {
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
        check(&server, MESSAGE.2, GROUP.2).await;
        let (headers, _) = call(&server, "/std/demo/message", Some(MESSAGE_PATCH.2), 406).await;
        assert_eq!(headers["supported-versions"], MESSAGE.2);
        // Original preview callers use the retired spelling for explicit peer requests.
        let (_, stale) = call(&server, "/std/demo/message?peer=0.1.5", None, 400).await;
        assert_eq!(stale["peer_error"]["error"], "invalid_package_version");
        let (first, second) = if first_message {
            (MESSAGE_PATCH, GROUP_PATCH)
        } else {
            (GROUP_PATCH, MESSAGE_PATCH)
        };
        let other = format!("dev.genmeta.tech.dhttp.net/{}", second.1);
        let snapshot =
            || crate::package::installed_packages(&server.profile, Some(&other)).unwrap();
        let before = snapshot();
        let instance = server.sandbox.read().unwrap().lib(&other).unwrap().clone();
        install(&[first]);
        assert_eq!(snapshot(), before);
        assert!(Arc::ptr_eq(
            &instance,
            server.sandbox.read().unwrap().lib(&other).unwrap()
        ));
        if first_message {
            check(&server, MESSAGE_PATCH.2, GROUP.2).await;
            let (_, missing) = call(&server, "/std/demo/message?peer=0.1.10", None, 406).await;
            assert_eq!(
                missing["peer_error"]["headers"]["Supported-Versions"],
                GROUP.2
            );
        } else {
            check(&server, MESSAGE.2, GROUP_PATCH.2).await;
            let (_, missing) = call(&server, "/std/demo/group?peer=0.3.15", None, 406).await;
            assert_eq!(
                missing["peer_error"]["headers"]["Supported-Versions"],
                MESSAGE.2
            );
        }
        install(&[second]);
        check(&server, MESSAGE_PATCH.2, GROUP_PATCH.2).await;
        server
            .sandbox
            .write()
            .unwrap()
            .load_libs(&server.profile)
            .unwrap();
        check(&server, MESSAGE_PATCH.2, GROUP_PATCH.2).await;
        for (path, current, old) in [
            ("/std/demo/message?peer=%3D0.1.5", MESSAGE_PATCH, GROUP),
            ("/std/demo/group?peer=%3D0.3.8", GROUP_PATCH, MESSAGE),
        ] {
            let (_, historical) = call(&server, path, Some(current.2), 200).await;
            assert_eq!(historical["self"]["version"], current.2);
            assert_eq!(historical["peer"]["version"], old.2);
            let (_, original) = call(
                &server,
                &format!("/{}", old.1),
                Some(&format!("={}", old.2)),
                200,
            )
            .await;
            assert_eq!(original["self"]["version"], old.2);
            assert_eq!(original["peer"]["version"], current.2);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires unsigned Jade archives from the mutual dependency example"]
async fn preview_two_way_calls_before_signing() {
    use std::io::Read;
    let input = std::path::PathBuf::from(std::env::var_os("PISHOO_DEMO_DIR").unwrap());
    let temp = tempfile::tempdir().unwrap();
    let server = server(temp.path()).await;
    crate::configure(&server.profile, None, true).unwrap();
    let extract = |(key, name, _): (&str, &str, &str)| {
        let mut waz =
            zip::ZipArchive::new(std::fs::File::open(input.join(format!("{key}.waz"))).unwrap())
                .unwrap();
        let mut bytes = Vec::new();
        waz.by_name(&format!("wasm/{name}.wasm"))
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        let file = temp.path().join(format!("{key}.wasm"));
        std::fs::write(&file, bytes).unwrap();
        file
    };
    let message = extract(MESSAGE_PATCH);
    let group = extract(GROUP_PATCH);
    crate::dev_install_packages(
        &server.profile,
        &[
            crate::DevInstall {
                profile: &server.profile,
                author: "dev.genmeta.tech.dhttp.net",
                name: MESSAGE.1,
                version: MESSAGE_PATCH.2,
                pishoo_version: Some(">=0.9.3, <0.11.0"),
                wasm: Some(&message),
                app: None,
                dependencies: &[(GROUP.1.into(), "^0.1.5".into())],
            },
            crate::DevInstall {
                profile: &server.profile,
                author: "dev.genmeta.tech.dhttp.net",
                name: GROUP.1,
                version: GROUP_PATCH.2,
                pishoo_version: Some(">=0.9.3, <0.11.0"),
                wasm: Some(&group),
                app: None,
                dependencies: &[(MESSAGE.1.into(), "^0.3.8".into())],
            },
        ],
    )
    .unwrap();
    server
        .sandbox
        .write()
        .unwrap()
        .load_libs(&server.profile)
        .unwrap();
    check(&server, MESSAGE_PATCH.2, GROUP_PATCH.2).await;
    for (encoded, raw) in [
        ("0.1.5", "0.1.5"),
        ("%5E0.1.5", "^0.1.5"),
        ("~0.1.5", "~0.1.5"),
        ("%3E%3D0.1.5%2C%20%3C0.2.0", ">=0.1.5, <0.2.0"),
        ("0.1.*", "0.1.*"),
    ] {
        let (_, data) = call(
            &server,
            &format!("/std/demo/message?peer={encoded}"),
            Some("0.3.8"),
            200,
        )
        .await;
        assert_eq!(data["peer_request"]["headers"]["Accept-Versions"], raw);
        assert_eq!(data["peer"]["version"], GROUP_PATCH.2);
    }
    let (_, invalid) = call(
        &server,
        "/std/demo/message?peer=0.1%20%7C%7C%200.2",
        None,
        400,
    )
    .await;
    assert_eq!(invalid["peer_error"]["error"], "invalid_package_version");
    let (_, unsafe_query) = call(&server, "/std/demo/message?peer=0.1%0D%0A", None, 400).await;
    assert!(unsafe_query.get("peer_request").is_none());
    let (headers, rejected) = call(&server, "/std/demo/message", Some("=0.3.8"), 406).await;
    assert!(rejected.get("peer_request").is_none());
    assert!(rejected.get("peer_status").is_none());
    assert_eq!(headers["supported-versions"], MESSAGE_PATCH.2);
    let (headers, missing) = call(&server, "/std/demo/message?peer=%3D0.1.6", None, 406).await;
    assert_eq!(headers["version"], MESSAGE_PATCH.2);
    assert_eq!(missing["peer_status"], 406);
    assert_eq!(
        missing["peer_error"]["error"],
        "package_version_unavailable"
    );
    assert_eq!(
        missing["peer_error"]["headers"],
        serde_json::json!({"Server": HOST, "Supported-Versions": GROUP_PATCH.2})
    );
    let (_, denied) = call(&server, "/std/demo/group?peer=0.4", None, 409).await;
    assert_eq!(denied["peer_status"], 409);
    assert_eq!(denied["peer_error"]["error"], "dependency_version_conflict");
    assert_eq!(
        denied["peer_error"]["headers"],
        serde_json::json!({"Server": HOST, "Supported-Versions": MESSAGE_PATCH.2})
    );
    let (headers, conflict) = call(
        &server,
        "/std/demo/message?peer=0.2",
        Some(MESSAGE_PATCH.2),
        409,
    )
    .await;
    assert_eq!(
        conflict["peer_request"],
        serde_json::json!({"method":"GET","url":"/std/demo/group/info","headers":{"If-Reviewed":"break","Accept-Versions":"0.2"}})
    );
    assert_eq!(conflict["peer_status"], 409);
    assert_eq!(headers["version"], MESSAGE_PATCH.2);
    assert_eq!(
        conflict["peer_error"]["error"],
        "dependency_version_conflict"
    );
    assert_eq!(
        conflict["peer_error"]["headers"],
        serde_json::json!({"Server": HOST, "Supported-Versions": GROUP_PATCH.2})
    );
}
