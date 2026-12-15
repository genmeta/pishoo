//! Real local HTTP between two distinct Wasm components in a temporary identity.
use super::*;
use http_body_util::BodyExt;
use serde_json::Value;

const MESSAGE: (&str, &str, &str) = ("message-0.3.8", "std/demo/message", "0.3.8");
const GROUP: (&str, &str, &str) = ("group-0.1.5", "std/demo/group", "0.1.5");
const MESSAGE_PATCH: (&str, &str, &str) = ("message-0.3.9", "std/demo/message", "0.3.9");
const GROUP_PATCH: (&str, &str, &str) = ("group-0.1.6", "std/demo/group", "0.1.6");

async fn call(server: &Server, path: &str, accept: Option<&str>, expected: u16) -> Value {
    let mut req = Request::builder()
        .uri(format!("https://alice.dhttp.net{path}"))
        .extension(server.endpoint.local_authority().unwrap().unwrap());
    if let Some(choice) = accept {
        req = req.header("Accept-Version", choice);
    }
    let response = server
        .router
        .clone()
        .oneshot(req.body(AxumBody::empty()).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    assert_eq!(
        parts.status.as_u16(),
        expected,
        "{path} {accept:?}: {bytes:?}"
    );
    let data: Value = serde_json::from_slice(&bytes).unwrap();
    if let Some(version) = data["self"]["version"].as_str() {
        for key in ["version", "pishoo-package-version"] {
            assert_eq!(parts.headers[key], version);
        }
    } else {
        assert!(!parts.headers.contains_key("version"));
    }
    data
}

async fn check(server: &Server, message: &str, group: &str) {
    for (from, own, to, peer) in [
        (MESSAGE.1, message, GROUP.1, group),
        (GROUP.1, group, MESSAGE.1, message),
    ] {
        let data = call(server, &format!("/{from}"), Some(own), 200).await;
        assert_eq!(data["self"]["name"], from);
        assert_eq!(data["self"]["version"], own);
        assert_eq!(data["peer"]["name"], to);
        assert_eq!(data["peer"]["version"], peer);
        for key in ["Version", "Pishoo-Package-Version"] {
            assert_eq!(data["peer"]["headers"][key], peer);
        }
        println!("verified {from} {own} -> {to} {peer}");
    }
}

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
        call(&server, "/std/demo/message", Some(MESSAGE_PATCH.2), 406).await;
        let unavailable = call(&server, "/std/demo/message?peer=0.1.6", None, 406).await;
        assert_eq!(unavailable["peer_status"], 406);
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
        } else {
            check(&server, MESSAGE.2, GROUP_PATCH.2).await;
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
        let historical = call(
            &server,
            "/std/demo/message?peer=0.1.5",
            Some(MESSAGE.2),
            200,
        )
        .await;
        assert_eq!(historical["peer"]["version"], GROUP.2);
        assert_eq!(historical["self"]["version"], MESSAGE.2);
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
    let message = extract(MESSAGE);
    let group = extract(GROUP);
    crate::dev_install_packages(
        &server.profile,
        &[
            crate::DevInstall {
                profile: &server.profile,
                author: "dev.genmeta.tech.dhttp.net",
                name: MESSAGE.1,
                version: MESSAGE.2,
                pishoo_version: Some(">=0.9.3, <0.11.0"),
                wasm: Some(&message),
                app: None,
                dependencies: &[(GROUP.1.into(), "^0.1.5".into())],
            },
            crate::DevInstall {
                profile: &server.profile,
                author: "dev.genmeta.tech.dhttp.net",
                name: GROUP.1,
                version: GROUP.2,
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
    check(&server, MESSAGE.2, GROUP.2).await;
    let missing = call(&server, "/std/demo/message?peer=0.1.6", None, 406).await;
    assert_eq!(missing["peer_status"], 406);
    let denied = call(&server, "/std/demo/group?peer=0.4", None, 409).await;
    assert_eq!(denied["peer_status"], 409);
}
