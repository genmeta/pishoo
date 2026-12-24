//! Offline fixtures shared by the host and the standalone tools workspace.
use std::{env, fs, path::PathBuf};

use jade_waz::archive::{Files, Network, waz_read};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn check_archives<E: std::fmt::Debug>(read: impl Fn(&Files, &str) -> Result<Network, E>) {
    let path = |key| PathBuf::from(env::var_os(key).unwrap_or_else(|| panic!("missing {key}")));
    let cases: Value =
        serde_json::from_slice(&fs::read(path("WAZ_NETWORK_CASES")).unwrap()).unwrap();
    let floor = cases["test_host_floor"].as_str().unwrap();
    for (group, root) in [
        ("published", path("PISHOO_RELEASE_ARTIFACTS")),
        ("isolated", path("WAZ_NETWORK_OUTPUT")),
    ] {
        let entries = cases[group].as_array().unwrap();
        assert!(!entries.is_empty());
        for case in entries {
            let file = match group {
                "published" => root.join(case["file"].as_str().unwrap()),
                _ => root.join(format!("{}.waz", case["id"].as_str().unwrap())),
            };
            let bytes = fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            let digest = format!("{:x}", Sha256::digest(&bytes));
            assert_eq!(digest, case["sha256"], "{}", file.display());
            let files = waz_read(&bytes).unwrap();
            let actual = read(&files, floor);
            let expected = &case["expect"];
            match expected.as_str() {
                Some("reject") => assert!(actual.is_err(), "accepted {}", file.display()),
                Some("legacy") => assert_eq!(actual.unwrap(), Network::Legacy),
                _ if expected.is_array() => {
                    let Network::V1 { domains } = actual.unwrap() else {
                        panic!("lost explicit addressing in {}", file.display());
                    };
                    assert_eq!(serde_json::json!(domains), *expected, "{}", file.display());
                }
                _ => panic!("invalid expectation for {}", file.display()),
            }
            println!("{} {digest} {expected}", file.display());
        }
    }
}
