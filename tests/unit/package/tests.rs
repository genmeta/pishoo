use std::path::Path;

use bytes::Bytes;
use http::Request;
use http_body_util::BodyExt;

pub(crate) use super::format::runtime_fixture;
use super::*;
use crate::{WasmRuntime, sandbox::tests::api_router};

#[path = "tests/management.rs"]
mod management;
#[path = "tests/manifest.rs"]
mod manifest;
#[path = "tests/packages.rs"]
pub(crate) mod packages;
pub(crate) use packages::{package_component, package_fixture, publisher};

// Change only the major version of an imported interface on the synthetic
// client before signing it. The component still has its real HTTP handler.
pub(crate) fn incompatible_db_client() -> Vec<u8> {
    let mut bytes = include_bytes!("../../fixtures/pishoo-host-client.wasm").to_vec();
    let import = b"pishoo:host/db@1.0.0";
    let offsets = bytes
        .windows(import.len())
        .enumerate()
        .filter_map(|(offset, name)| (name == import).then_some(offset))
        .collect::<Vec<_>>();
    assert!(!offsets.is_empty());
    for offset in offsets {
        bytes[offset + b"pishoo:host/db@".len()] = b'9';
    }
    wasmparser::Validator::new().validate_all(&bytes).unwrap();
    bytes
}

#[path = "tests/multi_version.rs"]
mod multi_version;
#[path = "permissions.rs"]
pub(crate) mod permissions;
#[path = "tests/pkg.rs"]
mod pkg;
#[path = "tests/released.rs"]
pub(crate) mod released;
#[path = "tests/updates.rs"]
mod updates;

pub(crate) fn install_fixture_packages(
    profile: &crate::identity::IdentityProfile,
    packages: &[(String, Vec<u8>)],
    sandbox: &mut crate::sandbox::Sandbox,
) -> crate::Result<()> {
    let fixtures: Vec<_> = packages.iter().cloned().map(packages::with_proof).collect();
    install::install_packages(profile, &fixtures, sandbox)
}

fn test_host() -> (tempfile::TempDir, IdentityProfile, Sandbox) {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    (root, profile, sandbox)
}

fn assert_policy(error: Error, expected: &str) {
    match error {
        Error::PackagePolicy { code, .. } => assert_eq!(code, expected),
        error => panic!("expected {expected}, got {error}"),
    }
}
