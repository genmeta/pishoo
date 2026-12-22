use std::sync::Arc;

use super::*;
use crate::{
    WasmRuntime,
    package::{install_lib, package_openapi, read_package},
    sandbox::Lib,
};

fn section(bytes: &mut Vec<u8>, name: &str, data: &[u8]) {
    fn leb(mut value: usize, bytes: &mut Vec<u8>) {
        loop {
            let byte = (value & 127) as u8;
            value >>= 7;
            bytes.push(byte | if value != 0 { 128 } else { 0 });
            if value == 0 {
                break;
            }
        }
    }
    let mut content = Vec::new();
    leb(name.len(), &mut content);
    content.extend_from_slice(name.as_bytes());
    content.extend_from_slice(data);
    bytes.push(0);
    leb(content.len(), bytes);
    bytes.extend(content);
}

fn release(owner: char, version: &str) -> (Vec<u8>, Value) {
    let publisher = "alice.dhttp.net";
    let local = super::super::tests::publisher(publisher, owner);
    let document = serde_json::json!({"openapi":"3.1.0","info":{"title":"Store test","version":version,"description":"Test","license":{"name":"MIT"}},
        "x-pishoo":{"publisher":publisher,"name":"note"},
        "paths":{"/upload":{"post":{"operationId":"upload","summary":"Upload","responses":{"200":{"description":"ok"}}}}}});
    let bytes = super::super::tests::package_fixture(
        &document,
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
        std::collections::BTreeMap::new(),
        &local,
    );
    let certificates = local
        .certificates()
        .iter()
        .map(|c| STANDARD.encode(c.as_ref()))
        .collect::<Vec<_>>();
    let mut metadata = serde_json::json!({"id":"alice.dhttp.net/note","publisher":publisher,"name":"note","version":version,
        "author_owner_hash":owner.to_string().repeat(64),"size":bytes.len(),"package_sha256":format!("{:x}",Sha256::digest(&bytes)),
        "openapi":document,"signer_certificates":certificates});
    let package = read_package(&bytes).unwrap();
    let fields = package_metadata(&package).unwrap();
    for (key, value) in fields.as_object().unwrap() {
        metadata[key] = value.clone();
    }
    metadata["author"] = fields["author"].clone();
    metadata.as_object_mut().unwrap().remove("publisher");
    metadata["dependencies"] = fields["dependencies"].as_array().unwrap().iter().map(|dependency| serde_json::json!({
        "author":dependency["author"],"name":dependency["name"],"version":dependency["version"]
    })).collect::<Vec<_>>().into();
    metadata["openapi"] = serde_json::from_slice(package_openapi(&package).unwrap()).unwrap();
    let proof = super::super::tests::packages::release_proof(&bytes);
    metadata["signature"] = proof["signature"].clone();
    metadata["publication_receipt"] = proof["publication_receipt"].clone();
    (bytes, metadata)
}

#[test]
fn authenticated_release_rejects_tampered_bytes_metadata_signers_and_identity() {
    let (bytes, metadata) = release('a', "1.2.3");
    verify_release(&bytes, &metadata, "alice.dhttp.net", "note", "1.2.3").unwrap();
    for key in [
        "package_sha256",
        "author_owner_hash",
        "signer_certificates",
        "size",
    ] {
        let mut bad = metadata.clone();
        bad[key] = Value::Null;
        assert!(
            verify_release(&bytes, &bad, "alice.dhttp.net", "note", "1.2.3").is_err(),
            "{key}"
        );
    }
    assert!(verify_release(&bytes, &metadata, "bob.dhttp.net", "note", "1.2.3").is_err());
    assert!(verify_release(&bytes, &metadata, "alice.dhttp.net", "other", "1.2.3").is_err());
    assert!(verify_release(&bytes, &metadata, "alice.dhttp.net", "note", "1.2.4").is_err());
    let mut tampered = bytes.clone();
    let index = zip::ZipArchive::new(std::io::Cursor::new(&bytes))
        .unwrap()
        .by_name("manifest.json")
        .unwrap()
        .data_start()
        .unwrap() as usize;
    tampered[index] ^= 0x80;
    let mut forged = metadata.clone();
    forged["package_sha256"] = format!("{:x}", Sha256::digest(&tampered)).into();
    assert!(verify_release(&tampered, &forged, "alice.dhttp.net", "note", "1.2.3").is_err());
    assert!(read_package(&tampered).is_err());
    let mut suffix = bytes.clone();
    section(&mut suffix, "extra", b"suffix");
    assert!(read_package(&suffix).is_err());
}

#[test]
fn complete_ids_conflict_with_legacy_names_and_reject_other_authors() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    std::fs::create_dir_all(profile.join("lib")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let (bytes, _) = release('a', "1.2.3");
    install_lib(&profile, "note", &bytes, &runtime).unwrap();
    let id = "alice.dhttp.net/note";
    assert!(install_lib(&profile, id, &bytes, &runtime).is_ok());
    super::super::remove_lib(&profile, "note").unwrap();
    install_lib(&profile, id, &bytes, &runtime).unwrap();
    assert_eq!(
        super::super::installed_libs(&profile, None)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mut sandbox = super::super::Sandbox::new(runtime.clone());
    sandbox.load_libs(&profile).unwrap();
    assert!(!sandbox.lib("note").is_some() && sandbox.lib(id).is_some());
    assert!(profile.join(".volume/note").is_dir());
    assert!(!profile.join("db/alice.dhttp.net").exists());
    let (rotated, _) = release('a', "1.2.4");
    install_lib(&profile, id, &rotated, &runtime).unwrap();
    let (takeover, _) = release('b', "2.0.0");
    assert!(install_lib(&profile, id, &takeover, &runtime).is_err());
    let snapshot =
        super::super::disk_bytes(&profile, &crate::package::lib_root(&profile).unwrap(), id)
            .unwrap();
    assert!(
        read_package(&snapshot).is_err(),
        "installed runtime snapshot has no release proof"
    );
    let loaded = Lib::load(
        runtime.clone(),
        id.into(),
        &snapshot,
        &profile.join(".volume").join(id.rsplit('/').next().unwrap()),
    )
    .unwrap();
    assert_eq!(loaded.openapi.info.version, "1.2.4");
    assert!(install_lib(&profile, "bob.dhttp.net/note", &bytes, &runtime).is_err());
    super::super::remove_lib(&profile, id).unwrap();
    super::super::remove_lib(&profile, id).unwrap();
    assert!(!profile.join("lib/note.wasm.1.2.4").exists());
    assert!(profile.join(".volume/note").is_dir());
    let outside = root.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, profile.join("lib/note.wasm")).unwrap();
    assert!(install_lib(&profile, id, &bytes, &runtime).is_ok());
    super::super::remove_lib(&profile, id).unwrap();
    assert_eq!(std::fs::read_dir(outside).unwrap().count(), 0);
}

#[test]
fn frontend_release_proof_binds_package_dependencies_without_runtime_projection() {
    let (bytes, mut metadata) = release('a', "1.0.0");
    for key in ["host", "entry", "openapi", "has_lib", "has_app", "kind"] {
        metadata.as_object_mut().unwrap().remove(key);
    }
    verify_release(&bytes, &metadata, "alice.dhttp.net", "note", "1.0.0").unwrap();
    metadata["dependencies"] =
        serde_json::json!([{"publisher":"alice.dhttp.net","name":"other","version":"1.0.0"}]);
    assert!(verify_release(&bytes, &metadata, "alice.dhttp.net", "note", "1.0.0").is_err());
}

#[test]
fn dependency_closure_preserves_root_and_accepts_cycles() {
    use super::super::tests::{package_fixture, publisher};
    let authority = publisher("alice.dhttp.net", 'a');
    let package = |name: &str, names: &[&str]| {
        let dependencies=names.iter().map(|name|serde_json::json!({"publisher":"alice.dhttp.net","name":name,"version":"1.0.0"})).collect::<Vec<_>>();
        let document = serde_json::json!({"openapi":"3.1.0","info":{"title":name,"description":"Dependency graph fixture","version":"1.0.0","license":{"name":"MIT"}},"x-pishoo":{"kind":"lib","publisher":"alice.dhttp.net","name":name,"dependencies":dependencies},"paths":{"/upload":{"post":{"operationId":"upload","summary":"Upload"}}}});
        let bytes = package_fixture(
            &document,
            include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
            std::collections::BTreeMap::new(),
            &authority,
        );
        (
            "lib".to_owned(),
            format!("alice.dhttp.net/{name}"),
            bytes,
            false,
        )
    };
    let manifest = |name, dependencies: &[&str]| {
        let (_, _, bytes, _) = package(name, dependencies);
        super::super::format::read_package_at(&bytes, chrono::Utc::now().timestamp())
            .unwrap()
            .manifest
            .release
    };
    let mut releases = [
        manifest("parent", &["first", "second"]),
        manifest("first", &["shared"]),
        manifest("second", &["shared"]),
        manifest("shared", &[]),
    ];
    use super::super::plan::validate;
    validate([], releases.iter()).unwrap();
    releases.reverse();
    validate([], releases.iter()).unwrap();
    let cycle = [
        manifest("first", &["second"]),
        manifest("second", &["first"]),
    ];
    validate([], cycle.iter()).unwrap();
    assert!(validate([], cycle[..1].iter()).is_err());
    let mut replacement = cycle[0].clone();
    replacement.version = ReleaseVersion::new("2.0.0".into());
    validate(&cycle, [&replacement]).unwrap();
    let (kind, id, bytes, reused) = package("parent", &["first", "second"]);
    let container = read_package(&bytes).unwrap();
    let document: Value =
        serde_json::from_slice(super::super::package_openapi(&container).unwrap()).unwrap();
    let signature = (&container["signature.json"], ()).0;
    let envelope: Value = serde_json::from_slice(signature).unwrap();
    let mut metadata = serde_json::json!({"kind":kind,"id":id,"publisher":"alice.dhttp.net","name":"parent","version":"1.0.0","author_owner_hash":"a".repeat(64),"package_sha256":format!("{:x}",Sha256::digest(&bytes)),"size":bytes.len(),"openapi":document,"dependencies":document["x-pishoo"]["dependencies"],"signer_certificates":envelope["certificates"]});
    let proof = super::super::tests::packages::release_proof(&bytes);
    metadata["signature"] = proof["signature"].clone();
    metadata["publication_receipt"] = proof["publication_receipt"].clone();
    let fields = package_metadata(&container).unwrap();
    for (key, value) in fields.as_object().unwrap() {
        metadata[key] = value.clone();
    }
    metadata["author"] = fields["author"].clone();
    metadata.as_object_mut().unwrap().remove("publisher");
    metadata["dependencies"] = fields["dependencies"].as_array().unwrap().iter().map(|dependency| serde_json::json!({
        "author":dependency["author"],"name":dependency["name"],"version":dependency["version"]
    })).collect::<Vec<_>>().into();
    assert!(!reused);
    verify_release(&bytes, &metadata, "alice.dhttp.net", "parent", "1.0.0").unwrap();
    let mut altered = metadata;
    altered["dependencies"] = serde_json::json!([]);
    assert!(verify_release(&bytes, &altered, "alice.dhttp.net", "parent", "1.0.0").is_err());
}

#[test]
#[ignore = "requires recorded real std publication packages and store metadata"]
fn published_std_release_proofs_match_signed_packages() {
    let root = std::path::PathBuf::from(std::env::var("PISHOO_PUBLISHED_STD_RECORDS").unwrap());
    for (kind, name) in [
        ("lib", "profile"),
        ("lib", "message"),
        ("lib", "calendar"),
        ("app", "workspace"),
        ("app", "calendar"),
    ] {
        let bytes = std::fs::read(
            root.join("packages")
                .join(format!("{name}-0.1.0-{kind}.waz")),
        )
        .unwrap();
        let metadata: Value = serde_json::from_slice(
            &std::fs::read(
                root.join("log")
                    .join(format!("diagnose-{name}-{kind}-store-metadata.stdout")),
            )
            .unwrap(),
        )
        .unwrap();
        verify_release(&bytes, &metadata, "std.dhttp.net", name, "0.1.0")
            .unwrap_or_else(|error| panic!("{kind} {name}: {error}"));
        println!("verified published {kind} std.dhttp.net/{name}@0.1.0");
    }
}

#[test]
fn legacy_publication_is_a_policy_upgrade_error_before_fetching_ineligible_bytes() {
    for proof in [
        Value::Null,
        serde_json::json!({"signature":null}),
        serde_json::json!({"signature":{"purpose":"tls","verified_at":1}}),
    ] {
        assert!(matches!(
            crate::package::signing::verify_receipt(&proof),
            Err(Error::PackagePolicy {
                code: "package_policy_upgrade_required",
                status: http::StatusCode::UNPROCESSABLE_ENTITY
            })
        ));
    }
}

#[test]
fn resolve_ranges_only_from_installed_or_explicit_versions() {
    fn resolve(raw: &str, target: Option<&str>, installed: Option<&str>) -> Result<String> {
        let edge = DependencyEdge::new("provider".into(), None, raw.into());
        let target = target.map(|v| ReleaseVersion::new(v.into()));
        let installed = installed.map(|v| ReleaseVersion::new(v.into()));
        resolve_requirement(
            &edge,
            target.as_ref(),
            installed
                .as_ref()
                .filter(|v| edge.requirement().unwrap().matches(v.as_str())),
        )
    }
    assert_eq!(
        resolve("^0.1.5", Some("0.2.0"), Some("0.1.5")).unwrap(),
        "0.1.5"
    );
    assert!(matches!(
        resolve("^0.1.5", None, Some("0.1.4")),
        Err(Error::PackagePolicy {
            code: "dependency_unavailable",
            ..
        })
    ));
    assert_eq!(resolve("= 0.1.5", None, None).unwrap(), "0.1.5");
    for raw in ["0.1.5", "0.1.*", "~0.1.5", ">=0.1.5, <0.2.0", "*"] {
        assert!(resolve(raw, None, None).is_err());
        assert_eq!(resolve(raw, Some("0.1.6"), None).unwrap(), "0.1.6");
    }
    assert_eq!(resolve("=0.1.5", None, Some("0.1.6")).unwrap(), "0.1.5");
    assert_eq!(resolve("^0.1.5", None, Some("0.1.7")).unwrap(), "0.1.7");
    assert_eq!(
        resolve("^0.1.5", Some("0.1.9"), Some("0.1.7")).unwrap(),
        "0.1.9"
    );
    assert!(matches!(
        resolve("^0.1.5", None, None),
        Err(crate::Error::PackagePolicy {
            code: "dependency_unavailable",
            ..
        })
    ));
    for (required, target, installed) in [
        ("^0.1.5", Some("0.2.0"), None),
        ("0.1.5", Some("0.2.0"), None),
        ("=0.1.5", Some("0.1.6"), None),
    ] {
        assert!(matches!(
            resolve(required, target, installed),
            Err(crate::Error::PackagePolicy {
                code: "dependency_version_conflict",
                ..
            })
        ));
    }
}

#[test]
fn multi_version_resolution_prefers_only_a_higher_compatible_target() {
    let edge = DependencyEdge::new("provider".into(), None, "^0.3.8".into());
    let local = ReleaseVersion::new("0.3.9".into());
    for (target, expected) in [("0.3.8", "0.3.9"), ("0.3.10", "0.3.10"), ("0.4.0", "0.3.9")] {
        let target = ReleaseVersion::new(target.into());
        assert_eq!(
            resolve_requirement(&edge, Some(&target), Some(&local)).unwrap(),
            expected
        );
    }
}

#[test]
fn registry_refusals_preserve_the_boundary_between_transport_and_policy() {
    use http::StatusCode as S;
    for status in [
        S::REQUEST_TIMEOUT,
        S::TOO_MANY_REQUESTS,
        S::SERVICE_UNAVAILABLE,
    ] {
        assert!(matches!(
            check_store_status(status),
            Err(Error::SigningStatusUnavailable)
        ));
    }
    for status in [S::UNAUTHORIZED, S::FORBIDDEN] {
        assert!(matches!(
            check_store_status(status),
            Err(Error::PackagePolicy {
                code: "store_request_rejected",
                status: S::BAD_GATEWAY
            })
        ));
    }
    assert!(matches!(
        check_store_status(S::GONE),
        Err(Error::PackagePolicy {
            code: "yanked",
            status: S::GONE
        })
    ));
    check_store_status(S::CONFLICT).unwrap();
    assert!(matches!(
        store_rejection(
            S::CONFLICT,
            br#"{"code":"package_name_conflict","message":"untrusted"}"#
        ),
        Error::PackagePolicy {
            code: "package_name_conflict",
            status: S::CONFLICT
        }
    ));
}
