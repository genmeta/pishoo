use jade_waz::archive::Network;
use serde_json::json;

use super::*;

#[path = "binding.rs"]
mod binding;

#[path = "../../../common/waz_network.rs"]
mod network_fixtures;

#[test]
#[ignore = "requires N01 cases, isolated archives and original store downloads"]
fn host_archive_reader() {
    network_fixtures::check_archives(|files, floor| {
        read_manifest(files, false, &floor.parse().unwrap())
            .map(|manifest| manifest.release.network.unwrap())
    });
}

fn signed(files: PackageFiles) -> Vec<u8> {
    let signer = crate::package::tests::publisher("alice.dhttp.net", 'a');
    signed_by(files, &signer)
}

pub(crate) fn signed_by(mut files: PackageFiles, signer: &dhttp::LocalAuthority) -> Vec<u8> {
    let digest = waz_payload(&files).unwrap();
    let modern = files.contains_key("manifest.toml");
    let mut input = if modern {
        b"pishoo-waz-signature-v2\0"
    } else {
        b"pishoo-waz-signature-v1\0"
    }
    .to_vec();
    for index in (0..digest.len()).step_by(2) {
        input.push(u8::from_str_radix(&digest[index..index + 2], 16).unwrap());
    }
    let signature = signer
        .sign(qtls::SignatureScheme::ECDSA_NISTP384_SHA384, &input)
        .unwrap();
    let certificates = signer
        .certificates()
        .iter()
        .map(|cert| STANDARD.encode(cert.as_ref()))
        .collect::<Vec<_>>();
    if modern {
        let envelope = json!({"signature":{"version":1,"certificates":certificates,"value":STANDARD.encode(signature)}});
        files
            .get_mut("manifest.toml")
            .unwrap()
            .extend_from_slice(toml::to_string_pretty(&envelope).unwrap().as_bytes());
    } else {
        files.insert("signature.json".into(), serde_json::to_vec(&json!({"version":1,"certificates":certificates,"signature":STANDARD.encode(signature)})).unwrap());
    }
    waz_write(&files).unwrap()
}

fn frontend() -> PackageFiles {
    let manifest = json!({"format":"waz/1","package":{"author":"alice.dhttp.net","name":"docs","version":"1.0.0",
            "title":"Docs","description":"Documentation","license":"MIT","release-notes":"First release"},
            "dependencies":[],"frontend":"public"});
    PackageFiles::from([
        (
            "manifest.json".into(),
            serde_json::to_vec(&manifest).unwrap(),
        ),
        ("public/index.html".into(), b"<h1>Docs</h1>".to_vec()),
    ])
}

#[test]
fn signed_packages_accept_only_optional_readme_and_changelog_documents() {
    for names in [
        vec![],
        vec!["README.md"],
        vec!["CHANGELOG.md"],
        vec!["README.md", "CHANGELOG.md"],
    ] {
        let mut files = frontend();
        for name in &names {
            files.insert((*name).into(), b"# Docs".to_vec());
        }
        let bytes = signed(files);
        let mut parsed = read_package(&bytes).unwrap();
        assert!(bytes.starts_with(b"PK\x03\x04"));
        for name in &names {
            assert_eq!(parsed[*name], b"# Docs");
        }
        if let Some(name) = names.first() {
            parsed.insert((*name).into(), b"# Changed docs".to_vec());
            assert!(read_package(&waz_write(&parsed).unwrap()).is_err());
        }
        parsed.remove("signature.json");
        assert!(read_package(&waz_write(&parsed).unwrap()).is_err());
    }
    let mut files = frontend();
    files.insert("metadata/openapi.json".into(), b"{}".to_vec());
    assert!(waz_write(&files).is_err());
}

#[test]
fn signed_lib_reads_embedded_openapi_directly_from_zip() {
    let document = json!({"openapi":"3.1.0","info":{"title":"Embedded API","version":"1.0.0",
            "description":"Embedded API","license":{"name":"MIT"}},
            "x-pishoo":{"publisher":"alice.dhttp.net","name":"embedded","dependencies":[]},"paths":{}});
    let bytes = crate::package::tests::package_fixture(
        &document,
        b"\0asm\x0d\0\x01\0",
        PackageFiles::new(),
        &crate::package::tests::publisher("alice.dhttp.net", 'a'),
    );
    let files = read_package(&bytes).unwrap();
    assert!(files.contains_key("backend.wasm"));
    assert_eq!(
        serde_json::from_slice::<Value>(package_openapi(&files).unwrap()).unwrap()["info"]["version"],
        "1.0.0"
    );
    assert!(package_metadata(&files).unwrap().get("host").is_none());
    assert_eq!(runtime_fixture(&bytes), files["backend.wasm"]);
}

#[test]
fn network_floor_accepts_explicit_addressing_and_preserves_signature_coverage() {
    let floor = crate::package::NETWORK_HOST_FLOOR;
    assert_eq!(floor, Version::new(0, 9, 5));
    let mut manifest = json!({
        "format":"waz/2","wasm":"wasm/demo.wasm","dependencies":[],
        "package":{"author":"alice","name":"demo","version":"1.0.0","title":"Demo",
            "description":"Test","license":"MIT","release-notes":"Test","pishoo-version":">=0.9.5"}
    });
    let archive = |doc: &Value| {
        PackageFiles::from([
            (
                "manifest.toml".into(),
                toml::to_string_pretty(doc).unwrap().into_bytes(),
            ),
            ("wasm/demo.wasm".into(), b"\0asm\x0d\0\x01\0".to_vec()),
        ])
    };
    let legacy = read_manifest(&archive(&manifest), true, &floor).unwrap();
    assert_eq!(legacy.release.network.unwrap(), Network::Legacy);
    for (domains, expected) in [
        (json!([]), Vec::new()),
        (
            json!(["API.Example.", "bücher.example"]),
            vec!["api.example".to_owned(), "xn--bcher-kva.example".to_owned()],
        ),
    ] {
        manifest["network"] = json!({"version":1,"domains":domains});
        let signed_bytes = signed(archive(&manifest));
        let mut files = waz_read(&signed_bytes).unwrap();
        let reviewed = read_manifest(&files, false, &floor).unwrap();
        verify_signature(&files, "alice.dhttp.net").unwrap();
        assert_eq!(
            reviewed.release.network().unwrap(),
            &Network::V1 { domains: expected }
        );
        reviewed.release.check_host().unwrap();
        let raw = std::str::from_utf8(&files["manifest.toml"]).unwrap();
        let start = raw.find("[network]").unwrap();
        let end = start + raw[start..].find("\n[").unwrap() + 1;
        let stripped = format!("{}{}", &raw[..start], &raw[end..]);
        files.insert("manifest.toml".into(), stripped.into_bytes());
        assert_eq!(
            read_manifest(&files, false, &floor)
                .unwrap()
                .release
                .network
                .unwrap(),
            Network::Legacy
        );
        assert!(matches!(
            verify_signature(&files, "alice.dhttp.net"),
            Err(Error::PackagePolicy {
                code: "package_signature_invalid",
                ..
            })
        ));
    }
    manifest["network"]["version"] = 2.into();
    assert!(read_manifest(&archive(&manifest), true, &floor).is_err());
}

#[test]
fn store_receipt_cannot_override_the_network_floor_or_running_version() {
    use crate::package::tests::{
        package_fixture,
        packages::{release_proof, sign_publication},
        publisher,
    };
    use sha2::{Digest, Sha256};

    let signer = publisher("alice.dhttp.net", 'a');
    let api = json!({
        "openapi":"3.1.0","info":{"title":"Demo","version":"1.0.0","description":"Test","license":{"name":"MIT"}},
        "x-pishoo":{"publisher":"alice.dhttp.net","name":"demo","dependencies":[]},"paths":{}
    });
    let backend = runtime_fixture(&package_fixture(
        &api,
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
        PackageFiles::new(),
        &signer,
    ));
    let mut manifest = json!({
        "format":"waz/2","wasm":"wasm/demo.wasm","dependencies":[],
        "package":{"author":"alice","name":"demo","version":"1.0.0","title":"Demo",
            "description":"Test","license":"MIT","release-notes":"Test","pishoo-version":">=0.9.5"}
    });
    let sign = |doc: &Value| {
        signed_by(
            PackageFiles::from([
                (
                    "manifest.toml".into(),
                    toml::to_string_pretty(doc).unwrap().into_bytes(),
                ),
                ("wasm/demo.wasm".into(), backend.clone()),
            ]),
            &signer,
        )
    };
    let old = sign(&manifest);
    let mut proof = release_proof(&old);
    let verify = |bytes: &[u8], proof: &Value| {
        crate::package::store::verify_release(bytes, proof, "alice.dhttp.net", "demo", "1.0.0")
    };
    let verified = verify(&old, &proof).unwrap();
    assert_eq!(verified.manifest.release.network.unwrap(), Network::Legacy);
    assert_eq!(
        verified.manifest.release.package_sha256.unwrap(),
        proof["package_sha256"]
    );

    // The floor is a property of the signed range. This host must also
    // satisfy the range, even when the Registry issued a valid receipt.
    manifest["network"] = json!({"version":1,"domains":[]});
    for requirement in [
        ">=0.9.5",
        ">0.9.4, <0.10",
        ">=0.9.4",
        ">=0.9.5-alpha",
        ">=99.0.0",
    ] {
        manifest["package"]["pishoo-version"] = requirement.into();
        let bytes = sign(&manifest);
        verify_signature(&waz_read(&bytes).unwrap(), "alice.dhttp.net").unwrap();
        if matches!(requirement, ">=0.9.5" | ">0.9.4, <0.10") {
            let proof = release_proof(&bytes);
            let result = verify(&bytes, &proof).unwrap();
            assert_eq!(
                result.manifest.release.network.unwrap(),
                Network::V1 { domains: vec![] }
            );
            continue;
        }
        proof["size"] = bytes.len().into();
        proof["pishoo_version"] = requirement.into();
        proof["package_sha256"] = format!("{:x}", Sha256::digest(&bytes)).into();
        sign_publication(&mut proof);
        let result = verify(&bytes, &proof);
        if requirement == ">=99.0.0" {
            assert!(matches!(
                result,
                Err(Error::PackagePolicy {
                    code: "host_version_too_low",
                    ..
                })
            ));
        } else {
            assert!(
                matches!(result,Err(Error::InvalidComponent(ref message)) if message.contains("network requires"))
            );
        }
    }
}

#[test]
fn zip_validation_rejects_path_aliases_and_file_directory_conflicts() {
    for path in [
        "../outside",
        "/public/index.html",
        "public/../outside",
        "public//index.html",
        "public/%2e/index.html",
        "public/link\\file",
    ] {
        let mut files = frontend();
        files.insert(path.into(), b"bad".to_vec());
        assert!(waz_write(&files).is_err(), "{path}");
    }
    let mut files = frontend();
    files.insert("public/assets".into(), vec![]);
    files.insert("public/assets/app.js".into(), vec![]);
    assert!(waz_write(&files).is_err());
    for bytes in [&b"not a ZIP package"[..], &b"\0asm\x0d\0\x01\0"[..]] {
        assert!(read_package(bytes).is_err());
    }
}
#[test]
#[ignore = "requires explicitly selected real signed WAZ files via PISHOO_WAZ_TEST_FILES"]
fn real_signed_zip_packages_use_the_native_reader() {
    let paths = std::env::var_os("PISHOO_WAZ_TEST_FILES").expect("select signed package files");
    let mut count = 0;
    let runtime = crate::WasmRuntime::new().unwrap();
    for path in std::env::split_paths(&paths) {
        let bytes = std::fs::read(&path).unwrap();
        let files = waz_read(&bytes).unwrap();
        let (manifest, api) = validate_contents(&files, false).unwrap();
        let metadata = manifest.document();
        crate::package::signing::test_support::verify_published_chain(
            &files,
            metadata["author"].as_str().unwrap(),
        )
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        verify_signature(&files, metadata["author"].as_str().unwrap()).unwrap();
        if let Some(api) = api {
            let compiled = runtime
                .compile_validated_lib(
                    metadata["id"].as_str().unwrap(),
                    waz_backend(&files).unwrap(),
                    api,
                )
                .unwrap();
            compiled
                .check_version(
                    metadata["id"].as_str().unwrap(),
                    metadata["version"].as_str().unwrap(),
                )
                .unwrap();
        }
        println!("verified {} @ {}", metadata["id"], metadata["version"]);
        count += 1;
    }
    assert!(count > 0);
}

#[test]
fn signed_release_and_dependency_versions_follow_the_same_exact_contract() {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../fixtures/package/exact-versions.json"
    ))
    .unwrap();
    let signer = crate::package::tests::publisher("alice.dhttp.net", 'a');
    for (group, allowed) in [("accepted", true), ("rejected", false)] {
        for version in cases[group].as_array().unwrap() {
            for dependency in [false, true] {
                let mut files = frontend();
                let mut manifest: Value = serde_json::from_slice(&files["manifest.json"]).unwrap();
                if dependency {
                    manifest["dependencies"] = json!([{"name":"profile","version":version}]);
                } else {
                    manifest["package"]["version"] = version.clone();
                }
                files.insert(
                    "manifest.json".into(),
                    serde_json::to_vec(&manifest).unwrap(),
                );
                let result = read_package(&signed_by(files, &signer));
                assert_eq!(
                    result.is_ok(),
                    allowed,
                    "version {version}, dependency={dependency}"
                );
            }
        }
    }
}

#[test]
fn exact_dependencies_omit_authors_and_reject_malformed_or_ambiguous_names() {
    for dependencies in [
        json!([{"name":"profile","version":"1.0.0"}]),
        json!([{"author":"alice.dhttp.net","name":"profile","version":"1.0.0"}]),
    ] {
        let mut files = frontend();
        let mut manifest: Value = serde_json::from_slice(&files["manifest.json"]).unwrap();
        manifest["dependencies"] = dependencies.clone();
        files.insert(
            "manifest.json".into(),
            serde_json::to_vec(&manifest).unwrap(),
        );
        let bytes = signed(files);
        let mut parsed = read_package(&bytes).unwrap();
        let metadata = package_metadata(&parsed).unwrap();
        assert_eq!(metadata["dependencies"][0]["name"], "profile");
        assert_eq!(
            metadata["dependencies"][0].get("author").is_some(),
            dependencies[0].get("author").is_some()
        );
        manifest["dependencies"][0]["version"] = "2.0.0".into();
        parsed.insert(
            "manifest.json".into(),
            serde_json::to_vec(&manifest).unwrap(),
        );
        assert!(read_package(&waz_write(&parsed).unwrap()).is_err());
    }
    for dependencies in [
        json!([{"name":"profile","version":"1.0.0","path":"../profile"}]),
        json!([{"name":"profile","version":"01.0.0"}]),
        json!([{"name":"docs","version":"1.0.0"}]),
        json!([{"name":"profile","version":"1.0.0"},{"author":"bob.dhttp.net","name":"profile","version":"2.0.0"}]),
    ] {
        let mut files = frontend();
        let mut manifest: Value = serde_json::from_slice(&files["manifest.json"]).unwrap();
        manifest["dependencies"] = dependencies;
        files.insert(
            "manifest.json".into(),
            serde_json::to_vec(&manifest).unwrap(),
        );
        assert!(read_package(&signed(files)).is_err());
    }
}

#[test]
fn waz_v2_reader_verifies_embedded_signature_and_detects_manual_tampering() {
    let files = PackageFiles::from([
        (
            "manifest.toml".into(),
            r#"format = "waz/2"
dependencies = []
frontend = "web"

[package]
author = "alice.dhttp.net"
name = "comm/demo"
version = "1.0.0"
title = "Demo"
description = "Signed documentation"
license = "MIT"
release-notes = "Initial"

[docs]
manual = "docs/manual.md"
readme = "https://example.com/readme"
"#
            .as_bytes()
            .to_vec(),
        ),
        ("web/index.html".into(), b"<h1>Demo</h1>".to_vec()),
        ("docs/manual.md".into(), b"# Demo\n".to_vec()),
    ]);
    let bytes = signed(files);
    let mut files = read_package(&bytes).unwrap();
    assert_eq!(package_metadata(&files).unwrap()["name"], "comm/demo");
    assert!(files.contains_key("manifest.toml"));
    assert!(!files.contains_key("signature.json"));
    files.insert("docs/manual.md".into(), b"# Forged\n".to_vec());
    assert!(read_package(&waz_write(&files).unwrap()).is_err());
}

#[test]
fn jade_signed_requirements_survive_typed_registration() {
    let signer = crate::package::tests::publisher("alice.dhttp.net", 'a');
    let dependencies = json!([
        {"name":"pinned","version":"=1.2.3"},
        {"name":"compatible","version":"1.2.3"}
    ]);
    let host = ">=0.9.0, <1.0.0";
    let doc = json!({
        "format":"waz/2", "web":"web", "dependencies":dependencies,
        "package":{"author":"alice","name":"demo","version":"1.2.3","title":"Demo",
            "description":"Test","license":"MIT","release-notes":"Test","pishoo-version":host}
    });
    let files = PackageFiles::from([
        (
            "manifest.toml".into(),
            toml::to_string_pretty(&doc).unwrap().into_bytes(),
        ),
        ("web/index.html".into(), b"demo".to_vec()),
    ]);
    let bytes = jade_waz::signing::sign_v2(files, signer.certificates(), |input| {
        Ok(signer
            .sign(qtls::SignatureScheme::ECDSA_NISTP384_SHA384, input)
            .unwrap())
    })
    .unwrap();
    let package = read_package_at(&bytes, chrono::Utc::now().timestamp()).unwrap();
    let release = &package.manifest.release;
    assert_eq!(release.id, "alice.dhttp.net/demo");
    assert_eq!(release.display.pishoo_version.as_deref(), Some(host));
    assert_eq!(json!(release.dependencies), dependencies);
    let pinned = release.dependencies[0].requirement().unwrap();
    let compatible = release.dependencies[1].requirement().unwrap();
    assert!(!pinned.matches("1.2.4"));
    assert!(compatible.matches("1.2.4"));
    assert!(!compatible.matches("2.0.0"));
    assert_eq!(
        release.author_owner_hash.as_deref(),
        Some(package.facts.author_owner_hash.as_str())
    );
}

#[test]
fn signed_floor_is_checked_even_if_a_catalog_omits_it_and_survives_reopening() {
    use crate::package::{
        installed_packages,
        tests::{install_fixture_packages, packages::release_proof},
    };
    use std::sync::Arc;
    let files = |release: &str, minimum: Option<&str>| {
        let mut doc = json!({"format":"waz/2","frontend":"web","dependencies":[],
            "package":{"author":"alice.dhttp.net","name":"demo","version":release,"title":"Demo",
            "description":"Test","license":"MIT","release-notes":"Initial"}});
        if let Some(value) = minimum {
            doc["package"]["pishoo-version"] = value.into();
        }
        PackageFiles::from([
            (
                "manifest.toml".into(),
                toml::to_string_pretty(&doc).unwrap().into_bytes(),
            ),
            ("web/index.html".into(), release.as_bytes().to_vec()),
        ])
    };
    for invalid in [
        "0..10",
        "01.0.0",
        "0.9 || 0.10",
        ">=1.0.0, <1.0.0",
        "=0.9.0-rc.1",
        "1.2.3+",
        "",
    ] {
        assert!(read_package(&signed(files("1.0.0", Some(invalid)))).is_err());
    }
    let owner = tempfile::tempdir().unwrap();
    let profile = crate::identity::IdentityProfile::try_from(owner.path().join("alice")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = Arc::new(crate::WasmRuntime::new().unwrap());
    let mut sandbox = crate::sandbox::Sandbox::new(runtime.clone());
    let id = "alice.dhttp.net/demo";
    let current = env!("CARGO_PKG_VERSION");
    let good = signed(files("1.0.0", Some(current)));
    install_fixture_packages(&profile, &[(id.into(), good.clone())], &mut sandbox).unwrap();
    let before = installed_packages(&profile, None).unwrap();
    assert_eq!(before[0]["pishoo_version"], current);
    let mut changed = release_proof(&good);
    changed["pishoo_version"] = "0.0.1".into();
    assert!(
        super::super::store::verify_release(&good, &changed, "alice.dhttp.net", "demo", "1.0.0")
            .is_err()
    );
    let future = signed(files("1.1.0", Some("999.0.0")));
    let mut masked = release_proof(&future);
    masked.as_object_mut().unwrap().remove("pishoo_version");
    for failure in [
        super::super::store::verify_release(&future, &masked, "alice.dhttp.net", "demo", "1.1.0")
            .map(|_| ()),
        install_fixture_packages(&profile, &[(id.into(), future)], &mut sandbox),
    ] {
        assert!(matches!(
            failure,
            Err(crate::Error::PackagePolicy {
                code: "host_version_too_low",
                status: http::StatusCode::CONFLICT
            })
        ));
    }
    let capped = signed(files("1.2.0", Some(&format!(">=0.0.0, <{current}"))));
    assert!(matches!(
        install_fixture_packages(&profile, &[(id.into(), capped)], &mut sandbox),
        Err(crate::Error::PackagePolicy {
            code: "host_version_too_high",
            status: http::StatusCode::CONFLICT
        })
    ));
    assert_eq!(installed_packages(&profile, None).unwrap(), before);
    assert!(!profile.join("app/demo.1.2.0").exists());
    let mut restarted = crate::sandbox::Sandbox::new(runtime);
    restarted.load_libs(&profile).unwrap();
    assert_eq!(restarted.app(id).unwrap().0, "1.0.0");
    assert!(!profile.join("app/demo.1.1.0").exists());
    assert_eq!(installed_packages(&profile, None).unwrap(), before);
}
