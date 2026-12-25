use std::{collections::BTreeMap, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;

fn signing_issuers() -> &'static (
    rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
) {
    static ISSUERS: std::sync::LazyLock<(
        rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
        rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    )> = std::sync::LazyLock::new(|| {
        let mut root = rcgen::CertificateParams::default();
        root.distinguished_name
            .push(rcgen::DnType::CommonName, "Pishoo TEST ONLY Root");
        root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(1));
        root.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let root = rcgen::CertifiedIssuer::self_signed(
            root,
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap(),
        )
        .unwrap();
        let mut issuer = rcgen::CertificateParams::default();
        issuer
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Pishoo TEST ONLY Code Signing");
        issuer.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        issuer.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        issuer.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning];
        let issuer = rcgen::CertifiedIssuer::signed_by(
            issuer,
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap(),
            &root,
        )
        .unwrap();
        (root, issuer)
    });
    &ISSUERS
}
pub(crate) fn signing_root() -> qtls::CertificateDer<'static> {
    signing_issuers().0.der().clone()
}
pub(crate) fn publisher(name: &str, owner: char) -> dhttp::LocalAuthority {
    let mut params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning];
    let ski = format!("1:0:{}", owner.to_string().repeat(64));
    params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(ski.into_bytes());
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let certificate = params.signed_by(&key, &signing_issuers().1).unwrap();
    dhttp::LocalAuthority::new(
        &qtls::default_provider(),
        Arc::from(name),
        vec![certificate.der().clone(), signing_issuers().1.der().clone()],
        qtls::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        vec![1],
    )
    .unwrap()
}

pub(crate) fn database_backend(requirements: &[&str]) -> Vec<u8> {
    let mut wasm =
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm").to_vec();
    let name = b"pishoo:db-lib-versions";
    for raw in requirements {
        let len = 1 + name.len() + raw.len();
        assert!(len < 128);
        wasm.extend([0, len as u8, name.len() as u8]);
        wasm.extend(name);
        wasm.extend(raw.as_bytes());
    }
    wasm
}

pub(crate) fn package_fixture(
    document: &Value,
    backend: &[u8],
    public: BTreeMap<String, Vec<u8>>,
    authority: &dhttp::LocalAuthority,
) -> Vec<u8> {
    // Test build input only. Production has one signed manifest authority.
    let app = document["x-pishoo"]["kind"] == "app";
    let has_public = !public.is_empty();
    let mut api = document.clone();
    let mut annotation = json!({"title":document["info"]["title"],
        "changelog":document["x-pishoo"].get("changelog").cloned().unwrap_or_else(||"Test release; data unchanged".into()),
        "dependencies":document["x-pishoo"].get("dependencies").cloned().unwrap_or_else(||json!([]))});
    if has_public {
        annotation["entry"] = document["x-pishoo"]
            .get("entry")
            .cloned()
            .unwrap_or_else(|| "/".into());
    }
    if let Some(extension) = api["x-pishoo"].as_object_mut() {
        extension.retain(|key, _| key == "access-groups");
    }
    let mut backend = backend.to_vec();
    if !app
        && !wasmparser::Parser::new(0).parse_all(&backend).any(
            |p| matches!(p,Ok(wasmparser::Payload::CustomSection(s)) if s.name()=="pishoo:openapi"),
        )
    {
        let name = b"pishoo:openapi";
        let mut section = vec![name.len() as u8];
        section.extend(name);
        section.extend(serde_json::to_vec(&api).unwrap());
        backend.push(0);
        let mut n = section.len();
        while n >= 128 {
            backend.push((n as u8 & 127) | 128);
            n >>= 7;
        }
        backend.push(n as u8);
        backend.extend(section);
    }
    let dependencies = annotation["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|dep| {
            let mut item = json!({"name":dep["name"],"version":dep["version"]});
            if let Some(author) = dep.get("publisher") {
                item["author"] = author.clone();
            }
            item
        })
        .collect::<Vec<_>>();
    let mut manifest = json!({"format":"waz/1","package":{
        "author":document["x-pishoo"]["publisher"],"name":document["x-pishoo"]["name"],
        "version":document["info"]["version"],"description":document["info"]["description"],
        "license":document["info"]["license"]["name"],"title":annotation["title"],"release-notes":annotation["changelog"]
    },"dependencies":dependencies});
    let mut files = BTreeMap::new();
    if !app {
        manifest["backend"] = "backend.wasm".into();
        files.insert("backend.wasm".into(), backend);
    }
    if has_public {
        manifest["frontend"] = "public".into();
        for (name, data) in public {
            files.insert(format!("public/{name}"), data);
        }
    }
    files.insert(
        "manifest.json".into(),
        serde_json::to_vec(&manifest).unwrap(),
    );
    let mut hash = Sha256::new();
    hash.update(b"pishoo-waz-payload-v1\0");
    for (name, bytes) in &files {
        hash.update((name.len() as u32).to_le_bytes());
        hash.update(name.as_bytes());
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(Sha256::digest(bytes));
    }
    let mut input = b"pishoo-waz-signature-v1\0".to_vec();
    input.extend_from_slice(&hash.finalize());
    let signature = authority
        .sign(qtls::SignatureScheme::ECDSA_NISTP384_SHA384, &input)
        .unwrap();
    files.insert("signature.json".into(),serde_json::to_vec(&json!({"version":1,
        "certificates":authority.certificates().iter().map(|c|STANDARD.encode(c.as_ref())).collect::<Vec<_>>(),
        "signature":STANDARD.encode(signature)})).unwrap());
    crate::package::format::waz_write(&files).unwrap()
}

pub(crate) fn with_proof((id, bytes): (String, Vec<u8>)) -> (String, Vec<u8>, Value) {
    let proof = if super::super::read_package(&bytes).is_ok() {
        release_proof(&bytes)
    } else {
        Value::Null
    };
    (id, bytes, proof)
}
pub(crate) fn zip_files(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    use std::io::Read;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    (0..archive.len())
        .map(|index| {
            let mut file = archive.by_index(index).unwrap();
            let name = file.name().unwrap().into_owned();
            let mut data = Vec::new();
            file.read_to_end(&mut data).unwrap();
            (name, data)
        })
        .collect()
}

// Preserve existing execution fixtures, extracting their legacy test-only OpenAPI
// into a signed ZIP so the real loader always sees the production package format.
pub(crate) fn package_component(bytes: &[u8]) -> Vec<u8> {
    let mut backend = bytes[..8].to_vec();
    let mut document = None;
    let mut depth = 0;
    let mut start = 8;
    for payload in wasmparser::Parser::new(0).parse_all(bytes) {
        let payload = payload.unwrap();
        if depth == 0
            && let Some((_, range)) = payload.as_section()
        {
            let end = range.end as usize;
            match &payload {
                wasmparser::Payload::CustomSection(s) if s.name() == "pishoo:openapi" => {
                    document = Some(serde_json::from_slice::<Value>(s.data()).unwrap())
                }
                wasmparser::Payload::CustomSection(s) if s.name() == "pishoo:signature" => {}
                _ => backend.extend_from_slice(&bytes[start..end]),
            }
            start = end;
        }
        match payload {
            wasmparser::Payload::ModuleSection { .. }
            | wasmparser::Payload::ComponentSection { .. } => depth += 1,
            wasmparser::Payload::End(_) if depth > 0 => depth -= 1,
            _ => {}
        }
    }
    let mut doc = document.unwrap();
    if !doc["info"]["version"].as_str().unwrap().contains('.') {
        let version = doc["info"]["version"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap_or(1);
        doc["info"]["version"] = format!("{version}.0.0").into();
    }
    if doc["x-pishoo"].is_null() {
        doc["x-pishoo"] = json!({});
    }
    if doc["x-pishoo"]["publisher"].is_null() {
        doc["x-pishoo"]["publisher"] = "alice.dhttp.net".into();
    }
    if doc["x-pishoo"]["name"].is_null() {
        doc["x-pishoo"]["name"] = "test".into();
    }
    if doc["info"]["description"].is_null() {
        doc["info"]["description"] = "Test fixture".into();
    }
    if doc["info"]["license"].is_null() {
        doc["info"]["license"] = json!({"name":"MIT"});
    }
    let mut ordinal = 0;
    for item in doc["paths"].as_object_mut().unwrap().values_mut() {
        for method in [
            "get", "head", "post", "put", "patch", "delete", "options", "trace",
        ] {
            if let Some(operation) = item.get_mut(method) {
                ordinal += 1;
                if operation["operationId"].is_null() {
                    operation["operationId"] = format!("fixture{ordinal}").into();
                }
                if operation["summary"].is_null() {
                    operation["summary"] = "Test operation".into();
                }
            }
        }
    }
    let signer = publisher(doc["x-pishoo"]["publisher"].as_str().unwrap(), 'a');
    package_fixture(&doc, &backend, std::collections::BTreeMap::new(), &signer)
}

pub(crate) fn frontend_document(version: &str) -> Value {
    json!({"openapi":"3.1.0","info":{"title":"Hello","version":version,"description":"Hello test","license":{"name":"MIT"}},
    "x-pishoo":{"publisher":"alice.dhttp.net","name":"hello","kind":"app","entry":"/"},
    "paths":{
        "/":{"get":{"operationId":"page","summary":"Page","x-pishoo":{"static-file":"/public/index.html"}},"head":{"operationId":"pageHead","summary":"Page headers","x-pishoo":{"static-file":"/public/index.html"}}},
        "/assets/app.js":{"get":{"operationId":"js","summary":"Script","x-pishoo":{"static-file":"/public/assets/app.js"}},"head":{"operationId":"jsHead","summary":"Script headers","x-pishoo":{"static-file":"/public/assets/app.js"}}},
        "/hello":{"post":{"operationId":"hello","summary":"Backend"}}
    }})
}

#[test]
#[ignore = "requires root; run in an isolated filesystem"]
fn root_package_installs_and_updates_belong_to_identity_owner() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    assert!(rustix::process::geteuid().is_root());
    let root = tempfile::tempdir().unwrap();
    let runtime = WasmRuntime::new().unwrap();
    for name in ["alice.dhttp.net", "std.dhttp.net"] {
        let profile = IdentityProfile::try_from(root.path().join(name)).unwrap();
        std::fs::create_dir_all(profile.path()).unwrap();
        let identity = std::fs::File::open(profile.path()).unwrap();
        rustix::fs::fchown(
            &identity,
            Some(rustix::fs::Uid::from_raw(10001)),
            Some(rustix::fs::Gid::from_raw(10002)),
        )
        .unwrap();
        crate::setup::load_server_config(&profile).unwrap();
        for version in ["1.0.0", "2.0.0"] {
            let mut document = frontend_document(version);
            document["x-pishoo"]["publisher"] = json!(name);
            let app = package_fixture(
                &document,
                &[],
                BTreeMap::from([("index.html".parse().unwrap(), b"page".to_vec())]),
                &publisher(name, 'a'),
            );
            install_app(&profile, &format!("{name}/hello"), &app).unwrap();
            document["x-pishoo"]["kind"] = json!("lib");
            document["x-pishoo"]["name"] = json!("hello-lib");
            document["x-pishoo"]
                .as_object_mut()
                .unwrap()
                .remove("entry");
            document["paths"] =
                json!({"/hello":{"post":{"operationId":"hello","summary":"Hello"}}});
            let lib = package_fixture(
                &document,
                include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
                std::collections::BTreeMap::new(),
                &publisher(name, 'a'),
            );
            install_lib(&profile, &format!("{name}/hello-lib"), &lib, &runtime).unwrap();
            for package in ["hello", "hello-lib"] {
                let id = format!("{name}/{package}");
                assert_eq!(
                    installed_packages(&profile, Some(&id)).unwrap()["version"],
                    version
                );
            }
            for kind in ["app", "lib"] {
                let mut pending = vec![profile.join(kind)];
                while let Some(path) = pending.pop() {
                    let metadata = path.metadata().unwrap();
                    assert_eq!(
                        (metadata.uid(), metadata.gid()),
                        (10001, 10002),
                        "{}",
                        path.display()
                    );
                    assert_eq!(
                        metadata.permissions().mode() & 0o777,
                        if metadata.is_dir() { 0o700 } else { 0o600 }
                    );
                    if metadata.is_dir() {
                        pending.extend(
                            std::fs::read_dir(path)
                                .unwrap()
                                .map(|entry| entry.unwrap().path()),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn expanded_app_loads_installed_public_files_without_revalidation_and_rejects_symlinks() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    std::fs::create_dir_all(profile.join("lib")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let id = "alice.dhttp.net/hello";
    install_app(&profile, id, &frontend_package("1.0.0", "verified page")).unwrap();
    let directory = profile.join("app/hello.1.0.0");
    assert!(!directory.join("app.waz").exists());
    let index = directory.join("index.html");
    assert_eq!(std::fs::read(&index).unwrap(), b"verified page");
    std::fs::write(&index, b"modified page").unwrap();
    let mut sandbox = Sandbox::new(std::sync::Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(
        std::io::read_to_string(
            crate::package::app_file(sandbox.app(id).unwrap().1, "index.html").unwrap()
        )
        .unwrap(),
        "modified page"
    );
    std::fs::write(&index, b"verified page").unwrap();
    sandbox.load_libs(&profile).unwrap();
    #[cfg(unix)]
    {
        let outside = root.path().join("outside-assets");
        let assets = directory.join("assets");
        std::fs::rename(&assets, &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &assets).unwrap();
        sandbox.load_libs(&profile).unwrap();
        assert!(crate::package::app_file(sandbox.app(id).unwrap().1, "assets/app.js").is_err());
        assert!(outside.join("app.js").is_file());
    }
}

pub(crate) fn frontend_files(text: &'static str) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        ("index.html".into(), text.as_bytes().to_vec()),
        ("assets/app.js".into(), b"fetch('./hello')".to_vec()),
    ])
}

fn frontend_package(version: &str, text: &'static str) -> Vec<u8> {
    package_fixture(
        &frontend_document(version),
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
        frontend_files(text),
        &publisher("alice.dhttp.net", 'a'),
    )
}

#[test]
fn package_routes_files_and_identity_are_bound_to_publisher_signature() {
    let bytes = frontend_package("1.0.0", "<h1>Old frontend</h1>");
    let package = read_package(&bytes).unwrap();
    assert_eq!(&package["public/assets/app.js"], b"fetch('./hello')");
    for path in [
        "/public/../metadata/openapi.json",
        "/public//index.html",
        "/public/%2e%2e/secret",
        "/metadata/secret",
        "/ssl/privkey.pem",
    ] {
        assert!(
            !package.contains_key(path.trim_start_matches('/')),
            "{path}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(read_package(&trailing).is_err());
    let mut changed = bytes.clone();
    let position = zip::ZipArchive::new(std::io::Cursor::new(&bytes))
        .unwrap()
        .by_name("public/index.html")
        .unwrap()
        .data_start()
        .unwrap() as usize;
    changed[position] ^= 0x80;
    assert!(read_package(&changed).is_err());
    // App routes are derived from files and do not use any API declaration.
    let mut invalid = zip_files(&bytes);
    let mut manifest: Value = serde_json::from_slice(&invalid["manifest.json"]).unwrap();
    manifest["frontend"] = "other".into();
    invalid.insert(
        "manifest.json".into(),
        serde_json::to_vec(&manifest).unwrap(),
    );
    assert!(read_package(&crate::package::format::waz_write(&invalid).unwrap()).is_err());
    assert!(!package.contains_key("backend.wasm"));
    assert!(package_openapi(&package).is_err());
    let wrong = package_fixture(
        &frontend_document("1.0.0"),
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
        frontend_files("page"),
        &publisher("bob.dhttp.net", 'a'),
    );
    assert!(read_package(&wrong).is_err());

    // Recompute ZIP checksums after replacing a file, keeping the original
    // envelope: ZIP integrity must not substitute for the publisher signature.
    let mut files = zip_files(&bytes);
    files.insert(
        "public/index.html".into(),
        b"<h1>Attacker frontend</h1>".to_vec(),
    );
    let forged = crate::package::format::waz_write(&files).unwrap();
    assert_eq!(
        zip_files(&forged)["public/index.html"],
        b"<h1>Attacker frontend</h1>"
    );
    assert!(read_package(&forged).is_err());
}

#[tokio::test]
async fn frontend_updates_switch_directories_and_open_responses_survive_removal() {
    use http::{Method, StatusCode};
    use tower::ServiceExt;
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    std::fs::create_dir_all(profile.join("app")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let id = "alice.dhttp.net/hello";
    install_app(&profile, id, &frontend_package("1.0.0", "old page")).unwrap();
    let mut sandbox = Sandbox::new(runtime.clone());
    sandbox.load_libs(&profile).unwrap();
    let sandbox = Arc::new(std::sync::RwLock::new(sandbox));
    let endpoint = crate::test_support::identity::endpoint("alice.dhttp.net");
    let new = Sandbox::api_router(sandbox.clone(), endpoint.clone(), axum::Router::new());
    let old_response = new
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app/hello/")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    crate::package::install::install_packages(
        &profile,
        &[with_proof((
            id.into(),
            frontend_package("2.0.0", "new page"),
        ))],
        &mut sandbox.write().unwrap(),
    )
    .unwrap();
    assert_eq!(
        old_response.into_body().collect().await.unwrap().to_bytes(),
        "old page"
    );
    let index = profile.join("app/hello.2.0.0/index.html");
    let before = std::fs::read(&index).unwrap();
    assert!(
        crate::package::install::install_packages(
            &profile,
            &[(id.into(), b"broken".to_vec(), Value::Null)],
            &mut sandbox.write().unwrap()
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&index).unwrap(), before);
    for (router, expected) in [(&new, "new page")] {
        for method in [Method::GET, Method::HEAD] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(format!("/app/{}/?view=1", id.rsplit('/').next().unwrap()))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["content-type"], "text/html");
            assert_eq!(
                response.headers()["content-length"],
                expected.len().to_string()
            );
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                body.as_ref(),
                if method == Method::HEAD {
                    b""
                } else {
                    expected.as_bytes()
                }
            );
        }
    }
    assert!(sandbox.read().unwrap().tasks.is_empty());
    let response = new
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/app/{}?value=1", id.rsplit('/').next().unwrap()))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        response.headers()["location"],
        format!("/app/{}/?value=1", id.rsplit('/').next().unwrap())
    );
    for (method, path, status) in [
        (Method::POST, "/", StatusCode::METHOD_NOT_ALLOWED),
        (Method::GET, "/index.html", StatusCode::OK),
        (Method::GET, "/contacts/deep-link", StatusCode::OK),
        (Method::HEAD, "/contacts/deep-link", StatusCode::OK),
        (Method::GET, "/missing", StatusCode::OK),
        (Method::GET, "/hello", StatusCode::OK),
        (Method::POST, "/hello", StatusCode::METHOD_NOT_ALLOWED),
        (Method::GET, "/missing.js", StatusCode::NOT_FOUND),
        (Method::GET, "/assets/missing", StatusCode::NOT_FOUND),
        (Method::GET, "/assets/app.js", StatusCode::OK),
    ] {
        let response = new
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(format!("/app/{}{path}", id.rsplit('/').next().unwrap()))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{path}");
    }
    let response = new
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app/hello/")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    {
        let mut sandbox = sandbox.write().unwrap();
        remove_app(&profile, id).unwrap();
        sandbox.remove_app(id);
    }
    assert!(!profile.join("db").join(id).exists());
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "new page"
    );
    let response = new
        .oneshot(
            Request::builder()
                .uri("/app/hello/")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[test]
fn backend_dependencies_are_multiple_pinned_persistent_and_allow_cycles() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    std::fs::create_dir_all(profile.join("lib")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let authority = publisher("alice.dhttp.net", 'a');
    let package = |name: &str, version: &str, dependencies: Value| {
        let mut doc = frontend_document(version);
        doc["x-pishoo"]["kind"] = json!("lib");
        doc["x-pishoo"]["name"] = json!(name);
        doc["x-pishoo"]["dependencies"] = dependencies;
        doc["paths"][format!("/{name}")] = doc["paths"]["/hello"].clone();
        doc["paths"].as_object_mut().unwrap().remove("/hello");
        doc["x-pishoo"].as_object_mut().unwrap().remove("entry");
        doc["paths"]
            .as_object_mut()
            .unwrap()
            .retain(|path, _| path == &format!("/{name}"));
        package_fixture(
            &doc,
            include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
            std::collections::BTreeMap::new(),
            &authority,
        )
    };
    let dependencies = json!([
        {"publisher":"alice.dhttp.net","name":"first","version":"1.0.0"},
        {"publisher":"alice.dhttp.net","name":"second","version":"1.0.0"}
    ]);
    let parent = package("parent", "1.0.0", dependencies.clone());
    assert!(check_lib(&parent, &runtime).is_ok());
    assert!(install_lib(&profile, "alice.dhttp.net/parent", &parent, &runtime).is_err());
    for name in ["first", "second"] {
        install_lib(
            &profile,
            &format!("alice.dhttp.net/{name}"),
            &package(name, "1.0.0", json!([])),
            &runtime,
        )
        .unwrap();
    }
    let value = install_lib(&profile, "alice.dhttp.net/parent", &parent, &runtime).unwrap();
    assert_eq!(
        value["dependencies"],
        json!([
            {"author":"alice.dhttp.net","name":"first","version":"1.0.0"},
            {"author":"alice.dhttp.net","name":"second","version":"1.0.0"}
        ])
    );
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM package_dependency WHERE package_name='parent'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    let blocked = remove_lib(&profile, "alice.dhttp.net/first").unwrap_err();
    assert!(blocked.to_string().contains("required"));
    install_lib(
        &profile,
        "alice.dhttp.net/first",
        &package("first", "2.0.0", json!([])),
        &runtime,
    )
    .unwrap();
    let mut sandbox = Sandbox::new(runtime.clone());
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.lib_at("alice.dhttp.net/first", "1.0.0").is_some());
    assert_eq!(
        sandbox.lib("alice.dhttp.net/parent").unwrap().dependencies["first"].1,
        "=1.0.0"
    );
    std::fs::write(profile.join(".volume/first/keep.db"), b"keep").unwrap();
    db.execute(
        "UPDATE package_dependency SET version='3.0.0' WHERE dependency_name='first'",
        [],
    )
    .unwrap();
    // Preserving an exact edge must not silently bind it to a different version.
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(sandbox.libs_count(), 2);
    assert!(sandbox.failed("alice.dhttp.net/parent", "1.0.0"));
    db.execute(
        "UPDATE package_dependency SET version='1.0.0' WHERE dependency_name='first'",
        [],
    )
    .unwrap();
    remove_lib(&profile, "alice.dhttp.net/parent").unwrap();
    assert!(profile.join("lib/first.wasm.1.0.0").is_file());
    assert_eq!(
        std::fs::read(profile.join(".volume/first/keep.db")).unwrap(),
        b"keep"
    );
    remove_lib(&profile, "alice.dhttp.net/second").unwrap();
    remove_lib(&profile, "alice.dhttp.net/first").unwrap();
    let first_to_second = package(
        "first",
        "1.0.0",
        json!([{"publisher":"alice.dhttp.net","name":"second","version":"1.0.0"}]),
    );
    install_lib(
        &profile,
        "alice.dhttp.net/second",
        &package("second", "1.0.0", json!([])),
        &runtime,
    )
    .unwrap();
    install_lib(
        &profile,
        "alice.dhttp.net/first",
        &first_to_second,
        &runtime,
    )
    .unwrap();
    // Startup does not repeat dependency-cycle validation after installation.
    db.execute(
        "INSERT INTO package_dependency SELECT name,default_version,'first','1.0.0',NULL FROM package WHERE name='second'",
        [],
    )
    .unwrap();
    // Runtime bindings use exact identities and can represent cycles.
    sandbox.load_libs(&profile).unwrap();
    assert_eq!(
        sandbox.lib("alice.dhttp.net/second").unwrap().dependencies["first"].1,
        "1.0.0"
    );
    db.execute(
        "DELETE FROM package_dependency WHERE package_name='second'",
        [],
    )
    .unwrap();
    let self_dependency = package(
        "self",
        "1.0.0",
        json!([{"publisher":"alice.dhttp.net","name":"self","version":"1.0.0"}]),
    );
    let before = package("self", "1.0.0", json!([]));
    install_lib(&profile, "alice.dhttp.net/self", &before, &runtime).unwrap();
    let saved_snapshot = disk_bytes(
        &profile,
        &lib_root(&profile).unwrap(),
        "alice.dhttp.net/self",
    )
    .unwrap();
    assert!(install_lib(&profile, "alice.dhttp.net/self", &self_dependency, &runtime).is_err());
    assert_eq!(
        disk_bytes(
            &profile,
            &lib_root(&profile).unwrap(),
            "alice.dhttp.net/self"
        )
        .unwrap(),
        saved_snapshot
    );
    let mut duplicate = dependencies.clone();
    duplicate
        .as_array_mut()
        .unwrap()
        .push(dependencies[0].clone());
    assert!(read_package(&package("invalid", "1.0.0", duplicate)).is_err());
}

#[test]
fn app_installation_and_proxy_writes_check_mount_conflicts_in_transaction() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let uri = "/std/sys/mount".parse().unwrap();
    let app = frontend_package("1.0.0", "installed");
    let id = "alice.dhttp.net/hello";
    for location in [
        "/app/hello",
        "/app/hello/",
        "/app/hello/assets",
        "= /app/hello",
        "= /app/hello/assets",
    ] {
        crate::setup::config_database(
            &profile,
            &http::Method::PUT,
            &uri,
            Some(json!({"location":location,"proxy_pass":"127.0.0.1:8080"})),
        )
        .unwrap();
        assert!(
            install_app(&profile, id, &app)
                .unwrap_err()
                .to_string()
                .contains("proxy")
        );
        assert!(!profile.join("app/hello").exists());
        crate::setup::config_database(
            &profile,
            &http::Method::DELETE,
            &format!(
                "/std/sys/mount?location={}&proxy_pass=127.0.0.1%3A8080",
                form_urlencoded::byte_serialize(location.as_bytes()).collect::<String>()
            )
            .parse()
            .unwrap(),
            None,
        )
        .unwrap();
    }
    let ancestors = json!([
        {"location":"/","proxy_pass":"127.0.0.1:8080"},
        {"location":"/app","proxy_pass":"127.0.0.1:8080"},
        {"location":"/app/hello-adjacent","proxy_pass":"127.0.0.1:8080"}
    ]);
    for rule in ancestors.as_array().unwrap() {
        crate::setup::config_database(&profile, &http::Method::PUT, &uri, Some(rule.clone()))
            .unwrap();
    }
    let expected = crate::setup::config_database(&profile, &http::Method::GET, &uri, None).unwrap();
    install_app(&profile, id, &app).unwrap();
    for location in [
        "/app/hello",
        "/app/hello/",
        "/app/hello/assets",
        "= /app/hello",
        "= /app/hello/assets",
    ] {
        assert!(
            crate::setup::config_database(
                &profile,
                &http::Method::PUT,
                &uri,
                Some(json!({"location":location,"proxy_pass":"127.0.0.1:8080"}))
            )
            .is_err()
        );
    }
    assert_eq!(
        crate::setup::config_database(&profile, &http::Method::GET, &uri, None).unwrap(),
        expected
    );
    // Out-of-band database edits cannot silently hide an installed App.
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute(
        "INSERT INTO proxy_location(location,proxy_pass) VALUES('/app/hello','127.0.0.1:8080')",
        [],
    )
    .unwrap();
    assert!(crate::setup::load_server_config(&profile).is_err());
}

#[test]
fn old_business_prefixes_remain_proxyable() {
    let directory = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(directory.path().join("alice")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let uri = "/std/sys/mount".parse().unwrap();
    for location in ["/api/hello", "/app/hello"] {
        crate::setup::config_database(
            &profile,
            &http::Method::PUT,
            &uri,
            Some(json!({"location":location,"proxy_pass":"127.0.0.1:8080"})),
        )
        .unwrap();
    }
    for path in ["/std", "/std/comm/message", "/std/workspace/"] {
        assert!(
            crate::setup::config_database(
                &profile,
                &http::Method::PUT,
                &uri,
                Some(json!({"location":path,"proxy_pass":"127.0.0.1:8080"}))
            )
            .is_err()
        );
    }
}

#[test]
fn standard_lib_declarations_define_paths_independently_of_the_package_name() {
    let authority = publisher("std.dhttp.net", 'a');
    let backend = include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm");
    for (name, path, accepted) in [
        ("profile", "/profile", true),
        ("profile", "/profile/", true),
        ("profile", "/profile/nickname", true),
        ("profile", "/profile-other", true),
        ("profile", "/comm/message", true),
        ("group", "/comm/group", true),
        ("comm", "/rooms/send", true),
        ("profile", "/sys/listen", false),
        ("profile", "/contact/list", false),
        ("profile", "/forward/example", false),
        ("profile", "/file", false),
        ("profile", "/std/comm/group", false),
    ] {
        let document = json!({
            "openapi":"3.1.0",
            "info":{"title":"Profile","version":"1.0.0","description":"test","license":{"name":"MIT"}},
            "x-pishoo":{"kind":"lib","publisher":"std.dhttp.net","name":name,"dependencies":[]},
            "paths":{path:{"get":{"operationId":"read","summary":"Read","responses":{"200":{"description":"ok"}}}}}
        });
        let bytes = package_fixture(
            &document,
            backend,
            std::collections::BTreeMap::new(),
            &authority,
        );
        let result = read_package(&bytes);
        if accepted {
            result.unwrap();
        } else {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("reserved API path"),
                "{path}"
            );
        }
    }
}

#[tokio::test]
async fn ordinary_lib_mounts_bind_signatures_capabilities_and_proxy_conflicts() {
    use http::{Method, StatusCode};
    use tower::ServiceExt;
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut doc = json!({"openapi":"3.1.0","info":{"title":"Notebook","version":"1.0.0","description":"test","license":{"name":"MIT"}},
        "x-pishoo":{"kind":"lib","publisher":"alice.dhttp.net","name":"notebook","dependencies":[],
            "access-groups":{"notebook":{"title":"Notebook","operations":["write"]}}},
        "paths":{"/std/xxxx":{"post":{"operationId":"write","summary":"write","x-pishoo":{"access-group":"notebook"}}},"/contact":{"get":{"operationId":"contact","summary":"local operation"}}}});
    let backend = include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm");
    let authority = publisher("alice.dhttp.net", 'a');
    let bytes = package_fixture(&doc, backend, std::collections::BTreeMap::new(), &authority);
    assert!(read_package(&bytes).is_ok());
    // Even the standard publisher cannot occupy a native reserved path.
    doc["x-pishoo"]["publisher"] = json!("std.dhttp.net");
    assert!(
        read_package(&package_fixture(
            &doc,
            backend,
            std::collections::BTreeMap::new(),
            &publisher("std.dhttp.net", 's')
        ))
        .is_err()
    );
    // A permitted standard path still needs the actual standard publisher signature.
    doc["paths"] = json!({"/notebook":doc["paths"]["/std/xxxx"].clone()});
    assert!(
        read_package(&package_fixture(
            &doc,
            backend,
            std::collections::BTreeMap::new(),
            &authority
        ))
        .unwrap_err()
        .to_string()
        .contains("signing_identity_mismatch")
    );
    let uri = "/std/sys/mount".parse().unwrap();
    let id = "alice.dhttp.net/notebook";
    for location in ["/notebook", "/notebook/", "= /notebook/std/xxxx"] {
        crate::setup::config_database(
            &profile,
            &Method::PUT,
            &uri,
            Some(json!({"location":location,"proxy_pass":"127.0.0.1:8080"})),
        )
        .unwrap();
        assert!(
            install_lib(&profile, id, &bytes, &runtime)
                .unwrap_err()
                .to_string()
                .contains("proxy")
        );
        crate::setup::config_database(
            &profile,
            &Method::DELETE,
            &format!(
                "/std/sys/mount?location={}&proxy_pass=127.0.0.1%3A8080",
                form_urlencoded::byte_serialize(location.as_bytes()).collect::<String>()
            )
            .parse()
            .unwrap(),
            None,
        )
        .unwrap();
    }
    for location in ["/", "/notebookish"] {
        crate::setup::config_database(
            &profile,
            &Method::PUT,
            &uri,
            Some(json!({"location":location,"proxy_pass":"127.0.0.1:8080"})),
        )
        .unwrap();
    }
    let installed = install_lib(&profile, id, &bytes, &runtime).unwrap();
    assert!(
        installed["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|endpoint| endpoint["path"] == "/notebook/std/xxxx")
    );
    for location in ["/notebook", "/notebook/", "= /notebook/std/xxxx"] {
        assert!(
            crate::setup::config_database(
                &profile,
                &Method::PUT,
                &uri,
                Some(json!({"location":location,"proxy_pass":"127.0.0.1:8080"}))
            )
            .is_err()
        );
    }
    let mut sandbox = Sandbox::new(runtime.clone());
    sandbox.load_libs(&profile).unwrap();
    let router = api_router(&sandbox, crate::test_support::identity::endpoint("alice"));
    for (path, expected) in [
        ("/notebook/std/xxxx", StatusCode::INTERNAL_SERVER_ERROR),
        ("/std/xxxx", StatusCode::NOT_FOUND),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    let mut frontend = doc.clone();
    frontend["info"]["version"] = "2.0.0".into();
    frontend["paths"] = json!({"/std/xxxx":doc["paths"]["/notebook"].clone()});
    frontend["x-pishoo"]["publisher"] = "alice.dhttp.net".into();
    install_package(
        &profile,
        id,
        &package_fixture(
            &frontend,
            backend,
            frontend_files("Notebook page"),
            &authority,
        ),
        &runtime,
    )
    .unwrap();
    sandbox.load_libs(&profile).unwrap();
    let router = api_router(&sandbox, crate::test_support::identity::endpoint("alice"));
    // App pages and the same package's backend use separate namespaces.
    let page = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app/notebook/std/xxxx")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        page.into_body().collect().await.unwrap().to_bytes(),
        "Notebook page"
    );
    let post = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/notebook/std/xxxx")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute(
        "INSERT INTO proxy_location VALUES('/notebook/blocked','127.0.0.1:8080')",
        [],
    )
    .unwrap();
    assert!(crate::setup::load_server_config(&profile).is_err());
}

#[test]
fn access_groups_validate_modern_and_legacy_declarations() {
    let document = json!({"openapi":"3.1.0","info":{"title":"Message","version":"1.0.0","description":"test","license":{"name":"MIT"}},
        "x-pishoo":{"kind":"lib","publisher":"std.dhttp.net","name":"message","dependencies":[]},
        "x-access-groups":{"message":{"title":"Receive","operations":["receive"]}},
        "paths":{"/comm/message":{"post":{"operationId":"receive","summary":"Receive messages","x-access-group":"message","responses":{"200":{"description":"ok"}}}}}});
    let authority = publisher("std.dhttp.net", 'a');
    let package = |doc: &Value| {
        package_fixture(
            doc,
            include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
            std::collections::BTreeMap::new(),
            &authority,
        )
    };
    assert!(read_package(&package(&document)).is_ok());
    let mut translated = document.clone();
    translated["x-access-groups"]["message"]["title"] = json!({"en":"Receive", "zh-CN":"接收消息"});
    assert!(read_package(&package(&translated)).is_ok());
    for title in [
        json!({}),
        json!({"en":"Receive"}),
        json!({"en":42,"zh-CN":"消息"}),
        json!({"en":" ","zh-CN":"消息"}),
        json!({"en":"Receive","zh-CN":"消息","fr":"Messages"}),
    ] {
        translated["x-access-groups"]["message"]["title"] = title;
        assert!(read_package(&package(&translated)).is_err());
    }
    let mut legacy = document.clone();
    legacy["x-pishoo"]["access-groups"] = legacy
        .as_object_mut()
        .unwrap()
        .remove("x-access-groups")
        .unwrap();
    legacy["paths"]["/comm/message"]["post"]["x-pishoo"] = json!({"access-group":"message"});
    legacy["paths"]["/comm/message"]["post"]
        .as_object_mut()
        .unwrap()
        .remove("x-access-group");
    assert!(read_package(&package(&legacy)).is_ok());

    // Invalid new declarations must fail installation rather than disappear
    // from the permission catalog as if no capabilities had been declared.
    for (pointer, value, message) in [
        (
            "/x-access-groups",
            json!([]),
            "access-groups must be an object",
        ),
        (
            "/x-access-groups",
            Value::Null,
            "access-groups must be an object",
        ),
        (
            "/x-access-groups/message/operations",
            json!(["missing"]),
            "unknown group operation",
        ),
        (
            "/x-access-groups/message/operations",
            json!(["receive", "receive"]),
            "overlapping or duplicate group operation",
        ),
        (
            "/x-access-groups/message/operations",
            json!([]),
            "group must contain operations",
        ),
        (
            "/paths/~1comm~1message/post/x-access-group",
            json!("other"),
            "access-groups disagree with operation annotations",
        ),
        (
            "/paths/~1comm~1message/post/x-access-group",
            json!(["message"]),
            "invalid access-group",
        ),
        (
            "/paths/~1comm~1message/post/x-access-group",
            Value::Null,
            "invalid access-group",
        ),
    ] {
        let mut invalid = document.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        assert!(
            read_package(&package(&invalid))
                .unwrap_err()
                .to_string()
                .contains(message),
            "{pointer}: {message}"
        );
    }
    for field in ["x-access-groups", "x-access-group"] {
        let mut invalid = document.clone();
        if field == "x-access-groups" {
            invalid["x-pishoo"]["access-groups"] = document[field].clone();
        } else {
            invalid["paths"]["/comm/message"]["post"]["x-pishoo"] =
                json!({"access-group":"message"});
        }
        assert!(
            read_package(&package(&invalid))
                .unwrap_err()
                .to_string()
                .contains("duplicate access-group"),
            "{field}"
        );
    }
    let mut invalid = document.clone();
    invalid.as_object_mut().unwrap().remove("x-access-groups");
    assert!(read_package(&package(&invalid)).is_err());
    let mut invalid = document;
    invalid["paths"]["/comm/message"]["post"]
        .as_object_mut()
        .unwrap()
        .remove("x-access-group");
    assert!(read_package(&package(&invalid)).is_err());
}

#[tokio::test]
async fn combined_package_serves_pages_and_backend_methods_and_is_one_identity() {
    use tower::ServiceExt;
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut doc = frontend_document("1.0.0");
    doc["x-pishoo"]["kind"] = "lib".into();
    doc["paths"] = json!({"/events":{"post":{"operationId":"events","summary":"Events"}}});
    let bytes = package_fixture(
        &doc,
        include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
        frontend_files("page"),
        &publisher("alice.dhttp.net", 'a'),
    );
    install_package(&profile, "alice.dhttp.net/hello", &bytes, &runtime).unwrap();
    let mut sandbox = Sandbox::new(runtime.clone());
    sandbox.load_libs(&profile).unwrap();
    let router = api_router(
        &sandbox,
        crate::test_support::identity::endpoint("alice.dhttp.net"),
    );
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app/hello/")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/hello/events")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(response.status(), http::StatusCode::METHOD_NOT_ALLOWED);
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM package", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    let mut foreign = doc.clone();
    foreign["x-pishoo"]["publisher"] = "bob.dhttp.net".into();
    let foreign = package_fixture(
        &foreign,
        &[],
        frontend_files("other"),
        &publisher("bob.dhttp.net", 'b'),
    );
    assert!(install_package(&profile, "bob.dhttp.net/hello", &foreign, &runtime).is_err());
}

#[test]
fn package_catalog_uses_registration_without_a_payload_audit() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch("BEGIN;
        INSERT INTO package(name,author,default_version,installed_at) VALUES('hello','alice.dhttp.net','1.0.0',1);
        INSERT INTO package_release(name,version,meta_json,has_lib,has_app,installed_at,updated_at)
        VALUES('hello','1.0.0',json_object('title','Hello'),1,1,1,1); COMMIT;").unwrap();
    let value = installed_catalog(&profile, Some("hello"), None).unwrap();
    assert_eq!(value["id"], "alice.dhttp.net/hello");
    assert_eq!(value["has_lib"], true);
    assert_eq!(value["has_app"], true);
    assert!(value.get("kind").is_none());
    assert!(value["endpoints"].as_array().unwrap().is_empty());
    let columns = db
        .prepare("PRAGMA table_info(package)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(columns.len(), 6);
    assert!(columns.iter().any(|c| c == "default_version"));
    for removed in ["id", "changelog", "signature_policy_version"] {
        assert!(!columns.iter().any(|c| c == removed));
    }
}

#[test]
fn identity_imports_install_without_host_purpose_declarations() {
    let backend = include_bytes!("../../../fixtures/pishoo-host-client.wasm");
    assert!(
        backend
            .windows(b"pishoo:host/identity@1.0.0".len())
            .any(|bytes| bytes == b"pishoo:host/identity@1.0.0")
    );
    let document = json!({
        "openapi":"3.1.0",
        "info":{"title":"Identity client","version":"1.0.0","description":"Host imports","license":{"name":"MIT"}},
        "x-pishoo":{"publisher":"alice.dhttp.net","name":"identity-client","dependencies":[]},
        "paths":{}
    });
    let bytes = package_fixture(
        &document,
        backend,
        std::collections::BTreeMap::new(),
        &publisher("alice.dhttp.net", 'a'),
    );
    let package = read_package(&bytes).unwrap();
    let manifest: Value = serde_json::from_slice(&package["manifest.json"]).unwrap();
    assert!(manifest["package"].get("host").is_none());
    assert!(package_metadata(&package).unwrap().get("host").is_none());
    WasmRuntime::new()
        .unwrap()
        .compile(package.get("backend.wasm").unwrap())
        .unwrap();
}

#[path = "../../../common/publication.rs"]
mod offline_support;
pub(crate) use offline_support::{
    release_proof, release_proof_at, revocation_list, sign_publication,
};

#[test]
fn hierarchical_package_names_keep_complete_identity_and_isolated_files() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    std::fs::create_dir_all(profile.join("lib")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let runtime = WasmRuntime::new().unwrap();
    let authority = publisher("std.dhttp.net", 'a');
    let make = |name: &str, path: &str| {
        let document = json!({"openapi":"3.1.0","info":{"title":name,"version":"1.0.0","description":"Hierarchical package regression","license":{"name":"MIT"}},
            "x-pishoo":{"kind":"lib","publisher":"std.dhttp.net","name":name,"dependencies":[]},
            "paths":{path:{"post":{"operationId":"send","summary":"Send","responses":{"200":{"description":"ok"}}}}}});
        package_fixture(
            &document,
            include_bytes!("../../../fixtures/wasi-http-read-request-then-respond.wasm"),
            BTreeMap::new(),
            &authority,
        )
    };
    for (name, path, disk) in [
        ("message", "/comm/message", "message"),
        ("group", "/group", "group"),
        ("comm/group", "/comm/group", "comm/group"),
    ] {
        let id = format!("std.dhttp.net/{name}");
        let bytes = make(name, path);
        install_lib(&profile, &id, &bytes, &runtime).unwrap();
        assert!(profile.join(format!("lib/std/{disk}.wasm.1.0.0")).is_file());
        let installed = installed_packages(&profile, Some(&id)).unwrap();
        assert_eq!(installed["name"], name);
        assert_eq!(installed["id"], id);
    }
    let app = json!({"openapi":"3.1.0","info":{"title":"Dashboard","version":"1.0.0","description":"Dependency regression","license":{"name":"MIT"}},
        "x-pishoo":{"kind":"app","publisher":"std.dhttp.net","name":"live/dashboard","dependencies":[{"name":"comm/group","version":"1.0.0"},{"publisher":"std.dhttp.net","name":"group","version":"1.0.0"}]},"paths":{}});
    let app_bytes = package_fixture(
        &app,
        &[],
        BTreeMap::from([("index.html".into(), b"dashboard".to_vec())]),
        &authority,
    );
    install_app(&profile, "std.dhttp.net/live/dashboard", &app_bytes).unwrap();
    let app = installed_packages(&profile, Some("std.dhttp.net/live/dashboard")).unwrap();
    let names = app["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|dependency| dependency["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(names, ["comm/group", "group"]);
    assert!(
        profile
            .join("app/live/dashboard.1.0.0/index.html")
            .is_file()
    );
    remove_app(&profile, "std.dhttp.net/live/dashboard").unwrap();
    let conflicting = make("comm/other", "/comm/group");
    assert!(read_package(&conflicting).is_ok());
    assert!(install_lib(&profile, "std.dhttp.net/comm/other", &conflicting, &runtime).is_err());
    remove_lib(&profile, "std.dhttp.net/comm/group").unwrap();
    assert!(profile.join("lib/std/group.wasm.1.0.0").is_file());
    assert!(profile.join("lib/std/message.wasm.1.0.0").is_file());
    assert!(!profile.join("lib/std/comm/group.wasm.1.0.0").exists());
    for bad in [
        "comm//group",
        "/comm/group",
        "comm/group/",
        "comm/../group",
        "comm%2Fgroup",
        "Comm/group",
        "comm/Group",
        "comm\\group",
    ] {
        assert!(valid_id(&format!("std.dhttp.net/{bad}")).is_err(), "{bad}");
    }
}

#[test]
fn malformed_legacy_registrations_stay_visible_without_poisoning_the_catalog() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::load_server_config(&profile).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch(
        r#"BEGIN;
           INSERT INTO package(name,author,default_version,installed_at) VALUES
             ('good','alice.dhttp.net','1.2.3',1),('old',NULL,'legacy',3),('caller','alice.dhttp.net','1.0.0',5);
           INSERT INTO package_release(name,version,meta_json,has_lib,has_app,installed_at,updated_at) VALUES
            ('good','1.2.3','{"title":"Good","author":"mallory.dhttp.net","version":"9.9.9","has_lib":true,"author_owner_hash":"fake"}',0,1,1,2),
            ('old','legacy','{}',1,0,3,4),
            ('caller','1.0.0','{}',0,1,5,6);
           INSERT INTO package_dependency VALUES('caller','1.0.0','good','not-a-range',NULL); COMMIT;"#,
    ).unwrap();
    let apps = profile.join("app/good.1.2.3");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(apps.join("index.html"), "healthy").unwrap();
    let catalog = release_snapshot(&profile).unwrap();
    let graph = ReleaseGraph::installed(catalog.registrations());
    assert!(graph.highest("old").is_none());
    assert_eq!(graph.highest("good").unwrap().version.as_str(), "1.2.3");
    assert!(registry::checked_documents(&db).is_err());
    let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
    sandbox.load_libs(&profile).unwrap();
    assert!(sandbox.app("alice.dhttp.net/good").is_some());
    let items = installed_catalog(&profile, None, Some(&sandbox)).unwrap();
    assert_eq!(items[0]["dependencies"][0]["author"], "alice.dhttp.net");
    assert_eq!(items[0]["dependencies"][0]["version"], "not-a-range");
    assert!(
        items[0]["load_errors"]["app"]
            .as_str()
            .unwrap()
            .contains("not-a-range")
    );
    assert_eq!(items[1]["id"], "alice.dhttp.net/good");
    assert_eq!(items[1]["version"], "1.2.3");
    assert_eq!(items[1]["title"], "Good");
    assert_eq!(items[1]["has_lib"], false);
    assert!(items[1].get("author_owner_hash").is_none());
    assert!(items[1].get("load_errors").is_none());
    assert_eq!(items[2]["id"], "old");
    assert!(items[2].get("author").is_none());
    assert_eq!(items[2]["version"], "legacy");
    assert!(
        items[2]["load_errors"]["lib"]
            .as_str()
            .unwrap()
            .contains("invalid registered version legacy")
    );
}
