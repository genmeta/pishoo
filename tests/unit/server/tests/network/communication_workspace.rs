//! Browser acceptance fixture. Each loopback port authenticates as its own disposable owner.
//! Set PISHOO_ZERO_ARTIFACTS and PISHOO_USOPP_ARTIFACTS to the builds under test.
//! Each directory contains profile/, message/ and group/ with component.wasm, openapi.json
//! and manifest.json (package metadata and dependencies). Point each Workspace development
//! server at its printed backend port and set VITE_PISHOO_IDENTITY to the matching full name.
use std::path::Path;

use serde_json::{Value, json};

use super::*;
use crate::package::tests::{package_fixture, publisher};

fn install_services(artifacts: &Path, profile: &IdentityProfile, runtime: Arc<WasmRuntime>) {
    let author = "dev.genmeta.tech.dhttp.net";
    let signer = publisher(author, 'a');
    let mut packages = Vec::new();
    for package in ["profile", "message", "group"] {
        let dir = artifacts.join(package);
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
        let mut api: Value =
            serde_json::from_slice(&std::fs::read(dir.join("openapi.json")).unwrap()).unwrap();
        let name = manifest["package"]["name"].as_str().unwrap();
        api["info"]["description"] = manifest["package"]["description"].clone();
        api["info"]["license"] = json!({"name":"Apache-2.0"});
        api["x-pishoo"] = json!({"kind":"lib","publisher":author,"name":name,"dependencies":manifest["dependencies"]});
        let component = std::fs::read(dir.join("component.wasm")).unwrap();
        let package = package_fixture(&api, &component, BTreeMap::new(), &signer);
        crate::package::read_package(&package)
            .unwrap_or_else(|e| panic!("invalid {name} fixture: {e:?}"));
        packages.push((format!("{author}/{name}"), package));
    }
    if let Some(directory) = std::env::var_os("PISHOO_BROWSER_APPS") {
        use std::io::Read;

        use sha2::Digest;
        for (name, version) in [("introduction", "0.1.6"), ("workspace", "0.3.18")] {
            let path = Path::new(&directory).join(format!("{name}-{version}.waz"));
            let bytes = std::fs::read(&path).unwrap();
            let hash = format!("{:x}", sha2::Sha256::digest(&bytes));
            let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
            let mut manifest = String::new();
            zip.by_name("manifest.toml")
                .unwrap()
                .read_to_string(&mut manifest)
                .unwrap();
            let manifest: toml::Value = toml::from_str(&manifest).unwrap();
            assert_eq!(manifest["package"]["name"].as_str(), Some(name));
            assert_eq!(manifest["package"]["version"].as_str(), Some(version));
            let deps = manifest
                .get("dependencies")
                .cloned()
                .unwrap_or(toml::Value::Array(vec![]));
            let doc = json!({"info":{"title":name,"version":version,"description":"Browser acceptance App","license":{"name":"Apache-2.0"}},
                "x-pishoo":{"kind":"app","publisher":author,"name":name,"entry":"/","dependencies":deps}});
            let mut public = BTreeMap::new();
            for index in 0..zip.len() {
                let mut entry = zip.by_index(index).unwrap();
                if entry.is_dir() {
                    continue;
                }
                let Some(leaf) = entry.name().strip_prefix("web/").map(str::to_owned) else {
                    continue;
                };
                let mut data = Vec::new();
                entry.read_to_end(&mut data).unwrap();
                assert!(public.insert(leaf, data).is_none());
            }
            assert!(public.contains_key("index.html"));
            eprintln!(
                "{name} {version} WAZ SHA256={hash}, {} verified web files",
                public.len()
            );
            packages.push((
                format!("{author}/{name}"),
                package_fixture(&doc, &[], public, &signer),
            ));
        }
    } else {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../workspace");
        let manifest: toml::Value =
            toml::from_str(&std::fs::read_to_string(workspace.join("jade.toml")).unwrap()).unwrap();
        let doc = json!({"info":{"title":"Workspace","version":manifest["package"]["version"].as_str().unwrap(),"description":"Workspace browser fixture","license":{"name":"Apache-2.0"}},
        "x-pishoo":{"kind":"app","publisher":author,"name":"workspace","entry":"/"}});
        let index = std::fs::read(workspace.join("dist/index.html"))
            .expect("build the Workspace browser client first");
        packages.push((
            format!("{author}/workspace"),
            package_fixture(
                &doc,
                &[],
                BTreeMap::from([("index.html".into(), index)]),
                &signer,
            ),
        ));
    }
    crate::package::tests::install_fixture_packages(profile, &packages, &mut Sandbox::new(runtime))
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "manual browser acceptance; requires two component fixture directories and exclusive use of TLS, DNS, home and loopback ports"]
async fn communication_workspace_two_identities() {
    let root = tempfile::tempdir().unwrap();
    let names = [
        ("zero.ai", "zero.ai.dhttp.net"),
        ("usopp.li", "usopp.li.dhttp.net"),
    ];
    credentials::generate(root.path(), &names);
    let home = std::env::var_os("DHTTP_HOME");
    unsafe { std::env::set_var("DHTTP_HOME", root.path()) };
    let _home = scopeguard::guard(home, |value| unsafe {
        match value {
            Some(path) => std::env::set_var("DHTTP_HOME", path),
            None => std::env::remove_var("DHTTP_HOME"),
        }
    });
    dhttp::DhttpNetwork::init().await.unwrap();
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.path().join("ca.der")).unwrap(),
    )])
    .unwrap();
    let socket = Arc::new(qprotocol::UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap());
    let address = EndpointAddr::direct(socket.local_addr().unwrap());
    qprotocol::Dock::global()
        .add(socket.clone())
        .unwrap()
        .unwrap();
    let _socket = scopeguard::guard(socket, |socket| {
        qprotocol::Dock::global().remove(&socket);
    });
    dhttp::resolve::Resolver::add(Arc::new(PeerResolver(address)));
    let runtime = Arc::new(WasmRuntime::new().unwrap());
    let mut servers = Vec::new();
    for ((short, _), (variable, port)) in names.into_iter().zip([
        ("PISHOO_ZERO_ARTIFACTS", 18751),
        ("PISHOO_USOPP_ARTIFACTS", 18752),
    ]) {
        let artifacts = std::env::var_os(variable).expect("set component fixture directories");
        let profile = IdentityProfile::try_from(root.path().join(short)).unwrap();
        initialize_directories(&profile).unwrap();
        crate::configure(&profile, Some("off"), true).unwrap();
        install_services(Path::new(&artifacts), &profile, runtime.clone());
        let mut server = Server::load(profile, runtime.clone()).await.unwrap();
        server.config.listen = "loopback".into();
        let _listener = tokio::spawn(server.listen().await.unwrap());
        let endpoint = server.endpoint.clone();
        let bridge = Router::new().fallback(any(move |mut request: Request<AxumBody>| {
            let endpoint = endpoint.clone();
            async move {
                let uri = request.uri().clone();
                let head = matches!(*request.method(), Method::GET | Method::HEAD)
                    && (uri.path().starts_with("/app/workspace/")
                        || uri.path().starts_with("/app/introduction/"));
                if !(head
                    || uri.path().starts_with("/std/")
                    || uri.path().starts_with("/test-peer/std/"))
                    || uri
                        .path()
                        .strip_prefix("/std/forward/")
                        .is_some_and(|s| !names.iter().any(|(_, n)| s.split('/').next() == Some(n)))
                {
                    return StatusCode::NOT_FOUND.into_response();
                }
                let target = uri.path_and_query().unwrap().as_str();
                let (host, path) = if let Some(path) = target.strip_prefix("/test-peer") {
                    if path.starts_with("/std/forward/") {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    (
                        names
                            .iter()
                            .find(|(_, name)| *name != endpoint.name())
                            .unwrap()
                            .1,
                        path,
                    )
                } else {
                    (endpoint.name(), target)
                };
                // Bridge the HTTP transport only. The receiving Pishoo evaluates
                // forwarded intentions, credentials and the actual Workspace HEAD.
                let target = format!("https://{host}{path}");
                *request.uri_mut() = target.parse().unwrap();
                request
                    .headers_mut()
                    .insert(http::header::HOST, host.parse().unwrap());
                for header in [
                    "connection",
                    "proxy-connection",
                    "transfer-encoding",
                    "keep-alive",
                ] {
                    request.headers_mut().remove(header);
                }
                let (parts, body) = request.into_parts();
                let result = async {
                    use tokio::io::AsyncWriteExt;
                    let bytes = axum::body::to_bytes(body, 20 * 1024 * 1024)
                        .await
                        .map_err(std::io::Error::other)?;
                    let (mut tx, rx) = endpoint
                        .from_request(http::Request::from_parts(parts, dhttp::WndBuf::new(65536)))
                        .await?;
                    tx.write_all(&bytes).await?;
                    tx.shutdown().await?;
                    let mut res = rx.await?.map(AxumBody::new);
                    *res.version_mut() = http::Version::HTTP_11;
                    Ok::<_, crate::Error>(res)
                }
                .await;
                result.unwrap_or_else(|err| (err.status(), err.to_string()).into_response())
            }
        }));
        let tcp = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = tcp.accept().await.unwrap();
                let bridge = bridge.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            hyper_util::rt::TokioIo::new(stream),
                            hyper::service::service_fn(move |request| {
                                bridge.clone().oneshot(request)
                            }),
                        )
                        .await;
                });
            }
        });
        eprintln!("{short} browser backend ready on 127.0.0.1:{port}");
        servers.push(server);
    }
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    let lifetime = std::env::var("PISHOO_WORKSPACE_FIXTURE_SECONDS").map_or(1200, |value| {
        value
            .parse::<u64>()
            .expect("fixture lifetime is in seconds")
    });
    let finish = tokio::time::sleep(Duration::from_secs(lifetime));
    tokio::pin!(finish);
    loop {
        tokio::select! {
            _ = &mut finish => break,
            _ = &mut interrupt => break,
            _ = tick.tick() => for server in &servers {
                crate::contact::contact_jobs(&server.profile, &server.endpoint, &server.access, &server.contact_db).await.unwrap();
            }
        }
    }
    for mut server in servers {
        server.close().await.unwrap();
    }
}
