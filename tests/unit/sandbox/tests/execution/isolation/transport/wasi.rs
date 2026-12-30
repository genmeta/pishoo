//! Real P2 component, regular WASI hooks, scripted DNS, and a loopback TLS peer.
//! Install/release compatibility is covered separately with signed WAZ files.
use super::*;
use crate::sandbox::{
    Invocation, Outgoing, Sandbox, WasmRuntime,
    host::transport::Limits,
    tests::execution::{
        self,
        streaming::http2_early::loopback::{append, read_frame},
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ID: &str = "alice.dhttp.net/test";
const PROBE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/pishoo-stream-probe.wasm"
));

struct HostTest {
    _dir: tempfile::TempDir,
    profile: IdentityProfile,
    sandbox: Sandbox,
    listener: TcpListener,
    tls: TlsAcceptor,
}

impl HostTest {
    async fn new() -> Self {
        Self::with(b"h2", |_| {}).await
    }

    async fn with(alpn: &[u8], configure: impl FnOnce(&mut Limits)) -> Self {
        Self::with_probe(alpn, configure, PROBE, Some(HOST), HOST).await
    }

    async fn with_probe(
        alpn: &[u8],
        configure: impl FnOnce(&mut Limits),
        probe: &[u8],
        declaration: Option<&str>,
        cert_name: &str,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile = IdentityProfile::try_from(dir.path().join("alice")).unwrap();
        initialize_config(&profile).unwrap();
        let db = database(&profile);
        let bytes = execution::component(probe);
        let digest = crate::sandbox::runtime::component_digest(&bytes);
        std::fs::create_dir(profile.join("lib")).unwrap();
        std::fs::write(profile.join("lib/test.wasm.1.0.0"), bytes).unwrap();
        db.execute_batch(&format!(r#"BEGIN;
            INSERT INTO package(name,author,author_subject,installed_at,default_version)
              VALUES('test','alice.dhttp.net','{PUBLISHER}',1,'1.0.0');
            INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at,network_version,package_sha256,component_sha256,signer_fp,meta_json)
              VALUES('test','1.0.0',1,0,1,1,1,'{BUILD}','{digest}','{OWNER}','{{"pishoo_version":">=0.9.5"}}');
            "#)).unwrap();
        if let Some(domain) = declaration {
            db.execute(
                "INSERT INTO package_network_domain VALUES('test','1.0.0',?1)",
                [domain],
            )
            .unwrap();
        }
        db.execute_batch("COMMIT;").unwrap();
        let mut runtime = WasmRuntime::new().unwrap();
        runtime.test_limits().max_concurrent = 1;
        configure(runtime.test_limits());
        let mut sandbox = Sandbox::new(Arc::new(runtime));
        sandbox.refresh_packages(&profile).unwrap();
        assert!(
            sandbox.no_failures(),
            "{:?}",
            sandbox.load_errors(ID, "1.0.0")
        );
        let tls = tls(&sandbox.runtime.network, &listener, cert_name, alpn);
        Self {
            _dir: dir,
            profile,
            sandbox,
            listener,
            tls,
        }
    }

    fn invoke(&self) -> Invocation {
        let endpoint = crate::test_support::identity::endpoint("alice.dhttp.net");
        Invocation::new(
            self.sandbox.lib(ID).unwrap().clone(),
            endpoint.clone(),
            &dhttp::HandshakeSummary {
                local: endpoint.local_authority().unwrap(),
                remote: None,
                alpn: None,
            },
            self.sandbox.tasks.clone(),
            Outgoing::Granted {
                invocation: None,
                source: None,
                endpoint,
                profile: Some(self.profile.clone()),
                api: axum::Router::new(),
            },
        )
        .unwrap()
    }

    fn url(&self, path: &str) -> String {
        format!(
            "{path}?https://{HOST}{}",
            if path.starts_with("/exchange/") {
                ""
            } else {
                "/exchange"
            }
        )
    }

    async fn call(&self, path: &str) -> Bytes {
        let response = self
            .invoke()
            .execute(execution::request(&self.url(path), execution::empty()))
            .await
            .unwrap();
        response.into_body().collect().await.unwrap().to_bytes()
    }

    async fn assert_rejected(&self, target: &str, expected: &str) {
        let run = self.invoke().execute(execution::request(
            &format!("/network?{target}"),
            execution::empty(),
        ));
        let response = tokio::select! {
            _ = self.listener.accept() => panic!("dialed {target}"),
            result = timeout(LIMIT, run) => result.unwrap().unwrap(),
        };
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, expected, "{target}");
        self.released(0).await;
    }

    async fn server(
        &self,
    ) -> h2::server::Connection<tokio_rustls::server::TlsStream<tokio::net::TcpStream>, Bytes> {
        let tls = self
            .tls
            .accept(self.listener.accept().await.unwrap().0)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.server_name(), Some(HOST));
        h2::server::handshake(tls).await.unwrap()
    }

    fn retire(&self) {
        self.sandbox.lib(ID).unwrap().stream_retired.cancel();
    }

    async fn released(&self, expected: usize) {
        timeout(Duration::from_secs(1), async {
            while self.sandbox.runtime.network.exchanges() != 0
                || self.sandbox.tasks.len() != expected
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "exchanges={} executions={} (expected {expected})",
                self.sandbox.runtime.network.exchanges(),
                self.sandbox.tasks.len()
            )
        });
    }
}

#[path = "wasi/sdk.rs"]
mod sdk;

#[path = "wasi/streams.rs"]
mod streams;

// Drive the transport independently of the guest's command stream. No
// implementation of wasi:http is substituted during these tests.
async fn accept(
    host: &HostTest,
) -> (
    h2::RecvStream,
    h2::server::SendResponse<Bytes>,
    wasmtime_wasi::runtime::AbortOnDropJoinHandle<()>,
) {
    let mut conn = host.server().await;
    let (request, respond) = conn.accept().await.unwrap().unwrap();
    let driver = wasmtime_wasi::runtime::spawn(async move {
        assert!(
            conn.accept().await.is_none_or(|r| r.is_err()),
            "unexpected second stream"
        );
    });
    (request.into_body(), respond, driver)
}

#[path = "wasi/lifecycle.rs"]
mod lifecycle;

#[tokio::test]
async fn target_limits_cover_incremental_sizes_first_byte_and_both_idle_directions() {
    let short = Duration::from_millis(90);
    for (resource, path, expected) in [
        (
            "max_request",
            "/network/stall",
            "ErrorCode::HttpRequestBodySize(Some(4))",
        ),
        ("max_response", "/network", "200::body-error"),
        ("first_byte", "/network", "ErrorCode::HttpResponseTimeout"),
        (
            "wait_on_guest",
            "/network/stall",
            "ErrorCode::HttpResponseTimeout",
        ),
        ("read_idle", "/network", "200:a:body-error"),
        ("shorter_read", "/network/short", "200:a:body-error"),
        (
            "write_idle",
            "/network/early",
            "ErrorCode::ConnectionWriteTimeout",
        ),
    ] {
        let host = HostTest::with(b"h2", |limits| match resource {
            "max_request" => limits.max_request = 4,
            "max_response" => limits.max_response = 3,
            "first_byte" => limits.first_byte = short,
            "wait_on_guest" => {
                limits.first_byte = Duration::from_millis(240);
                limits.write_idle = short;
            }
            "read_idle" => limits.read_idle = short,
            "shorter_read" => limits.read_idle = Duration::from_secs(10),
            "write_idle" => limits.write_idle = short,
            _ => unreachable!(),
        })
        .await;
        timeout(Duration::from_secs(2), async {
            let peer = async {
                let (mut recv, mut respond, _driver) = accept(&host).await;
                let _response = if matches!(resource, "read_idle" | "shorter_read" | "max_response")
                {
                    let mut send = respond.send_response(Response::new(()), false).unwrap();
                    if resource != "max_response" {
                        send.send_data(Bytes::from_static(b"a"), false).unwrap();
                    } else {
                        send.send_data(Bytes::from_static(b"abcd"), true).unwrap();
                    }
                    Some(send)
                } else {
                    if resource == "write_idle" {
                        // Exhaust the send window without returning capacity.
                        // The probe still has data queued, unlike /network/duplex.
                        let mut received = 0;
                        while received < 65_535 {
                            received += recv.data().await.unwrap().unwrap().len();
                        }
                        assert_eq!(received, 65_535);
                    } else if resource == "wait_on_guest" {
                        assert_eq!(recv.data().await.unwrap().unwrap(), "first");
                    }
                    None
                };
                std::future::pending::<()>().await;
            };
            tokio::select! {
                _ = peer => unreachable!(),
                result = host.call(path) => {
                    eprintln!("WASI {resource} {path} -> {result:?}");
                    assert_eq!(result, expected, "{resource}");
                },
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{resource} stalled"));
        host.released(0).await;
    }
}

#[tokio::test]
async fn wasi_preserves_escaped_paths_and_queries_over_http1_and_http2() {
    use hyper::{
        server::conn::{http1, http2},
        service::service_fn,
    };
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::convert::Infallible;

    const RESOURCE: &str =
        "/api/v4/projects/group%2Frepo//a%2Etxt;v=1/100%2520off/%3F%23?raw=%2f&v=1&v=2";
    for (alpn, version) in [
        (b"http/1.1".as_slice(), Version::HTTP_11),
        (b"h2", Version::HTTP_2),
    ] {
        let host = HostTest::with(alpn, |_| {}).await;
        let peer = async {
            let tls = host
                .tls
                .accept(host.listener.accept().await.unwrap().0)
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some(HOST));
            let io = TokioIo::new(tls);
            let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                assert_eq!(req.version(), version);
                assert_eq!(req.uri().path_and_query().unwrap().as_str(), RESOURCE);
                Ok::<_, Infallible>(Response::new(http_body_util::Full::new(
                    Bytes::from_static(b"ok"),
                )))
            });
            if version == Version::HTTP_2 {
                http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, service)
                    .await
                    .unwrap();
            } else {
                http1::Builder::new()
                    .serve_connection(io, service)
                    .await
                    .unwrap();
            }
        };
        let run = host.invoke().execute(execution::request(
            &format!("/network?https://{HOST}{RESOURCE}"),
            execution::empty(),
        ));
        tokio::select! {
            _ = peer => panic!("unexpected connection close"),
            result = timeout(LIMIT, run) => {
                let body = result.unwrap().unwrap().into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, "200:ok", "{version:?}");
            }
        }
        host.released(0).await;
    }
}

#[tokio::test]
async fn wasi_distinguishes_tcp_ports_from_dhttp_certificate_sequences() {
    let host = HostTest::new().await;
    // An invalid port on the allowed host must not fall back to HTTPS 443.
    for target in [
        "https://api.example.com:65536/",
        "https://api.example.com:/",
        "https://api.example.com:abc/",
        "https://team.lab~:/",
        "https://team.lab~:abc/",
        "https://~:2147483648/",
    ] {
        host.assert_rejected(target, "ErrorCode::HttpRequestUriInvalid")
            .await;
    }
    // The local identity uses sequence zero. A valid larger pin must reach
    // certificate matching, not be truncated or silently dropped.
    for target in ["https://~:65536/", "https://alice.dhttp.net:2147483647/"] {
        host.assert_rejected(target, "ErrorCode::TlsCertificateError")
            .await;
    }
}

#[tokio::test]
async fn wasi_checks_the_declared_host_and_scheme_before_any_dispatch() {
    let host = HostTest::new().await;
    for target in [
        "https://sub.api.example.com/",
        "https://other.invalid/",
        "http://api.example.com/",
        "http://api.example.com:443/",
        "https://api.example.com:8443/",
        "https://127.0.0.1/",
        "https://[::1]/",
    ] {
        host.assert_rejected(target, "HttpRequestDenied").await;
    }
}
