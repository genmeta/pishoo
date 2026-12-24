//! Real P2 component, regular WASI hooks, OS resolver, and a loopback TLS peer.
//! Install/release compatibility is covered separately with signed WAZ files.
use super::*;
use crate::sandbox::{
    Invocation, Outgoing, Sandbox, WasmRuntime,
    permissions::{Host, change::Action},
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
    port: u16,
}

impl HostTest {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let profile = IdentityProfile::try_from(dir.path().join("alice")).unwrap();
        initialize_config(&profile).unwrap();
        let db = database(&profile);
        let bytes = execution::component(PROBE);
        let digest = crate::sandbox::runtime::component_digest(&bytes);
        std::fs::create_dir(profile.join("lib")).unwrap();
        std::fs::write(profile.join("lib/test.wasm.1.0.0"), bytes).unwrap();
        db.execute_batch(&format!(r#"BEGIN;
            INSERT INTO package(name,author,author_subject,installed_at,default_version)
              VALUES('test','alice.dhttp.net','{PUBLISHER}',1,'1.0.0');
            INSERT INTO package_release(name,version,has_lib,has_app,installed_at,updated_at,network_version,package_sha256,component_sha256,signer_fp,meta_json)
              VALUES('test','1.0.0',1,0,1,1,1,'{BUILD}','{digest}','{OWNER}','{{"pishoo_version":">=0.9.5"}}');
            INSERT INTO package_network_domain VALUES('test','1.0.0','localhost');
            INSERT INTO package_network_rule VALUES('test','publisher','{PUBLISHER}','localhost','allow');
            INSERT INTO package_network_policy(id,package_name,scope,binding,domain,scheme,port,address_range,http2_only,max_concurrent)
              VALUES(1,'test','publisher','{PUBLISHER}','localhost','https',{port},'127.0.0.1',1,1);
            COMMIT;"#)).unwrap();
        let mut sandbox = Sandbox::new(Arc::new(WasmRuntime::new().unwrap()));
        sandbox.refresh_packages(&profile).unwrap();
        assert!(
            sandbox.no_failures(),
            "{:?}",
            sandbox.load_errors(ID, "1.0.0")
        );
        let permit = sandbox
            .lib(ID)
            .unwrap()
            .network_source
            .as_ref()
            .unwrap()
            .authorize(
                OWNER,
                origin(&format!("https://localhost:{port}/exchange")),
                &Method::POST,
                &"/exchange".parse().unwrap(),
            )
            .unwrap();
        let tls = tls(&permit, "localhost", b"h2");
        Self {
            _dir: dir,
            profile,
            sandbox,
            listener,
            tls,
            port,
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
            "{path}?https://localhost:{}{}",
            self.port,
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

    async fn server(
        &self,
    ) -> h2::server::Connection<tokio_rustls::server::TlsStream<tokio::net::TcpStream>, Bytes> {
        let tls = self
            .tls
            .accept(self.listener.accept().await.unwrap().0)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.server_name(), Some("localhost"));
        h2::server::handshake(tls).await.unwrap()
    }

    fn revoke(&self) {
        self.sandbox
            .change_network(
                ID,
                "1.0.0",
                &Host::Domain("localhost".into()),
                Action::Revoke,
                |_, _| Ok(()),
            )
            .unwrap();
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
    for (column, path, expected) in [
        (
            "max_request_bytes=4",
            "/network/stall",
            "ErrorCode::HttpRequestBodySize(Some(4))",
        ),
        ("max_response_bytes=3", "/network", "200::body-error"),
        (
            "first_byte_timeout_ms=90",
            "/network",
            "ErrorCode::HttpResponseTimeout",
        ),
        (
            "first_byte_timeout_ms=240,write_idle_ms=90",
            "/network/stall",
            "ErrorCode::HttpResponseTimeout",
        ),
        ("read_idle_ms=90", "/network", "200:a:body-error"),
        ("read_idle_ms=10000", "/network/short", "200:a:body-error"),
        (
            "write_idle_ms=90",
            "/network/early",
            "ErrorCode::ConnectionWriteTimeout",
        ),
    ] {
        let host = HostTest::new().await;
        database(&host.profile)
            .execute(&format!("UPDATE package_network_policy SET {column}"), [])
            .unwrap();
        timeout(Duration::from_secs(2), async {
            let peer = async {
                let (mut recv, mut respond, _driver) = accept(&host).await;
                let _response =
                    if column.starts_with("read_idle") || column.starts_with("max_response") {
                        let mut send = respond.send_response(Response::new(()), false).unwrap();
                        if column.starts_with("read_idle") {
                            send.send_data(Bytes::from_static(b"a"), false).unwrap();
                        } else {
                            send.send_data(Bytes::from_static(b"abcd"), true).unwrap();
                        }
                        Some(send)
                    } else {
                        if column.starts_with("write_idle") {
                            // Exhaust the send window without returning capacity.
                            // The probe still has data queued, unlike /network/duplex.
                            let mut received = 0;
                            while received < 65_535 {
                                received += recv.data().await.unwrap().unwrap().len();
                            }
                            assert_eq!(received, 65_535);
                        } else if column.contains("write_idle") {
                            assert_eq!(recv.data().await.unwrap().unwrap(), "first");
                        }
                        None
                    };
                std::future::pending::<()>().await;
            };
            tokio::select! {
                _ = peer => unreachable!(),
                result = host.call(path) => {
                    eprintln!("WASI {column} {path} -> {result:?}");
                    assert_eq!(result, expected, "{column}");
                },
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{column} stalled"));
        host.released(0).await;
    }
}

#[path = "wasi/authority.rs"]
mod authority;
