//! Test-only, per-runtime routing. The actual request still has to pass
//! declaration, protocol and hostname verification before this mock DNS.
use super::{
    Pool,
    dial::{Answer, Resolver, System},
    limits::Limits,
    tls,
};
use crate::sandbox::WasmRuntime;
use rustls::{ClientConfig, pki_types::CertificateDer};
use std::{io, net::SocketAddr, sync::Arc};

pub(super) struct Peer {
    address: SocketAddr,
    config: Arc<ClientConfig>,
}

impl Pool {
    pub(in crate::sandbox) fn test_https_peer(
        &self,
        address: SocketAddr,
        ca: CertificateDer<'static>,
    ) {
        assert!(address.ip().is_loopback() && address.port() != 0);
        let mut fixture = self.fixture.lock().unwrap();
        assert!(fixture.is_none());
        *fixture = Some(Peer {
            address,
            config: tls::test_config(ca),
        });
    }

    pub(super) fn test_config(&self) -> Option<Arc<ClientConfig>> {
        self.fixture
            .lock()
            .unwrap()
            .as_ref()
            .map(|peer| peer.config.clone())
    }

    pub(in crate::sandbox) fn test_address(&self) -> SocketAddr {
        self.fixture.lock().unwrap().as_ref().unwrap().address
    }
}

impl WasmRuntime {
    pub(crate) fn test_https_peer(&self, address: SocketAddr, ca: CertificateDer<'static>) {
        self.network.test_https_peer(address, ca);
    }

    pub(in crate::sandbox) fn test_limits(&mut self) -> &mut Limits {
        &mut self.network.limits
    }
}

impl Resolver for Pool {
    async fn lookup(&self, name: &str, port: u16) -> io::Result<Answer> {
        let address = self
            .fixture
            .lock()
            .unwrap()
            .as_ref()
            .map(|peer| peer.address);
        if let Some(address) = address {
            // Return the listener unchanged so production checks its IP and port.
            if name == "dns.example.com" {
                return Ok(Answer {
                    addresses: vec![address],
                    ttl: None,
                    test_peer: None,
                });
            }
            assert_eq!(port, 443);
            assert!(
                matches!(name, "api.example.com" | "model.example.com"),
                "unrouted test host: {name}"
            );
            return Ok(Answer {
                addresses: vec![],
                ttl: None,
                test_peer: Some(address),
            });
        }
        System.lookup(name, port).await
    }
}
