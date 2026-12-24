use crate::sandbox::host::{
    bindings::pishoo::host::identity::Caller::Anonymous,
    credentials::{Purpose, Selection},
};
use http::{HeaderMap, Method};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::{
    CertificateError, ClientConnection, Connection, Error, RootCertStore, ServerConfig,
    ServerConnection, crypto::ring::default_provider, pki_types::PrivateKeyDer,
    server::WebPkiClientVerifier,
};
use std::sync::Arc;

type Ca = CertifiedIssuer<'static, KeyPair>;
const HOST: &str = "api.example.com";

fn ca(name: &str) -> Ca {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    Ca::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

fn transfer(from: &mut Connection, to: &mut Connection) -> Result<(), Error> {
    let mut bytes = Vec::new();
    while from.wants_write() {
        assert!(from.write_tls(&mut bytes).unwrap() > 0);
    }
    let mut input = bytes.as_slice();
    while !input.is_empty() {
        assert!(to.read_tls(&mut input).unwrap() > 0);
        to.process_new_packets()?;
    }
    Ok(())
}

fn handshake(
    target: &Selection<'_>,
    issuer: &Ca,
    name: &str,
    client_ca: Option<&Ca>,
) -> Result<Connection, Error> {
    let prepared = target
        .prepare(&Anonymous, &Method::POST, "/exchange", &HeaderMap::new())
        .unwrap();
    let (server_name, config) = prepared
        .tls_config(target, &Anonymous, &Method::POST, "/exchange")
        .unwrap();
    let mut client = Connection::Client(ClientConnection::new(config.into(), server_name)?);
    let provider = Arc::new(default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = if let Some(ca) = client_ca {
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone())?;
        let verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), provider)
            .build()
            .unwrap();
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![name.into()])
        .unwrap()
        .signed_by(&key, issuer)
        .unwrap();
    let config = builder.with_single_cert(
        vec![cert.der().clone()],
        PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
    )?;
    let mut server = Connection::Server(ServerConnection::new(config.into())?);
    for _ in 0..8 {
        transfer(&mut client, &mut server)?;
        transfer(&mut server, &mut client)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(server);
        }
    }
    panic!("TLS handshake stalled");
}

#[test]
fn private_ca_and_client_key_are_used_only_when_bound() {
    let (_dir, profile) = super::fixture();
    let target = super::selection(&profile);
    let issuer = ca("Target CA");
    let other = ca("Client CA");
    assert!(matches!(
        handshake(&target, &issuer, HOST, None),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    ));
    let binding = target
        .change(
            &target.inspect().unwrap(),
            Purpose::Ca,
            Some(issuer.pem().as_bytes()),
        )
        .unwrap();
    handshake(&target, &issuer, HOST, None).unwrap();
    assert!(matches!(
        handshake(&target, &other, HOST, None),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    ));
    assert!(matches!(
        handshake(&target, &issuer, "other.example.com", None),
        Err(Error::InvalidCertificate(
            CertificateError::NotValidForNameContext { .. }
        ))
    ));
    assert!(matches!(
        handshake(&target, &issuer, HOST, Some(&other)),
        Err(Error::NoCertificatesPresented)
    ));
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let leaf = params.signed_by(&key, &other).unwrap();
    let pem = zeroize::Zeroizing::new(leaf.pem() + &key.serialize_pem());
    let bound = target
        .change(&binding, Purpose::Mtls, Some(pem.as_bytes()))
        .unwrap();
    use crate::sandbox::host::credentials::Failure;
    let wrong_key =
        zeroize::Zeroizing::new(leaf.pem() + &KeyPair::generate().unwrap().serialize_pem());
    let wrong_ca = zeroize::Zeroizing::new(leaf.pem() + &issuer.pem() + &key.serialize_pem());
    for bad in [wrong_key, wrong_ca] {
        assert!(matches!(
            target.change(&bound, Purpose::Mtls, Some(bad.as_bytes())),
            Err(Failure::Invalid)
        ));
    }
    assert!(matches!(
        target.change(&bound, Purpose::Ca, Some(leaf.pem().as_bytes())),
        Err(Failure::Invalid)
    ));
    let service = super::delegated_service();
    assert!(matches!(
        super::prepare(&target, &service),
        Err(Failure::Denied)
    ));
    let prepared = super::prepare(&target, &Anonymous).unwrap();
    assert!(matches!(
        prepared.tls_config(&target, &service, &Method::POST, "/exchange"),
        Err(Failure::Denied)
    ));
    let server = handshake(&target, &issuer, HOST, Some(&other)).unwrap();
    assert_eq!(
        server.peer_certificates().unwrap(),
        std::slice::from_ref(leaf.der())
    );

    let mtls = target.change(&bound, Purpose::Ca, None).unwrap();
    let mut fields = HeaderMap::new();
    fields.insert("authorization", "Bearer user-ticket".parse().unwrap());
    fields.insert("cookie", "session=test".parse().unwrap());
    fields.insert("x-api-key", "user-key".parse().unwrap());
    let original = fields.clone();
    let prepared = target
        .prepare(&Anonymous, &Method::POST, "/exchange", &fields)
        .unwrap();
    prepared
        .inject_after_tls(&target, &Anonymous, &Method::POST, "/exchange", &mut fields)
        .unwrap();
    assert_eq!(fields, original);
    assert!(matches!(
        target.prepare(&service, &Method::POST, "/exchange", &fields),
        Err(Failure::Denied)
    ));
    target
        .change(&mtls, super::key(), Some(b"managed"))
        .unwrap();
    assert!(matches!(
        target.prepare(&Anonymous, &Method::POST, "/exchange", &fields),
        Err(Failure::Denied)
    ));
}
