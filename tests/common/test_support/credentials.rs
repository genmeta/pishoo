use std::{fs, path::Path, process::Command};

use sha2::{Digest, Sha256};

fn openssl(root: &Path, args: &[&str]) {
    let executable = std::env::var_os("DHTTP_TEST_OPENSSL").unwrap_or_else(|| {
        #[cfg(target_os = "macos")]
        for path in [
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
        ] {
            if Path::new(path).is_file() {
                return path.into();
            }
        }
        "openssl".into()
    });
    let output = Command::new(executable)
        .args(args)
        .current_dir(root)
        .output()
        .expect("this integration test requires OpenSSL");
    assert!(
        output.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// Generate fresh certificates and signed OCSP responses. Production verification stays enabled.
pub fn generate(root: &Path, names: &[(&str, &str)]) {
    generate_with_owner(root, names, None);
}

pub fn generate_with_owner(root: &Path, names: &[(&str, &str)], owner: Option<(&str, &str)>) {
    fs::create_dir_all(root).unwrap();
    openssl(
        root,
        &[
            "req",
            "-x509",
            "-sha256",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-pkeyopt",
            "ec_param_enc:named_curve",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-days",
            "7",
            "-subj",
            "/CN=DHTTP test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign,digitalSignature",
        ],
    );
    openssl(
        root,
        &["x509", "-in", "ca.crt", "-outform", "DER", "-out", "ca.der"],
    );
    for (index, &(name, hostname)) in names.iter().enumerate() {
        let serial = format!("{:02X}", index + 1);
        let directory = format!("{name}/ssl");
        fs::create_dir_all(root.join(&directory)).unwrap();
        let key = format!("{directory}/privkey.pem");
        let cert = format!("{directory}/fullchain.crt");
        let subject = format!("/CN={hostname}");
        openssl(
            root,
            &[
                "req",
                "-new",
                "-sha256",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-pkeyopt",
                "ec_param_enc:named_curve",
                "-nodes",
                "-keyout",
                &key,
                "-out",
                "leaf.csr",
                "-subj",
                &subject,
            ],
        );
        let owner_hash = owner
            .filter(|(name, _)| *name == hostname)
            .map(|(_, hash)| hash.to_owned())
            .unwrap_or_else(|| format!("{:x}", Sha256::digest(hostname.as_bytes())));
        let ski = format!("{}:0:{owner_hash}", index + 1)
            .bytes()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        fs::write(root.join("leaf.ext"), format!(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:{hostname}\nsubjectKeyIdentifier={ski}\n"
        )).unwrap();
        openssl(
            root,
            &[
                "x509",
                "-req",
                "-sha256",
                "-in",
                "leaf.csr",
                "-CA",
                "ca.crt",
                "-CAkey",
                "ca.key",
                "-set_serial",
                &serial,
                "-out",
                &cert,
                "-days",
                "6",
                "-extfile",
                "leaf.ext",
            ],
        );
        // Validate actual credentials before starting QUIC. These are public
        // key files; private key bytes never appear in test output.
        openssl(root, &["pkey", "-in", &key, "-check", "-noout"]);
        openssl(
            root,
            &["pkey", "-in", &key, "-pubout", "-out", "leaf-key.pub"],
        );
        openssl(
            root,
            &[
                "x509",
                "-in",
                &cert,
                "-pubkey",
                "-noout",
                "-out",
                "leaf-cert.pub",
            ],
        );
        assert_eq!(
            fs::read(root.join("leaf-key.pub")).unwrap(),
            fs::read(root.join("leaf-cert.pub")).unwrap(),
            "certificate and private key must match for {hostname}"
        );
        openssl(
            root,
            &[
                "verify",
                "-CAfile",
                "ca.crt",
                "-verify_hostname",
                hostname,
                &cert,
            ],
        );
        fs::write(
            root.join("index.txt"),
            format!("V\t491231235959Z\t\t{serial}\tunknown\t{subject}\n"),
        )
        .unwrap();
        openssl(
            root,
            &[
                "ocsp",
                "-rmd",
                "sha256",
                "-index",
                "index.txt",
                "-rsigner",
                "ca.crt",
                "-rkey",
                "ca.key",
                "-CA",
                "ca.crt",
                "-issuer",
                "ca.crt",
                "-cert",
                &cert,
                "-respout",
                &format!("{directory}/stapling.ocsp"),
                "-ndays",
                "5",
            ],
        );
        openssl(
            root,
            &[
                "ocsp",
                "-respin",
                &format!("{directory}/stapling.ocsp"),
                "-issuer",
                "ca.crt",
                "-cert",
                &cert,
                "-CAfile",
                "ca.crt",
                "-no_nonce",
            ],
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root.join(key), fs::Permissions::from_mode(0o400)).unwrap();
        }
    }
}

// RemoteAuthority has no public constructor: obtain it through the real,
// certificate- and OCSP-verified TLS handshake, without changing qtls.
pub(crate) fn remote_authority(
    client: &dhttp::LocalAuthority,
    server: &dhttp::LocalAuthority,
) -> dhttp::RemoteAuthority {
    let provider = std::sync::Arc::new(qtls::default_provider());
    let client_tls = qtls::TlsClient::new(qtls::ClientTlsConfig {
        provider: provider.clone(),
        alpn: vec![b"h3".to_vec()],
        authority: Some(client.clone()),
        resumption: qtls::ClientResumptionConfig::Disabled,
        limits: qtls::TlsLimits::default(),
    })
    .unwrap();
    let server_tls = qtls::TlsServer::new(qtls::ServerTlsConfig {
        provider,
        alpn: vec![b"h3".to_vec()],
        authority: server.clone(),
        resumption: qtls::ServerResumptionConfig::Disabled,
        limits: qtls::TlsLimits::default(),
    })
    .unwrap();
    let mut client = client_tls
        .start(qtls::ClientStart {
            server_name: qtls::ServerName::try_from(server.name().to_owned()).unwrap(),
            quic_version: qtls::QuicVersion::V1,
            local_transport_parameters: bytes::Bytes::new(),
        })
        .unwrap();
    let mut server = server_tls
        .start(qtls::QuicVersion::V1, bytes::Bytes::new())
        .unwrap();
    for _ in 0..16 {
        while let Some(event) = client.next_event() {
            if let qtls::TlsEvent::WriteCrypto { epoch, bytes } = event {
                server.receive_crypto(epoch, &bytes).unwrap();
            }
        }
        while let Some(event) = server.next_event() {
            match event {
                qtls::TlsEvent::WriteCrypto { epoch, bytes } => {
                    client.receive_crypto(epoch, &bytes).unwrap()
                }
                qtls::TlsEvent::HandshakeComplete(summary) => return summary.remote.unwrap(),
                _ => (),
            }
        }
    }
    panic!("verified TLS handshake did not complete");
}

pub(crate) async fn owner_and_peer(
    root: &Path,
) -> (
    dhttp::LocalAuthority,
    dhttp::RemoteAuthority,
    dhttp::RemoteAuthority,
) {
    generate(
        root,
        &[("alice", "alice.dhttp.net"), ("bob", "bob.dhttp.net")],
    );
    qtls::RootCerts::set([qtls::CertificateDer::from(
        std::fs::read(root.join("ca.der")).unwrap(),
    )])
    .unwrap();
    let mut authorities = Vec::new();
    for name in ["alice", "bob"] {
        let profile = crate::identity::IdentityProfile::try_from(root.join(name)).unwrap();
        authorities.push(
            dhttp::LocalAuthority::new(
                &qtls::default_provider(),
                std::sync::Arc::from(format!("{name}.dhttp.net")),
                profile.load_certificates().await.unwrap(),
                profile.load_private_key().await.unwrap(),
                profile.load_ocsp().await.unwrap(),
            )
            .unwrap(),
        );
    }
    let owner = remote_authority(&authorities[0], &authorities[0]);
    let bob = remote_authority(&authorities[1], &authorities[0]);
    (authorities.remove(0), owner, bob)
}
