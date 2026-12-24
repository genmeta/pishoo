use super::*;

#[tokio::test]
async fn upload_preserves_data_and_eof() {
    use bytes::Bytes;
    use http_body::Frame;

    let payload = Bytes::from(vec![42; 128 * 1024]);
    let frames = futures::stream::iter([
        Ok::<_, dhttp::BoxError>(Frame::data(payload.slice(..1024))),
        Ok(Frame::data(payload.slice(1024..))),
    ]);
    let received = StreamBody::new(request_frames(AxumBody::new(StreamBody::new(frames))))
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(received, payload);
}

#[tokio::test]
async fn upload_rejects_trailers_and_body_errors() {
    use bytes::Bytes;
    use http_body::Frame;

    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-tag", http::HeaderValue::from_static("value"));
    let frames = futures::stream::iter([
        Ok::<_, dhttp::BoxError>(Frame::data(Bytes::from_static(b"before trailers"))),
        Ok(Frame::trailers(trailers)),
    ]);
    let result = StreamBody::new(request_frames(AxumBody::new(StreamBody::new(frames))))
        .collect()
        .await;
    assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::InvalidData));

    let frames = futures::stream::iter([Err::<Frame<Bytes>, dhttp::BoxError>(Box::new(
        std::io::Error::other("source failed"),
    ))]);
    let result = StreamBody::new(request_frames(AxumBody::new(StreamBody::new(frames))))
        .collect()
        .await;
    assert!(matches!(result, Err(error) if error.to_string() == "source failed"));
}

#[test]
fn outbound_prefix_preserves_target_path_and_query() {
    for (incoming, expected) in [
        (
            "https://alice.dhttp.net/std/forward/bob.dhttp.net",
            "https://bob.dhttp.net/",
        ),
        (
            "https://alice.dhttp.net/std/forward/bob.dhttp.net/?x=1",
            "https://bob.dhttp.net/?x=1",
        ),
        (
            "https://alice.dhttp.net/std/forward/bob~/std/contact?x=1",
            "https://bob.dhttp.net/std/contact?x=1",
        ),
        (
            "https://alice.dhttp.net/std/forward/bob.dhttp.net:7/a%2Fb?q=%2F",
            "https://bob.dhttp.net:7/a%2Fb?q=%2F",
        ),
    ] {
        let (uri, _) = outbound_uri(&incoming.parse().unwrap()).unwrap();
        assert_eq!(uri.to_string(), expected);
    }
}

#[test]
fn outbound_prefix_rejects_invalid_targets() {
    for incoming in [
        "https://alice.dhttp.net/std/forward/",
        "https://alice.dhttp.net/std/forward/bad_name/a",
        "https://alice.dhttp.net/std/forward/bob.dhttp.net:wrong/a",
        "https://alice.dhttp.net/std/forward/bob.dhttp.net:2147483648/a",
    ] {
        assert!(
            outbound_uri(&incoming.parse().unwrap()).is_err(),
            "{incoming}"
        );
    }
}

#[test]
fn unsigned_forward_pins_only_a_known_contact() {
    let expected = "a".repeat(64);
    let (_dir, profile) = profile_with_bound_contact(&expected);
    for (target, pin) in [
        ("bob.dhttp.net:7", Some(expected.as_str())),
        ("other.dhttp.net", None),
    ] {
        let incoming = format!("https://alice.dhttp.net/std/forward/{target}/contact");
        let (uri, _) = outbound_uri(&incoming.parse().unwrap()).unwrap();
        let (mut parts, ()) = Request::builder().uri(uri).body(()).unwrap().into_parts();
        parts
            .extensions
            .insert(OwnerHash::try_from("b".repeat(64).as_str()).unwrap());
        set_target_subject(&mut parts, Some(&profile), None).unwrap();
        assert_eq!(
            parts.extensions.get::<OwnerHash>().map(OwnerHash::as_str),
            pin
        );
    }
}

#[tokio::test]
async fn duplicate_representation_headers_are_denied_before_forwarding() {
    let subject = "a".repeat(64);
    let (_dir, profile) = profile_with_bound_contact(&subject);
    let endpoint = crate::test_support::identity::endpoint("alice.dhttp.net");
    // If handling reaches the signed-body reader it returns 400 instead.
    let body = futures::stream::iter([Err::<bytes::Bytes, _>(std::io::Error::other(
        "unexpected body read",
    ))]);
    let mut request = Request::builder()
        .uri("/std/forward/bob.dhttp.net/std/contact")
        .header(signatures::AS, "bob.dhttp.net")
        .header(signatures::AS, "mallory.dhttp.net")
        .body(AxumBody::from_stream(body))
        .unwrap();
    assert_eq!(request.headers().get_all(signatures::AS).iter().count(), 2);
    request
        .extensions_mut()
        .insert(endpoint.local_authority().unwrap().unwrap());
    request.extensions_mut().insert(profile);
    request
        .extensions_mut()
        .insert(access_control::Visitor::new(
            "alice.dhttp.net",
            access_control::SubjectId::parse(&subject).unwrap(),
        ));
    assert_eq!(
        forward_dhttp(endpoint, request).await.status(),
        http::StatusCode::FORBIDDEN
    );
}

fn profile_with_bound_contact(subject: &str) -> (tempfile::TempDir, IdentityProfile) {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let db =
        crate::setup::open_config(&profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute(
        "INSERT INTO contact (name,subject_id,status,created_at,updated_at)
         VALUES ('bob.dhttp.net',?1,'active',1,1)",
        [subject],
    )
    .unwrap();
    (root, profile)
}

#[tokio::test]
async fn anonymous_caller_cannot_use_outbound_proxy() {
    use std::sync::Arc;

    let name = "alice.dhttp.net";
    let endpoint = crate::test_support::identity::endpoint(name);
    let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    let local = dhttp::LocalAuthority::new(
        &qtls::default_provider(),
        Arc::from(name),
        vec![cert.cert.der().clone()],
        qtls::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap(),
        vec![1],
    )
    .unwrap();
    let mut request = Request::builder()
        .uri(format!("https://{name}/std/forward/bob.dhttp.net/contact"))
        .body(AxumBody::empty())
        .unwrap();
    request.extensions_mut().insert(dhttp::HandshakeSummary {
        alpn: None,
        local: Some(local),
        remote: None,
    });

    let response = forward_dhttp(endpoint, request).await;
    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn self_forward_without_a_direct_handshake_rejects_before_body_read() {
    let endpoint = crate::test_support::identity::endpoint("alice.dhttp.net");
    for target in [
        "alice",
        "alice~",
        "alice.dhttp.net",
        "alice.dhttp.net:00007",
    ] {
        let body = AxumBody::from_stream(futures::stream::poll_fn(
            |_: &mut std::task::Context<'_>| -> std::task::Poll<Option<std::io::Result<bytes::Bytes>>> {
                panic!("unexpected body read")
            },
        ));
        let mut request = Request::post(format!("/std/forward/{target}/std/sys/pkg"))
            .body(body)
            .unwrap();
        request
            .extensions_mut()
            .insert(endpoint.local_authority().unwrap().unwrap());
        request
            .extensions_mut()
            .insert(access_control::Visitor::new(
                "alice.dhttp.net",
                access_control::SubjectId::parse(&"a".repeat(64)).unwrap(),
            ));
        assert_eq!(
            forward_dhttp(endpoint.clone(), request).await.status(),
            http::StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
#[ignore = "run alone: owns the isolated TLS test root"]
async fn self_forward_checks_verified_visitor_and_caller_before_the_second_handshake() {
    use std::sync::Arc;
    let root = tempfile::tempdir().unwrap();
    let (local, owner, peer) = crate::test_support::credentials::owner_and_peer(root.path()).await;
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    let endpoint = profile.load_endpoint().await.unwrap();
    let lib = Arc::new(
        crate::sandbox::Lib::load(
            Arc::new(crate::WasmRuntime::new().unwrap()),
            "alice.dhttp.net/echo".into(),
            include_bytes!("../../../fixtures/tcp-demo/echo.wasm"),
            &root.path().join("echo"),
        )
        .unwrap(),
    );
    let request = |target: &str, remote: &dhttp::RemoteAuthority| {
        let mut req = Request::get(format!("/std/forward/{target}/agent/network?preserve=1"))
            .body(AxumBody::empty())
            .unwrap();
        let ski =
            dhttp_identity::identity::extract_dhttp_subject_key_identifier(remote.certificates())
                .unwrap();
        req.extensions_mut().insert(access_control::Visitor::new(
            remote.name(),
            access_control::SubjectId::parse(ski.owner_hash().as_str()).unwrap(),
        ));
        req.extensions_mut().insert(dhttp::HandshakeSummary {
            local: Some(local.clone()),
            remote: Some(remote.clone()),
            alpn: None,
        });
        req
    };
    for target in ["alice", "alice~", "alice.dhttp.net:00001"] {
        let direct = request(target, &owner);
        let (uri, authority) = forward_target(&endpoint, &direct).unwrap();
        assert_eq!(
            uri.path_and_query().unwrap().as_str(),
            "/agent/network?preserve=1"
        );
        assert_eq!(
            authority,
            if target.contains(':') {
                "alice.dhttp.net:1"
            } else {
                "alice.dhttp.net"
            }
        );
        let mut service = request(target, &owner);
        service.extensions_mut().insert(lib.clone());
        let mut delegated = request(target, &owner);
        delegated.extensions_mut().insert(signatures::Verified(
            serde_json::json!({"appointment_id":"agent"}),
        ));
        let mut represented = request(target, &owner);
        represented
            .headers_mut()
            .insert(signatures::AS, "alice".parse().unwrap());
        for rejected in [request(target, &peer), service, delegated, represented] {
            assert_eq!(
                forward_dhttp(endpoint.clone(), rejected).await.status(),
                http::StatusCode::FORBIDDEN
            );
        }
    }
    let (_, remote) = forward_target(&endpoint, &request("bob~:7", &peer)).unwrap();
    assert_eq!(remote, "bob.dhttp.net:7");
}
