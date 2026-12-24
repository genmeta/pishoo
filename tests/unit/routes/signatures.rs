use std::time::Duration;

use futures::StreamExt as _;
use http_body_util::BodyExt as _;

use super::*;

#[tokio::test]
async fn revocation_closes_a_delegated_sse_stream_without_waiting_for_an_event() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("owner")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let db = agents::database(&profile).unwrap();
    db.execute(
        "INSERT INTO identity_delegation VALUES ('v1','owner.dhttp.net',?1,
         'agent.dhttp.net',?2,1,NULL)",
        ["a".repeat(64), "b".repeat(64)],
    )
    .unwrap();
    let first = Ok::<_, std::io::Error>(Bytes::from_static(b"data: first\n\n"));
    let events = futures::stream::iter([first]).chain(futures::stream::pending());
    let version = Arc::new(AtomicU64::new(0));
    let mut stream = delegated_stream(
        Body::from_stream(events),
        profile,
        "v1".into(),
        version.clone(),
        0,
    );
    assert_eq!(
        stream.frame().await.unwrap().unwrap().into_data().unwrap(),
        "data: first\n\n"
    );
    db.execute(
        "UPDATE identity_delegation SET revoked_at=2 WHERE version='v1'",
        [],
    )
    .unwrap();
    version.fetch_add(1, Ordering::Release);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), stream.frame())
            .await
            .expect("revocation must close an idle stream")
            .is_none()
    );
}

#[test]
fn lib_version_fields_agree_across_signatures_cors_and_responses() {
    use crate::routes::lib_version;
    let pins = cfg!(feature = "compat-wire");
    let mut headers = HeaderMap::new();
    let mut cors = HeaderMap::new();
    lib_version::cors(&mut cors, true);
    assert!(!cors.contains_key("access-control-expose-headers"));
    let mut actual = HeaderMap::new();
    lib_version::cors(&mut actual, false);
    assert!(!actual.contains_key("access-control-allow-headers"));
    let mut guest = Response::new(Body::empty());
    for key in [
        "version",
        "pishoo-package-version",
        "supported-version",
        "supported-versions",
        "pishoo-version",
    ] {
        guest.headers_mut().insert(key, "9.9.9".parse().unwrap());
    }
    guest
        .headers_mut()
        .insert("vary", "Origin, Accept-Encoding".parse().unwrap());
    let response = lib_version::response(guest, "1.2.3");
    let contains = |h: &HeaderMap, key: &str, name: &str| {
        h.get_all(key).iter().any(|v| {
            v.to_str()
                .unwrap()
                .split(',')
                .any(|field| field.trim().eq_ignore_ascii_case(name))
        })
    };
    assert!(contains(response.headers(), "vary", "origin"));
    for field in ["supported-version", "supported-versions", "pishoo-version"] {
        assert!(!response.headers().contains_key(field));
    }
    assert!(contains(&actual, "access-control-expose-headers", "server"));
    assert!(contains(
        &actual,
        "access-control-expose-headers",
        "supported-version"
    ));
    assert!(!contains(
        &cors,
        "access-control-allow-headers",
        "supported-version"
    ));
    for (request, echo, enabled) in [
        ("accept-version", "version", true),
        ("pishoo-package-version", "pishoo-package-version", pins),
    ] {
        assert_eq!(
            contains(&cors, "access-control-allow-headers", request),
            enabled
        );
        assert_eq!(
            contains(&actual, "access-control-expose-headers", echo),
            enabled
        );
        assert_eq!(contains(response.headers(), "vary", request), enabled);
        assert_eq!(
            response.headers().get(echo).map(|v| v.to_str().unwrap()),
            enabled.then_some("1.2.3")
        );
        headers.insert(request, "1.2.3".parse().unwrap());
        let result = base(&Method::GET, &"/test".parse().unwrap(), &headers, "");
        if enabled {
            let (input, content) = result.unwrap();
            assert_eq!(input.matches(&format!("\"{request}\"")).count(), 1);
            assert!(content.contains(&format!("\"{request}\": 1.2.3")));
        } else {
            assert!(result.is_err());
        }
        headers.remove(request);
    }
}

#[test]
fn accept_version_has_one_signature_slot_for_each_protocol() {
    for (path, value) in [
        ("/std/sys/pkg/list", "=0.9.5"),
        ("/std/comm/message/list", ">=0.3, <0.5"),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert("accept-version", value.parse().unwrap());
        headers.insert("accept", "application/json".parse().unwrap());
        headers.insert("prefer", "return=minimal".parse().unwrap());
        let uri = path.parse().unwrap();
        let (input, content) = base(&Method::GET, &uri, &headers, "").unwrap();
        assert_eq!(
            input,
            r#"op=("@method" "@target-uri" "accept" "accept-version" "prefer")"#
        );
        assert_eq!(
            content.lines().nth(3).unwrap(),
            format!("\"accept-version\": {value}")
        );
        for key in ["accept-version", "accept-versions"] {
            let mut ambiguous = headers.clone();
            ambiguous.append(key, "0.3".parse().unwrap());
            assert!(base(&Method::GET, &uri, &ambiguous, "").is_err());
        }
    }
}

pub(crate) fn terminal(
    local: &dhttp::LocalAuthority,
    path: &str,
    tag: &str,
    bytes: &[u8],
    import: Option<&str>,
) -> Request<Body> {
    let mut request = Request::post(format!("https://{}{path}", local.name()))
        .header("content-type", "application/json")
        .header("content-digest", digest(bytes))
        .header("accept-version", concat!("=", env!("CARGO_PKG_VERSION")))
        .body(Body::from(bytes.to_owned()))
        .unwrap();
    if let Some(hash) = import {
        set(
            request.headers_mut(),
            "if-match",
            &format!("\"network-import-{hash}\""),
        )
        .unwrap();
    }
    let subject = agents::subject(local).unwrap();
    let params = params(
        chrono::Utc::now().timestamp(),
        &agents::random_id().unwrap(),
        &subject,
        tag,
    );
    let (input, signed) = base(&Method::POST, request.uri(), request.headers(), &params).unwrap();
    let sig = signature(local, signed.as_bytes()).unwrap();
    set(request.headers_mut(), "signature-input", &input).unwrap();
    set(
        request.headers_mut(),
        "signature",
        &format!("op=:{}:", STANDARD.encode(sig)),
    )
    .unwrap();
    request
}
