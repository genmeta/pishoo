use super::*;

#[test]
fn absolute_urls_keep_the_original_path_and_query() {
    for (url, authority, path) in [
        ("https://example.net", "example.net", "/"),
        ("https://example.net?k=1&k=2", "example.net", "/?k=1&k=2"),
        (
            "http://[::1]:65535/a%2fb//c?x=1&x=%20",
            "[::1]:65535",
            "/a%2fb//c?x=1&x=%20",
        ),
        ("http://127.0.0.1:1/", "127.0.0.1:1", "/"),
        (
            "https://notdhttp.net:443/~?u=@",
            "notdhttp.net:443",
            "/~?u=@",
        ),
    ] {
        let request = get(url).unwrap();
        assert_eq!(request.authority, authority);
        assert_eq!(request.path, path);
        assert_eq!(
            matches!(request.scheme, Scheme::Https),
            url.starts_with("https:")
        );
    }
}

#[test]
fn malformed_urls_and_identity_addresses_fail_before_wasi() {
    for url in [
        "",
        "/",
        "//host/",
        "http:/host/",
        "http://",
        "http:///a",
        "ftp://example.net/",
        "http://:80/",
        "https://example.net:0/",
        "https://example.net:65536/",
        "https://example.net:/",
        "https://example.net:+1/",
        "http://[::x]/",
        "https://user:secret@host/",
        "https://@host",
        "https://a/#",
        "https://a/?b#c",
        "https://a/%",
        "https://a/?k=%0z",
        "https://a/ b",
        "http://a/\\foo",
        "https://~/",
        "https://team~:443/",
        "https://dhttp.NET.",
        "https://a.DHTTP.NET.:443/",
        "https://a~b.example/",
        "http://a.dhttp.net/",
        "https://a..b/",
    ] {
        assert_eq!(get(url).err(), Some(INVALID), "{url}");
    }
    for method in [
        Method::Connect,
        Method::Other("connect".into()),
        Method::Other("bad method".into()),
    ] {
        assert_eq!(request(method, "https://api.example/").err(), Some(INVALID));
    }
}

#[test]
fn validate_headers_and_allow_only_one_body() {
    let new = || post("http://localhost/").unwrap();
    for name in [
        "Host",
        "Content-Length",
        "Transfer_Encoding",
        "upGrade",
        "Connection",
        "TE",
        "Trailer",
        "Pishoo_Expect_Subject",
        "If-Reviewed",
        "Pishoo-Sign-Request",
        "Pishoo-As",
        "bad name",
    ] {
        assert_eq!(new().header(name, "x").validate(), Err(INVALID), "{name}");
    }
    assert_eq!(new().header("x", "x\r\ny").validate(), Err(INVALID));
    let request = new()
        .header("X", "one")
        .header("x", [255])
        .body([1, 2])
        .unwrap();
    request.validate().unwrap();
    assert_eq!(request.headers.len(), 2);
    assert!(!request.json_content_type);
    assert_eq!(request.json(&1).err(), Some(INVALID));
    assert_eq!(new().json(&1).unwrap().body([]).err(), Some(INVALID));
    assert_eq!(new().json(&1).unwrap().json(&2).err(), Some(INVALID));
    assert_eq!(new().body([]).unwrap().body([]).err(), Some(INVALID));
}

#[test]
fn ordinary_tls_is_not_an_identity_error_and_status_is_never_invented() {
    use HttpErrorKind::*;
    for (code, expected) in [
        (ErrorCode::TlsCertificateError, Tls),
        (ErrorCode::TlsProtocolError, Tls),
        (ErrorCode::HttpRequestDenied, Denied),
        (ErrorCode::HttpResponseTimeout, Timeout),
        (ErrorCode::ConnectionWriteTimeout, Timeout),
        (ErrorCode::ConnectionRefused, Transport),
        (ErrorCode::HttpResponseBodySize(None), BodyTooLarge),
        (ErrorCode::HttpRequestBodySize(None), BodyTooLarge),
        (ErrorCode::HttpRequestUriInvalid, InvalidRequest),
    ] {
        let error = HttpError::from(ExchangeError::Wasi(code));
        assert_eq!(error.kind(), expected);
        assert_eq!(error.status(), None);
    }
}

#[test]
#[ignore = "compile this test with JADE_NETWORK_ADDRESSING=legacy"]
fn legacy_jade_build_rejects_ordinary_hosts_before_creating_wasi_resources() {
    for url in ["https://team.lab:443/api", "http://127.0.0.1:18084"] {
        let error = post(url)
            .err()
            .expect("legacy builds must not dispatch a URL");
        assert_eq!(error.kind(), HttpErrorKind::Denied);
        assert_eq!(error.status(), None);
    }
    // Explicit DHttp addressing keeps its existing certificate sequence.
    let target = super::super::Target::Peer {
        name: "team.lab",
        sequence: Some(443),
    };
    assert_eq!(
        target.authority().as_deref(),
        Some("team.lab.dhttp.net:443")
    );
}
