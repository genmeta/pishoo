use pishoo_sdk::{query, response, router};

#[test]
fn static_and_list_paths_match_with_normalized_trailing_slashes() {
    assert_eq!(router::match_path("/", "/").unwrap(), Some(vec![]));
    assert_eq!(
        router::match_path("/message/list/", "/message/list///").unwrap(),
        Some(vec![])
    );
    assert_eq!(
        router::match_path("/message/list", "/message").unwrap(),
        None
    );
    assert_eq!(
        router::match_path("/message/list", "/message/list/item").unwrap(),
        None
    );
    assert_eq!(
        router::match_path("/message/list", "/messages/list").unwrap(),
        None
    );
}

#[test]
fn captures_segments_and_tail_with_one_decode_pass() {
    assert_eq!(
        router::match_path(
            "/group/{group}/member/{member}",
            "/group/sky~%23chat/member/zero+ai/"
        )
        .unwrap(),
        Some(vec![
            ("group", "sky~#chat".into()),
            ("member", "zero+ai".into())
        ]),
    );
    assert_eq!(
        router::match_path("/file/{scope}/{*rest}", "/file/chat/%E7%BE%A4/%252F.txt").unwrap(),
        Some(vec![
            ("scope", "chat".into()),
            ("rest", "群/%2F.txt".into())
        ]),
    );
    assert_eq!(router::match_path("/file/{*rest}", "/file/").unwrap(), None);
    assert_eq!(
        router::match_path("/group/{group}", "/group/id/child").unwrap(),
        None
    );
}

#[test]
fn rejects_invalid_paths_and_segment_boundaries() {
    for path in [
        "file/x",
        "/file/x?query",
        "/file/x#fragment",
        "/file/../x",
        "/file/%2E%2e",
        "/file/./x",
        "/file/x//y",
        "/file/x%2fy",
        "/file/a%5Cb",
        "/file/%00",
        "/file/%0a",
        "/file/%FF",
        "/file/%",
        "/file/%0",
        "/file/%XX",
    ] {
        assert_eq!(
            router::match_path("/file/{*rest}", path)
                .unwrap_err()
                .status,
            400,
            "{path}"
        );
    }
    assert_eq!(
        router::match_path("/file/{*rest}/x", "/file/y/x")
            .unwrap_err()
            .status,
        500
    );
}

#[test]
fn parses_form_query_and_extracts_parameters() {
    let pairs =
        query::parse_query("?name=sky+lee&limit=10&flag&&tag=%E7%BE%A4%26%3D&plus=%2B").unwrap();
    assert_eq!(query::required(&pairs, "name").unwrap(), "sky lee");
    assert_eq!(query::integer(&pairs, "limit").unwrap(), Some(10));
    assert_eq!(query::single(&pairs, "flag").unwrap(), Some(""));
    assert_eq!(query::single(&pairs, "tag").unwrap(), Some("群&="));
    assert_eq!(query::single(&pairs, "plus").unwrap(), Some("+"));
    assert_eq!(query::integer(&pairs, "after").unwrap(), None);
    assert!(query::parse_query("").unwrap().is_empty());
}

#[test]
fn rejects_invalid_query_encoding_and_parameter_values() {
    for raw in ["%ff=1", "key=%", "key=%0g"] {
        assert_eq!(query::parse_query(raw).unwrap_err().status, 400);
    }
    let pairs = query::parse_query("id=1&%69d=2&limit=9223372036854775808&empty=").unwrap();
    assert_eq!(query::single(&pairs, "id").unwrap_err().status, 400);
    assert_eq!(query::integer(&pairs, "limit").unwrap_err().status, 400);
    assert_eq!(query::integer(&pairs, "empty").unwrap_err().status, 400);
    assert_eq!(query::required(&pairs, "name").unwrap_err().status, 400);
}

#[test]
fn error_body_is_valid_json_with_escaped_message() {
    let error = response::ApiError::conflict("群名 \"a\"\n已存在");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&error.json_body()).unwrap(),
        serde_json::json!({ "error": "conflict", "message": error.message }),
    );
}

#[test]
fn sse_encodes_lines_and_refuses_invalid_fields() {
    assert_eq!(
        response::sse_event(Some("message"), Some("42"), "first\r\nsecond\rlast\n").unwrap(),
        "event: message\nid: 42\ndata: first\ndata: second\ndata: last\ndata: \n\n"
    );
    assert_eq!(
        response::sse_event(None, Some(""), "").unwrap(),
        "id: \ndata: \n\n"
    );
    assert!(response::sse_event(Some("event\nid: injected"), Some("id\0"), "hello").is_err());
}

#[test]
fn one_decoded_path_can_match_multiple_templates() {
    let path = router::ParsedPath::parse("/group/sky~%23work/member/zero").unwrap();
    assert!(
        path.match_template("/group/{group}/avatar")
            .unwrap()
            .is_none()
    );
    let params = path
        .match_template("/group/{group}/member/{name}")
        .unwrap()
        .unwrap();
    assert_eq!(params[0].1, "sky~#work");
    assert_eq!(params[1].1, "zero");
}

#[test]
fn structured_errors_keep_the_machine_code_and_message() {
    let error =
        response::ApiError::service_unavailable("Storage is busy").with_code("storage_busy");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&error.json_body()).unwrap(),
        serde_json::json!({"error":"storage_busy", "message":"Storage is busy"})
    );
}
