use pishoo_sdk::{
    file_http::{CacheControl, Disposition, ServeOptions, plan_file_response},
    fs::{FileStat, State, UploadState},
};

fn stat(media_type: &str) -> FileStat {
    FileStat {
        id: "a".repeat(32),
        scope: "scope".into(),
        name: "报告.svg".into(),
        media_type: media_type.into(),
        size: 10,
        state: State::Ready("b".repeat(64)),
    }
}

const OPTIONS: ServeOptions<'_> = ServeOptions {
    disposition: Disposition::Inline,
    cache: CacheControl::PrivateRevalidate,
    filename: None,
    media_type: None,
};

#[test]
fn plans_full_partial_and_unsatisfiable_ranges() {
    let stat = stat("image/png");
    let plan = |range| plan_file_response("GET", None, range, None, &stat, &OPTIONS).unwrap();
    for (range, status, body) in [
        (None, 200, Some((0, 10))),
        (Some("bytes=1-3"), 206, Some((1, 3))),
        (Some("bytes=3-"), 206, Some((3, 7))),
        (Some("bytes=-4"), 206, Some((6, 4))),
        (Some("bytes=8-99999999999999999999999"), 206, Some((8, 2))),
        (Some("bytes=1-2,5-6"), 200, Some((0, 10))),
        (Some("items=1-3"), 200, Some((0, 10))),
        (Some("bytes=invalid"), 200, Some((0, 10))),
        (Some("bytes=-0"), 416, None),
        (Some("bytes=10-"), 416, None),
    ] {
        let result = plan(range);
        assert_eq!((result.status, result.body), (status, body), "{range:?}");
    }
    assert!(
        plan(Some("bytes=10-"))
            .headers
            .contains(&("content-range", "bytes */10".into()))
    );
    assert!(
        plan(Some("bytes=1-3"))
            .headers
            .contains(&("content-range", "bytes 1-3/10".into()))
    );
}

#[test]
fn applies_weak_etags_before_ranges_and_requires_strong_if_range() {
    let stat = stat("image/png");
    let etag = format!("\"{}\"", "b".repeat(64));
    let weak = format!("W/{etag}");
    let plan = |condition, validator| {
        plan_file_response(
            "GET",
            condition,
            Some("bytes=1-2"),
            validator,
            &stat,
            &OPTIONS,
        )
        .unwrap()
    };
    let list = format!("\"old,tag\", {weak}");
    assert_eq!(plan(Some(&list), None).status, 304);
    assert_eq!(plan(Some("*"), None).status, 304);
    assert_eq!(plan(None, Some(&etag)).status, 206);
    for validator in [weak.as_str(), "\"old\"", "Thu, 01 Jan 1970 00:00:00 GMT"] {
        assert_eq!(plan(None, Some(validator)).status, 200);
    }
}

#[test]
fn head_has_get_headers_and_no_body_and_active_content_downloads() {
    for media in [
        "text/HTML; charset=UTF-8",
        "image/svg+xml",
        "application/xml",
    ] {
        let stat = stat(media);
        let plan = |method| plan_file_response(method, None, None, None, &stat, &OPTIONS).unwrap();
        let get = plan("GET");
        let head = plan("HEAD");
        assert_eq!(head.headers, get.headers);
        assert_eq!(head.body, None);
        assert!(
            get.headers
                .contains(&("x-content-type-options", "nosniff".into()))
        );
        assert!(get.headers.contains(&(
            "content-disposition",
            "attachment; filename=\"__.svg\"; filename*=UTF-8''%E6%8A%A5%E5%91%8A.svg".into()
        )));
    }
    let mut stat = stat("image/png");
    stat.state = State::Uploading(UploadState {
        offset: 1,
        expires_at: 2,
    });
    assert_eq!(
        plan_file_response("GET", None, None, None, &stat, &OPTIONS)
            .unwrap_err()
            .status,
        409
    );
}

#[test]
fn media_type_override_drives_headers_and_disposition() {
    let options = ServeOptions {
        media_type: Some("image/png"),
        ..OPTIONS
    };
    let plan = plan_file_response(
        "GET",
        None,
        None,
        None,
        &stat("application/octet-stream"),
        &options,
    )
    .unwrap();
    assert!(
        plan.headers
            .iter()
            .any(|(name, value)| *name == "content-type" && value == "image/png")
    );
    assert!(
        plan.headers
            .iter()
            .any(|(name, value)| *name == "content-disposition" && value.starts_with("inline;"))
    );
}
