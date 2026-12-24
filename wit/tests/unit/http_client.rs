use super::*;

#[test]
fn targets_keep_the_dhttp_identity_and_certificate_sequence_explicit() {
    assert_eq!(Target::Local.authority().as_deref(), Some("~"));
    for name in [
        "team.lab",
        "team.lab.",
        "TEAM.Lab~",
        "Team.Lab.DHTTP.NET",
        "team.lab.dhttp.net.",
    ] {
        for (sequence, expected) in [
            (None, "team.lab.dhttp.net"),
            (Some(0), "team.lab.dhttp.net:0"),
            (Some(443), "team.lab.dhttp.net:443"),
            (Some(2_147_483_647), "team.lab.dhttp.net:2147483647"),
        ] {
            assert_eq!(
                Target::Peer { name, sequence }.authority().as_deref(),
                Some(expected)
            );
        }
    }
}

#[test]
fn malformed_peers_fail_before_creating_wasi_resources() {
    for name in [
        "",
        "~",
        "a~b",
        "a~~",
        "a.dhttp.net~",
        "DHTTP.NET.",
        "dhttp.net~",
        "dhttp.net.dhttp.net",
        "foo.dhttp.net.dhttp.net",
        "FOO.DHTTP.NET.dhttp.net.",
        "team.lab~.",
        "team.lab.~",
        ".dhttp.net",
        "a..b",
        "a..",
        "a.-b",
        "a-.b",
        "a_1",
        "a.123",
        "127.0.0.1",
        "[::1]",
        "a:443",
        "a@b",
        "a/b",
        "*.a",
        &"a".repeat(64),
        &format!("{}a", "a.".repeat(122)),
    ] {
        let target = Target::Peer {
            name,
            sequence: Some(443),
        };
        assert!(
            matches!(
                RequestBuilder::new(target, Method::Get, "/").start(),
                Err(ClientError::Network(_))
            ),
            "{name:?}"
        );
    }
    let target = Target::Peer {
        name: "team.lab",
        sequence: Some(2_147_483_648),
    };
    assert!(target.authority().is_none());
}

#[test]
fn dhttp_subject_mismatch_is_distinct_from_denial() {
    assert_eq!(
        ClientError::from(ErrorCode::TlsCertificateError),
        ClientError::TlsSubjectMismatch
    );
    assert_eq!(
        ClientError::from(ErrorCode::HttpRequestDenied),
        ClientError::Denied
    );
}

#[test]
fn closed_upload_waits_for_the_early_http_response() {
    for status in [403_u16, 413_u16] {
        let mut upload = Some(());
        let mut writes = 0;
        let first = poll_exchange(
            &mut upload,
            || None::<u16>,
            || "response",
            |_| {
                writes += 1;
                Err(StreamError::Closed)
            },
            |_| panic!("an interrupted upload must not be finished"),
        )
        .unwrap();
        assert_eq!(first, ControlFlow::Continue("response"));
        assert_eq!(writes, 1);
        assert!(upload.is_none());

        let next = poll_exchange(
            &mut upload,
            || Some(status),
            || "response",
            |_| panic!("the closed stream must not be used again"),
            |_| panic!("an interrupted upload must not be finished"),
        )
        .unwrap();
        assert_eq!(next, ControlFlow::Break(status));
    }
}
