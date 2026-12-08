use super::*;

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
