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
