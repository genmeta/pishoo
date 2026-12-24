use super::*;

#[test]
fn identity_queue_counts_from_first_denial_and_retires_a_removed_build() {
    let dir = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(dir.path().join("alice")).unwrap();
    let queue = Prompts::shared(&profile);
    let retired = CancellationToken::new();
    for n in 0..129 {
        let source = Source::new(
            profile.clone(),
            format!("alice.dhttp.net/package{n}"),
            "1.0.0".into(),
            ReleaseBinding {
                origin: ReleaseOrigin::Development,
                package_sha256: Some(format!("{n:064x}")),
                component_sha256: Some("a".repeat(64)),
                network: Network::V1 { domains: vec![] },
            },
            retired.child_token(),
        )
        .unwrap();
        queue.push(&source, "example.com", 1000 + n);
        queue.push(&source, "example.com", 1500);
    }
    assert_eq!(queue.live(1500).len(), 128);
    assert_eq!(queue.live(1500)[0].package, "package1");
    assert_eq!(queue.live(1900)[0].count, 2);
    assert_eq!(queue.live(1901).len(), 127);
    retired.cancel();
    assert!(queue.live(1901).is_empty());
}
