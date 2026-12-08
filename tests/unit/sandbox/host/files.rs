use std::os::unix::fs::FileExt;

use super::*;

#[test]
fn retrying_create_after_the_final_write_returns_the_ready_file() {
    let temp = tempfile::tempdir().unwrap();
    let profile =
        IdentityProfile::try_from(temp.path().canonicalize().unwrap().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let volume = profile.join(".volume/probe");
    std::fs::create_dir(&volume).unwrap();
    let storage = Storage::new(profile, "probe".into(), &volume).unwrap();
    let body = b"final chunk";
    let size = body.len() as u64;
    let spec = CreateSpec {
        scope: "attachments".into(),
        name: "upload.txt".into(),
        media_type: "text/plain".into(),
        size,
        idempotency_key: Some("retry-after-lost-response".into()),
    };
    let original = storage.create(spec.clone()).unwrap().stat;
    let (stat, writer) = storage.begin_write(&spec.scope, &original.id, 0).unwrap();
    writer.file.write_all_at(body, 0).unwrap();
    let digest = Sha256::new_with_prefix(body);
    let sha256 = format!("{:x}", digest.clone().finalize());
    storage
        .complete_write(stat, writer, 0, size, digest)
        .unwrap();

    let ready = storage.create(spec.clone()).unwrap().stat;
    assert_eq!(ready.id, original.id);
    assert_eq!(ready.size, size);
    assert!(matches!(ready.state, State::Ready(hash) if hash == sha256));
    for changed in [
        CreateSpec {
            name: "other.txt".into(),
            ..spec.clone()
        },
        CreateSpec {
            media_type: "application/octet-stream".into(),
            ..spec.clone()
        },
        CreateSpec {
            size: size + 1,
            ..spec
        },
    ] {
        assert!(matches!(storage.create(changed), Err(FsError::Conflict(_))));
    }
}

#[test]
fn file_indexes_are_private_to_each_volume_and_created_on_write() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    crate::setup::initialize_config(&profile).unwrap();
    let store = |name: &str| {
        let volume = profile.join(format!(".volume/{name}"));
        std::fs::create_dir(&volume).unwrap();
        (
            Storage::new(profile.clone(), name.into(), &volume).unwrap(),
            volume,
        )
    };
    let (first, first_volume) = store("first");
    let (second, second_volume) = store("second");
    let missing = "0".repeat(32);
    assert!(matches!(
        first.stat("scope", &missing),
        Err(FsError::NotFound)
    ));
    assert!(matches!(
        first.open("scope", &missing),
        Err(FsError::NotFound)
    ));
    assert!(matches!(
        first.unlink("scope", &missing),
        Err(FsError::NotFound)
    ));
    assert!(first.lookup_ready("scope", EMPTY_SHA256).unwrap().is_none());
    assert!(!first_volume.join(".files").exists());
    let create = |storage: &Storage| {
        storage
            .create(CreateSpec {
                scope: "scope".into(),
                name: "empty.txt".into(),
                media_type: "text/plain".into(),
                size: 0,
                idempotency_key: Some("same-key".into()),
            })
            .unwrap()
            .stat
            .id
    };
    let first_id = create(&first);
    let second_id = create(&second);
    assert_ne!(first_id, second_id);
    for (storage, volume, id, other_id) in [
        (&first, &first_volume, &first_id, &second_id),
        (&second, &second_volume, &second_id, &first_id),
    ] {
        let index = storage.open_db(false).unwrap().unwrap();
        let stored: String = index
            .query_row("SELECT id FROM file", [], |row| row.get(0))
            .unwrap();
        assert_eq!(&stored, id);
        assert_eq!(
            index
                .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        drop(index);
        assert!(matches!(
            storage.stat("scope", other_id),
            Err(FsError::NotFound)
        ));
        assert!(!volume.join(".files").join(other_id).exists());
        for name in ["database", "database-wal", "database-shm", id] {
            let metadata = volume.join(".files").join(name).metadata().unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600, "{name}");
        }
    }
}

#[test]
fn a_failed_publication_preserves_the_staged_attachment_and_no_index_entry() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    let volume = profile.join(".volume/probe");
    std::fs::create_dir_all(&volume).unwrap();
    let storage = Storage::new(profile, "probe".into(), &volume).unwrap();
    let handle = storage
        .open_temp(TempSpec {
            scope: "scope".into(),
            name: "empty.txt".into(),
            media_type: "text/plain".into(),
            max_size: 10,
            expected_size: Some(0),
        })
        .unwrap();
    let file = handle.temp.as_ref().unwrap();
    let mut stat = handle.stat.clone();
    stat.size = 0;
    stat.state = State::Ready(EMPTY_SHA256.into());
    {
        let db = storage.open_db(true).unwrap().unwrap();
        db.execute_batch("CREATE TRIGGER fail_test BEFORE INSERT ON file BEGIN SELECT RAISE(ABORT, 'test failure'); END;").unwrap();
    }
    assert!(
        storage
            .publish(&stat, &file.dir, &file.id, &handle.file, None)
            .is_err()
    );
    assert!(file.dir.symlink_metadata(&file.id).unwrap().is_file());
    assert!(matches!(
        storage.stat("scope", &stat.id),
        Err(FsError::NotFound)
    ));
    {
        let db = storage.open_db(false).unwrap().unwrap();
        db.execute("DROP TRIGGER fail_test", []).unwrap();
    }
    storage
        .publish(&stat, &file.dir, &file.id, &handle.file, None)
        .unwrap();
    assert!(
        matches!(storage.stat("scope", &stat.id).unwrap().state, State::Ready(ref sha256) if sha256 == EMPTY_SHA256)
    );
}
