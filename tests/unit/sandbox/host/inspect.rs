use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::{collections::BTreeMap, fs};
use tokio_util::task::TaskTracker;

fn directory() -> (tempfile::TempDir, File, std::path::PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().canonicalize().unwrap();
    let dir = File::open(&path).unwrap();
    (temp, dir, path)
}

impl Pools {
    fn inspect(&self, dir: &File, path: &Path, legacy: bool) -> Result<Option<Schema>> {
        Source::find(dir, legacy)?
            .map(|source| source.schema(self, dir, path))
            .transpose()
    }
}

fn state(path: &Path) -> BTreeMap<String, (Vec<u8>, u32, u64)> {
    fs::read_dir(path)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                (
                    fs::read(entry.path()).unwrap(),
                    meta.permissions().mode(),
                    meta.ino(),
                ),
            )
        })
        .collect()
}

#[test]
fn no_db_empty_db_and_unversioned_schema_are_distinct_and_never_initialized() {
    let (_temp, dir, path) = directory();
    let pools = Pools::default();
    assert_eq!(pools.inspect(&dir, &path, false).unwrap(), None);
    assert!(state(&path).is_empty());
    fs::write(path.join("database"), []).unwrap();
    let before = state(&path);
    assert_eq!(
        pools.inspect(&dir, &path, false).unwrap(),
        Some(Schema {
            version: 0,
            cookie: 0,
            has_objects: false
        })
    );
    assert_eq!(before, state(&path));
    let db = Connection::open(path.join("database")).unwrap();
    db.execute_batch("CREATE TABLE group_meta(id);").unwrap();
    drop(db);
    fs::set_permissions(path.join("database"), fs::Permissions::from_mode(0o400)).unwrap();
    let before = state(&path);
    assert_eq!(
        pools.inspect(&dir, &path, false).unwrap(),
        Some(Schema {
            version: 0,
            cookie: 1,
            has_objects: true
        })
    );
    assert_eq!(before, state(&path));
}

#[test]
fn cold_wal_copy_sees_only_committed_schema_without_touching_auxiliary_files() {
    let (_src, _, source) = directory();
    let db = Connection::open(source.join("database")).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        CREATE TABLE legacy(value); PRAGMA user_version=8; BEGIN IMMEDIATE; PRAGMA user_version=9;",
    )
    .unwrap();
    for include_shm in [true, false] {
        let (_temp, dir, path) = directory();
        for name in ["database", "database-wal", "database-shm"] {
            if !include_shm && name.ends_with("-shm") {
                continue;
            }
            fs::copy(source.join(name), path.join(name)).unwrap();
        }
        let before = state(&path);
        assert_eq!(
            Pools::default().inspect(&dir, &path, false).unwrap(),
            Some(Schema {
                version: 8,
                cookie: 1,
                has_objects: true
            })
        );
        assert_eq!(state(&path), before);
    }
    db.execute_batch("ROLLBACK;").unwrap();
}

#[tokio::test]
async fn live_snapshot_reads_committed_wal_and_keeps_holder_available() {
    let (_temp, dir, path) = directory();
    let pools = Pools::default();
    let pool = pools.get(&path).unwrap();
    let admission = pool.admit(&TaskTracker::new()).unwrap();
    admission.run(|lease| {
        lease.connection().execute_batch("PRAGMA wal_autocheckpoint=0; CREATE TABLE note(value); PRAGMA user_version=12;").unwrap();
        Ok(())
    }).await.unwrap();
    let before = state(&path);
    assert!(before["database-wal"].0.len() > 32);
    assert_eq!(
        pools.inspect(&dir, &path, false).unwrap(),
        Some(Schema {
            version: 12,
            cookie: 1,
            has_objects: true
        })
    );
    assert_eq!(before, state(&path));
    assert_eq!(pool.state.lock().unwrap().idle.len(), 1);
    let lease = admission.run(Ok).await.unwrap();
    assert!(pools.inspect(&dir, &path, false).is_err());
    lease
        .connection()
        .execute_batch("INSERT INTO note VALUES(1)")
        .unwrap();
}

#[test]
fn inspection_is_metadata_only_on_a_separate_read_only_connection() {
    let (_temp, _, path) = directory();
    let file = path.join("database");
    Connection::open(&file)
        .unwrap()
        .execute_batch(
            "CREATE TABLE data(value); INSERT INTO data VALUES(1); PRAGMA user_version=4;",
        )
        .unwrap();
    let before = state(&path);
    let db = inspect_copy(&file).unwrap();
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
    assert!(
        db.prepare("PRAGMA table_info(data)")
            .unwrap()
            .exists([])
            .unwrap()
    );
    for sql in [
        "PRAGMA user_version=9",
        "PRAGMA query_only=OFF",
        "PRAGMA journal_mode=WAL",
        "PRAGMA writable_schema=ON",
        "PRAGMA wal_checkpoint(TRUNCATE)",
        "PRAGMA foreign_keys=OFF",
        "ATTACH ':memory:' AS other",
        "CREATE TEMP TABLE other(id)",
        "INSERT INTO data VALUES(2)",
        "DROP TABLE data",
        "SELECT value FROM data",
        "SELECT load_extension('never')",
        "SELECT randomblob(1000)",
        "BEGIN IMMEDIATE",
    ] {
        assert!(db.execute_batch(sql).is_err(), "{sql}");
    }
    drop(db);
    assert_eq!(state(&path), before);
}

#[test]
fn rejects_unsafe_incomplete_or_changed_sources_before_inspection() {
    let (_temp, dir, path) = directory();
    let (_outside, _, external) = directory();
    let foreign = external.join("source");
    fs::write(&foreign, b"untouched").unwrap();
    for leaf in [
        "database",
        "database-wal",
        "database-shm",
        "database-journal",
    ] {
        let link = path.join(leaf);
        symlink(&foreign, &link).unwrap();
        assert!(Pools::default().inspect(&dir, &path, false).is_err());
        fs::remove_file(link).unwrap();
    }
    assert_eq!(fs::read(foreign).unwrap(), b"untouched");
    fs::write(path.join("database-wal"), b"orphan").unwrap();
    assert!(Pools::default().inspect(&dir, &path, false).is_err());
    fs::remove_file(path.join("database-wal")).unwrap();
    fs::write(path.join("database"), b"unrecognized").unwrap();
    assert!(Pools::default().inspect(&dir, &path, false).is_err());
    let before = Files::find(&dir, "database").unwrap().unwrap();
    fs::write(path.join("database"), b"different length").unwrap();
    assert!(
        Pools::default()
            .get(&path)
            .unwrap()
            .snapshot(&dir, "database", &before, &external.join("database"))
            .is_err()
    );
}

#[tokio::test]
async fn repeated_checks_hold_descriptors_only_until_the_last_connection_is_drained() {
    let (_temp, dir, path) = directory();
    let pools = Pools::default();
    let pool = pools.get(&path).unwrap();
    let admission = pool.admit(&TaskTracker::new()).unwrap();
    admission
        .run(|lease| {
            lease
                .connection()
                .execute_batch("CREATE TABLE note(v)")
                .unwrap();
            Ok(())
        })
        .await
        .unwrap();
    for _ in 0..3 {
        pools.inspect(&dir, &path, false).unwrap();
        assert_eq!(pool.state.lock().unwrap().readers.len(), 2);
    }
    drop(admission);
    let pause = pool.pause().unwrap().drain().await;
    assert!(pause.is_drained());
    drop(pause);
    let db = Connection::open(path.join("database")).unwrap();
    db.execute_batch("BEGIN IMMEDIATE; INSERT INTO note VALUES(1); COMMIT")
        .unwrap();
}

#[tokio::test]
async fn cancelled_drain_does_not_pin_an_obsolete_wal_for_later_checks() {
    let (_temp, dir, path) = directory();
    let pools = Pools::default();
    let pool = pools.get(&path).unwrap();
    let active = pool.admit(&TaskTracker::new()).unwrap();
    active
        .run(|lease| {
            lease
                .connection()
                .execute_batch(
                    "CREATE TABLE note(v); INSERT INTO note VALUES(4); PRAGMA user_version=1",
                )
                .unwrap();
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        pools.inspect(&dir, &path, false).unwrap().unwrap().version,
        1
    );
    let mut drain = Box::pin(pool.pause().unwrap().drain());
    assert!(futures::poll!(&mut drain).is_pending());
    // Hold the invocation past the last idle handle's checkpoint, then
    // cancel the drain without ever attaining exclusive access.
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while path.join("database-wal").exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(drain);
    active
        .run(|lease| {
            let db = lease.connection();
            assert_eq!(
                db.query_row("SELECT v FROM note", [], |row| row.get::<_, i64>(0))
                    .unwrap(),
                4
            );
            db.execute_batch("PRAGMA user_version=2").unwrap();
            Ok(())
        })
        .await
        .unwrap();
    let before = state(&path);
    assert_eq!(
        pools.inspect(&dir, &path, false).unwrap().unwrap().version,
        2
    );
    assert_eq!(before, state(&path));
    drop(active);
    assert!(pool.pause().unwrap().drain().await.is_drained());
}

#[test]
fn replacing_a_live_volume_directory_cannot_create_a_second_pool_at_the_same_path() {
    let (_temp, _dir, path) = directory();
    let volume = path.join("notes");
    fs::create_dir(&volume).unwrap();
    let pools = Pools::default();
    let old = pools.get(&volume).unwrap();
    let saved = path.join("saved");
    fs::rename(&volume, &saved).unwrap();
    fs::create_dir(&volume).unwrap();
    assert!(pools.get(&volume).is_err());
    assert!(!volume.join("database").exists());
    assert!(pools.get(&saved).is_err());
    fs::rename(&volume, path.join("empty")).unwrap();
    fs::rename(&saved, &volume).unwrap();
    assert!(Arc::ptr_eq(&old, &pools.get(&volume).unwrap()));
}

#[tokio::test]
async fn replaced_main_file_cannot_lend_a_stale_idle_connection_or_silently_recreate_data() {
    let (_temp, dir, path) = directory();
    let pools = Pools::default();
    let pool = pools.get(&path).unwrap();
    let admission = pool.admit(&TaskTracker::new()).unwrap();
    admission
        .run(|lease| {
            lease
                .connection()
                .execute_batch("CREATE TABLE note(v); INSERT INTO note VALUES(4)")
                .unwrap();
            Ok(())
        })
        .await
        .unwrap();
    let db = path.join("database");
    fs::rename(&db, path.join("old")).unwrap();
    assert!(
        admission
            .run::<()>(|_| panic!("missing database was recreated"))
            .await
            .is_err()
    );
    assert!(!db.exists());
    fs::write(&db, b"unrelated file").unwrap();
    assert!(
        admission
            .run::<()>(|_| panic!("stale connection was used"))
            .await
            .is_err()
    );
    assert!(pools.inspect(&dir, &path, false).is_err());
    assert_eq!(fs::read(&db).unwrap(), b"unrelated file");
    fs::rename(path.join("old"), &db).unwrap();
    admission
        .run(|lease| {
            assert_eq!(
                lease
                    .connection()
                    .query_row("SELECT v FROM note", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                4
            );
            Ok(())
        })
        .await
        .unwrap();
}
