use super::*;

#[test]
fn shared_view_preserves_new_fields_but_cannot_emulate_upsert_or_row_counts() {
    let db = Connection::open_in_memory().unwrap();
    batch(
        &db,
        "CREATE TABLE item(id TEXT PRIMARY KEY, label TEXT NOT NULL);
        INSERT INTO item VALUES('a','first'); PRAGMA user_version=1;",
    )
    .unwrap();
    let migration = "ALTER TABLE item RENAME TO record;
        ALTER TABLE record RENAME COLUMN label TO title;
        ALTER TABLE record ADD COLUMN note TEXT;
        CREATE VIEW item(id,label) AS SELECT id,title FROM record;
        CREATE TRIGGER item_add INSTEAD OF INSERT ON item BEGIN
            INSERT INTO record(id,title) VALUES(NEW.id,NEW.label);
        END;
        CREATE TRIGGER item_edit INSTEAD OF UPDATE ON item BEGIN
            UPDATE record SET id=NEW.id,title=NEW.label WHERE id=OLD.id;
        END;
        CREATE TRIGGER item_remove INSTEAD OF DELETE ON item BEGIN
            DELETE FROM record WHERE id=OLD.id;
        END;
        PRAGMA user_version=2;";
    // Transaction control belongs to the host, DDL and DML go through guest_sql.
    let tx = db.unchecked_transaction().unwrap();
    batch(&tx, migration).unwrap();
    tx.rollback().unwrap();
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    let tx = db.unchecked_transaction().unwrap();
    batch(&tx, migration).unwrap();
    tx.commit().unwrap();
    batch(
        &db,
        "UPDATE record SET note='keep' WHERE id='a';
        INSERT INTO item VALUES('b','old insert');",
    )
    .unwrap();
    let update = execute(
        &db,
        "UPDATE item SET label='new title' WHERE id='a'",
        vec![],
    )
    .unwrap();
    assert_eq!(update.rows_affected, 0);
    assert_eq!(
        query(
            &db,
            "SELECT 1 FROM record WHERE title='new title' AND note='keep'",
            vec![]
        )
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        query(
            &db,
            "SELECT 1 FROM record WHERE id='b' AND note IS NULL",
            vec![]
        )
        .unwrap()
        .len(),
        1
    );
    assert!(matches!(
        execute(
            &db,
            "INSERT INTO item VALUES('a','lost')
        ON CONFLICT(id) DO UPDATE SET label=excluded.label",
            vec![]
        ),
        Err(DbError::InvalidSql(_))
    ));
    batch(
        &db,
        "DELETE FROM item WHERE id='b'; UPDATE record SET title='changed' WHERE id='a';",
    )
    .unwrap();
    assert_eq!(
        query(&db, "SELECT 1 FROM item WHERE label='changed'", vec![])
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        query(&db, "SELECT id FROM record", vec![]).unwrap().len(),
        1
    );
}

#[tokio::test]
async fn sandbox_database_limits_sqlite_allocations_before_materializing_rows() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pools::default()
        .get(&dir.path().canonicalize().unwrap())
        .unwrap();
    pool.admit(&TaskTracker::new())
        .unwrap()
        .run(|lease| {
            let conn = lease.connection();
            assert_eq!(conn.limit(Limit::SQLITE_LIMIT_LENGTH), MAX_BYTES as i32);
            assert_eq!(conn.limit(Limit::SQLITE_LIMIT_SQL_LENGTH), 1024 * 1024);
            assert!(matches!(
                query(conn, "SELECT zeroblob(20000000)", vec![]),
                Err(DbError::ResultTooLarge)
            ));
            assert!(matches!(
                query(conn, "SELECT randomblob(20000000)", vec![]),
                Err(DbError::ResultTooLarge)
            ));
            let sql = format!("SELECT 1{}", " ".repeat(1024 * 1024));
            assert!(matches!(
                query(conn, &sql, vec![]),
                Err(DbError::InvalidSql(_))
            ));
            assert_eq!(query(conn, "SELECT zeroblob(1)", vec![])?.len(), 1);
            Ok(())
        })
        .await
        .unwrap();
}

#[test]
fn extended_sqlite_authorization_failures_are_denied() {
    let error = SqlError::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_AUTH_USER),
        None,
    );
    assert!(matches!(sql_error(error), DbError::Denied(_)));
}

fn pool(dir: &tempfile::TempDir) -> Arc<Pool> {
    Pools::default()
        .get(&dir.path().canonicalize().unwrap())
        .unwrap()
}

#[tokio::test]
async fn stop_rejects_queued_and_new_borrows_and_closes_idle_connections() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir);
    let tasks = TaskTracker::new();
    let admission = pool.admit(&tasks).unwrap();
    let all = pool
        .permits
        .clone()
        .acquire_many_owned(CONNECTIONS as u32)
        .await
        .unwrap();
    let mut queued = Box::pin(admission.run::<()>(|_| panic!("queued before the pause")));
    assert!(futures::poll!(&mut queued).is_pending());
    let pause = pool.pause().unwrap();
    assert!(pool.admit(&tasks).is_none());
    assert!(pool.pause().is_none());
    assert!(matches!(
        admission.run(|_| Ok(())).await,
        Err(DbError::Busy)
    ));
    // Even a waiter polled only after resume belongs to the old generation.
    drop(pause);
    drop(all);
    assert!(matches!(queued.await, Err(DbError::Busy)));
    admission
        .run(|lease| batch(lease.connection(), "CREATE TABLE item(v)"))
        .await
        .unwrap();
    drop(admission);
    assert_eq!(pool.state.lock().unwrap().idle.len(), 1);
    let pause = pool.pause().unwrap().drain().await;
    assert!(pause.is_drained());
    assert!(pool.admit(&tasks).is_none());
    drop(pause);
    let admission = pool.admit(&tasks).unwrap();
    admission
        .run(|lease| batch(lease.connection(), "INSERT INTO item VALUES (1)"))
        .await
        .unwrap();
}

#[tokio::test]
async fn cancelled_sql_keeps_the_volume_and_server_alive_through_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir);
    let tasks = TaskTracker::new();
    let admission = pool.admit(&tasks).unwrap();
    let (started, ready) = tokio::sync::oneshot::channel();
    let (finish, wait) = std::sync::mpsc::channel();
    let sql = tokio::spawn(async move {
        admission
            .run(move |lease| {
                lease
                    .connection()
                    .execute_batch(
                        "CREATE TABLE item(v); BEGIN IMMEDIATE; INSERT INTO item VALUES(1)",
                    )
                    .unwrap();
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(())
            })
            .await
    });
    ready.await.unwrap();
    sql.abort();
    assert!(sql.await.unwrap_err().is_cancelled());
    tasks.close();
    let mut drain = Box::pin(pool.pause().unwrap().drain());
    assert!(futures::poll!(&mut drain).is_pending());
    assert!(!tasks.is_empty());
    finish.send(()).unwrap();
    let pause = tokio::time::timeout(Duration::from_secs(3), drain)
        .await
        .unwrap();
    assert!(pause.is_drained());
    tasks.wait().await;
    let db = Connection::open_with_flags(&pool.path, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM item", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn implicit_transaction_cleanup_waits_for_the_last_lease_reference() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir);
    let tasks = TaskTracker::new();
    let admission = pool.admit(&tasks).unwrap();
    let lease = admission
        .run(|lease| {
            lease
                .connection()
                .execute_batch("CREATE TABLE item(v); BEGIN IMMEDIATE; INSERT INTO item VALUES(3)")
                .unwrap();
            Ok(lease)
        })
        .await
        .unwrap();
    let live = Arc::new(Mutex::new(lease));
    let tx = Transaction {
        connection: Some(live.clone()),
        _permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    };
    drop(admission);
    drop(tx);
    let mut drain = Box::pin(pool.pause().unwrap().drain());
    assert!(futures::poll!(&mut drain).is_pending());
    assert_eq!(tasks.len(), 1);
    tokio::task::spawn_blocking(move || drop(live))
        .await
        .unwrap();
    let pause = tokio::time::timeout(Duration::from_secs(3), drain)
        .await
        .unwrap();
    assert!(pause.is_drained());
    let db = Connection::open_with_flags(&pool.path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM item", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn timed_out_drain_preserves_outstanding_work_and_allows_a_clean_retry() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir);
    let tasks = TaskTracker::new();
    let active = pool.admit(&tasks).unwrap();
    let ran = Arc::new(AtomicBool::new(false));
    let result = tokio::time::timeout(Duration::from_secs(1), async {
        let _exclusive = pool.pause().unwrap().drain().await;
        ran.store(true, Ordering::SeqCst);
    })
    .await;
    assert!(result.is_err());
    assert!(!ran.load(Ordering::SeqCst));
    assert!(!pool.path.exists());
    let recovered = pool.admit(&tasks).unwrap();
    let mut retry = Box::pin(pool.pause().unwrap().drain());
    drop(recovered);
    assert!(futures::poll!(&mut retry).is_pending());
    drop(active);
    let pause = retry.await;
    assert!(pause.is_drained());
    drop(pause);
    assert!(pool.admit(&tasks).is_some());
}
