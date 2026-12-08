use super::*;

#[tokio::test]
async fn sandbox_database_limits_sqlite_allocations_before_materializing_rows() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Arc::new(Pool::new(
        dir.path().canonicalize().unwrap().join("database"),
    ));
    pool.run(|lease| {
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
