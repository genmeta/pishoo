//! All live instances using one business volume share admission and SQLite leases.
use std::{
    collections::HashMap,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use rusqlite::{
    Connection, Error as SqlError, ErrorCode, OpenFlags,
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    types::{Value as SqlValue, ValueRef},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::{
    sync::CancellationToken,
    task::{TaskTracker, task_tracker::TaskTrackerToken},
};
use wasmtime::component::Resource;

use super::{
    StoreData,
    bindings::pishoo::host::db::{self, ConstraintKind, DbError, ExecResult, Row, TxMode, Value},
};

type Result<T> = std::result::Result<T, DbError>;
const CONNECTIONS: usize = 8;
const MAX_BYTES: usize = 16 * 1024 * 1024;

mod inspect;
pub(crate) use inspect::StorageCheck;

type Directory = (u64, u64);

fn directory_id(path: &Path) -> std::io::Result<Directory> {
    let meta = path.symlink_metadata()?;
    if !meta.is_dir() {
        return Err(std::io::Error::other("invalid Lib volume"));
    }
    Ok((meta.dev(), meta.ino()))
}

// A retired instance can still own a lease or a running Wasm task. Weak
// entries allow its replacement to find it without keeping any volume alive.
#[derive(Default)]
pub(in crate::sandbox) struct Pools(Mutex<HashMap<Directory, Weak<Pool>>>);

impl Pools {
    // A missing or newly created directory at an existing volume's path
    // cannot take over that volume while any instance still holds it.
    fn check_unbound(pools: &HashMap<Directory, Weak<Pool>>, path: &Path) -> std::io::Result<()> {
        if pools
            .values()
            .filter_map(Weak::upgrade)
            .any(|pool| pool.path == path)
        {
            return Err(std::io::Error::other(
                "live Lib volume was moved or replaced",
            ));
        }
        Ok(())
    }

    pub(in crate::sandbox) fn check_missing(&self, directory: &Path) -> std::io::Result<()> {
        Self::check_unbound(&self.0.lock().unwrap(), &directory.join("database"))
    }

    pub(in crate::sandbox) fn get(&self, directory: &Path) -> std::io::Result<Arc<Pool>> {
        let key = directory_id(directory)?;
        let path = directory.join("database");
        let mut pools = self.0.lock().unwrap();
        if let Some(pool) = pools.get(&key).and_then(Weak::upgrade) {
            if pool.path != path {
                return Err(std::io::Error::other("aliased Lib volume"));
            }
            return Ok(pool);
        }
        pools.retain(|_, pool| pool.strong_count() != 0);
        Self::check_unbound(&pools, &path)?;
        let pool = Arc::new(Pool {
            path,
            directory: key,
            state: Mutex::default(),
            permits: Arc::new(Semaphore::new(CONNECTIONS)),
            active: TaskTracker::new(),
        });
        pools.insert(key, Arc::downgrade(&pool));
        Ok(pool)
    }
}

#[derive(Default)]
struct State {
    idle: Vec<Connection>,
    opened_inode: Option<u64>,
    // Closing a raw descriptor before the SQLite handles can drop POSIX locks.
    // Retain at most the main/WAL pair until drain or final pool destruction.
    readers: HashMap<String, Arc<std::fs::File>>,
    stopping: CancellationToken,
}

pub(in crate::sandbox) struct Pool {
    path: PathBuf,
    directory: Directory,
    state: Mutex<State>,
    permits: Arc<Semaphore>,
    active: TaskTracker,
}

// Only this guard can resume a paused volume. The guard must outlive
// exclusive work; cancellation while waiting restores normal admission.
pub(in crate::sandbox) struct Pause(Arc<Pool>);

// The execution, its leases, and any detached cleanup own the same
// admission. Neither tracker can finish while one of those references lives.
pub(in crate::sandbox) struct Admission {
    pool: Arc<Pool>,
    _volume: TaskTrackerToken,
    _server: TaskTrackerToken,
}

impl Pause {
    pub(in crate::sandbox) fn is_drained(&self) -> bool {
        let state = self.0.state.lock().unwrap();
        state.idle.is_empty() && state.readers.is_empty() && self.0.active.is_empty()
    }

    pub(in crate::sandbox) async fn drain(self) -> Self {
        let idle = std::mem::take(&mut self.0.state.lock().unwrap().idle);
        if !idle.is_empty() {
            // Closing the last WAL connection may checkpoint. Keep the worker
            // counted even if this waiter times out and another pause begins.
            let pool = self.0.clone();
            self.0.active.spawn_blocking(move || {
                drop(idle);
                drop(pool);
            });
        }
        self.0.active.wait().await;
        {
            let mut state = self.0.state.lock().unwrap();
            state.readers.clear();
            state.opened_inode = None;
        }
        self
    }
}

impl Drop for Pause {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        // Old queued borrowers and returning leases retain their cancelled
        // token. The semaphore was never closed and keeps its original limit.
        self.0.active.reopen();
        state.stopping = CancellationToken::new();
    }
}

impl Pool {
    pub(in crate::sandbox) fn has_admissions(&self) -> bool {
        !self.active.is_empty()
    }

    pub(in crate::sandbox) fn is_paused(&self) -> bool {
        self.active.is_closed()
    }

    pub(in crate::sandbox) fn pause(self: &Arc<Self>) -> Option<Pause> {
        let state = self.state.lock().unwrap();
        if state.stopping.is_cancelled() {
            return None;
        }
        state.stopping.cancel();
        self.active.close();
        Some(Pause(self.clone()))
    }

    pub(in crate::sandbox) fn admit(
        self: &Arc<Self>,
        tasks: &TaskTracker,
    ) -> Option<Arc<Admission>> {
        let state = self.state.lock().unwrap();
        (!state.stopping.is_cancelled()).then(|| {
            Arc::new(Admission {
                pool: self.clone(),
                _volume: self.active.token(),
                _server: tasks.token(),
            })
        })
    }

    fn file_inode(&self) -> std::io::Result<u64> {
        let meta = self.path.symlink_metadata()?;
        if !meta.is_file() || meta.dev() != self.directory.0 || meta.nlink() != 1 {
            return Err(std::io::Error::other("invalid managed database file"));
        }
        Ok(meta.ino())
    }

    // Never silently create a replacement after the previously opened
    // database disappeared, or lend a handle to an unlinked database.
    fn verify_source(&self) -> std::io::Result<()> {
        let expected = self.state.lock().unwrap().opened_inode;
        if let Some(inode) = expected
            && self.file_inode()? != inode
        {
            return Err(std::io::Error::other("managed database file changed"));
        }
        Ok(())
    }

    fn connect(&self) -> Result<Connection> {
        use std::os::unix::fs::OpenOptionsExt;

        let directory = std::fs::File::open(self.path.parent().unwrap()).map_err(internal)?;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(internal(error)),
        }
        crate::fs::secure_database_files(&directory).map_err(internal)?;
        let inode = self.file_inode().map_err(internal)?;
        let connection = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(sql_error)?;
        connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_BYTES as i32);
        connection.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 1024 * 1024);
        connection
            .busy_timeout(Duration::from_secs(3))
            .map_err(sql_error)?;
        let mode: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(sql_error)?;
        if mode != "wal" {
            let mode: String = connection
                .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
                .map_err(sql_error)?;
            if mode != "wal" {
                return Err(internal("SQLite did not enable WAL"));
            }
        }
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON; PRAGMA synchronous=NORMAL; PRAGMA trusted_schema=OFF;",
            )
            .map_err(sql_error)?;
        crate::fs::secure_database_files(&directory).map_err(internal)?;
        if self.file_inode().map_err(internal)? != inode
            || *self.state.lock().unwrap().opened_inode.get_or_insert(inode) != inode
        {
            return Err(internal("managed database changed during open"));
        }
        Ok(connection)
    }
}

impl Admission {
    async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(Lease) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let stopping = {
            let state = self.pool.state.lock().unwrap();
            if state.stopping.is_cancelled() {
                return Err(DbError::Busy);
            }
            state.stopping.clone()
        };
        let permit = tokio::select! {
            biased;
            _ = stopping.cancelled() => return Err(DbError::Busy),
            permit = tokio::time::timeout(Duration::from_secs(3), self.pool.permits.clone().acquire_owned()) => {
                permit.map_err(|_| DbError::Busy)?.map_err(internal)?
            }
        };
        let admission = self.clone();
        cancellable(move |aborted| {
            let pool = &admission.pool;
            if directory_id(pool.path.parent().unwrap()).map_err(internal)? != pool.directory {
                return Err(internal("Lib volume changed"));
            }
            pool.verify_source().map_err(internal)?;
            let idle = {
                let mut state = pool.state.lock().unwrap();
                if stopping.is_cancelled() {
                    return Err(DbError::Busy);
                }
                state.idle.pop()
            };
            let connection = match idle {
                Some(connection) => connection,
                None => pool.connect()?,
            };
            let lease = Lease {
                connection: Some(connection),
                stopping,
                _permit: permit,
                admission,
            };
            watch(lease.connection(), aborted);
            operation(lease)
        })
        .await
    }
}

struct Lease {
    connection: Option<Connection>,
    stopping: CancellationToken,
    _permit: OwnedSemaphorePermit,
    // Released only after Lease::drop has rolled back and returned or closed
    // the physical connection, including Transaction::drop on a blocking worker.
    admission: Arc<Admission>,
}

impl Lease {
    fn connection(&self) -> &Connection {
        self.connection.as_ref().unwrap()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let connection = self.connection.take().unwrap();
        connection.progress_handler(0, None::<fn() -> bool>);
        if connection.is_autocommit() || connection.execute_batch("ROLLBACK").is_ok() {
            let mut state = self.admission.pool.state.lock().unwrap();
            if !self.stopping.is_cancelled() {
                state.idle.push(connection);
            }
        }
    }
}

pub struct Transaction {
    connection: Option<Arc<Mutex<Lease>>>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Transaction {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            // If a cancelled invocation still has a blocking SQL operation in
            // flight, it releases this lease after that operation finishes.
            tokio::task::spawn_blocking(move || drop(connection));
        }
    }
}

async fn cancellable<T: Send + 'static>(
    operation: impl FnOnce(Arc<AtomicBool>) -> Result<T> + Send + 'static,
) -> Result<T> {
    let aborted = Arc::new(AtomicBool::new(false));
    let _abort_on_drop = scopeguard::guard(aborted.clone(), |aborted| {
        aborted.store(true, Ordering::Relaxed)
    });
    blocking(move || {
        if aborted.load(Ordering::Relaxed) {
            return Err(internal("SQL operation was cancelled"));
        }
        operation(aborted)
    })
    .await
}

fn watch(connection: &Connection, aborted: Arc<AtomicBool>) {
    connection.progress_handler(1000, Some(move || aborted.load(Ordering::Relaxed)));
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(internal)?
}

fn internal(error: impl std::fmt::Display) -> DbError {
    DbError::IoError(error.to_string())
}

fn sql_error(error: SqlError) -> DbError {
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => DbError::Busy,
        Some(ErrorCode::AuthorizationForStatementDenied) => DbError::Denied(error.to_string()),
        Some(ErrorCode::ConstraintViolation) => {
            use rusqlite::ffi::*;
            let kind = match error.sqlite_error().map(|error| error.extended_code) {
                Some(SQLITE_CONSTRAINT_UNIQUE) => ConstraintKind::Unique,
                Some(SQLITE_CONSTRAINT_FOREIGNKEY) => ConstraintKind::ForeignKey,
                Some(SQLITE_CONSTRAINT_CHECK) => ConstraintKind::Check,
                Some(SQLITE_CONSTRAINT_NOTNULL) => ConstraintKind::NotNull,
                Some(SQLITE_CONSTRAINT_PRIMARYKEY) => ConstraintKind::PrimaryKey,
                _ => ConstraintKind::Other,
            };
            DbError::Constraint((kind, error.to_string()))
        }
        Some(
            ErrorCode::SystemIoFailure
            | ErrorCode::CannotOpen
            | ErrorCode::ReadOnly
            | ErrorCode::DiskFull
            | ErrorCode::DatabaseCorrupt
            | ErrorCode::NotADatabase
            | ErrorCode::OperationInterrupted,
        ) => internal(error),
        _ => DbError::InvalidSql(error.to_string()),
    }
}

fn authorize(context: AuthContext<'_>) -> Authorization {
    let denied = match context.action {
        AuthAction::Attach { .. }
        | AuthAction::Detach { .. }
        | AuthAction::Transaction { .. }
        | AuthAction::Savepoint { .. }
        | AuthAction::CreateVtable { .. }
        | AuthAction::DropVtable { .. }
        | AuthAction::Unknown { .. } => true,
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => {
            let pragma_name = pragma_name.to_ascii_lowercase();
            match pragma_name.as_str() {
                "user_version" | "table_info" | "table_xinfo" | "index_list" | "index_info"
                | "index_xinfo" | "foreign_key_list" => false,
                "journal_mode" | "foreign_keys" | "busy_timeout" | "synchronous"
                | "schema_version" => pragma_value.is_some(),
                _ => true,
            }
        }
        AuthAction::Function { function_name } => {
            function_name.eq_ignore_ascii_case("load_extension")
        }
        _ => false,
    };
    if denied {
        Authorization::Deny
    } else {
        Authorization::Allow
    }
}

fn guest_sql<T>(conn: &Connection, run: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    conn.authorizer(Some(authorize));
    let _reset = scopeguard::guard(conn, |conn| {
        conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
    });
    run(conn)
}

fn parameters(params: Vec<Value>) -> impl rusqlite::Params {
    rusqlite::params_from_iter(params.into_iter().map(|value| match value {
        Value::NullVal => SqlValue::Null,
        Value::Integer(value) => SqlValue::Integer(value),
        Value::Real(value) => SqlValue::Real(value),
        Value::Text(value) => SqlValue::Text(value),
        Value::Blob(value) => SqlValue::Blob(value),
    }))
}

fn query(conn: &Connection, sql: &str, params: Vec<Value>) -> Result<Vec<Row>> {
    guest_sql(conn, |conn| {
        const MAX_ROWS: usize = 10_000;
        let mut statement = conn.prepare(sql).map_err(sql_error)?;
        let columns = statement.column_count();
        let mut cursor = statement.query(parameters(params)).map_err(sql_error)?;
        let mut bytes = 0usize;
        let mut rows = Vec::new();
        while let Some(row) = cursor.next().map_err(|error| {
            if error.sqlite_error_code() == Some(ErrorCode::TooBig) {
                DbError::ResultTooLarge
            } else {
                sql_error(error)
            }
        })? {
            bytes = bytes.saturating_add(32);
            if rows.len() == MAX_ROWS || bytes > MAX_BYTES {
                return Err(DbError::ResultTooLarge);
            }
            let mut values = Vec::with_capacity(columns);
            for column in 0..columns {
                let value = row.get_ref(column).map_err(sql_error)?;
                let size = match value {
                    ValueRef::Text(text) => text.len(),
                    ValueRef::Blob(blob) => blob.len(),
                    _ => 0,
                };
                bytes = bytes.saturating_add(size + std::mem::size_of::<Value>());
                if bytes > MAX_BYTES {
                    return Err(DbError::ResultTooLarge);
                }
                let value = match value {
                    ValueRef::Null => Value::NullVal,
                    ValueRef::Integer(value) => Value::Integer(value),
                    ValueRef::Real(value) => Value::Real(value),
                    ValueRef::Text(text) => {
                        Value::Text(std::str::from_utf8(text).map_err(internal)?.to_owned())
                    }
                    ValueRef::Blob(blob) => Value::Blob(blob.to_vec()),
                };
                values.push(value);
            }
            rows.push(Row { values });
        }
        Ok(rows)
    })
}

fn execute(conn: &Connection, sql: &str, params: Vec<Value>) -> Result<ExecResult> {
    guest_sql(conn, |conn| {
        let rows_affected = conn.execute(sql, parameters(params)).map_err(sql_error)? as u64;
        Ok(ExecResult {
            rows_affected,
            last_insert_rowid: conn.last_insert_rowid(),
        })
    })
}

fn batch(conn: &Connection, sql: &str) -> Result<()> {
    guest_sql(conn, |conn| conn.execute_batch(sql).map_err(sql_error))
}

impl StoreData {
    async fn transaction<T: Send + 'static>(
        &mut self,
        handle: Resource<Transaction>,
        operation: impl FnOnce(&Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let connection = self
            .table
            .get(&handle)
            .map_err(internal)?
            .connection
            .as_ref()
            .expect("live transaction has a lease")
            .clone();
        cancellable(move |aborted| {
            let connection = connection.lock().unwrap();
            let conn = connection.connection();
            watch(conn, aborted);
            let _reset =
                scopeguard::guard(conn, |conn| conn.progress_handler(0, None::<fn() -> bool>));
            operation(conn)
        })
        .await
    }

    async fn finish_transaction(
        &mut self,
        handle: Resource<Transaction>,
        sql: &'static str,
    ) -> Result<()> {
        let mut transaction = self.table.delete(handle).map_err(internal)?;
        let connection = transaction
            .connection
            .take()
            .expect("owned transaction has a lease");
        blocking(move || {
            let _transaction = transaction;
            connection
                .lock()
                .unwrap()
                .connection()
                .execute_batch(sql)
                .map_err(sql_error)
        })
        .await
    }
}

impl db::Host for StoreData {
    async fn query(&mut self, sql: String, params: Vec<Value>) -> Result<Vec<Row>> {
        self.admission
            .run(move |lease| query(lease.connection(), &sql, params))
            .await
    }

    async fn execute(&mut self, sql: String, params: Vec<Value>) -> Result<ExecResult> {
        self.admission
            .run(move |lease| execute(lease.connection(), &sql, params))
            .await
    }

    async fn execute_batch(&mut self, sql: String) -> Result<()> {
        self.admission
            .run(move |lease| batch(lease.connection(), &sql))
            .await
    }

    async fn begin(&mut self, mode: TxMode) -> Result<Resource<Transaction>> {
        let permit = self
            .transactions
            .clone()
            .try_acquire_owned()
            .map_err(|_| DbError::Busy)?;
        let transaction = self
            .admission
            .run(move |lease| {
                lease
                    .connection()
                    .execute_batch(match mode {
                        TxMode::Deferred => "BEGIN DEFERRED",
                        TxMode::Immediate => "BEGIN IMMEDIATE",
                    })
                    .map_err(sql_error)?;
                lease.connection().progress_handler(0, None::<fn() -> bool>);
                Ok(Transaction {
                    connection: Some(Arc::new(Mutex::new(lease))),
                    _permit: permit,
                })
            })
            .await?;
        self.table.push(transaction).map_err(internal)
    }
    async fn commit(&mut self, handle: Resource<Transaction>) -> Result<()> {
        self.finish_transaction(handle, "COMMIT").await
    }

    async fn rollback(&mut self, handle: Resource<Transaction>) -> Result<()> {
        self.finish_transaction(handle, "ROLLBACK").await
    }
}

impl db::HostTransaction for StoreData {
    async fn query(
        &mut self,
        handle: Resource<Transaction>,
        sql: String,
        params: Vec<Value>,
    ) -> Result<Vec<Row>> {
        self.transaction(handle, move |conn| query(conn, &sql, params))
            .await
    }

    async fn execute(
        &mut self,
        handle: Resource<Transaction>,
        sql: String,
        params: Vec<Value>,
    ) -> Result<ExecResult> {
        self.transaction(handle, move |conn| execute(conn, &sql, params))
            .await
    }

    async fn execute_batch(&mut self, handle: Resource<Transaction>, sql: String) -> Result<()> {
        self.transaction(handle, move |conn| batch(conn, &sql))
            .await
    }

    async fn drop(&mut self, handle: Resource<Transaction>) -> wasmtime::Result<()> {
        let mut transaction = self.table.delete(handle)?;
        if let Some(connection) = transaction.connection.take() {
            tokio::task::spawn_blocking(move || drop(connection)).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/sandbox/host/db.rs"]
mod tests;
