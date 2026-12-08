//! SQLite index and storage operations for managed file capabilities.
use super::*;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::time::Duration;

pub(super) const EMPTY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

struct Index {
    file: (u64, u64),
    connection: Connection,
}

pub(super) struct IndexLease<'a>(std::sync::MutexGuard<'a, Option<Index>>);
impl std::ops::Deref for IndexLease<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.0.as_ref().unwrap().connection
    }
}

impl std::ops::DerefMut for IndexLease<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.0.as_mut().unwrap().connection
    }
}

const COLUMNS: &str = "id,scope,name,media_type,size,offset,sha256,state,expires_at";
const INSERT: &str = "INSERT INTO file
    (id,scope,name,media_type,size,offset,sha256,state,expires_at,idempotency_key,created_at)
    VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,unixepoch())";
const WRITE: &str = "UPDATE file SET offset=?1,sha256=?2,state=?3,expires_at=?4
    WHERE id=?5 AND scope=?6 AND offset=?7 AND state='uploading'";

pub(in crate::sandbox) struct Storage {
    pub(super) profile: IdentityProfile,
    pub(super) volume_path: PathBuf,
    pub(super) namespace: String,
    pub(super) identity: Dir,
    pub(super) volume: Dir,
    pub(super) migration: tokio::sync::OnceCell<()>,
    index: std::sync::Mutex<Option<Index>>,
}

fn read_stat(row: &rusqlite::Row<'_>) -> rusqlite::Result<FileStat> {
    let state = if row.get::<_, String>(7)? == "ready" {
        State::Ready(row.get(6)?)
    } else {
        State::Uploading(UploadState {
            offset: row.get(5)?,
            expires_at: row.get(8)?,
        })
    };
    Ok(FileStat {
        id: row.get(0)?,
        scope: row.get(1)?,
        name: row.get(2)?,
        media_type: row.get(3)?,
        size: row.get(4)?,
        state,
    })
}

pub(super) fn state_columns(stat: &FileStat) -> (u64, Option<&str>, &str, Option<u64>) {
    match &stat.state {
        State::Ready(sha256) => (stat.size, Some(sha256), "ready", None),
        State::Uploading(upload) => (upload.offset, None, "uploading", Some(upload.expires_at)),
    }
}

fn insert(db: &Connection, stat: &FileStat, key: Option<&str>) -> rusqlite::Result<()> {
    let (offset, sha256, state, expiry) = state_columns(stat);
    db.execute(
        INSERT,
        params![
            stat.id,
            stat.scope,
            stat.name,
            stat.media_type,
            stat.size,
            offset,
            sha256,
            state,
            expiry,
            key,
        ],
    )?;
    Ok(())
}

pub(super) const UPLOAD_TTL: u64 = 86400;

fn expiry() -> u64 {
    unixepoch() + UPLOAD_TTL
}

impl Storage {
    pub(in crate::sandbox) fn new(
        profile: IdentityProfile,
        namespace: String,
        path: &Path,
    ) -> io::Result<Self> {
        let storage = Self {
            identity: new_dir(profile.path())?,
            volume: new_dir(path)?,
            profile,
            volume_path: path.canonicalize()?,
            namespace,
            migration: Default::default(),
            index: Default::default(),
        };
        storage.clean_temps()?;
        Ok(storage)
    }

    pub(super) fn open_db(&self, create: bool) -> Result<Option<IndexLease<'_>>> {
        let mut index = self.index.lock().unwrap_or_else(|error| error.into_inner());
        let directory = match self.directory(create) {
            Ok(directory) => directory,
            Err(FsError::NotFound) if !create => return Ok(None),
            Err(error) => return Err(error),
        };
        if create {
            match open_file(&directory, "database", true, true) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(internal(error)),
            }
        } else {
            match directory.symlink_metadata("database") {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(internal(error)),
            }
        }
        let path = self.volume_path.join(".files");
        let opened = owner(&directory)?;
        let current = path.symlink_metadata().map_err(internal)?;
        if !current.is_dir() || (current.dev(), current.ino()) != (opened.dev(), opened.ino()) {
            return Err(internal("managed file directory changed"));
        }
        let database = path.join("database").symlink_metadata().map_err(internal)?;
        if !database.is_file() || database.dev() != opened.dev() {
            return Err(internal(
                "managed file index must be a regular file on the storage filesystem",
            ));
        }
        let file = (database.dev(), database.ino());
        if index.as_ref().is_some_and(|cached| cached.file == file) {
            return Ok(Some(IndexLease(index)));
        }
        // Close any replaced index before opening its replacement.
        *index = None;
        let directory = directory.into_std_file();
        crate::fs::secure_database_files(&directory).map_err(internal)?;
        let mut db = Connection::open_with_flags(
            path.join("database"),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(internal)?;
        db.busy_timeout(Duration::from_millis(3000))
            .map_err(internal)?;
        let journal: String = db
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .map_err(internal)?;
        if journal != "wal" {
            return Err(internal("file index could not enable WAL"));
        }
        db.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;")
            .map_err(internal)?;
        let version: i64 = db
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(internal)?;
        if version != 1 {
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(internal)?;
            let version: i64 = tx
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(internal)?;
            match version {
                0 => {
                    let empty: bool = tx
                        .query_row(
                            "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(internal)?;
                    if !empty {
                        return Err(internal("unrecognized file index database"));
                    }
                    tx.execute_batch(include_str!("schema.sql"))
                        .map_err(internal)?;
                }
                1 => {}
                _ => return Err(internal(format!("unsupported file index schema {version}"))),
            }
            tx.commit().map_err(internal)?;
        }
        crate::fs::secure_database_files(&directory).map_err(internal)?;
        *index = Some(Index {
            file,
            connection: db,
        });
        Ok(Some(IndexLease(index)))
    }

    fn subdirectory(&self, dir: &Dir, name: &str, create: bool) -> io::Result<Dir> {
        if create {
            match rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(0o700)) {
                Ok(()) => sync_dir(dir)?,
                Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let child = open_directory(dir, name, false)?;
        let parent = dir.try_clone()?.into_std_file().metadata()?;
        let fd = child.try_clone()?.into_std_file();
        let metadata = fd.metadata()?;
        if metadata.dev() != parent.dev() {
            return Err(io::Error::other("managed storage crosses filesystems"));
        }
        if metadata.mode() & 0o777 != 0o700 {
            rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(io::Error::from)?;
        }
        if rustix::process::geteuid().is_root() {
            crate::fs::inherit_owner(&fd, &self.identity.try_clone()?.into_std_file().metadata()?)
                .map_err(io::Error::other)?;
        }
        Ok(child)
    }

    pub(super) fn directory(&self, create: bool) -> Result<Dir> {
        self.subdirectory(&self.volume, ".files", create)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::NotFound {
                    FsError::NotFound
                } else {
                    internal(error)
                }
            })
    }

    fn clean_temps(&self) -> io::Result<()> {
        let dir = self
            .subdirectory(&self.volume, ".files", false)
            .and_then(|files| self.subdirectory(&files, ".tmp", false));
        let dir = match dir {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        for entry in dir.entries()? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name.to_str().filter(|name| hex(name, 32)) else {
                continue;
            };
            if let Ok(file) = regular(&dir, id, false)
                && file
                    .metadata()?
                    .modified()?
                    .elapsed()
                    .is_ok_and(|age| age > Duration::from_secs(86400))
                && lock(&file).is_ok()
            {
                match dir.remove_file(id) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    pub(super) fn lookup(db: &Connection, scope: &str, id: &str) -> Result<FileStat> {
        if !hex(id, 32) {
            return Err(FsError::NotFound);
        }
        db.query_row(
            &format!(
                "SELECT {COLUMNS} FROM file WHERE id=?1 AND scope=?2
                AND (state='ready' OR expires_at>unixepoch())"
            ),
            params![id, scope],
            read_stat,
        )
        .optional()
        .map_err(internal)?
        .ok_or(FsError::NotFound)
    }

    pub(super) fn stat(&self, scope: &str, id: &str) -> Result<FileStat> {
        if !hex(id, 32) {
            return Err(FsError::NotFound);
        }
        validate_scope(scope)?;
        let db = self.open_db(false)?.ok_or(FsError::NotFound)?;
        Self::lookup(&db, scope, id)
    }

    pub(super) fn open(&self, scope: &str, id: &str) -> Result<Handle> {
        let stat = self.stat(scope, id)?;
        let file = self.read(&stat)?;
        Ok(Handle {
            stat,
            file: Arc::new(file),
            temp: None,
            attempted: false,
        })
    }

    pub(super) fn read(&self, stat: &FileStat) -> Result<File> {
        let file = regular(&self.directory(false)?, &stat.id, false)?;
        if matches!(stat.state, State::Ready(_))
            && file.metadata().map_err(internal)?.len() != stat.size
        {
            return Err(internal("managed file length changed"));
        }
        Ok(file)
    }

    pub(super) fn lookup_ready(&self, scope: &str, sha256: &str) -> Result<Option<FileStat>> {
        validate_scope(scope)?;
        if !hex(sha256, 64) {
            return Err(invalid("invalid SHA-256"));
        }
        let Some(db) = self.open_db(false)? else {
            return Ok(None);
        };
        let stat = db
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM file WHERE scope=?1
                AND state='ready' AND sha256=?2 ORDER BY created_at DESC, rowid DESC LIMIT 1"
                ),
                params![scope, sha256],
                read_stat,
            )
            .optional()
            .map_err(internal)?;
        let Some(stat) = stat else { return Ok(None) };
        match self.read(&stat) {
            Ok(_) => Ok(Some(stat)),
            Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn prune(db: &mut Connection, dir: &Dir, spec: &CreateSpec) -> Result<()> {
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(internal)?;
        let mut select = tx.prepare(
            "SELECT id,scope FROM file WHERE state='uploading' AND expires_at<=unixepoch()
             ORDER BY CASE WHEN scope=?1 AND idempotency_key=?2 THEN 0 ELSE 1 END, expires_at LIMIT 32",
        ).map_err(internal)?;
        let expired = select
            .query_map(params![spec.scope, spec.idempotency_key], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(internal)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(internal)?;
        drop(select);
        let mut removed = Vec::new();
        for (id, scope) in expired {
            if !hex(&id, 32) {
                return Err(internal("invalid expired managed file ID"));
            }
            let file = match regular(dir, &id, false) {
                Ok(file) => match lock(&file) {
                    Ok(()) => Some(file),
                    Err(FsError::Conflict(_)) => continue,
                    Err(error) => return Err(error),
                },
                Err(FsError::NotFound) => None,
                Err(error) => return Err(error),
            };
            tx.execute(
                "DELETE FROM file WHERE id=?1 AND scope=?2",
                params![id, scope],
            )
            .map_err(internal)?;
            if let Some(file) = file {
                removed.push((id, file));
            }
        }
        tx.commit().map_err(internal)?;
        for (id, _lock) in removed {
            dir.remove_file(&id).map_err(internal)?;
        }
        Ok(())
    }

    pub(super) fn create(&self, spec: CreateSpec) -> Result<Handle> {
        validate(&spec.scope, &spec.name, &spec.media_type, spec.size)?;
        if spec.idempotency_key.as_ref().is_some_and(|key| {
            key.is_empty() || key.len() > 128 || key.chars().any(char::is_control)
        }) {
            return Err(invalid("invalid idempotency key"));
        }
        let dir = self.directory(true)?;
        let mut db = self.open_db(true)?.ok_or(FsError::NotFound)?;
        Self::prune(&mut db, &dir, &spec)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(internal)?;
        if let Some(key) = &spec.idempotency_key {
            let existing = tx
                .query_row(
                    &format!(
                        "SELECT {COLUMNS} FROM file WHERE scope=?1
                    AND idempotency_key=?2 ORDER BY state DESC, created_at DESC LIMIT 1"
                    ),
                    params![spec.scope, key],
                    read_stat,
                )
                .optional()
                .map_err(internal)?;
            if let Some(stat) = existing {
                if matches!(&stat.state, State::Uploading(upload) if upload.expires_at <= unixepoch())
                    || (stat.name.as_str(), stat.media_type.as_str(), stat.size)
                        != (spec.name.as_str(), spec.media_type.as_str(), spec.size)
                {
                    return Err(conflict("idempotency key already used"));
                }
                let file = self.read(&stat)?;
                return Ok(Handle {
                    stat,
                    file: Arc::new(file),
                    temp: None,
                    attempted: false,
                });
            }
        }
        if spec.size != 0 {
            let active: usize = tx
                .query_row(
                    "SELECT count(*) FROM file WHERE state='uploading'",
                    [],
                    |row| row.get(0),
                )
                .map_err(internal)?;
            if active >= 256 {
                return Err(conflict("too many active uploads"));
            }
        }
        let stat = FileStat {
            id: random_id().map_err(|error| internal(error.1))?,
            scope: spec.scope,
            name: spec.name,
            media_type: spec.media_type,
            size: spec.size,
            state: if spec.size == 0 {
                State::Ready(EMPTY_SHA256.into())
            } else {
                State::Uploading(UploadState {
                    offset: 0,
                    expires_at: expiry(),
                })
            },
        };
        let file = owned_file(&dir, &stat.id, &owner(&self.identity)?)?;
        let result = (|| {
            file.sync_all().map_err(internal)?;
            sync_dir(&dir).map_err(internal)?;
            insert(&tx, &stat, spec.idempotency_key.as_deref()).map_err(internal)?;
            tx.commit().map_err(internal)
        })();
        if result.is_err() {
            let _ = dir.remove_file(&stat.id);
        }
        result?;
        Ok(Handle {
            stat,
            file: Arc::new(file),
            temp: None,
            attempted: false,
        })
    }

    pub(super) fn open_temp(&self, spec: TempSpec) -> Result<Handle> {
        validate(&spec.scope, &spec.name, &spec.media_type, spec.max_size)?;
        if spec.expected_size.is_some_and(|size| size > spec.max_size) {
            return Err(invalid("expected size exceeds maximum size"));
        }
        let files = self.directory(true)?;
        let dir = self.subdirectory(&files, ".tmp", true).map_err(internal)?;
        let id = random_id().map_err(|error| internal(error.1))?;
        let file = owned_file(&dir, &id, &owner(&self.identity)?)?;
        let temp = TempFile {
            dir,
            id: id.clone(),
            expected_size: spec.expected_size,
        };
        lock(&file)?;
        Ok(Handle {
            stat: FileStat {
                id,
                scope: spec.scope,
                name: spec.name,
                media_type: spec.media_type,
                size: spec.max_size,
                state: State::Uploading(UploadState {
                    offset: 0,
                    expires_at: expiry(),
                }),
            },
            file: Arc::new(file),
            temp: Some(Arc::new(temp)),
            attempted: false,
        })
    }

    pub(super) fn unlink(&self, scope: &str, id: &str) -> Result<()> {
        self.stat(scope, id)?;
        let dir = match self.directory(false) {
            Ok(dir) => Some(dir),
            Err(FsError::NotFound) => None,
            Err(error) => return Err(error),
        };
        let file = match &dir {
            Some(dir) => match regular(dir, id, false) {
                Ok(file) => {
                    lock(&file)?;
                    Some(file)
                }
                Err(FsError::NotFound) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        let mut db = self.open_db(false)?.ok_or(FsError::NotFound)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(internal)?;
        Self::lookup(&tx, scope, id)?;
        tx.execute(
            "DELETE FROM file WHERE id=?1 AND scope=?2",
            params![id, scope],
        )
        .map_err(internal)?;
        tx.commit().map_err(internal)?;
        if let (Some(dir), Some(_lock)) = (dir, file)
            && let Err(error) = dir.remove_file(id)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(internal(error));
        }
        Ok(())
    }

    pub(super) fn begin_write(
        &self,
        scope: &str,
        id: &str,
        offset: u64,
    ) -> Result<(FileStat, UploadWrite)> {
        let dir = self.directory(false)?;
        let file = regular(&dir, id, true)?;
        lock(&file)?;
        let stat = self.stat(scope, id)?;
        if !matches!(&stat.state, State::Uploading(upload) if upload.offset == offset) {
            return Err(conflict("upload offset does not match"));
        }
        if file.metadata().map_err(internal)?.len() < offset {
            return Err(internal("upload is shorter than the confirmed offset"));
        }
        file.set_len(offset).map_err(internal)?;
        Ok((
            stat,
            UploadWrite {
                file,
                rollback: Some(offset),
            },
        ))
    }

    pub(super) fn complete_write(
        &self,
        mut stat: FileStat,
        mut writer: UploadWrite,
        previous: u64,
        offset: u64,
        mut hash: Sha256,
    ) -> Result<FileStat> {
        stat.state = if offset == stat.size {
            if previous != 0 {
                hash = Sha256::new();
                io::copy(&mut &writer.file, &mut hash).map_err(internal)?;
            }
            State::Ready(format!("{:x}", hash.finalize()))
        } else {
            State::Uploading(UploadState {
                offset,
                expires_at: expiry(),
            })
        };
        let (offset, sha256, state, expiry) = state_columns(&stat);
        writer.file.sync_all().map_err(internal)?;
        let changed = self
            .open_db(false)?
            .ok_or(FsError::NotFound)?
            .execute(
                WRITE,
                params![offset, sha256, state, expiry, stat.id, stat.scope, previous,],
            )
            .map_err(internal)?;
        if changed != 1 {
            return Err(conflict("upload state changed"));
        }
        writer.rollback = None;
        Ok(stat)
    }

    pub(super) fn publish(
        &self,
        stat: &FileStat,
        staging: &Dir,
        name: &str,
        file: &File,
        idempotency_key: Option<&str>,
    ) -> Result<()> {
        let dir = self.directory(false)?;
        let mut db = self.open_db(true)?.ok_or(FsError::NotFound)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(internal)?;
        insert(&tx, stat, idempotency_key).map_err(internal)?;
        file.sync_all().map_err(internal)?;
        rustix::fs::renameat_with(
            staging,
            name,
            &dir,
            &stat.id,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(internal)?;
        let result = (|| {
            sync_dir(&dir).map_err(internal)?;
            sync_dir(staging).map_err(internal)?;
            tx.commit().map_err(internal)
        })();
        if let Err(error) = result {
            if let Err(restore) = rustix::fs::renameat_with(
                &dir,
                &stat.id,
                staging,
                name,
                rustix::fs::RenameFlags::NOREPLACE,
            ) {
                tracing::error!(%restore, id=%stat.id, "could not restore staged file after failed publication");
                let _ = dir.remove_file(&stat.id);
            }
            return Err(error);
        }
        if let Err(error) = rustix::fs::flock(file, FlockOperation::Unlock) {
            tracing::warn!(%error, id=%stat.id, "could not unlock published managed file");
        }
        Ok(())
    }
}
