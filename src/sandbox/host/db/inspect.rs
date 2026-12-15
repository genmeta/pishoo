//! An install may inspect SQLite structure, never initialize the business DB.
//! Only the package knows which application schemas it can read.
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
};

use rusqlite::{
    Connection, OpenFlags,
    hooks::{AuthAction, AuthContext, Authorization},
};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};

use super::{CONNECTIONS, Pool, Pools};
use crate::{Error, Result, package::FileFingerprint as Stamp};

#[derive(Debug, PartialEq, Eq)]
struct Schema {
    version: i32,
    cookie: i64,
    has_objects: bool,
}

fn invalid(reason: &str) -> Error {
    Error::InvalidConfig(format!("managed database inspection: {reason}"))
}

fn stamp(dir: &File, name: &str) -> Result<Option<Stamp>> {
    let metadata = match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(meta) => meta,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(io::Error::from(e).into()),
    };
    #[allow(clippy::unnecessary_cast)]
    let device = metadata.st_dev as u64;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile
        || metadata.st_nlink != 1
        || device != dir.metadata()?.dev()
    {
        return Err(invalid("unsafe SQLite file"));
    }
    Ok(Some(Stamp::from(metadata)))
}

#[derive(Debug, PartialEq, Eq)]
struct Files {
    main: Stamp,
    wal: Option<Stamp>,
}

impl Files {
    fn find(dir: &File, name: &str) -> Result<Option<Self>> {
        let main = stamp(dir, name)?;
        let wal = stamp(dir, &format!("{name}-wal"))?;
        let shm = stamp(dir, &format!("{name}-shm"))?;
        let journal = stamp(dir, &format!("{name}-journal"))?;
        if journal.as_ref().is_some_and(|s| s.size != 0) {
            return Err(invalid("rollback journal needs recovery"));
        }
        let Some(main) = main else {
            return if wal.is_some() || shm.is_some() || journal.is_some() {
                Err(invalid("SQLite sidecars without their database"))
            } else {
                Ok(None)
            };
        };
        if wal.is_none() && shm.is_some() {
            return Err(invalid("WAL missing from shared-memory database"));
        }
        Ok(Some(Self { main, wal }))
    }
}

fn open_source(dir: &File, name: &str) -> Result<Arc<File>> {
    let file = File::from(
        openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    Ok(Arc::new(file))
}

fn copy_file(source: &File, expected: Stamp, to: &Path) -> Result<()> {
    let actual = source.metadata()?;
    if !actual.is_file() || actual.nlink() != 1 || Stamp::from(actual) != expected {
        return Err(invalid("SQLite source replaced"));
    }
    let mut to = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(to)?;
    let mut buffer = vec![0; 64 * 1024];
    let mut offset = 0;
    while offset < expected.size {
        let len = (expected.size - offset).min(buffer.len() as u64) as usize;
        source.read_exact_at(&mut buffer[..len], offset)?;
        to.write_all(&buffer[..len])?;
        offset += len as u64;
    }
    Ok(())
}

fn authorize(context: AuthContext<'_>) -> Authorization {
    let allowed = match context.action {
        AuthAction::Select => true,
        AuthAction::Read {
            table_name: "sqlite_master" | "sqlite_schema",
            ..
        } => context.database_name == Some("main"),
        AuthAction::Pragma {
            pragma_name,
            pragma_value: None,
        } => matches!(
            pragma_name.to_ascii_lowercase().as_str(),
            "user_version" | "schema_version"
        ),
        AuthAction::Pragma { pragma_name, .. } => matches!(
            pragma_name.to_ascii_lowercase().as_str(),
            "table_info"
                | "table_xinfo"
                | "index_list"
                | "index_info"
                | "index_xinfo"
                | "foreign_key_list"
        ),
        _ => false,
    };
    if allowed {
        Authorization::Allow
    } else {
        Authorization::Deny
    }
}

fn inspect_copy(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")?;
    db.authorizer(Some(authorize));
    Ok(db)
}

fn read_schema(path: &Path) -> Result<Schema> {
    let db = inspect_copy(path)?;
    let version = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < 0 {
        return Err(invalid("negative schema version"));
    }
    let mut query = db.prepare("SELECT name FROM main.sqlite_schema")?;
    let mut rows = query.query([])?;
    let mut has_objects = false;
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        if !name.starts_with("sqlite_") {
            has_objects = true;
            break;
        }
    }
    let cookie = db.pragma_query_value(None, "schema_version", |row| row.get(0))?;
    Ok(Schema {
        version,
        cookie,
        has_objects,
    })
}

impl Pool {
    fn reader(&self, dir: &File, name: &str) -> Result<Arc<File>> {
        let mut state = self.state.lock().unwrap();
        if state.stopping.is_cancelled() {
            return Err(invalid("volume is stopping"));
        }
        if let Some(file) = state.readers.get(name) {
            if !name.ends_with("-wal") || file.metadata()?.nlink() != 0 {
                return Ok(file.clone());
            }
            // A cancelled drain can close the last SQLite connection before
            // the invocation exits. SQLite unlinks the checkpointed WAL. It
            // is safe to release only this detached handle, never the main
            // file or a WAL that still has a directory entry.
            state.readers.remove(name);
        }
        let file = open_source(dir, name)?;
        if !state.idle.is_empty() {
            state.readers.insert(name.to_owned(), file.clone());
        }
        Ok(file)
    }

    // A SQLite read transaction, including online backup, can update WAL
    // read marks in the original -shm. Reserve every checkout without waiting,
    // copy a stable main/WAL pair and let SQLite rebuild the index in private.
    fn snapshot(self: &Arc<Self>, dir: &File, name: &str, files: &Files, to: &Path) -> Result<()> {
        let _permits = self
            .permits
            .clone()
            .try_acquire_many_owned(CONNECTIONS as u32)
            .map_err(|_| invalid("database in use"))?;
        self.verify_source()?;
        let _active = {
            let state = self.state.lock().unwrap();
            if state.stopping.is_cancelled() || (state.idle.is_empty() && !self.active.is_empty()) {
                return Err(invalid("volume is busy"));
            }
            self.active.token()
        };
        for (suffix, expected) in [("", Some(files.main)), ("-wal", files.wal)] {
            let Some(expected) = expected else { continue };
            let file = self.reader(dir, &format!("{name}{suffix}"))?;
            copy_file(
                &file,
                expected,
                &to.with_file_name(format!("database{suffix}")),
            )?;
        }
        let after = Files::find(dir, name)?.ok_or_else(|| invalid("database disappeared"))?;
        if *files != after {
            return Err(invalid("database changed during snapshot"));
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Source {
    directory: super::Directory,
    name: &'static str,
    files: Files,
}

impl Source {
    fn find(dir: &File, legacy_profile: bool) -> Result<Option<Self>> {
        let (name, files) = if let Some(files) = Files::find(dir, "database")? {
            ("database", files)
        } else if legacy_profile && let Some(files) = Files::find(dir, "profile.db")? {
            ("profile.db", files)
        } else {
            return Ok(None);
        };
        let meta = dir.metadata()?;
        Ok(Some(Self {
            directory: (meta.dev(), meta.ino()),
            name,
            files,
        }))
    }

    fn schema(&self, pools: &Pools, dir: &File, path: &Path) -> Result<Schema> {
        let pool = pools.get(&path.canonicalize()?)?;
        if pool.directory != self.directory {
            return Err(invalid("volume replaced"));
        }
        let private = tempfile::Builder::new()
            .prefix("pishoo-inspect-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let copy = private.path().canonicalize()?.join("database");
        pool.snapshot(dir, self.name, &self.files, &copy)?;
        read_schema(&copy)
    }
}

/// A host-verified physical source, not a claim that an application can
/// migrate its schema. Absence and an existing version-zero DB are distinct.
pub(crate) struct StorageCheck {
    legacy_profile: bool,
    observed: Option<(Source, Schema)>,
}

impl StorageCheck {
    fn locate(
        pools: &Pools,
        root: &File,
        profile: &crate::identity::IdentityProfile,
        id: &str,
        legacy_profile: bool,
    ) -> Result<Option<(Source, File, std::path::PathBuf)>> {
        let path = crate::package::lib_data_path(profile, id);
        let relative = path
            .strip_prefix(profile.path())
            .ok()
            .and_then(Path::to_str)
            .ok_or_else(|| invalid("invalid volume path"))?;
        let dir = match crate::package::resource_directory(root, relative, false) {
            Ok(dir) => dir,
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                pools.check_missing(&profile.path().canonicalize()?.join(relative))?;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let source = Source::find(&dir, legacy_profile)?;
        if source.as_ref().is_none_or(|s| s.name != "database") {
            pools.get(&path.canonicalize()?)?.verify_source()?;
        }
        Ok(source.map(|source| (source, dir, path)))
    }

    pub(in crate::sandbox) fn capture(
        pools: &Pools,
        root: &File,
        profile: &crate::identity::IdentityProfile,
        id: &str,
        legacy_profile: bool,
    ) -> Result<Self> {
        let observed = match Self::locate(pools, root, profile, id, legacy_profile)? {
            Some((source, dir, path)) => {
                let schema = source.schema(pools, &dir, &path)?;
                Some((source, schema))
            }
            None => None,
        };
        Ok(Self {
            legacy_profile,
            observed,
        })
    }

    pub(crate) fn recheck(
        &self,
        runtime: &crate::WasmRuntime,
        root: &File,
        profile: &crate::identity::IdentityProfile,
        id: &str,
    ) -> Result<()> {
        let current = Self::locate(&runtime.volumes, root, profile, id, self.legacy_profile)?;
        match (&self.observed, current) {
            (None, None) => Ok(()),
            (Some((previous, schema)), Some((source, dir, path)))
                if previous.directory == source.directory
                    && previous.name == source.name
                    && previous.files.main.inode == source.files.main.inode =>
            {
                // A normal row write can change the file or WAL. Re-inspect
                // the schema instead of rejecting all changes to the data.
                if previous == &source || schema == &source.schema(&runtime.volumes, &dir, &path)? {
                    Ok(())
                } else {
                    Err(invalid("schema changed since preflight"))
                }
            }
            _ => Err(invalid("database source changed since preflight")),
        }
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/sandbox/host/inspect.rs"]
mod tests;
