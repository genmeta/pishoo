//! File capabilities rooted in the executing Lib's managed storage.
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use cap_std::fs::Dir;
use rustix::fs::{FlockOperation, Mode, OFlags};
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex, OwnedSemaphorePermit};
use wasmtime::component::Resource;
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, StreamError};

use super::{
    StoreData,
    bindings::pishoo::host::fs::{
        self, CreateSpec, Digest, DigestAlgorithm, FileStat, FsError, State, TempSpec, UploadState,
    },
};
use crate::{
    file::{open_directory, open_file, random_id, valid_filename},
    identity::IdentityProfile,
};

pub(super) mod migration;
mod store;
mod transfer;

#[cfg(test)]
use store::EMPTY_SHA256;
pub(in crate::sandbox) use store::Storage;
use transfer::transfer_out;

type Result<T> = std::result::Result<T, FsError>;
const LIMIT: u64 = 1024 * 1024 * 1024;
pub struct FileHandle {
    handle: Arc<Mutex<Handle>>,
    _permit: OwnedSemaphorePermit,
}

struct Handle {
    stat: FileStat,
    file: Arc<File>,
    temp: Option<Arc<TempFile>>,
    attempted: bool,
}

struct TempFile {
    dir: Dir,
    id: String,
    expected_size: Option<u64>,
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Err(error) = self.dir.remove_file(&self.id)
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(%error, "could not remove uncommitted managed file");
        }
    }
}

// Own the write lock and rollback together. A cancelled blocking write still
// holds both until its worker returns, so it cannot append after rollback.
struct UploadWrite {
    file: File,
    rollback: Option<u64>,
}

impl Drop for UploadWrite {
    fn drop(&mut self) {
        if let Some(offset) = self.rollback
            && let Err(error) = self.file.set_len(offset)
        {
            tracing::error!(%error, "could not restore confirmed upload offset");
        }
    }
}

fn internal(error: impl std::fmt::Display) -> FsError {
    FsError::IoError(error.to_string())
}

fn invalid(message: &str) -> FsError {
    FsError::Invalid(message.to_owned())
}

fn conflict(message: &str) -> FsError {
    FsError::Conflict(message.to_owned())
}

fn stream_error(error: StreamError) -> FsError {
    match error {
        StreamError::Closed => internal("stream closed"),
        error => internal(error),
    }
}

async fn blocking<T: Send + 'static>(
    run: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(run).await.map_err(internal)?
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate(scope: &str, name: &str, media: &str, size: u64) -> Result<()> {
    if size > LIMIT {
        return Err(FsError::TooLarge);
    }
    validate_scope(scope)?;
    if !valid_filename(name)
        || media.len() > 127
        || !media.contains('/')
        || !media
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return Err(invalid("invalid managed file metadata"));
    }
    Ok(())
}

fn validate_scope(scope: &str) -> Result<()> {
    if scope.len() > 4096 || scope.chars().any(char::is_control) {
        return Err(invalid("invalid managed file scope"));
    }
    Ok(())
}

fn new_dir(path: &Path) -> io::Result<Dir> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(Dir::from_std_file(File::from(fd)))
}

fn owner(dir: &Dir) -> Result<std::fs::Metadata> {
    dir.try_clone()
        .and_then(|dir| dir.into_std_file().metadata())
        .map_err(internal)
}

fn owned_file(dir: &Dir, name: &str, owner: &std::fs::Metadata) -> Result<File> {
    let file = open_file(dir, name, true, true).map_err(internal)?;
    if let Err(error) = crate::fs::inherit_owner(&file, owner) {
        let _ = dir.remove_file(name);
        return Err(internal(error));
    }
    Ok(file)
}

fn regular(dir: &Dir, id: &str, writable: bool) -> Result<File> {
    let file = open_file(dir, id, writable, false).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            FsError::NotFound
        } else {
            internal(error)
        }
    })?;
    if file.metadata().map_err(internal)?.nlink() != 1 {
        return Err(internal("managed file has multiple links"));
    }
    Ok(file)
}

fn lock(file: &File) -> Result<()> {
    rustix::fs::flock(file, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
        if error == rustix::io::Errno::WOULDBLOCK {
            conflict("concurrent write on file")
        } else {
            internal(error)
        }
    })
}

fn sync_dir(dir: &Dir) -> io::Result<()> {
    dir.try_clone()?.into_std_file().sync_all()
}

#[cfg(test)]
#[path = "../../../tests/unit/sandbox/host/files.rs"]
mod tests;

fn unixepoch() -> u64 {
    std::time::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_secs()
}

impl StoreData {
    fn files(&self) -> Result<Arc<Storage>> {
        self.files
            .clone()
            .ok_or_else(|| invalid("no managed Lib volume"))
    }

    async fn file_handle(
        &mut self,
        open: impl FnOnce(Arc<Storage>) -> Result<Handle> + Send + 'static,
    ) -> Result<Resource<FileHandle>> {
        let permit = self
            .file_handles
            .clone()
            .try_acquire_owned()
            .map_err(|_| internal("too many open files"))?;
        let storage = self.files()?;
        let handle = blocking(move || open(storage)).await?;
        self.table
            .push(FileHandle {
                handle: Arc::new(Mutex::new(handle)),
                _permit: permit,
            })
            .map_err(internal)
    }
}

impl fs::Host for StoreData {
    async fn open(&mut self, scope: String, id: String) -> Result<Resource<FileHandle>> {
        self.file_handle(move |storage| storage.open(&scope, &id))
            .await
    }

    async fn create(&mut self, spec: CreateSpec) -> Result<Resource<FileHandle>> {
        self.file_handle(move |storage| storage.create(spec)).await
    }

    async fn open_temp(&mut self, spec: TempSpec) -> Result<Resource<FileHandle>> {
        self.file_handle(move |storage| storage.open_temp(spec))
            .await
    }

    async fn stat(&mut self, scope: String, id: String) -> Result<FileStat> {
        let storage = self.files()?;
        blocking(move || storage.stat(&scope, &id)).await
    }

    async fn lookup_ready(&mut self, scope: String, sha256: String) -> Result<Option<FileStat>> {
        let storage = self.files()?;
        blocking(move || storage.lookup_ready(&scope, &sha256)).await
    }

    async fn unlink(&mut self, scope: String, id: String) -> Result<()> {
        let storage = self.files()?;
        blocking(move || storage.unlink(&scope, &id)).await
    }
}

impl fs::HostFile for StoreData {
    async fn stat(&mut self, file: Resource<FileHandle>) -> Result<FileStat> {
        let handle = self.table.get(&file).map_err(internal)?.handle.clone();
        handle.lock().await.refresh(self.files()?).await
    }

    async fn splice_in(
        &mut self,
        file: Resource<FileHandle>,
        src: Resource<DynInputStream>,
        offset: u64,
    ) -> Result<FileStat> {
        let handle = self.table.get(&file).map_err(internal)?.handle.clone();
        let storage = self.files()?;
        let stream = self.table.get_mut(&src).map_err(internal)?;
        handle.lock().await.splice_in(storage, stream, offset).await
    }

    async fn splice_out(
        &mut self,
        file: Resource<FileHandle>,
        dst: Resource<DynOutputStream>,
        offset: u64,
        len: u64,
    ) -> Result<u64> {
        let handle = self.table.get(&file).map_err(internal)?.handle.clone();
        let mut handle = handle.lock().await;
        let stat = handle.refresh(self.files()?).await?;
        if !matches!(stat.state, State::Ready(_)) {
            return Err(conflict("upload incomplete"));
        }
        if offset > stat.size || len > stat.size - offset {
            return Err(invalid("file range out of bounds"));
        }
        if len == 0 {
            return Ok(0);
        }
        let stream = self.table.get_mut(&dst).map_err(internal)?;
        transfer_out(handle.file.clone(), stream, offset, len).await
    }

    async fn commit(&mut self, file: Resource<FileHandle>) -> Result<FileStat> {
        let handle = self.table.get(&file).map_err(internal)?.handle.clone();
        let mut handle = handle.lock().await;
        let temp = handle
            .temp
            .clone()
            .ok_or_else(|| invalid("not an uncommitted temporary file"))?;
        if !matches!(handle.stat.state, State::Ready(_)) {
            return Err(invalid("temporary upload incomplete"));
        }
        let stat = handle.stat.clone();
        let backing = handle.file.clone();
        let storage = self.files()?;
        blocking(move || storage.publish(&stat, &temp.dir, &temp.id, &backing, None)).await?;
        handle.temp = None;
        Ok(handle.stat.clone())
    }

    async fn digest(
        &mut self,
        file: Resource<FileHandle>,
        algorithm: DigestAlgorithm,
    ) -> Result<Digest> {
        let handle = self.table.get(&file).map_err(internal)?.handle.clone();
        let mut handle = handle.lock().await;
        let stat = handle.refresh(self.files()?).await?;
        let State::Ready(sha256) = stat.state else {
            return Err(conflict("upload incomplete"));
        };
        let hex = match algorithm {
            DigestAlgorithm::Sha256 => sha256,
            DigestAlgorithm::Blake3 => {
                let file = handle.file.clone();
                blocking(move || {
                    let mut hash = blake3::Hasher::new();
                    let mut reader = &*file;
                    std::io::Seek::rewind(&mut reader).map_err(internal)?;
                    io::copy(&mut reader, &mut hash).map_err(internal)?;
                    Ok(hash.finalize().to_hex().to_string())
                })
                .await?
            }
        };
        Ok(Digest { algorithm, hex })
    }

    async fn drop(&mut self, handle: Resource<FileHandle>) -> wasmtime::Result<()> {
        self.table.delete(handle)?;
        Ok(())
    }
}
