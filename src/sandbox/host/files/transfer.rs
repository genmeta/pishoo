//! Bounded reads and writes over WASI streams.
use super::*;
use bytes::Bytes;
use std::os::unix::fs::FileExt;
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream};

const CHUNK: usize = 64 * 1024;

impl Handle {
    pub(super) async fn refresh(&mut self, storage: Arc<Storage>) -> Result<FileStat> {
        if self.temp.is_none() && matches!(self.stat.state, State::Uploading(_)) {
            let id = self.stat.id.clone();
            let scope = self.stat.scope.clone();
            self.stat = blocking(move || storage.stat(&scope, &id)).await?;
        }
        Ok(self.stat.clone())
    }

    pub(super) async fn splice_in(
        &mut self,
        storage: Arc<Storage>,
        stream: &mut DynInputStream,
        offset: u64,
    ) -> Result<FileStat> {
        let (mut stat, writer, limit) = if let Some(temp) = &self.temp {
            if offset != 0 {
                return Err(invalid("temporary upload must start at zero"));
            }
            if self.attempted {
                return Err(conflict("temporary upload already attempted"));
            }
            self.attempted = true;
            let file = self.file.try_clone().map_err(internal)?;
            (
                self.stat.clone(),
                UploadWrite {
                    file,
                    rollback: Some(0),
                },
                temp.expected_size.unwrap_or(self.stat.size),
            )
        } else {
            let id = self.stat.id.clone();
            let scope = self.stat.scope.clone();
            let backing = storage.clone();
            let (stat, writer) = blocking(move || backing.begin_write(&scope, &id, offset)).await?;
            let limit = stat.size;
            (stat, writer, limit)
        };
        let (mut writer, end, hash) = transfer_in(stream, writer, offset, limit).await?;
        if let Some(temp) = &self.temp {
            if temp.expected_size.is_some_and(|expected| end != expected) {
                return Err(invalid("upload shorter than expected size"));
            }
            stat.size = end;
            stat.state = State::Ready(format!("{:x}", hash.finalize()));
            writer.rollback = None;
        } else {
            stat =
                blocking(move || storage.complete_write(stat, writer, offset, end, hash)).await?;
        }
        self.stat = stat.clone();
        Ok(stat)
    }
}

async fn transfer_in(
    stream: &mut DynInputStream,
    mut writer: UploadWrite,
    mut offset: u64,
    limit: u64,
) -> Result<(UploadWrite, u64, Sha256)> {
    let mut hash = Sha256::new();
    loop {
        stream.ready().await;
        let chunk = match stream.read(CHUNK) {
            Ok(chunk) if chunk.is_empty() => continue,
            Ok(chunk) => chunk,
            Err(StreamError::Closed) => return Ok((writer, offset, hash)),
            Err(error) => return Err(stream_error(error)),
        };
        let end = offset + chunk.len() as u64;
        if end > limit {
            return Err(FsError::TooLarge);
        }
        hash.update(&chunk);
        writer = blocking(move || {
            writer.file.write_all_at(&chunk, offset).map_err(internal)?;
            Ok(writer)
        })
        .await?;
        offset = end;
    }
}

pub(super) async fn transfer_out(
    file: Arc<File>,
    stream: &mut DynOutputStream,
    mut offset: u64,
    length: u64,
) -> Result<u64> {
    let end = offset + length;
    while offset < end {
        stream.ready().await;
        let budget = stream
            .check_write()
            .map_err(stream_error)?
            .min(CHUNK)
            .min((end - offset) as usize);
        if budget == 0 {
            continue;
        }
        let file = file.clone();
        let chunk = blocking(move || {
            let mut bytes = vec![0; budget];
            let n = file.read_at(&mut bytes, offset).map_err(internal)?;
            if n == 0 {
                return Err(internal("unexpected EOF on backing file"));
            }
            bytes.truncate(n);
            Ok(Bytes::from(bytes))
        })
        .await?;
        offset += chunk.len() as u64;
        stream.write(chunk).map_err(stream_error)?;
    }
    stream.flush().map_err(stream_error)?;
    stream.ready().await;
    stream.check_write().map_err(stream_error)?;
    Ok(length)
}
