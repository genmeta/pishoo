//! One-time transfer of locally held files from the released business volumes.
use super::store::{UPLOAD_TTL, state_columns};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{io::Write, time::Duration};

use super::*;
use crate::{Error, Result, file::valid_directory};

const MESSAGE: &str = "std/comm/message";
const GROUP: &str = "std/comm/group";
const PROFILE: &str = "std/profile";
const ATTACHMENT: &str = "application/vnd.pishoo.file+json";

fn migration_error(error: impl std::fmt::Display) -> Error {
    Error::InvalidConfig(format!("legacy file migration: {error}"))
}

fn file_error(error: FsError) -> Error {
    Error::InvalidConfig(format!("legacy file migration: {error:?}"))
}

impl Storage {
    pub(in crate::sandbox) async fn migrate(
        self: &Arc<Self>,
        subject: &str,
        admission: Arc<crate::sandbox::Admission>,
    ) -> Result<()> {
        if !matches!(self.namespace.as_str(), MESSAGE | GROUP | PROFILE) {
            return Ok(());
        }
        self.migration
            .get_or_try_init(|| async {
                let storage = self.clone();
                let subject = subject.to_owned();
                tokio::task::spawn_blocking(move || {
                    let _admission = admission;
                    storage.migrate_released(&subject)
                })
                .await?
            })
            .await?;
        Ok(())
    }

    fn migrate_released(&self, subject: &str) -> Result<()> {
        let identity = open_directory(&self.identity, ".", false)?.into_std_file();
        rustix::fs::flock(&identity, FlockOperation::LockExclusive).map_err(io::Error::from)?;
        match self.namespace.as_str() {
            MESSAGE => message(self, subject),
            PROFILE | GROUP => avatars(self),
            _ => Ok(()),
        }
    }

    // Publish content before references to it. The stable ID makes an
    // interrupted import retryable without creating additional file rows.
    fn import(
        &self,
        mut source: File,
        mut meta: FileStat,
        expected: Option<(&str, bool)>,
    ) -> Result<FileStat> {
        validate(&meta.scope, &meta.name, &meta.media_type, meta.size).map_err(file_error)?;
        if source.metadata()?.len() != meta.size {
            return Err(migration_error(format!("size mismatch for {}", meta.name)));
        }
        let sync = self.directory(true).map_err(file_error)?;
        let temporary = format!(
            ".import-{}",
            random_id().map_err(|(_, error)| migration_error(error))?
        );
        let mut destination = owned_file(
            &sync,
            &temporary,
            &owner(&self.identity).map_err(file_error)?,
        )
        .map_err(file_error)?;
        let _cleanup = scopeguard::guard((), |_| {
            let _ = sync.remove_file(&temporary);
        });

        let mut sha256 = Sha256::new();
        let mut blake3 = expected
            .filter(|(_, blake3)| *blake3)
            .map(|_| blake3::Hasher::new());
        let mut bytes = [0; 64 * 1024];
        let mut size = 0;
        loop {
            let length = source.read(&mut bytes)?;
            if length == 0 {
                break;
            }
            size += length as u64;
            if size > meta.size {
                return Err(migration_error("legacy file grew during copy"));
            }
            sha256.update(&bytes[..length]);
            if let Some(blake3) = &mut blake3 {
                blake3.update(&bytes[..length]);
            }
            destination.write_all(&bytes[..length])?;
        }
        let sha256 = format!("{:x}", sha256.finalize());
        let actual = blake3.map(|hash| hash.finalize().to_hex().to_string());
        if size != meta.size
            || expected.is_some_and(|(digest, _)| actual.as_deref().unwrap_or(&sha256) != digest)
        {
            return Err(migration_error(format!(
                "checksum mismatch for {}",
                meta.name
            )));
        }
        meta.state = State::Ready(sha256.clone());

        let db = self
            .open_db(true)
            .map_err(file_error)?
            .ok_or_else(|| file_error(FsError::NotFound))?;
        match Self::lookup(&db, &meta.scope, &meta.id) {
            Ok(existing) => {
                if !matches!(&existing.state, State::Ready(digest) if digest == &sha256)
                    || existing.size != meta.size
                    || existing.scope != meta.scope
                    || existing.name != meta.name
                    || existing.media_type != meta.media_type
                {
                    return Err(migration_error(
                        "existing managed ID has different metadata",
                    ));
                }
                let mut hash = Sha256::new();
                io::copy(&mut self.read(&existing).map_err(file_error)?, &mut hash)?;
                if sha256 != format!("{:x}", hash.finalize()) {
                    return Err(migration_error(
                        "existing managed file has a different checksum",
                    ));
                }
            }
            Err(FsError::NotFound) => {
                drop(db);
                self.publish(&meta, &sync, &temporary, &destination, None)
                    .map_err(file_error)?;
            }
            Err(error) => return Err(file_error(error)),
        }
        Ok(meta)
    }

    fn import_partial(&self, mut source: File, stat: FileStat, key: &str) -> Result<()> {
        validate(&stat.scope, &stat.name, &stat.media_type, stat.size).map_err(file_error)?;
        let (offset, _, _, _) = state_columns(&stat);
        if source.metadata()?.len() != offset {
            return Err(migration_error(format!(
                "upload length differs for {}",
                stat.id
            )));
        }
        let db = self
            .open_db(true)
            .map_err(file_error)?
            .ok_or_else(|| file_error(FsError::NotFound))?;
        match Self::lookup(&db, &stat.scope, &stat.id) {
            Ok(existing) => {
                let original_key: Option<String> = db.query_row(
                    "SELECT idempotency_key FROM file WHERE id=?1",
                    [&stat.id],
                    |row| row.get(0),
                )?;
                if state_columns(&existing) != state_columns(&stat)
                    || existing.name != stat.name
                    || existing.media_type != stat.media_type
                    || existing.size != stat.size
                    || original_key.as_deref() != Some(key)
                {
                    return Err(migration_error(
                        "existing managed upload has different metadata",
                    ));
                }
                return Ok(());
            }
            Err(FsError::NotFound) => {}
            Err(error) => return Err(file_error(error)),
        }
        let directory = self.directory(true).map_err(file_error)?;
        let temporary = format!(
            ".import-{}",
            random_id().map_err(|(_, error)| migration_error(error))?
        );
        let mut destination = owned_file(
            &directory,
            &temporary,
            &owner(&self.identity).map_err(file_error)?,
        )
        .map_err(file_error)?;
        let _cleanup = scopeguard::guard((), |_| {
            let _ = directory.remove_file(&temporary);
        });
        if io::copy(&mut source, &mut destination)? != offset {
            return Err(migration_error(format!(
                "upload length changed for {}",
                stat.id
            )));
        }
        drop(db);
        self.publish(&stat, &directory, &temporary, &destination, Some(key))
            .map_err(file_error)
    }
}

fn database(path: &Path, flags: OpenFlags) -> Result<Option<Connection>> {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.file_type().is_file() => {}
        Ok(_) => return Err(migration_error("expected a regular business database")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let parent = path.parent().unwrap().canonicalize()?;
    let db = Connection::open_with_flags(
        parent.join(path.file_name().unwrap()),
        flags | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_secs(3))?;
    Ok(Some(db))
}

fn has_table(db: &Connection, name: &str) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
        [name],
        |row| row.get(0),
    )
}

fn optional_directory(parent: &Dir, name: &str) -> Result<Option<Dir>> {
    match open_directory(parent, name, false) {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn archive(storage: &Storage) -> Result<()> {
    let backup = open_directory(&storage.volume, ".legacy-backup", true)?;
    crate::fs::inherit_owner(
        &backup.try_clone()?.into_std_file(),
        &owner(&storage.identity).map_err(file_error)?,
    )?;
    if backup.symlink_metadata(".file").is_ok() {
        return Err(migration_error("legacy attachment archive already exists"));
    }
    storage.volume.rename(".file", &backup, ".file")?;
    backup.open(".")?.sync_all()?;
    storage.volume.open(".")?.sync_all()?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct LegacyAttachment {
    version: u8,
    name: String,
    #[serde(rename = "type")]
    media_type: String,
    size: u64,
    day: String,
    blake3: String,
    #[serde(default)]
    source_id: Option<String>,
}

type OldMessage = (i64, String, String, String, String, String);

fn message(storage: &Storage, subject: &str) -> Result<()> {
    let legacy = optional_directory(&storage.volume, ".file")?;
    let Some(mut db) = database(
        &storage.volume_path.join("database"),
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?
    else {
        return Ok(());
    };
    let version: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != 8 || !has_table(&db, "chat_messages")? {
        return Ok(());
    }

    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut select = tx.prepare(
        "SELECT id, contact_name, contact_subject, speaker, content, state FROM chat_messages
         WHERE media_type=?1 AND CASE WHEN json_valid(content) THEN json_extract(content,'$.sha256') IS NULL ELSE 1 END
         ORDER BY id",
    )?;
    let messages = select
        .query_map([ATTACHMENT], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<OldMessage>>>()?;
    drop(select);
    let legacy_index = if legacy.is_some() {
        database(
            &storage.volume_path.join(".file/database"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?
    } else {
        None
    };
    for (row, conversation, sid, speaker, content, state) in messages {
        let attachment: LegacyAttachment = serde_json::from_str(&content)
            .map_err(|error| migration_error(format!("message {row}: {error}")))?;
        if !hex(&attachment.blake3, 64)
            || !hex(&sid, 64)
            || !valid_filename(&attachment.name)
            || !matches!(attachment.version, 1 | 2)
            || (attachment.version == 2
                && attachment
                    .source_id
                    .as_deref()
                    .is_none_or(|id| !hex(id, 32)))
        {
            return Err(migration_error(format!(
                "invalid attachment in message {row}"
            )));
        }
        let local = storage.profile.name();
        let remote_reference =
            state == "received" || (conversation.contains("~#") && speaker != local);
        let Some(legacy) = legacy.as_ref() else {
            if remote_reference {
                continue;
            }
            return Err(migration_error(format!(
                "no local attachment directory for message {row}"
            )));
        };
        let scope = format!("{conversation}@{sid}");
        let (source, original_id) = if attachment.version == 1 {
            let peer = if speaker == local || !conversation.contains("~#") {
                &conversation
            } else {
                &speaker
            };
            let file = match legacy_body(legacy, peer, &attachment) {
                Ok(file) => file,
                Err(Error::Io(error))
                    if remote_reference && error.kind() == io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            (file, None)
        } else {
            let Some(id) = source_id(&tx, row, &speaker, local, &attachment)? else {
                if remote_reference {
                    continue;
                }
                return Err(migration_error(format!(
                    "message {row} has no completed local attachment"
                )));
            };
            let record = native_record(&tx, &id)?.or(legacy_index
                .as_ref()
                .map(|db| native_record(db, &id))
                .transpose()?
                .flatten());
            let Some(record) = record else {
                if remote_reference {
                    continue;
                }
                return Err(migration_error(format!(
                    "no complete native attachment {id} for message {row}"
                )));
            };
            if record.media_type != attachment.media_type
                || record.name != attachment.name
                || record.size != attachment.size
                || record.digest != attachment.blake3
            {
                return Err(migration_error(format!(
                    "native attachment metadata differs for message {row}"
                )));
            }
            let file = record.open(legacy, &id)?;
            (file, Some(id))
        };
        let id = original_id
            .unwrap_or_else(|| stable_id(&[MESSAGE, &scope, &row.to_string(), &attachment.blake3]));
        let meta = storage.import(
            source,
            FileStat {
                id,
                scope,
                name: attachment.name,
                media_type: attachment.media_type,
                size: attachment.size,
                state: State::Uploading(UploadState {
                    offset: 0,
                    expires_at: 0,
                }),
            },
            Some((&attachment.blake3, true)),
        )?;
        let State::Ready(sha256) = &meta.state else {
            return Err(migration_error("import did not produce a ready file"));
        };
        let converted = serde_json::json!({
            "file_id":meta.id, "name":meta.name, "media_type":meta.media_type, "size":meta.size,
            "sha256":sha256, "source":local, "source_sid":subject, "released_wire":content,
        });
        tx.execute(
            "UPDATE chat_messages SET content=?1 WHERE id=?2",
            params![converted.to_string(), row],
        )?;
    }
    if let Some(directory) = legacy.as_ref() {
        import_uploads(storage, &tx, directory, subject)?;
    }
    tx.commit()?;
    if legacy.is_some() {
        archive(storage)?;
    }
    Ok(())
}

fn source_id(
    db: &Connection,
    row: i64,
    speaker: &str,
    local: &str,
    attachment: &LegacyAttachment,
) -> Result<Option<String>> {
    let cached = if has_table(db, "attachment_downloads")? {
        db.query_row(
            "SELECT file_id FROM attachment_downloads WHERE message_index=?1 AND adopted_at IS NOT NULL",
            [row], |row| row.get::<_, Option<String>>(0),
        ).optional()?.flatten()
    } else {
        None
    };
    let id = cached.as_deref().or_else(|| {
        (speaker == local)
            .then_some(attachment.source_id.as_deref())
            .flatten()
    });
    id.map(|value| {
        hex(value, 32).then(|| value.to_owned()).ok_or_else(|| {
            migration_error(format!("invalid local attachment ID for message {row}"))
        })
    })
    .transpose()
}

fn import_uploads(
    storage: &Storage,
    db: &Connection,
    directory: &Dir,
    subject: &str,
) -> Result<()> {
    if !has_table(db, "attachment_uploads")? || !has_table(db, "native_files")? {
        return Ok(());
    }
    let mut select = db.prepare(
        "SELECT u.request_id,u.peer,u.peer_hash,f.id,f.directory,f.name,f.media_type,
                f.size,f.offset,f.created_at,f.storage_name
         FROM attachment_uploads u JOIN native_files f ON f.id=u.file_id
         WHERE u.owner_name=?1 AND u.owner_hash=?2 AND u.cancelled_at IS NULL
           AND f.offset<f.size AND f.created_at+?3>unixepoch()",
    )?;
    let mut uploads = select.query(params![storage.profile.name(), subject, UPLOAD_TTL])?;
    while let Some(row) = uploads.next()? {
        let key: String = row.get(0)?;
        let peer: String = row.get(1)?;
        let bound: String = row.get(2)?;
        let id: String = row.get(3)?;
        if !hex(&bound, 64) || !hex(&id, 32) {
            return Err(migration_error("invalid released upload binding"));
        }
        let record = NativeRecord {
            directory: row.get(4)?,
            name: row.get(5)?,
            media_type: row.get(6)?,
            size: row.get(7)?,
            digest: String::new(),
            storage_name: row.get(10)?,
        };
        let file = record.open(directory, &id)?;
        storage.import_partial(
            file,
            FileStat {
                id,
                scope: format!("{peer}@{bound}"),
                name: record.name,
                media_type: record.media_type,
                size: record.size,
                state: State::Uploading(UploadState {
                    offset: row.get(8)?,
                    expires_at: row.get::<_, u64>(9)?.saturating_add(UPLOAD_TTL),
                }),
            },
            &key,
        )?;
    }
    Ok(())
}

struct NativeRecord {
    directory: String,
    name: String,
    media_type: String,
    size: u64,
    digest: String,
    storage_name: Option<String>,
}

impl NativeRecord {
    fn open(&self, root: &Dir, id: &str) -> Result<File> {
        if !valid_directory(&self.directory)
            || self
                .storage_name
                .as_deref()
                .is_some_and(|name| !valid_filename(name))
        {
            return Err(migration_error("invalid native attachment path"));
        }
        let directory = open_directory(root, &self.directory, false)?;
        if let Some(name) = &self.storage_name {
            regular(&directory, name, false).map_err(file_error)
        } else {
            let directory = open_directory(&directory, id, false)?;
            regular(&directory, "content", false).map_err(file_error)
        }
    }
}

fn native_record(db: &Connection, id: &str) -> Result<Option<NativeRecord>> {
    if !has_table(db, "native_files")? {
        return Ok(None);
    }
    Ok(db
        .query_row(
            "SELECT directory,name,media_type,size,digest,storage_name FROM native_files
         WHERE id=? AND offset=size AND digest IS NOT NULL",
            [id],
            |row| {
                Ok(NativeRecord {
                    directory: row.get(0)?,
                    name: row.get(1)?,
                    media_type: row.get(2)?,
                    size: row.get(3)?,
                    digest: row.get(4)?,
                    storage_name: row.get(5)?,
                })
            },
        )
        .optional()?)
}

fn legacy_body(legacy: &Dir, peer: &str, attachment: &LegacyAttachment) -> Result<File> {
    if !valid_filename(peer) || !valid_filename(&attachment.day) {
        return Err(migration_error("invalid legacy attachment directory"));
    }
    let dir = open_directory(legacy, &format!("{peer}/{}", attachment.day), false)?;
    let name = if dir.symlink_metadata(&attachment.blake3).is_ok() {
        &attachment.blake3
    } else {
        &attachment.name
    };
    if dir.symlink_metadata(name)?.is_dir() {
        let body = open_directory(&dir, name, false)?;
        let reader = regular(&body, "complete.json", false).map_err(file_error)?;
        let marker: serde_json::Value =
            serde_json::from_reader(reader.take(4096)).map_err(migration_error)?;
        if marker["size"] != attachment.size {
            return Err(migration_error("legacy attachment was not completed"));
        }
        regular(&body, "data", false).map_err(file_error)
    } else {
        regular(&dir, name, false).map_err(file_error)
    }
}

fn stable_id(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("{:x}", hash.finalize())[..32].to_owned()
}

fn avatars(storage: &Storage) -> Result<()> {
    let group = storage.namespace == GROUP;
    let profile_path = storage.profile.join(".volume/std/profile");
    let source_dir = match new_dir(&profile_path) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let Some(source_files) = optional_directory(&source_dir, ".file")? else {
        return Ok(());
    };
    let flags = if group {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let source = match database(&profile_path.join("database"), flags)? {
        Some(database) => database,
        None if group => {
            let Some(database) = database(&profile_path.join("profile.db"), flags)? else {
                return Ok(());
            };
            database
        }
        None => return Ok(()),
    };
    let version: i64 = source.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let records = match (group, version) {
        (true, 2) => {
            "SELECT key,value,updated_at FROM profile_fields WHERE key GLOB 'group-avatar/*' AND value IS NOT NULL"
        }
        (true, 3) => {
            "SELECT key,value,updated_at FROM profile_field WHERE key GLOB 'group-avatar/*' AND value IS NOT NULL"
        }
        (false, 2) => {
            "SELECT key,value,updated_at FROM profile_fields WHERE key='avatar' AND value IS NOT NULL"
        }
        _ => return Ok(()),
    };
    let records = source
        .prepare(records)?
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if records.is_empty() {
        return Ok(());
    }
    let group_db;
    let dest = if group {
        match open_file(&storage.volume, "database", true, true) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let directory = storage.volume.try_clone()?.into_std_file();
        crate::fs::secure_database_files(&directory)?;
        group_db = Connection::open_with_flags(
            storage.volume_path.join("database"),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        group_db.execute_batch(
            "CREATE TABLE IF NOT EXISTS group_meta (
            group_name TEXT PRIMARY KEY, avatar_file_id TEXT, updated_at INTEGER NOT NULL)",
        )?;
        &group_db
    } else {
        &source
    };
    let tx = dest.unchecked_transaction()?;
    for (key, name, updated) in records {
        let (previous_scope, scope) = if let Some(topic) = key.strip_prefix("group-avatar/") {
            let short = storage
                .profile
                .name()
                .strip_suffix(".dhttp.net")
                .ok_or_else(|| migration_error("invalid profile identity"))?;
            if !valid_filename(topic) {
                return Err(migration_error("invalid released avatar topic"));
            }
            (format!("{short}~#{topic}"), format!("group:{topic}"))
        } else {
            ("profile/avatar".to_owned(), "avatar".to_owned())
        };
        let exists: bool = if group {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM group_meta WHERE group_name=?)",
                [&previous_scope],
                |row| row.get(0),
            )?
        } else {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_fields WHERE key='avatar_file_id')",
                [],
                |row| row.get(0),
            )?
        };
        if exists {
            continue;
        }
        let (digest, extension) = name
            .split_once('.')
            .filter(|(digest, _)| hex(digest, 64))
            .ok_or_else(|| migration_error("invalid released avatar filename"))?;
        let media = match extension {
            "jpg" => "image/jpeg",
            "png" => "image/png",
            "webp" => "image/webp",
            _ => return Err(migration_error("invalid released avatar extension")),
        };
        let file = regular(&source_files, &name, false).map_err(file_error)?;
        let size = file.metadata()?.len();
        let id = stable_id(&[&storage.namespace, &previous_scope, &name]);
        storage.import(
            file,
            FileStat {
                id: id.clone(),
                scope: scope.clone(),
                name: format!("avatar.{extension}"),
                media_type: media.into(),
                size,
                state: State::Uploading(UploadState {
                    offset: 0,
                    expires_at: 0,
                }),
            },
            Some((digest, false)),
        )?;
        if group {
            tx.execute(
                "INSERT INTO group_meta (group_name,avatar_file_id,updated_at) VALUES (?,?,?)",
                params![previous_scope, id, updated],
            )?;
        } else {
            tx.execute(
                "INSERT INTO profile_fields (key,value,updated_at) VALUES ('avatar_file_id',?,?)",
                params![id, updated],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}
