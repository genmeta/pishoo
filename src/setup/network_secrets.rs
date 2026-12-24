//! Host-only, immutable objects. Persist the new file before committing its
//! reference. The identity database never sees plaintext or private keys.
use cap_std::fs::Dir;
use rusqlite::{OpenFlags, TransactionBehavior};
use rustix::fs::{Mode, OFlags, mkdirat, openat};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
};
use zeroize::Zeroizing;

use crate::{file::open_file, identity::IdentityProfile};

const DIRECTORY: &str = ".network-secrets";
const NONCE: usize = 32;
pub(crate) const MAX_BYTES: usize = 1024 * 1024;

pub(crate) struct Store(Dir);

fn refused() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn check(file: &File, mode: u32) -> io::Result<()> {
    let meta = file.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o7777 != mode
        || (mode == 0o600 && (!meta.is_file() || meta.nlink() != 1))
    {
        return Err(refused());
    }
    Ok(())
}

// A fresh nonce prevents a DB reader from testing guesses for a token.
// Bind to the exact policy, purpose, channel and revision as well as the bytes.
fn reference(binding: &[u8], nonce: &[u8], data: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(nonce);
    hash.update((binding.len() as u64).to_be_bytes());
    hash.update(binding);
    hash.update(data);
    format!("{:x}", hash.finalize())
}

impl Store {
    pub(crate) fn open(profile: &IdentityProfile, create: bool) -> io::Result<Self> {
        let root = super::identity::real_directory(profile.path()).map_err(|_| refused())?;
        let meta = root.metadata()?;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
            return Err(refused());
        }
        if create {
            match mkdirat(&root, DIRECTORY, Mode::RWXU) {
                Ok(()) => root.sync_all()?,
                Err(rustix::io::Errno::EXIST) => (),
                Err(e) => return Err(e.into()),
            }
        }
        let dir = File::from(openat(
            &root,
            DIRECTORY,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        check(&dir, 0o700)?;
        Ok(Self(Dir::from_std_file(dir)))
    }

    pub(crate) fn read(&self, id: &str, binding: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        if !valid_id(id) {
            return Err(refused());
        }
        let mut file = open_file(&self.0, id, false, false)?;
        check(&file, 0o600)?;
        let mut nonce = [0; NONCE];
        file.read_exact(&mut nonce)?;
        let mut data = Zeroizing::new(Vec::new());
        file.take(MAX_BYTES as u64 + 1).read_to_end(&mut data)?;
        if data.is_empty() || data.len() > MAX_BYTES || reference(binding, &nonce, &data) != id {
            return Err(refused());
        }
        Ok(data)
    }

    // Read only a protected one-use file matching the signed precondition.
    // The prefix isolates imports from committed secret references.
    pub(crate) fn take_import(&self, hash: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        if !valid_id(hash) {
            return Err(refused());
        }
        let name = format!("import-{hash}");
        let file = open_file(&self.0, &name, false, false)?;
        check(&file, 0o600)?;
        let mut data = Zeroizing::new(Vec::new());
        file.take((MAX_BYTES + 4097) as u64)
            .read_to_end(&mut data)?;
        if data.len() > MAX_BYTES + 4096 || format!("{:x}", Sha256::digest(&data)) != hash {
            return Err(refused());
        }
        self.0.remove_file(name)?;
        Ok(data)
    }

    pub(crate) fn stage(&self, binding: &[u8], data: &[u8]) -> io::Result<Pending<'_>> {
        if data.is_empty() || data.len() > MAX_BYTES {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut nonce = [0; NONCE];
        getrandom::fill(&mut nonce).map_err(|_| refused())?;
        let id = reference(binding, &nonce, data);
        let mut file = open_file(&self.0, &id, true, true)?;
        let pending = Pending {
            store: self,
            id,
            committed: false,
        };
        check(&file, 0o600)?;
        file.write_all(&nonce)?;
        file.write_all(data)?;
        file.sync_all()?;
        self.0.open(".")?.sync_all()?;
        Ok(pending)
    }

    fn collect(&self, profile: &IdentityProfile) -> crate::Result<()> {
        // All staging takes the same SQLite writer lock before creating files.
        // Hold it across both the complete live set and the last unlink.
        let mut db = super::open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let live = tx
            .prepare("SELECT material_ref FROM package_network_material")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<HashSet<_>>>()?;
        let mut removed = false;
        for entry in self.0.entries()? {
            let name = entry?.file_name();
            let Some(id) = name
                .to_str()
                .filter(|id| valid_id(id) && !live.contains(*id))
            else {
                continue;
            };
            // Do not follow links or touch foreign, shared or malformed objects.
            if let Ok(file) = open_file(&self.0, id, false, false)
                && check(&file, 0o600).is_ok()
            {
                self.0.remove_file(id)?;
                removed = true;
            }
        }
        if removed {
            self.0.open(".")?.sync_all()?;
        }
        Ok(())
    }
}

/// Only after a successful commit, or on restart. A maintenance failure must
/// never turn a committed decision into an apparent management failure.
pub(crate) fn prune(profile: &IdentityProfile) {
    if profile
        .join(DIRECTORY)
        .symlink_metadata()
        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        return;
    }
    let result = match Store::open(profile, false) {
        Ok(store) => store.collect(profile),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => Err(e.into()),
    };
    if result.is_err() {
        tracing::warn!("Could not clean up unused network credential files");
    }
}

pub(crate) struct Pending<'a> {
    store: &'a Store,
    id: String,
    committed: bool,
}

impl Pending<'_> {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.store.0.remove_file(&self.id);
        }
    }
}
