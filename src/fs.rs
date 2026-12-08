//! Ownership changes on already opened identity and guest resources.
use crate::{Error, Result};

pub(crate) fn inherit_owner(file: &std::fs::File, owner: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let current = file.metadata()?;
    if !owner.is_dir() || (!current.is_dir() && (!current.is_file() || current.nlink() != 1)) {
        return Err(Error::InvalidConfig(
            "identity resource must be a directory or single-link file".into(),
        ));
    }
    if current.dev() == owner.dev()
        && (current.uid() != owner.uid() || current.gid() != owner.gid())
    {
        rustix::fs::fchown(
            file,
            Some(rustix::fs::Uid::from_raw(owner.uid())),
            Some(rustix::fs::Gid::from_raw(owner.gid())),
        )
        .map_err(std::io::Error::from)?;
        file.set_permissions(current.permissions())?;
    }
    Ok(())
}

pub(crate) fn repair_ownership(directory: &std::fs::File, owner: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    use rustix::fs::{Mode, OFlags, openat};

    let device = directory.metadata()?.dev();
    let mut directories = vec![directory.try_clone()?];
    while let Some(directory) = directories.pop() {
        let directory = cap_std::fs::Dir::from_std_file(directory);
        for entry in directory.entries()? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if !kind.is_dir() && !kind.is_file() {
                continue;
            }
            let file = std::fs::File::from(
                openat(
                    &directory,
                    entry.file_name(),
                    OFlags::RDONLY
                        | OFlags::NOFOLLOW
                        | OFlags::NONBLOCK
                        | OFlags::CLOEXEC
                        | if kind.is_dir() {
                            OFlags::DIRECTORY
                        } else {
                            OFlags::empty()
                        },
                    Mode::empty(),
                )
                .map_err(std::io::Error::from)?,
            );
            let metadata = file.metadata()?;
            // A linked file may also belong to a path outside the identity. Do not
            // change that inode, or descend into a different mounted filesystem.
            if metadata.dev() != device || (!metadata.is_dir() && metadata.nlink() != 1) {
                continue;
            }
            if !metadata.is_file() && !metadata.is_dir() {
                continue;
            }
            inherit_owner(&file, owner)?;
            if metadata.is_dir() {
                directories.push(file);
            }
        }
    }
    Ok(())
}

/// SQLite may create these files itself when the first WAL transaction starts.
pub(crate) fn secure_database_files(directory: &std::fs::File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};

    let owner = directory.metadata()?;
    let root = rustix::process::geteuid().is_root();
    for name in ["database", "database-wal", "database-shm"] {
        let stat = match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(error) => return Err(std::io::Error::from(error).into()),
        };
        #[allow(clippy::unnecessary_cast)]
        let device = stat.st_dev as u64;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || device != owner.dev()
            || stat.st_nlink != 1
        {
            return Err(Error::InvalidConfig(format!("invalid SQLite file {name}")));
        }
        let fix_mode = stat.st_mode & 0o777 != 0o600;
        let fix_owner = root && (stat.st_uid, stat.st_gid) != (owner.uid(), owner.gid());
        if !fix_mode && !fix_owner {
            continue;
        }
        // Opening and closing a second descriptor can release SQLite's POSIX locks.
        // Use metadata alone for files that already have their final permissions.
        let file = match openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => std::fs::File::from(fd),
            Err(rustix::io::Errno::NOENT) => continue,
            Err(error) => return Err(std::io::Error::from(error).into()),
        };
        inherit_owner(&file, &owner)?;
        if fix_mode {
            rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600)).map_err(std::io::Error::from)?;
        }
    }
    Ok(())
}
