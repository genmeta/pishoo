//! Initialize identity directories and preserve their account ownership.
use crate::{Error, Result, identity::IdentityProfile};

pub(super) fn initialize_directories(profile: &IdentityProfile) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    use rustix::fs::{Mode, OFlags, open, openat};

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let personal = profile
        .path()
        .parent()
        .filter(|path| path.file_name().is_some_and(|name| name == ".dhttp"))
        .filter(|_| rustix::process::geteuid().is_root());
    let personal = if let Some(personal) = personal {
        let account = personal
            .parent()
            .ok_or_else(|| Error::InvalidConfig("personal identity has no account home".into()))?;
        let account =
            std::fs::File::from(open(account, flags, Mode::empty()).map_err(std::io::Error::from)?);
        let home = std::fs::File::from(
            openat(&account, ".dhttp", flags, Mode::empty()).map_err(std::io::Error::from)?,
        );
        Some((home, account.metadata()?))
    } else {
        None
    };
    let root = std::fs::File::from(
        if let Some((home, _)) = &personal {
            let name = profile.path().file_name().ok_or_else(|| {
                Error::InvalidConfig("personal identity has no directory name".into())
            })?;
            openat(home, name, flags, Mode::empty())
        } else {
            open(profile.path(), flags, Mode::empty())
        }
        .map_err(std::io::Error::from)?,
    );
    rustix::fs::flock(&root, rustix::fs::FlockOperation::LockExclusive)
        .map_err(std::io::Error::from)?;
    if let Some((home, account)) = &personal {
        // Restore ownership even when the account's DHTTP home is on a separate filesystem.
        for directory in [home, &root] {
            let inherited = directory.metadata()?;
            if (inherited.uid(), inherited.gid()) != (account.uid(), account.gid()) {
                rustix::fs::fchown(
                    directory,
                    Some(rustix::fs::Uid::from_raw(account.uid())),
                    Some(rustix::fs::Gid::from_raw(account.gid())),
                )
                .map_err(std::io::Error::from)?;
                directory.set_permissions(inherited.permissions())?;
            }
        }
        crate::fs::repair_ownership(home, &home.metadata()?)?;
    }
    let owner = root.metadata()?;
    let volume = initialize_directory(&root, ".volume", &owner)?;
    for name in ["sys", "std"] {
        initialize_directory(&volume, name, &owner)?;
    }
    let lib = initialize_directory(&root, "lib", &owner)?;
    initialize_directory(&lib, "std", &owner)?;
    for name in ["file", "app", "log"] {
        initialize_directory(&root, name, &owner)?;
    }
    if rustix::process::geteuid().is_root() {
        crate::fs::repair_ownership(&root, &owner)?;
    }
    Ok(())
}

fn initialize_directory(
    parent: &std::fs::File,
    name: &str,
    owner: &std::fs::Metadata,
) -> Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags, mkdirat, openat};
    use rustix::io::Errno;

    let created = match mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(error) => return Err(std::io::Error::from(error).into()),
    };
    let directory = match openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => std::fs::File::from(fd),
        Err(Errno::NOTDIR | Errno::LOOP) => {
            return Err(Error::InvalidConfig(
                "identity layout must contain real directories".into(),
            ));
        }
        Err(error) => return Err(std::io::Error::from(error).into()),
    };
    if created {
        crate::fs::inherit_owner(&directory, owner)?;
    }
    Ok(directory)
}
