//! Initialize the directories required by a hosted identity.
use crate::{Error, Result, identity::IdentityProfile};

pub(super) fn initialize_directories(profile: &IdentityProfile) -> Result<()> {
    use rustix::fs::{Mode, OFlags, open};

    let root = std::fs::File::from(
        open(
            profile.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?,
    );
    rustix::fs::flock(&root, rustix::fs::FlockOperation::LockExclusive)
        .map_err(std::io::Error::from)?;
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
