//! Initialize the directories required by a hosted identity.
use crate::{Error, Result, identity::IdentityProfile};

pub(super) fn initialize_directories(profile: &IdentityProfile) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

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
    for directory in [
        ".volume",
        ".volume/sys",
        ".volume/std",
        "file",
        "lib",
        "lib/std",
        "app",
        "log",
    ] {
        let path = profile.join(directory);
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        if !path.symlink_metadata()?.file_type().is_dir() {
            return Err(Error::InvalidConfig(
                "identity layout must contain real directories".into(),
            ));
        }
    }
    Ok(())
}
