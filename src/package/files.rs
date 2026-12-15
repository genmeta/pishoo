//! Open and publish package files without following symlinks.
use std::{ffi::OsStr, fs::File, os::unix::fs::MetadataExt};

use serde_json::Value;

use super::package_name;
use crate::{Error, Result, identity::IdentityProfile};

fn child_dir(parent: &std::fs::File, name: &std::ffi::OsStr) -> Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags, openat};
    openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(layout_error)
}

pub(super) fn layout_error(error: rustix::io::Errno) -> Error {
    let error = if error == rustix::io::Errno::LOOP || error == rustix::io::Errno::NOTDIR {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "resource layout must contain real directories and regular files",
        )
    } else {
        std::io::Error::from(error)
    };
    Error::Io(error)
}

pub(super) fn inherit_owner(file: &File, parent: &File) -> Result<()> {
    crate::fs::inherit_owner(file, &parent.metadata()?)
}

fn profile_dir(profile: &IdentityProfile) -> Result<std::fs::File> {
    let parent = std::fs::File::open(
        profile
            .path()
            .parent()
            .ok_or_else(|| Error::BadRequest("invalid identity directory".into()))?,
    )?;
    child_dir(
        &parent,
        profile
            .path()
            .file_name()
            .ok_or_else(|| Error::BadRequest("invalid identity directory".into()))?,
    )
}

pub(crate) fn app_name(id: &str) -> &str {
    let name = package_name(id);
    name.strip_prefix("std/").unwrap_or(name)
}

/// Match the ordinary App mount and the old mount used by signed frontend assets.
pub(crate) fn app_mount<'a>(id: &'a str, tail: &str) -> Option<&'a str> {
    let name = app_name(id);
    let matches = |name: &str| {
        tail.strip_prefix(name)
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
    };
    [name, package_name(id)]
        .into_iter()
        .find(|name| matches(name))
}

// Walk every path component through a directory handle before using a resource.
pub(crate) fn resource_directory(
    root: &std::fs::File,
    path: &str,
    create: bool,
) -> Result<std::fs::File> {
    let mut directory = root.try_clone()?;
    for part in path.split('/').filter(|part| !part.is_empty()) {
        if matches!(part, "." | "..") || part.contains(['\\', '\0']) {
            return Err(expanded_error());
        }
        if create {
            match rustix::fs::mkdirat(&directory, part, rustix::fs::Mode::from_raw_mode(0o700)) {
                Ok(()) => directory.sync_all()?,
                Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(layout_error(error)),
            }
        }
        let child = child_dir(&directory, std::ffi::OsStr::new(part))?;
        if child.metadata()?.dev() != root.metadata()?.dev() {
            return Err(expanded_error());
        }
        if create {
            inherit_owner(&child, &directory)?;
        }
        directory = child;
    }
    Ok(directory)
}

fn resource_location<'a>(
    root: &std::fs::File,
    path: &'a str,
    create: bool,
) -> Result<(std::fs::File, &'a str)> {
    let (parent, leaf) = path.rsplit_once('/').unwrap_or(("", path));
    if leaf.is_empty() || matches!(leaf, "." | "..") || leaf.contains(['\\', '\0']) {
        return Err(expanded_error());
    }
    Ok((resource_directory(root, parent, create)?, leaf))
}

fn resource_stat(root: &std::fs::File, path: &str) -> Result<rustix::fs::Stat> {
    let (parent, leaf) = resource_location(root, path, false)?;
    rustix::fs::statat(&parent, leaf, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).map_err(layout_error)
}

pub(super) fn rename_resource(
    source: &std::fs::File,
    from: &str,
    target: &std::fs::File,
    to: &str,
) -> Result<(File, File)> {
    let (source, from) = resource_location(source, from, false)?;
    let (target, to) = resource_location(target, to, true)?;
    rustix::fs::renameat(&source, from, &target, to).map_err(layout_error)?;
    Ok((source, target))
}

pub(super) fn exchange_resource(
    source: &File,
    from: &str,
    target: &File,
    to: &str,
) -> Result<(File, File)> {
    let (source, from) = resource_location(source, from, false)?;
    let (target, to) = resource_location(target, to, true)?;
    rustix::fs::renameat_with(
        &source,
        from,
        &target,
        to,
        rustix::fs::RenameFlags::EXCHANGE,
    )
    .map_err(layout_error)?;
    Ok((source, target))
}

pub(crate) fn move_identity_resource(
    identity: &File,
    source: &std::path::Path,
    target: &std::path::Path,
) -> Result<()> {
    let (source, target) = (
        source.to_str().ok_or_else(expanded_error)?,
        target.to_str().ok_or_else(expanded_error)?,
    );
    if guess_exists(identity, target)? {
        return Err(Error::InvalidConfig(format!(
            "identity move destination already exists: {target}"
        )));
    }
    let (source, target) = rename_resource(identity, source, identity, target)?;
    source.sync_all()?;
    target.sync_all()?;
    Ok(())
}

pub(crate) fn valid_id(id: &str) -> Result<()> {
    let name = package_name(id);
    if matches!(name, "list" | "install")
        || name.len() > 63
        || !name.split('/').all(|segment| {
            segment.len() <= 63
                && segment
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_lowercase)
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err(Error::BadRequest("invalid Lib id".into()));
    }
    Ok(())
}

// Called under the root's exclusive commit lock. The returned handle is the
// actual target parent; no unchecked slash-containing path reaches openat.
fn resource_parent(root: &std::fs::File, id: &str, create: bool) -> Result<std::fs::File> {
    valid_id(id)?;
    // Placement follows the signed publisher identity. It grants no privileges.
    if id
        .split_once('/')
        .is_some_and(|(publisher, _)| crate::package::is_standard_author(publisher))
        && !package_name(id).starts_with("std/")
    {
        if create {
            match rustix::fs::mkdirat(root, "std", rustix::fs::Mode::from_raw_mode(0o700)) {
                Ok(()) => root.sync_all()?,
                Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(layout_error(e)),
            }
        }
        let directory = child_dir(root, std::ffi::OsStr::new("std"))?;
        if create {
            inherit_owner(&directory, root)?;
        }
        Ok(directory)
    } else {
        Ok(root.try_clone()?)
    }
}

pub(super) fn expanded_error() -> Error {
    Error::InvalidComponent("invalid or modified expanded package".into())
}

fn expanded_file(dir: &std::fs::File, path: &str) -> Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags, openat};
    let mut parent = dir.try_clone()?;
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() || matches!(part, "." | "..") || part.contains('\\') {
            return Err(expanded_error());
        }
        if parts.peek().is_some() {
            parent = child_dir(&parent, std::ffi::OsStr::new(part))?;
        } else {
            let file = std::fs::File::from(
                openat(
                    &parent,
                    part,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(layout_error)?,
            );
            if !file.metadata()?.is_file() {
                return Err(expanded_error());
            }
            return Ok(file);
        }
    }
    Err(expanded_error())
}

pub(super) fn versioned_wasm_name(id: &str, metadata: &serde_json::Value) -> Result<String> {
    valid_id(id)?;
    let version = metadata["version"].as_str().ok_or_else(expanded_error)?;
    validate_resource_version(version)?;
    Ok(format!("{}.wasm.{version}", package_name(id)))
}

fn validate_resource_version(version: &str) -> Result<()> {
    if version.is_empty()
        || version.len() > 128
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        return Err(expanded_error());
    }
    Ok(())
}

pub(super) fn versioned_app_name(id: &str, metadata: &serde_json::Value) -> Result<String> {
    versioned_wasm_name(id, metadata)?;
    Ok(format!(
        "{}.{}",
        app_name(id),
        metadata["version"].as_str().ok_or_else(expanded_error)?
    ))
}

pub(super) fn write_expanded(
    dir: &std::fs::File,
    package: &super::PackageFiles,
    leaf: &str,
    kind: &str,
) -> Result<()> {
    if kind == "lib" {
        write_component(
            dir,
            leaf,
            super::format::waz_backend(package).ok_or_else(expanded_error)?,
        )?;
    } else {
        for (path, data) in package {
            let Some(relative) = path.strip_prefix(if package.contains_key("manifest.toml") {
                "web/"
            } else {
                "public/"
            }) else {
                continue;
            };
            if matches!(
                relative.split('/').next(),
                Some(".transaction.json" | ".previous")
            ) {
                return Err(Error::InvalidComponent(
                    "reserved recovery path in App".into(),
                ));
            }
            let mut parent = dir.try_clone()?;
            let mut parts = relative.split('/').peekable();
            while let Some(part) = parts.next() {
                if parts.peek().is_some() {
                    match rustix::fs::mkdirat(&parent, part, rustix::fs::Mode::from_raw_mode(0o700))
                    {
                        Ok(()) => parent.sync_all()?,
                        Err(rustix::io::Errno::EXIST) => {}
                        Err(error) => return Err(layout_error(error)),
                    }
                    let child = child_dir(&parent, std::ffi::OsStr::new(part))?;
                    inherit_owner(&child, &parent)?;
                    parent = child;
                } else {
                    write_component(&parent, part, data)?;
                    parent.sync_all()?;
                }
            }
        }
    }
    dir.sync_all()?;
    Ok(())
}

pub(crate) fn read_runtime_wasm(file: std::fs::File) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(Error::InvalidComponent("component exceeds 64 MiB".into()));
    }
    Ok(bytes)
}

pub(super) fn write_component(dir: &File, name: &str, bytes: &[u8]) -> Result<()> {
    write_runtime_file(dir, name, bytes)
}

fn write_runtime_file(dir: &File, name: &str, mut source: impl std::io::Read) -> Result<()> {
    use rustix::fs::{Mode, OFlags, openat};
    let (parent, name) = resource_location(dir, name, true)?;
    let dir = &parent;
    let file = std::fs::File::from(
        openat(
            dir,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(layout_error)?,
    );
    let mut file = scopeguard::guard(file, |_| {
        let _ = rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty());
    });
    std::io::copy(&mut source, &mut *file)?;
    inherit_owner(&file, dir)?;
    file.sync_all()?;
    dir.sync_all()?;
    drop(scopeguard::ScopeGuard::into_inner(file));
    Ok(())
}

pub(super) fn copy_development_app(source: &File, target: &File) -> Result<()> {
    let entries = cap_std::fs::Dir::from_std_file(source.try_clone()?);
    for entry in entries.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(expanded_error)?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            let directory = child_dir(source, OsStr::new(name))?;
            let destination = resource_directory(target, name, true)?;
            copy_development_app(&directory, &destination)?;
        } else if kind.is_file() {
            let file = expanded_file(source, name)?;
            write_runtime_file(target, name, file)?;
        } else {
            return Err(Error::BadRequest(
                "App source must contain only directories and regular files".into(),
            ));
        }
    }
    target.sync_all()?;
    Ok(())
}

/// Open one static resource beneath the retained directory, never following links.
pub(crate) fn app_file(root: &std::fs::File, path: &str) -> Result<std::fs::File> {
    let device = root.metadata()?.dev();
    let mut directory = root.try_clone()?;
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty()
            || matches!(part, "." | ".." | ".transaction.json" | ".previous")
            || part.contains(['\\', '\0'])
        {
            return Err(Error::RouteNotFound);
        }
        if parts.peek().is_some() {
            directory = child_dir(&directory, std::ffi::OsStr::new(part))
                .map_err(|_| Error::RouteNotFound)?;
            if directory.metadata()?.dev() != device {
                return Err(Error::RouteNotFound);
            }
        } else {
            let file = expanded_file(&directory, part).map_err(|_| Error::RouteNotFound)?;
            if file.metadata()?.dev() != device {
                return Err(Error::RouteNotFound);
            }
            return Ok(file);
        }
    }
    Err(Error::RouteNotFound)
}

pub(crate) fn identity_lock(
    profile: &IdentityProfile,
    lock: rustix::fs::FlockOperation,
) -> Result<File> {
    let root = profile_dir(profile)?;
    rustix::fs::flock(&root, lock).map_err(std::io::Error::from)?;
    Ok(root)
}

pub(crate) fn installed_app_directory(root: &File, id: &str, metadata: &Value) -> Result<File> {
    resource_directory(root, &versioned_app_name(id, metadata)?, false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileFingerprint {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl From<std::fs::Metadata> for FileFingerprint {
    fn from(metadata: std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

pub(super) fn regular_fingerprint(root: &File, path: &str) -> Result<FileFingerprint> {
    let stat = resource_stat(root, path)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(expanded_error());
    }
    Ok(FileFingerprint::from(stat))
}

impl From<rustix::fs::Stat> for FileFingerprint {
    #[allow(clippy::unnecessary_cast)]
    fn from(stat: rustix::fs::Stat) -> Self {
        Self {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
            size: stat.st_size as u64,
            modified: (stat.st_mtime as i64, stat.st_mtime_nsec as i64),
            changed: (stat.st_ctime as i64, stat.st_ctime_nsec as i64),
        }
    }
}

pub(crate) fn registered_wasm_fingerprint(
    root: &File,
    id: &str,
    metadata: &Value,
) -> Result<FileFingerprint> {
    let parent = resource_parent(root, id, false)?;
    regular_fingerprint(&parent, &versioned_wasm_name(id, metadata)?)
}

pub(crate) fn registered_app_inode(root: &File, id: &str, metadata: &Value) -> Result<(u64, u64)> {
    let stat = resource_stat(root, &versioned_app_name(id, metadata)?)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Directory {
        return Err(expanded_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok((stat.st_dev as u64, stat.st_ino as u64))
}

pub(crate) fn registered_wasm_file(root: &File, id: &str, metadata: &Value) -> Result<File> {
    let parent = resource_parent(root, id, false)?;
    expanded_file(&parent, &versioned_wasm_name(id, metadata)?)
}

pub(super) fn guess_exists(root: &File, name: &str) -> Result<bool> {
    match resource_stat(root, name) {
        Ok(_) => Ok(true),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn runtime_parent(root: &File, id: &str, kind: &str, create: bool) -> Result<File> {
    let base = if create {
        resource_directory(root, kind, true)?
    } else {
        child_dir(root, OsStr::new(kind))?
    };
    if kind == "lib" {
        resource_parent(&base, id, create)
    } else {
        Ok(base)
    }
}

pub(crate) fn lib_data_path(profile: &IdentityProfile, id: &str) -> std::path::PathBuf {
    let name = package_name(id);
    let root = profile.join(".volume");
    if id
        .split_once('/')
        .is_some_and(|(author, _)| super::is_standard_author(author))
        && !name.starts_with("std/")
    {
        root.join("std").join(name)
    } else {
        root.join(name)
    }
}
