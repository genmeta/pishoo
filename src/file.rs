//! Filesystem operations shared by the host and the owner's personal library.
use std::{collections::BTreeMap, io::Read};

use axum::{
    Router,
    body::Body,
    response::{IntoResponse, Response},
};
use base64::Engine;
use cap_std::fs::Dir;
use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::Digest;
use tokio::io::AsyncWriteExt;

mod copy;
pub(crate) use copy::personal_files_router;

pub(crate) type Failure = (u16, String);
fn fail(code: u16, message: impl Into<String>) -> Failure {
    (code, message.into())
}
fn io(error: std::io::Error) -> Failure {
    fail(503, format!("file storage: {error}"))
}
pub(crate) fn random_id() -> Result<String, Failure> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| fail(503, "randomness unavailable"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub(crate) fn valid_filename(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !matches!(value, "." | "..")
        && !value.contains(['/', '\\', '\0'])
        && !value.chars().any(char::is_control)
}
pub(crate) fn valid_directory(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && !value.contains(['\\', '\0', '%'])
        && value
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != ".." && !p.chars().any(char::is_control))
}
// Every segment is opened no-follow relative to a previously opened directory.
fn directory(root: &Dir, value: &str, create: bool) -> Result<Dir, Failure> {
    if !valid_directory(value) {
        return Err(fail(400, "invalid relative directory"));
    }
    open_directory(root, value, create).map_err(io)
}

pub(crate) fn open_directory(root: &Dir, value: &str, create: bool) -> std::io::Result<Dir> {
    let mut dir = root.try_clone()?;
    for part in value.split('/') {
        if create {
            match dir.create_dir(part) {
                // Linux directory capabilities may use O_PATH, which cannot
                // be synced. Open the same directory for reading first.
                Ok(()) => dir.open(".")?.sync_all()?,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        let fd = rustix::fs::openat(
            &dir,
            part,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        dir = Dir::from_std_file(std::fs::File::from(fd));
    }
    Ok(dir)
}
fn open(root: &Dir, name: &str, write: bool, create: bool) -> Result<std::fs::File, Failure> {
    open_file(root, name, write, create).map_err(io)
}

pub(crate) fn open_file(
    root: &Dir,
    name: &str,
    write: bool,
    create: bool,
) -> std::io::Result<std::fs::File> {
    let mut flags =
        rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NONBLOCK;
    flags |= if write {
        rustix::fs::OFlags::RDWR
    } else {
        rustix::fs::OFlags::RDONLY
    };
    if create {
        flags |= rustix::fs::OFlags::CREATE | rustix::fs::OFlags::EXCL;
    }
    let fd = rustix::fs::openat(
        root,
        name,
        flags,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .map_err(std::io::Error::from)?;
    let file = std::fs::File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("invalid file storage object"));
    }
    Ok(file)
}
fn query(request: &Request<Body>, allowed: &[&str]) -> Result<BTreeMap<String, String>, Failure> {
    let q = request.uri().query().unwrap_or("");
    let bytes = q.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'%'
            && (i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit())
        {
            return Err(fail(400, "invalid query encoding"));
        }
    }
    let mut result = BTreeMap::new();
    if q.is_empty() {
        return Ok(result);
    }
    for item in q.split('&') {
        let Some((key, value)) = item.split_once('=') else {
            return Err(fail(400, "invalid query"));
        };
        let decode = |v: &str| {
            percent_encoding::percent_decode_str(&v.replace('+', " "))
                .decode_utf8()
                .map(|v| v.into_owned())
                .map_err(|_| fail(400, "invalid query encoding"))
        };
        let (key, value) = (decode(key)?, decode(value)?);
        if !allowed.contains(&key.as_str())
            || value.is_empty()
            || result.insert(key, value).is_some()
        {
            return Err(fail(400, "invalid or repeated query parameter"));
        }
    }
    Ok(result)
}
fn one<'a>(headers: &'a http::HeaderMap, name: &str) -> Result<Option<&'a str>, Failure> {
    let mut values = headers.get_all(name).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(fail(400, format!("repeated {name}")));
    }
    value
        .map(|v| v.to_str().map_err(|_| fail(400, format!("invalid {name}"))))
        .transpose()
}
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| fail(503, "file operation interrupted"))?
}
