//! Size-based log rotation and Nginx-style access/error log formatting.
use std::{
    fmt::{self, Write as _},
    fs::File,
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use tracing::{Event, Level, Subscriber, field::Field};
use tracing_subscriber::{
    EnvFilter,
    fmt::{FmtContext, FormatEvent, FormatFields, format::Writer, writer::MakeWriterExt},
    registry::LookupSpan,
};

use crate::identity::IdentityHome;

/// Default maximum size of an active log file before rotation (10 MiB).
pub const DEFAULT_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Default number of rotated historical files retained (`*.1` .. `*.5`).
pub const DEFAULT_MAX_BACKUPS: usize = 5;

static NEXT_THREAD_NUMBER: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static THREAD_NUMBER: u64 = NEXT_THREAD_NUMBER.fetch_add(1, Ordering::Relaxed);
}

fn current_thread_number() -> u64 {
    THREAD_NUMBER.with(|number| *number)
}

/// Append-only log file pinned to a real directory descriptor with size-based rotation.
#[derive(Debug)]
pub struct RotatingFile {
    directory: File,
    directory_path: PathBuf,
    file_name: String,
    file: Option<File>,
    size: u64,
    max_bytes: u64,
    max_backups: usize,
    owner: Option<std::fs::Metadata>,
}

impl RotatingFile {
    /// Open or create `file_name` inside `directory_path` with `0600` permissions and `NOFOLLOW`.
    pub fn open(
        directory_path: &Path,
        file_name: &str,
        max_bytes: u64,
        max_backups: usize,
        owner: Option<std::fs::Metadata>,
    ) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags, open};

        if file_name.is_empty()
            || file_name == "."
            || file_name == ".."
            || file_name.contains('/')
            || file_name.contains('\0')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid log file name: {file_name:?}"),
            ));
        }

        let target = directory_path.join(file_name);
        let directory = File::from(
            open(
                directory_path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| {
                let error = io::Error::from(error);
                io::Error::new(error.kind(), format!("{}: {error}", target.display()))
            })?,
        );
        let (file, size) = open_active(&directory, directory_path, file_name, owner.as_ref())?;
        Ok(Self {
            directory,
            directory_path: directory_path.to_path_buf(),
            file_name: file_name.to_owned(),
            file: Some(file),
            size,
            max_bytes,
            max_backups,
            owner,
        })
    }

    /// Return metadata for the currently open active log file.
    pub fn metadata(&self) -> io::Result<std::fs::Metadata> {
        self.file
            .as_ref()
            .ok_or_else(|| io::Error::other("active log file is not open"))?
            .metadata()
    }

    /// Write one complete log record, rotating before the record if it would exceed `max_bytes`.
    pub fn write_record(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.prepare_write(bytes.len())?;
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("active log file is not open"))?;
        file.write_all(bytes)?;
        self.size = self.size.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn prepare_write(&mut self, incoming: usize) -> io::Result<()> {
        if self.file.is_none() {
            let (file, size) = open_active(
                &self.directory,
                &self.directory_path,
                &self.file_name,
                self.owner.as_ref(),
            )?;
            self.file = Some(file);
            self.size = size;
        }
        if self.max_bytes == 0 || self.size == 0 {
            return Ok(());
        }
        if self.size.saturating_add(incoming as u64) <= self.max_bytes {
            return Ok(());
        }
        // Re-check actual file length before rotating so external truncation (e.g. `truncate -s 0`)
        // resets tracking instead of rotating an empty file.
        if let Some(file) = &self.file {
            self.size = file.metadata()?.len();
        }
        if self.size > 0 && self.size.saturating_add(incoming as u64) > self.max_bytes {
            self.rotate()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        use rustix::fs::{AtFlags, renameat, unlinkat};

        if self.max_backups == 0 {
            match unlinkat(&self.directory, &self.file_name, AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(io::Error::from(error)),
            }
        } else {
            for index in (1..self.max_backups).rev() {
                let from = format!("{}.{index}", self.file_name);
                let to = format!("{}.{}", self.file_name, index + 1);
                match renameat(&self.directory, &from, &self.directory, &to) {
                    Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                    Err(error) => return Err(io::Error::from(error)),
                }
            }
            let first = format!("{}.1", self.file_name);
            match renameat(&self.directory, &self.file_name, &self.directory, &first) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(io::Error::from(error)),
            }
        }

        // The active path has been rotated out; drop the old descriptor and open a fresh file.
        self.file = None;
        self.size = 0;
        let (file, size) = open_active(
            &self.directory,
            &self.directory_path,
            &self.file_name,
            self.owner.as_ref(),
        )?;
        self.file = Some(file);
        self.size = size;
        Ok(())
    }
}

impl io::Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.prepare_write(buf.len())?;
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("active log file is not open"))?;
        let written = file.write(buf)?;
        self.size = self.size.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.file {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

fn open_active(
    directory: &File,
    directory_path: &Path,
    file_name: &str,
    owner: Option<&std::fs::Metadata>,
) -> io::Result<(File, u64)> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use rustix::fs::{Mode, OFlags, openat};

    let target = directory_path.join(file_name);
    let fd = openat(
        directory,
        file_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|error| {
        let error = io::Error::from(error);
        io::Error::new(error.kind(), format!("{}: {error}", target.display()))
    })?;
    let file = File::from(fd);
    let dir_meta = directory.metadata()?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.dev() != dir_meta.dev() || metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{}: log file must be a regular single-link file",
                target.display()
            ),
        ));
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    if let Some(owner) = owner {
        crate::fs::inherit_owner(&file, owner)
            .map_err(|error| io::Error::other(format!("{}: {error}", target.display())))?;
    }
    Ok((file, metadata.len()))
}

/// Build the global runtime `tracing` subscriber writing Nginx-style lines to `log/error.log` and stderr.
pub fn error_subscriber(home: &IdentityHome) -> io::Result<impl Subscriber + Send + Sync + use<>> {
    error_subscriber_with_limits(home, DEFAULT_MAX_BYTES, DEFAULT_MAX_BACKUPS)
}

pub(crate) fn error_subscriber_with_limits(
    home: &IdentityHome,
    max_bytes: u64,
    max_backups: usize,
) -> io::Result<impl Subscriber + Send + Sync + use<>> {
    let directory = home.join("log");
    let legacy = home.join("logs");
    if !directory.try_exists()? && legacy.try_exists()? {
        if !legacy.symlink_metadata()?.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "legacy log root must be a real directory",
            ));
        }
        std::fs::rename(legacy, &directory)?;
    }
    let mut directories = std::fs::DirBuilder::new();
    directories.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directories.mode(0o700);
    }
    directories.create(&directory)?;
    let file = RotatingFile::open(&directory, "error.log", max_bytes, max_backups, None)?;
    // Serialize each event through the rotating file while keeping stderr available
    // to service managers and interactive runs.
    let writer = std::sync::Mutex::new(file).and(io::stderr);
    Ok(tracing_subscriber::fmt()
        .with_ansi(false)
        .event_format(NginxErrorFormat)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_writer(writer)
        .finish())
}

/// Nginx-style `error.log` formatter:
/// `YYYY/MM/DD HH:MM:SS.mmm [level] pid#tid: target: message, key: value, ...`
#[derive(Clone, Copy, Debug, Default)]
pub struct NginxErrorFormat;

impl<S, N> FormatEvent<S, N> for NginxErrorFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let meta = event.metadata();
        let level = match *meta.level() {
            Level::ERROR => "error",
            Level::WARN => "warn",
            Level::INFO => "info",
            Level::DEBUG => "debug",
            Level::TRACE => "trace",
        };
        let mut visitor = NginxFieldVisitor::default();
        event.record(&mut visitor);

        write!(
            writer,
            "{} [{level}] {}#{}: {}:",
            chrono::Local::now().format("%Y/%m/%d %H:%M:%S%.3f"),
            std::process::id(),
            current_thread_number(),
            meta.target(),
        )?;

        let mut wrote_part = false;
        if let Some(message) = visitor.message {
            write!(writer, " {message}")?;
            wrote_part = true;
        }
        for (name, value) in visitor.fields {
            if wrote_part {
                write!(writer, ", {name}: {value}")?;
            } else {
                write!(writer, " {name}: {value}")?;
                wrote_part = true;
            }
        }
        writeln!(writer)
    }
}

#[derive(Default)]
struct NginxFieldVisitor {
    message: Option<String>,
    fields: Vec<(&'static str, String)>,
}

impl NginxFieldVisitor {
    fn push(&mut self, field: &Field, value: String) {
        let sanitized = sanitize_error_value(&value);
        if field.name() == "message" {
            self.message = Some(sanitized);
        } else {
            self.fields.push((field.name(), sanitized));
        }
    }
}

impl tracing::field::Visit for NginxFieldVisitor {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.push(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push(field, value.to_string());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.push(field, value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.push(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push(field, value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push(field, value.to_owned());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.push(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.push(field, format!("{value:?}"));
    }
}

pub(crate) struct AccessEntry<'a> {
    pub(crate) peer: Option<&'a str>,
    pub(crate) method: &'a http::Method,
    pub(crate) path: &'a str,
    pub(crate) version: http::Version,
    pub(crate) status: http::StatusCode,
    pub(crate) bytes: Option<u64>,
    pub(crate) referer: Option<&'a str>,
    pub(crate) user_agent: Option<&'a str>,
    pub(crate) elapsed: Duration,
}

/// Format one Nginx-combined style access log line with DHTTP source identity and request time.
pub(crate) fn format_access_line(entry: &AccessEntry<'_>) -> String {
    let peer = entry
        .peer
        .filter(|value| !value.is_empty())
        .map(escape_token)
        .unwrap_or_else(|| "-".to_owned());
    let timestamp = chrono::Local::now().format("%d/%b/%Y:%H:%M:%S %z");
    let request_line = format_request_line(entry.method, entry.path, entry.version);
    let status = entry.status.as_u16();
    let bytes = entry
        .bytes
        .map(|count| count.to_string())
        .unwrap_or_else(|| "-".to_owned());
    let referer = entry
        .referer
        .map(strip_query)
        .filter(|value| !value.is_empty())
        .map(escape_quoted)
        .unwrap_or_else(|| "-".to_owned());
    let user_agent = entry
        .user_agent
        .filter(|value| !value.is_empty())
        .map(escape_quoted)
        .unwrap_or_else(|| "-".to_owned());
    let request_time = entry.elapsed.as_secs_f64();
    format!(
        "{peer} - [{timestamp}] \"{request_line}\" {status} {bytes} \"{referer}\" \"{user_agent}\" {request_time:.3}\n"
    )
}

pub(crate) fn format_request_line(
    method: &http::Method,
    path: &str,
    version: http::Version,
) -> String {
    format!(
        "{} {} {}",
        method.as_str(),
        escape_quoted(path),
        format_http_version(version),
    )
}

pub(crate) fn format_http_version(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/unknown",
    }
}

pub(crate) fn strip_query(value: &str) -> &str {
    value.split(['?', '#']).next().unwrap_or("")
}

fn escape_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let code = ch as u32;
        if ch == '"' || ch == '\\' || code < 0x20 || code == 0x7f {
            let _ = write!(out, "\\x{:02X}", code);
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_token(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let code = ch as u32;
        if ch.is_ascii_whitespace() || ch == '"' || ch == '\\' || code < 0x20 || code == 0x7f {
            let _ = write!(out, "\\x{:02X}", code);
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_error_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            let _ = write!(out, "\\x{:02X}", code);
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
#[path = "../tests/unit/log.rs"]
mod tests;
