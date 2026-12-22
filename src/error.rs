use http::StatusCode;

pub(crate) fn public_message(status: StatusCode, error: impl std::fmt::Display) -> String {
    if status.is_server_error() {
        tracing::error!(%error, %status, "request failed");
        return status.canonical_reason().unwrap_or("request failed").into();
    }
    error.to_string()
}

pub(crate) fn failure(
    status: StatusCode,
    code: &str,
    message: impl std::fmt::Display,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        status,
        axum::Json(serde_json::json!({"error":code,"message":message.to_string()})),
    )
        .into_response()
}

pub(crate) fn status_failure(
    status: StatusCode,
    message: impl std::fmt::Display,
) -> axum::response::Response {
    let code = status
        .canonical_reason()
        .unwrap_or("Request failed")
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("_")
        .to_ascii_lowercase();
    failure(status, &code, message)
}

pub(crate) fn respond(error: Error) -> axum::response::Response {
    respond_status(error.status(), error)
}

pub(crate) fn respond_status(status: StatusCode, error: Error) -> axum::response::Response {
    let code = match &error {
        Error::PackagePolicy { code, .. } => Some(*code),
        Error::PackageInUse(_) => Some("package_in_use"),
        Error::DatabaseLibConflict(_) => Some("database_lib_version_conflict"),
        Error::SigningStatusUnavailable => Some("signing_status_unavailable"),
        _ => None,
    };
    let message = public_message(status, error);
    if let Some(code) = code {
        failure(status, code, message)
    } else {
        status_failure(status, message)
    }
}

#[derive(Debug)]
pub enum Error {
    BadRequest(String),
    InvalidConfig(String),
    InvalidComponent(String),
    InvalidIdentity(String),
    PackagePolicy {
        code: &'static str,
        status: StatusCode,
    },
    PackageInUse(Vec<(String, String)>),
    DatabaseLibConflict(String),
    SigningStatusUnavailable,
    IdentityMismatch,
    MissingHandshake,
    RouteNotFound,
    MethodNotAllowed,
    Denied,
    Deadline,
    GuestExitedWithoutResponse,
    GuestRejectedResponse(wasmtime_wasi_http::p2::bindings::http::types::ErrorCode),
    Guest(wasmtime::Error),
    Io(std::io::Error),
    Database(access_control::Error),
    ConfigDatabase(rusqlite::Error),
    Http(http::Error),
    Dhttp(dhttp::Error),
    Task(tokio::task::JoinError),
    ShutdownDeadline,
}

impl Error {
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::PackagePolicy { status, .. } => *status,
            Self::PackageInUse(_) | Self::DatabaseLibConflict(_) => StatusCode::CONFLICT,
            Self::SigningStatusUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::IdentityMismatch => StatusCode::MISDIRECTED_REQUEST,
            Self::RouteNotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::Denied | Self::InvalidIdentity(_) => StatusCode::FORBIDDEN,
            Self::Deadline => StatusCode::GATEWAY_TIMEOUT,
            Self::Dhttp(_) => StatusCode::BAD_GATEWAY,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
    pub(crate) fn body_error(self) -> dhttp::BoxError {
        Box::new(self)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PackagePolicy {
                code: "publisher_ownership_conflict",
                ..
            } => f.write_str(
                "package belongs to another author or its publisher could not be verified",
            ),
            Self::PackagePolicy { code, .. } => f.write_str(code),
            Self::PackageInUse(dependents) => {
                f.write_str("Package is required by ")?;
                for (i, (id, version)) in dependents.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{id}@{version}")?;
                }
                Ok(())
            }
            Self::SigningStatusUnavailable => f.write_str("signing_status_unavailable"),
            Self::BadRequest(s)
            | Self::DatabaseLibConflict(s)
            | Self::InvalidConfig(s)
            | Self::InvalidComponent(s)
            | Self::InvalidIdentity(s) => f.write_str(s),
            Self::Guest(e) => write!(f, "guest execution: {e}"),
            Self::Io(e) => write!(f, "I/O: {e}"),
            Self::Database(e) => write!(f, "access database: {e}"),
            Self::ConfigDatabase(e) => write!(f, "configuration database: {e}"),
            Self::Http(e) => write!(f, "HTTP: {e}"),
            Self::Dhttp(e) => write!(f, "DHTTP: {e}"),
            Self::Task(e) => write!(f, "application task: {e}"),
            Self::GuestRejectedResponse(e) => write!(f, "guest rejected response: {e:?}"),
            Self::IdentityMismatch => f.write_str("request authority does not match endpoint"),
            Self::MissingHandshake => f.write_str("trusted handshake is missing"),
            Self::RouteNotFound => f.write_str("route not found"),
            Self::MethodNotAllowed => f.write_str("method not allowed"),
            Self::Denied => f.write_str("permission denied"),
            Self::Deadline => f.write_str("execution deadline exceeded"),
            Self::GuestExitedWithoutResponse => f.write_str("guest exited without a response"),
            Self::ShutdownDeadline => f.write_str("application shutdown deadline exceeded"),
        }
    }
}
impl std::error::Error for Error {}

macro_rules! from_error {
    ($source:ty, $variant:ident) => {
        impl From<$source> for Error {
            fn from(error: $source) -> Self {
                Self::$variant(error)
            }
        }
    };
}
from_error!(std::io::Error, Io);
from_error!(rusqlite::Error, ConfigDatabase);
from_error!(access_control::Error, Database);
from_error!(http::Error, Http);
from_error!(dhttp::Error, Dhttp);
from_error!(wasmtime::Error, Guest);
from_error!(tokio::task::JoinError, Task);
