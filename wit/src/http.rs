pub use client::ordinary::{HttpError, HttpErrorKind, Request, Response, get, post, request};
pub use response::{ApiError, sse_event};
pub use router::ParsedPath;

pub mod client;
mod field_names;
pub mod incoming;

pub mod router {
    use std::borrow::Cow;

    use super::{ApiError, decode};

    pub type Params<'a> = Vec<(&'a str, String)>;
    pub type MatchedParams<'path, 'template> = Vec<(&'template str, Cow<'path, str>)>;

    pub struct ParsedPath(Vec<String>);

    impl ParsedPath {
        pub fn parse(raw_path: &str) -> Result<Self, ApiError> {
            let path = raw_path
                .strip_prefix('/')
                .filter(|path| !path.contains(['?', '#']))
                .ok_or_else(|| ApiError::bad_request("expected an absolute URI path"))?;
            let segments = path
                .trim_end_matches('/')
                .split_terminator('/')
                .map(|segment| {
                    let segment = decode(segment, false)?;
                    if matches!(segment.as_str(), "" | "." | "..")
                        || segment.contains(['/', '\\'])
                        || segment.chars().any(char::is_control)
                    {
                        return Err(ApiError::bad_request("invalid path segment"));
                    }
                    Ok(segment)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Self(segments))
        }

        pub fn match_template<'path, 'template>(
            &'path self,
            template: &'template str,
        ) -> Result<Option<MatchedParams<'path, 'template>>, ApiError> {
            let invalid_template = || ApiError::internal("invalid route template");
            let template = template.strip_prefix('/').ok_or_else(invalid_template)?;
            let mut expected = template
                .trim_end_matches('/')
                .split_terminator('/')
                .peekable();
            let mut actual = self.0.iter();
            let mut params = Vec::new();
            while let Some(segment) = expected.next() {
                let Some(value) = actual.next() else {
                    return Ok(None);
                };
                if let Some(param) = segment
                    .strip_prefix('{')
                    .and_then(|part| part.strip_suffix('}'))
                {
                    let name = param.strip_prefix('*').unwrap_or(param);
                    if name.is_empty()
                        || name.contains(['{', '}', '*'])
                        || params.iter().any(|(key, _)| *key == name)
                    {
                        return Err(invalid_template());
                    }
                    if param.starts_with('*') {
                        if expected.peek().is_some() {
                            return Err(invalid_template());
                        }
                        let rest = std::iter::once(value.as_str())
                            .chain(actual.map(String::as_str))
                            .collect::<Vec<_>>()
                            .join("/");
                        params.push((name, Cow::Owned(rest)));
                        return Ok(Some(params));
                    }
                    params.push((name, Cow::Borrowed(value.as_str())));
                } else if segment != value {
                    return Ok(None);
                }
            }
            Ok(actual.next().is_none().then_some(params))
        }
    }

    /// Matches a single template against an absolute URI path.
    pub fn match_path<'a>(template: &'a str, path: &str) -> Result<Option<Params<'a>>, ApiError> {
        Ok(ParsedPath::parse(path)?
            .match_template(template)?
            .map(|params| {
                params
                    .into_iter()
                    .map(|(key, value)| (key, value.into_owned()))
                    .collect()
            }))
    }
}

pub mod query {
    use super::{ApiError, decode};

    pub fn parse_query(query: &str) -> Result<Vec<(String, String)>, ApiError> {
        query
            .strip_prefix('?')
            .unwrap_or(query)
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                Ok((decode(key, true)?, decode(value, true)?))
            })
            .collect()
    }

    pub fn single<'a>(
        query: &'a [(String, String)],
        key: &str,
    ) -> Result<Option<&'a str>, ApiError> {
        let mut values = query.iter().filter(|(name, _)| name == key);
        let value = values.next().map(|(_, value)| value.as_str());
        if values.next().is_some() {
            return Err(ApiError::bad_request(format!(
                "duplicate query parameter {key}"
            )));
        }
        Ok(value)
    }

    pub fn integer(query: &[(String, String)], key: &str) -> Result<Option<i64>, ApiError> {
        single(query, key)?
            .map(|value| {
                value.parse().map_err(|_| {
                    ApiError::bad_request(format!("query parameter {key} must be an integer"))
                })
            })
            .transpose()
    }

    pub fn required<'a>(query: &'a [(String, String)], key: &str) -> Result<&'a str, ApiError> {
        single(query, key)?
            .ok_or_else(|| ApiError::bad_request(format!("missing query parameter {key}")))
    }
}

pub mod response {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ApiError {
        pub status: u16,
        pub code: Option<String>,
        pub message: String,
    }

    macro_rules! status_errors {
        ($($name:ident = $status:literal),* $(,)?) => {$(
            pub fn $name(message: impl Into<String>) -> Self {
                Self::new($status, message)
            }
        )*};
    }

    impl ApiError {
        pub fn new(status: u16, message: impl Into<String>) -> Self {
            Self {
                status,
                code: None,
                message: message.into(),
            }
        }

        pub fn with_code(mut self, code: impl Into<String>) -> Self {
            self.code = Some(code.into());
            self
        }

        status_errors! {
            bad_request = 400, forbidden = 403, not_found = 404, method_not_allowed = 405,
            conflict = 409, payload_too_large = 413, unsupported_media_type = 415,
            internal = 500, service_unavailable = 503,
        }

        pub fn json_body(&self) -> String {
            let code = self.code.as_deref().unwrap_or(match self.status {
                400 => "bad_request",
                401 => "unauthorized",
                403 => "forbidden",
                404 => "not_found",
                405 => "method_not_allowed",
                409 => "conflict",
                410 => "gone",
                412 => "precondition_failed",
                413 => "payload_too_large",
                415 => "unsupported_media_type",
                416 => "range_not_satisfiable",
                422 => "unprocessable_content",
                428 => "precondition_required",
                429 => "too_many_requests",
                500 => "internal_server_error",
                502 => "bad_gateway",
                503 => "service_unavailable",
                504 => "gateway_timeout",
                _ => "request_failed",
            });
            serde_json::json!({ "error": code, "message": self.message }).to_string()
        }
    }

    impl std::fmt::Display for ApiError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "HTTP {}: {}", self.status, self.message)
        }
    }

    impl std::error::Error for ApiError {}

    pub fn sse_event(
        event: Option<&str>,
        id: Option<&str>,
        data: &str,
    ) -> Result<String, ApiError> {
        let mut output = String::new();
        for (field, value) in [("event", event), ("id", id)] {
            if let Some(value) = value {
                if value.chars().any(char::is_control) {
                    return Err(ApiError::bad_request(format!("invalid SSE {field}")));
                }
                output.push_str(&format!("{field}: {value}\n"));
            }
        }
        for line in data.replace("\r\n", "\n").split(['\r', '\n']) {
            output.push_str("data: ");
            output.push_str(line);
            output.push('\n');
        }
        output.push('\n');
        Ok(output)
    }
}

fn decode(input: &str, query: bool) -> Result<String, ApiError> {
    let invalid_encoding = || ApiError::bad_request("invalid URL encoding");
    let mut input = input.bytes();
    let mut decoded = Vec::with_capacity(input.len());
    while let Some(byte) = input.next() {
        let byte = match byte {
            b'%' => {
                let mut hex = input
                    .by_ref()
                    .take(2)
                    .map(|byte| char::from(byte).to_digit(16));
                let high = hex.next().flatten().ok_or_else(invalid_encoding)?;
                let low = hex.next().flatten().ok_or_else(invalid_encoding)?;
                (high * 16 + low) as u8
            }
            b'+' if query => b' ',
            byte => byte,
        };
        decoded.push(byte);
    }
    String::from_utf8(decoded).map_err(|_| invalid_encoding())
}
