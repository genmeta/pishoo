//! HTTP validators, byte ranges and streaming for host-managed files.

use crate::{fs, http::incoming, response::ApiError};
use wasip2::http::types::Fields;

#[derive(Clone, Copy)]
pub enum Disposition {
    Inline,
    Attachment,
}

#[derive(Clone, Copy)]
pub enum CacheControl {
    NoStore,
    PrivateRevalidate,
    PrivateImmutable,
}

pub struct ServeOptions<'a> {
    pub disposition: Disposition,
    pub cache: CacheControl,
    pub filename: Option<&'a str>,
    pub media_type: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FileResponsePlan {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Option<(u64, u64)>,
}

pub fn plan_file_response(
    method: &str,
    if_none_match: Option<&str>,
    range: Option<&str>,
    if_range: Option<&str>,
    stat: &fs::FileStat,
    opts: &ServeOptions<'_>,
) -> Result<FileResponsePlan, ApiError> {
    let fs::State::Ready(sha256) = &stat.state else {
        return Err(error(409, "file upload incomplete"));
    };
    plan_response(
        method,
        if_none_match,
        range,
        if_range,
        stat,
        opts,
        &format!("\"{sha256}\""),
    )
}

fn plan_response(
    method: &str,
    if_none_match: Option<&str>,
    range: Option<&str>,
    if_range: Option<&str>,
    stat: &fs::FileStat,
    opts: &ServeOptions<'_>,
    etag: &str,
) -> Result<FileResponsePlan, ApiError> {
    if !matches!(method, "GET" | "HEAD") {
        return Err(error(405, "file response requires GET or HEAD"));
    }
    if !matches!(stat.state, fs::State::Ready(_)) {
        return Err(error(409, "file upload incomplete"));
    }
    let mut headers = vec![
        ("accept-ranges", "bytes".into()),
        ("etag", etag.into()),
        (
            "cache-control",
            match opts.cache {
                CacheControl::NoStore => "no-store",
                CacheControl::PrivateRevalidate => "private, no-cache",
                CacheControl::PrivateImmutable => "private, max-age=31536000, immutable",
            }
            .into(),
        ),
        ("x-content-type-options", "nosniff".into()),
    ];
    if if_none_match.is_some_and(|value| matches_etag(value, etag, true)) {
        return Ok(FileResponsePlan {
            status: 304,
            headers,
            body: None,
        });
    }

    let selection = range
        .filter(|_| if_range.is_none_or(|value| value.trim() == etag))
        .and_then(|value| byte_range(value, stat.size));
    let (status, start, length) = match selection {
        None => (200, 0, stat.size),
        Some(Ok((start, end))) => {
            headers.push((
                "content-range",
                format!("bytes {start}-{end}/{}", stat.size),
            ));
            (206, start, end - start + 1)
        }
        Some(Err(())) => {
            headers.push(("content-range", format!("bytes */{}", stat.size)));
            headers.push(("content-length", "0".into()));
            return Ok(FileResponsePlan {
                status: 416,
                headers,
                body: None,
            });
        }
    };
    let media_type = opts.media_type.unwrap_or(&stat.media_type);
    headers.extend([
        ("content-type", media_type.to_owned()),
        ("content-length", length.to_string()),
        (
            "content-disposition",
            content_disposition(opts, media_type, &stat.name),
        ),
    ]);
    Ok(FileResponsePlan {
        status,
        headers,
        body: (method == "GET" && length != 0).then_some((start, length)),
    })
}

fn error(status: u16, message: &str) -> ApiError {
    ApiError::new(status, message)
}

fn matches_etag(value: &str, etag: &str, weak: bool) -> bool {
    if value.trim() == "*" {
        return true;
    }
    let mut quoted = false;
    value
        .split(|ch| {
            if ch == '"' {
                quoted = !quoted;
            }
            ch == ',' && !quoted
        })
        .map(str::trim)
        .any(|tag| tag == etag || (weak && tag.strip_prefix("W/") == Some(etag)))
}

fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(value.parse().unwrap_or(u64::MAX))
}

// None ignores an unsupported, malformed or multipart range. Err is an
// otherwise supported single range with no bytes in the representation.
fn byte_range(value: &str, size: u64) -> Option<Result<(u64, u64), ()>> {
    let (unit, value) = value.trim().split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") || value.contains(',') {
        return None;
    }
    let (start, end) = value.split_once('-')?;
    if start.is_empty() {
        let suffix = decimal(end)?;
        return Some(if size == 0 || suffix == 0 {
            Err(())
        } else {
            Ok((size.saturating_sub(suffix), size - 1))
        });
    }
    let start = decimal(start)?;
    let end = if end.is_empty() {
        u64::MAX
    } else {
        decimal(end)?
    };
    Some(if start >= size || end < start {
        Err(())
    } else {
        Ok((start, end.min(size - 1)))
    })
}

fn content_disposition(opts: &ServeOptions<'_>, media_type: &str, name: &str) -> String {
    use std::fmt::Write;

    let essence = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let active = matches!(
        essence.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/xml"
            | "application/xml"
            | "application/javascript"
            | "text/javascript"
    );
    let disposition = if active || matches!(opts.disposition, Disposition::Attachment) {
        "attachment"
    } else {
        "inline"
    };
    let filename = opts.filename.unwrap_or(name);
    let mut fallback = String::new();
    let mut encoded = String::new();
    for ch in filename.chars() {
        fallback.push(
            if ch.is_ascii_graphic() && !matches!(ch, '"' | '\\' | '%' | '/') || ch == ' ' {
                ch
            } else {
                '_'
            },
        );
    }
    for byte in filename.bytes() {
        if byte.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02X}").expect("writing to String");
        }
    }
    format!("{disposition}; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

pub fn serve_file(
    request: &wasip2::http::types::IncomingRequest,
    out: wasip2::http::types::ResponseOutparam,
    file: &fs::File,
    opts: &ServeOptions<'_>,
) -> Result<(), (wasip2::http::types::ResponseOutparam, ApiError)> {
    use wasip2::http::types::Method;
    let method = match request.method() {
        Method::Get => "GET",
        Method::Head => "HEAD",
        _ => "",
    };
    let prepared = (|| {
        let stat = file.stat().map_err(|err| match err {
            fs::FsError::NotFound => error(404, "file not found"),
            _ => error(500, "could not stat file"),
        })?;
        let fields = request.headers();
        let header = |name: &str, repeated: bool| {
            let values = fields.get(name);
            if values.is_empty() {
                return None;
            }
            if repeated || values.len() == 1 {
                return Some(String::from_utf8_lossy(&values.join(&b',')).into_owned());
            }
            Some(",".into())
        };
        let if_none_match = header("if-none-match", true);
        let range = header("range", true);
        let if_range = header("if-range", false);
        plan_file_response(
            method,
            if_none_match.as_deref(),
            range.as_deref(),
            if_range.as_deref(),
            &stat,
            opts,
        )
    })();
    match prepared {
        Ok(mut plan) if plan.status == 416 => {
            let document = error(416, "requested byte range is outside the file").json_body();
            plan.headers.retain(|(name, _)| *name != "content-length");
            plan.headers.extend([
                ("content-type", "application/json".into()),
                ("content-length", document.len().to_string()),
            ]);
            let headers = match response_fields(plan.headers) {
                Ok(headers) => headers,
                Err(error) => return Err((out, error)),
            };
            let body = if method == "HEAD" {
                &[]
            } else {
                document.as_bytes()
            };
            incoming::respond_bytes(out, plan.status, headers, body);
            Ok(())
        }
        Ok(plan) => serve_plan(out, file, plan),
        Err(err) => Err((out, err)),
    }
}

fn response_fields(headers: Vec<(&'static str, String)>) -> Result<Fields, ApiError> {
    let headers = headers
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.into_bytes()))
        .collect::<Vec<_>>();
    Fields::from_list(&headers).map_err(|_| error(500, "invalid file response headers"))
}

/// Sends a prepared file response with backpressure.
pub fn serve_plan(
    out: wasip2::http::types::ResponseOutparam,
    file: &fs::File,
    plan: FileResponsePlan,
) -> Result<(), (wasip2::http::types::ResponseOutparam, ApiError)> {
    use wasip2::http::types::{OutgoingBody, OutgoingResponse, ResponseOutparam};
    let prepare = || {
        let fail = |_| error(500, "could not prepare file response");
        let response = OutgoingResponse::new(response_fields(plan.headers)?);
        response.set_status_code(plan.status).map_err(fail)?;
        let output = plan
            .body
            .map(|(start, len)| {
                let body = response.body().map_err(fail)?;
                let stream = body.write().map_err(fail)?;
                Ok((body, stream, start, len))
            })
            .transpose()?;
        Ok((response, output))
    };
    let (response, output) = match prepare() {
        Ok(prepared) => prepared,
        Err(err) => return Err((out, err)),
    };
    ResponseOutparam::set(out, Ok(response));
    if let Some((body, stream, start, len)) = output {
        let transferred = file.splice_out(&stream, start, len);
        drop(stream);
        // Dropping the unfinished body signals a failed transfer to the peer.
        if matches!(transferred, Ok(written) if written == len) {
            let _ = OutgoingBody::finish(body, None);
        }
    }
    Ok(())
}
