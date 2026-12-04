//! Message can forward an already committed prefix without making incomplete uploads readable.
use super::*;

pub(super) const HEADER: &str = "pishoo-file-committed-range";

pub(super) fn available(request: &Request<Body>) -> bool {
    request
        .extensions()
        .get::<Arc<crate::sandbox::Lib>>()
        .is_some_and(|lib| {
            lib.id.split_once('/').is_some_and(|(author, name)| {
                crate::package::is_standard_author(author) && name == "std/comm/message"
            })
        })
}

fn bounds(value: &str) -> Result<(u64, u64), Failure> {
    let bad = || fail(400, "expected a single explicit byte range");
    let (first, last) = value
        .strip_prefix("bytes=")
        .and_then(|v| v.split_once('-'))
        .ok_or_else(bad)?;
    let parse = |v: &str| {
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        v.parse::<u64>().map_err(|_| bad())
    };
    Ok((parse(first)?, parse(last)?))
}

pub(super) async fn read(
    root: Arc<Dir>,
    request: Request<Body>,
    id: String,
) -> Result<Response, Failure> {
    let (first, last) = bounds(
        one(request.headers(), "range")?.ok_or_else(|| fail(400, "explicit Range required"))?,
    )?;
    let condition = one(request.headers(), "if-match")?.map(str::to_owned);
    for unsupported in [
        "if-range",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
    ] {
        if request.headers().contains_key(unsupported) {
            return Err(fail(400, "unsupported committed range condition"));
        }
    }
    let files = root.clone();
    let (value, file) = index(root, move |db| {
        let tx = db.transaction().map_err(storage)?;
        let value = record(&tx, &id)?;
        progress(&value)?;
        if let Some(condition) = &condition
            && !value
                .digest
                .as_ref()
                .is_some_and(|digest| etags(condition, &format!("\"blake3-{digest}\""), false))
        {
            return Err(fail(412, "committed range precondition failed"));
        }
        // Open under the same index lock as the offset check. A DELETE and a
        // new upload may reuse the filename; the returned fd pins this inode.
        let file = if first <= last && last < value.offset {
            let mut file = open(
                &content_dir(&files, &value)?,
                content_name(&value),
                false,
                false,
            )?;
            let size = file.metadata().map_err(io)?.len();
            if size < value.offset || (value.digest.is_some() && size != value.size) {
                return Err(fail(503, "content does not match committed offset"));
            }
            file.seek(SeekFrom::Start(first)).map_err(io)?;
            Some(file)
        } else {
            None
        };
        tx.commit().map_err(storage)?;
        Ok((value, file))
    })
    .await?;

    let mut response = if let Some(file) = file {
        use tokio::io::AsyncReadExt;
        let length = last - first + 1;
        Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, length)
            .header(
                header::CONTENT_RANGE,
                format!("bytes {first}-{last}/{}", value.size),
            )
            .body(Body::from_stream(
                tokio_util::io::ReaderStream::with_capacity(
                    tokio::fs::File::from_std(file).take(length),
                    16 * 1024,
                ),
            ))
            .unwrap()
    } else {
        Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(header::CONTENT_RANGE, format!("bytes */{}", value.size))
            .body(Body::empty())
            .unwrap()
    };
    upload_headers(&mut response, &value);
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    if let Some(digest) = value.digest {
        response.headers_mut().insert(
            header::ETAG,
            format!("\"blake3-{digest}\"")
                .parse()
                .map_err(|_| fail(503, "invalid stored file digest"))?,
        );
    }
    Ok(response)
}
