//! The owner's personal file library.
use super::*;

const MAX_IMPORT_BYTES: u64 = 1024 * 1024 * 1024;

fn reply(result: Result<Response, Failure>) -> Response {
    let mut response = match result {
        Ok(response) => response,
        Err((status, message)) => {
            let status = StatusCode::from_u16(status).unwrap();
            if !message.is_empty()
                && message
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            {
                crate::error::failure(status, &message, &message)
            } else {
                crate::error::status_failure(status, message)
            }
        }
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

async fn read_library(root: Dir, request: Request<Body>) -> Result<Response, Failure> {
    let resource = request.uri().path().strip_prefix("/std/sys/file/").unwrap();
    let q = query(&request, &["version"])?;
    let path = percent_encoding::percent_decode_str(resource)
        .decode_utf8()
        .map_err(|_| fail(400, "invalid library path"))?
        .into_owned();
    let expected = q.get("version").cloned();
    let info = request.method() == Method::HEAD;
    // Imports use metadata to resume each range and request the digest at completion.
    let hash_contents = info && one(request.headers(), "prefer")? != Some("return=minimal");
    let (file,metadata)=blocking(move || {
        if !valid_directory(&path){return Err(fail(400,"invalid personal file path"));}
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
        let directory = if parent.is_empty() { root } else { open_directory(&root, parent, false).map_err(personal_io)? };
        let mut file = open_file(&directory, name, false, false).map_err(personal_io)?;
        let selected = file.metadata().map_err(io)?;
        let size = selected.len();
        if size > MAX_IMPORT_BYTES { return Err(fail(413, "personal file exceeds import limit")); }
        let version = source_version(&selected);
        if expected.as_ref().is_some_and(|value|value!=&version){return Err(fail(409,"personal file version changed"));}
        let mut metadata=json!({"name":name,"size":size,"version":version,"media_type":mime_guess::from_path(name).first_or_octet_stream().essence_str()});
        if hash_contents {
            let mut digest = blake3::Hasher::new();
            let mut buffer = [0; 64 * 1024];
            loop {
                let count = file.read(&mut buffer).map_err(io)?;
                if count == 0 { break; }
                digest.update(&buffer[..count]);
            }
            if version != source_version(&file.metadata().map_err(io)?) {
                return Err(fail(409, "personal file version changed"));
            }
            metadata["digest"] = digest.finalize().to_hex().to_string().into();
        }
        Ok((file,metadata))
    }).await?;
    if request.method() == Method::HEAD {
        let mut response = StatusCode::OK.into_response();
        for (field, value) in [
            (
                header::CONTENT_TYPE,
                metadata["media_type"].as_str().unwrap().to_owned(),
            ),
            (header::CONTENT_LENGTH, metadata["size"].to_string()),
            (
                header::ETAG,
                format!("\"{}\"", metadata["version"].as_str().unwrap()),
            ),
        ] {
            response.headers_mut().insert(
                field,
                value
                    .parse()
                    .map_err(|_| fail(500, "invalid library metadata"))?,
            );
        }
        response.headers_mut().insert(
            "pishoo-file-metadata",
            base64::engine::general_purpose::STANDARD
                .encode(metadata.to_string())
                .parse()
                .unwrap(),
        );
        if let Some(digest) = metadata["digest"].as_str() {
            response
                .headers_mut()
                .insert("pishoo-file-digest", digest.parse().unwrap());
        }
        return Ok(response);
    }
    crate::static_files::response(file, metadata["name"].as_str().unwrap(), &request)
        .map_err(|error| fail(503, error.to_string()))
}

fn source_version(metadata: &std::fs::Metadata) -> String {
    use std::os::unix::fs::MetadataExt;
    format!(
        "{:x}",
        sha2::Sha256::digest(
            format!(
                "{}:{}:{}:{}:{}:{}:{}",
                metadata.dev(),
                metadata.ino(),
                metadata.len(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec()
            )
            .as_bytes()
        )
    )
}
pub(crate) fn personal_files_router(
    apis: &mut crate::routes::api::Catalog,
    root: std::path::PathBuf,
    endpoint: dhttp::Endpoint,
) -> Router {
    let files_root = root.clone();
    let files_endpoint = endpoint.clone();
    let handler = move |request: Request<Body>| {
        let (root, endpoint) = (files_root.clone(), files_endpoint.clone());
        async move { reply(personal_file(root, endpoint, request).await) }
    };
    let list = move |request: Request<Body>| {
        let (root, endpoint) = (root.clone(), endpoint.clone());
        async move { reply(list_library(root, endpoint, request).await) }
    };
    crate::routes::api::native_routes! { apis;
        "/std/sys/file/list" => get(list, Owner, "List personal files");
        "/std/sys/file/{*path}" => get(handler.clone(), Owner, "Read a personal file"),
            head(handler.clone(), Owner, "Read file metadata"),
            put(handler.clone(), Owner, "Write a personal file"),
            delete(handler, Owner, "Delete a personal file");
    }
}

fn personal_io(error: std::io::Error) -> Failure {
    if error.kind() == std::io::ErrorKind::NotFound {
        fail(404, "personal file not found")
    } else {
        io(error)
    }
}

async fn personal_file(
    root: std::path::PathBuf,
    endpoint: dhttp::Endpoint,
    request: Request<Body>,
) -> Result<Response, Failure> {
    crate::routes::require_owner(&endpoint, request.extensions().get())
        .map_err(|_| fail(403, "owner required for personal files"))?;
    let path = request.uri().path().strip_prefix("/std/sys/file/").unwrap();
    let path = percent_encoding::percent_decode_str(path)
        .decode_utf8()
        .map_err(|_| fail(400, "invalid personal file path"))?
        .into_owned();
    if !valid_directory(&path)
        || path
            .split('/')
            .any(|part| part.starts_with(".pishoo-copy-"))
    {
        return Err(fail(400, "invalid personal file path"));
    }
    let root = blocking(move || {
        let fd = rustix::fs::open(
            &root,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|error| io(error.into()))?;
        Ok(Dir::from_std_file(std::fs::File::from(fd)))
    })
    .await?;
    if matches!(*request.method(), Method::GET | Method::HEAD) {
        return read_library(root, request).await;
    }
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
    let parent = parent.to_owned();
    let name = name.to_owned();
    let directory = blocking({
        let source = root.try_clone().map_err(io)?;
        move || {
            if parent.is_empty() {
                Ok(source)
            } else {
                open_directory(&source, &parent, false).map_err(personal_io)
            }
        }
    })
    .await?;
    if request.method() == Method::DELETE {
        blocking(move || {
            let _file = open_file(&directory, &name, false, false).map_err(personal_io)?;
            directory.remove_file(&name).map_err(personal_io)?;
            directory.into_std_file().sync_all().map_err(io)
        })
        .await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let (directory, temporary, file, cleanup) = blocking(move || {
        let source = root.into_std_file().metadata().map_err(io)?;
        let temporary = format!(".pishoo-copy-{}", random_id()?);
        let cleanup_dir = directory.try_clone().map_err(io)?;
        let file = open(&directory, &temporary, true, true)?;
        let cleanup = scopeguard::guard((cleanup_dir, temporary.clone()), |(dir, name)| {
            let _ = dir.remove_file(name);
        });
        crate::fs::inherit_owner(&file, &source).map_err(|error| fail(500, error.to_string()))?;
        Ok((directory, temporary, file, cleanup))
    })
    .await?;
    let (mut body, mut output) = (request.into_body(), tokio::fs::File::from_std(file));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    let mut size = 0u64;
    while let Some(frame) = tokio::time::timeout_at(deadline, body.frame())
        .await
        .map_err(|_| fail(408, "file upload timed out"))?
    {
        let data = frame
            .map_err(|_| fail(400, "file upload interrupted"))?
            .into_data()
            .map_err(|_| fail(400, "file upload trailers unsupported"))?;
        size = size
            .checked_add(data.len() as u64)
            .filter(|size| *size <= MAX_IMPORT_BYTES)
            .ok_or_else(|| fail(413, "personal file exceeds upload limit"))?;
        output.write_all(&data).await.map_err(io)?;
    }
    output.sync_all().await.map_err(io)?;
    drop(output);
    blocking(move || {
        directory
            .rename(&temporary, &directory, &name)
            .map_err(io)?;
        scopeguard::ScopeGuard::into_inner(cleanup);
        directory.into_std_file().sync_all().map_err(io)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn list_library(
    root: std::path::PathBuf,
    endpoint: dhttp::Endpoint,
    request: Request<Body>,
) -> Result<Response, Failure> {
    crate::routes::require_owner(&endpoint, request.extensions().get())
        .map_err(|_| fail(403, "owner required for personal files"))?;
    let query = query(&request, &["path", "limit", "cursor"])?;
    let path = query.get("path").cloned().unwrap_or_default();

    if !path.is_empty() && !valid_directory(&path) {
        return Err(fail(400, "invalid personal directory"));
    }
    let limit = query
        .get("limit")
        .map(|s| s.parse::<usize>().map_err(|_| fail(400, "invalid limit")))
        .transpose()?
        .unwrap_or(100);
    if !(1..=100).contains(&limit) {
        return Err(fail(400, "invalid limit"));
    }
    let cursor = query.get("cursor").cloned();
    let page=blocking(move||{
        use std::os::unix::fs::MetadataExt;
        let root=match rustix::fs::open(&root,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::DIRECTORY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,rustix::fs::Mode::empty()){
            Ok(fd)=>Dir::from_std_file(std::fs::File::from(fd)),
            Err(rustix::io::Errno::NOENT)if path.is_empty()=>return Ok(json!({"path":"","items":[],"next_cursor":null})),
            Err(error)=>return Err(io(error.into())),
        };
        let directory=if path.is_empty(){root}else{directory(&root,&path,false)?};
        let before=source_version(&directory.try_clone().map_err(io)?.into_std_file().metadata().map_err(io)?);
        let mut entries=Vec::new();
        for entry in directory.entries().map_err(io)?{
            let entry=entry.map_err(io)?;let name=entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".pishoo-copy-"){continue;}
            let kind=entry.file_type().map_err(io)?;
            if !kind.is_dir()&&!kind.is_file(){continue;}
            let file=if kind.is_dir(){
                std::fs::File::from(rustix::fs::openat(&directory,name.as_str(),rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::DIRECTORY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,rustix::fs::Mode::empty()).map_err(|e|io(e.into()))?)
            }else{open(&directory,&name,false,false)?};
            let metadata=file.metadata().map_err(io)?;
            let relative=if path.is_empty(){name.clone()}else{format!("{path}/{name}")};
            let mut item=json!({"name":name,"path":relative,"kind":if kind.is_dir(){"directory"}else{"file"},"modified_at":metadata.mtime()});
            if kind.is_file(){item["size"]=json!(metadata.len());item["media_type"]=json!(mime_guess::from_path(&name).first_or_octet_stream().essence_str());item["version"]=json!(source_version(&metadata));}
            entries.push(item);
        }
        entries.sort_by(|a,b|(a["kind"].as_str().unwrap(),a["name"].as_str().unwrap()).cmp(&(b["kind"].as_str().unwrap(),b["name"].as_str().unwrap())));
        if before!=source_version(&directory.try_clone().map_err(io)?.into_std_file().metadata().map_err(io)?){return Err(fail(409,"directory_changed"));}
        let baseline=format!("{:x}",sha2::Sha256::digest(serde_json::to_vec(&entries).unwrap()));
        let after=if let Some(cursor)=cursor{
            let data=base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cursor).map_err(|_|fail(400,"invalid cursor"))?;
            let cursor:Value=serde_json::from_slice(&data).map_err(|_|fail(400,"invalid cursor"))?;
            if cursor["path"]!=path||cursor["baseline"]!=baseline{return Err(fail(409,"directory_changed"));}
            cursor["after"].as_u64().ok_or_else(||fail(400,"invalid cursor"))? as usize
        }else{0};
        if after>entries.len(){return Err(fail(409,"directory_changed"));}
        let end=(after+limit).min(entries.len());
        let next=(end<entries.len()).then(||base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"path":path,"baseline":baseline,"after":end})).unwrap()));
        Ok(json!({"path":path,"items":&entries[after..end],"next_cursor":next}))
    }).await?;
    Ok(axum::Json(page).into_response())
}
