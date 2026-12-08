use std::io::{Read, Write};

use pishoo_sdk::{
    db,
    file_http::{CacheControl, Disposition, ServeOptions, serve_file},
    fs, identity, query,
};
use serde_json::{Value, json};
use wasip2::http::{outgoing_handler, types::*};

struct Handler;

fn call(target: &str, path: &str) -> Result<Vec<u8>, String> {
    let request = OutgoingRequest::new(Fields::new());
    request.set_scheme(Some(&Scheme::Https)).unwrap();
    request.set_authority(Some(target)).unwrap();
    request.set_path_with_query(Some(path)).unwrap();
    let future = outgoing_handler::handle(request, None).map_err(|e| format!("{e:?}"))?;
    future.subscribe().block();
    let response = future
        .get()
        .unwrap()
        .unwrap()
        .map_err(|e| format!("{e:?}"))?;
    let status = response.status();
    let body = response.consume().unwrap();
    let mut bytes = Vec::new();
    body.stream().unwrap().read_to_end(&mut bytes).unwrap();
    if status != 200 {
        return Err(format!("status {status}"));
    }
    Ok(bytes)
}

fn sql(operation: &str, input: &IncomingRequest) -> Value {
    const TABLE: &str = "CREATE TABLE IF NOT EXISTS event(value INTEGER)";
    db::execute_batch(TABLE).unwrap();
    if operation == "init" {
        db::execute_batch("PRAGMA user_version=1; INSERT INTO event VALUES(1)").unwrap();
        return json!({"rows":1});
    }
    if operation == "read" {
        use db::RowExt;
        let rows = db::query("SELECT value FROM event ORDER BY value", &[]).unwrap();
        let values = rows
            .iter()
            .map(|row| row.get::<i64>(0).unwrap())
            .collect::<Vec<_>>();
        let wal: String = db::query("PRAGMA journal_mode", &[]).unwrap()[0]
            .get(0)
            .unwrap();
        let foreign_keys: i64 = db::query("PRAGMA foreign_keys", &[]).unwrap()[0]
            .get(0)
            .unwrap();
        let timeout: i64 = db::query("PRAGMA busy_timeout", &[]).unwrap()[0]
            .get(0)
            .unwrap();
        let synchronous: i64 = db::query("PRAGMA synchronous", &[]).unwrap()[0]
            .get(0)
            .unwrap();
        return json!({"values":values, "wal":wal, "foreign_keys":foreign_keys, "timeout":timeout, "synchronous":synchronous});
    }
    if operation == "write" {
        let receipt = db::execute("INSERT INTO event VALUES(?)", &[2.into()]).unwrap();
        return json!({"rows":receipt.rows_affected, "id":receipt.last_insert_rowid});
    }
    let tx = db::begin(db::TxMode::Immediate).unwrap();
    tx.execute_batch("INSERT INTO event VALUES(10)").unwrap();
    tx.execute("INSERT INTO event VALUES(?)", &[20.into()])
        .unwrap();
    let rows = tx
        .query("SELECT value FROM event WHERE value IN (10,20)", &[])
        .unwrap();
    match operation {
        "commit" => tx.commit().unwrap(),
        "rollback" => tx.rollback().unwrap(),
        "drop" => drop(tx),
        "trap" => panic!("probe traps with an open transaction"),
        "wait" => {
            let stream = input.consume().unwrap().stream().unwrap();
            stream.subscribe().block();
            panic!("probe ends with an open transaction");
        }
        _ => panic!("invalid DB probe operation"),
    }
    json!({"rows":rows.len()})
}

fn file_operation(input: &IncomingRequest, path: &str) -> Result<Value, fs::FsError> {
    let (operation, params) = path.split_once('?').unwrap_or((path, ""));
    let params = query::parse_query(params).unwrap();
    let param = |key| query::required(&params, key).unwrap();
    let optional = |key| query::single(&params, key).unwrap();
    let scope = optional("scope").unwrap_or("scope");
    let size = || param("size").parse().unwrap();
    let body = || input.consume().unwrap();
    let stat = match operation {
        "/file/create" => fs::create(&fs::CreateSpec {
            scope: scope.into(),
            name: optional("name").unwrap_or("file.bin").into(),
            media_type: "application/octet-stream".into(),
            size: size(),
            idempotency_key: optional("key").map(str::to_owned),
        })?
        .stat()?,
        "/file/stat" => fs::stat(scope, param("id"))?,
        "/file/lookup" => {
            return Ok(json!({"id":fs::lookup_ready(scope, param("digest"))?.map(|file| file.id)}));
        }
        "/file/receive" => {
            let file = fs::open(scope, param("id"))?;
            let body = body();
            file.splice_in(&body.stream().unwrap(), param("offset").parse().unwrap())?
        }
        "/file/temp" => {
            let file = temp(
                scope,
                size(),
                optional("media").unwrap_or("application/octet-stream"),
            )?;
            let body = body();
            let stat = file.splice_in(&body.stream().unwrap(), 0)?;
            match optional("action") {
                Some("trap") => panic!("probe traps with an open temporary file"),
                Some("commit") => file.commit()?,
                _ => stat,
            }
        }
        "/file/quota" => {
            let mut files = Vec::new();
            for _ in 0..17 {
                files.push(temp(scope, 0, "application/octet-stream")?);
            }
            return Ok(json!({}));
        }
        "/file/digest" => {
            let algorithm = if param("algorithm") == "blake3" {
                fs::DigestAlgorithm::Blake3
            } else {
                fs::DigestAlgorithm::Sha256
            };
            return Ok(json!({"digest":fs::open(scope, param("id"))?.digest(algorithm)?.hex}));
        }
        "/file/delete" => {
            fs::unlink(scope, param("id"))?;
            return Ok(json!({}));
        }
        "/file/pull" => {
            let mut payload = Vec::new();
            body().stream().unwrap().read_to_end(&mut payload).unwrap();
            let (target, path) = param("url")
                .strip_prefix("https://")
                .unwrap()
                .split_once('/')
                .unwrap();
            let fields = Fields::new();
            fields
                .append("pishoo-expect-subject", param("subject").as_bytes())
                .unwrap();
            if !payload.is_empty() {
                fields.append("content-type", b"application/json").unwrap();
            }
            let request = OutgoingRequest::new(fields);
            request.set_scheme(Some(&Scheme::Https)).unwrap();
            request.set_authority(Some(target)).unwrap();
            request
                .set_path_with_query(Some(&format!("/{path}")))
                .unwrap();
            let upload = if payload.is_empty() {
                None
            } else {
                request.set_method(&Method::Post).unwrap();
                Some(request.body().unwrap())
            };
            let interrupted = |error| fs::FsError::Conflict(format!("upstream: {error:?}"));
            let future = outgoing_handler::handle(request, None).map_err(interrupted)?;
            if let Some(upload) = upload {
                upload.write().unwrap().write_all(&payload).unwrap();
                OutgoingBody::finish(upload, None).map_err(interrupted)?;
            }
            future.subscribe().block();
            let response = future.get().unwrap().unwrap().map_err(interrupted)?;
            if response.status() != 200 {
                return Err(fs::FsError::Conflict(format!(
                    "upstream status {}",
                    response.status()
                )));
            }
            let file = temp(scope, size(), "application/octet-stream")?;
            let body = response.consume().unwrap();
            file.splice_in(&body.stream().unwrap(), 0)?;
            let (algorithm, digest) = param("digest")
                .split_once(':')
                .unwrap_or(("sha256", param("digest")));
            let algorithm = if algorithm == "blake3" {
                fs::DigestAlgorithm::Blake3
            } else {
                fs::DigestAlgorithm::Sha256
            };
            if file.digest(algorithm)?.hex != digest {
                return Err(fs::FsError::Conflict("digest mismatch".into()));
            }
            file.commit()?
        }
        _ => return Err(fs::FsError::Invalid("unknown file operation".into())),
    };
    let (offset, sha256) = match &stat.state {
        fs::State::Ready(digest) => (stat.size, Some(digest)),
        fs::State::Uploading(upload) => (upload.offset, None),
    };
    Ok(
        json!({"id":stat.id, "offset":offset, "size":stat.size, "ready":sha256.is_some(), "sha256":sha256}),
    )
}

fn temp(scope: &str, size: u64, media: &str) -> Result<fs::File, fs::FsError> {
    fs::open_temp(&fs::TempSpec {
        scope: scope.into(),
        name: "remote.bin".into(),
        media_type: media.into(),
        max_size: size,
        expected_size: Some(size),
    })
}

fn file_status(error: fs::FsError) -> (u16, Value) {
    use fs::FsError::*;
    let status = match error {
        NotFound => 404,
        Conflict(_) => 409,
        TooLarge => 413,
        Invalid(_) => 400,
        IoError(_) => 500,
    };
    (status, json!({"error":format!("{error:?}")}))
}

impl wasip2::exports::http::incoming_handler::Guest for Handler {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        let path = request.path_with_query().unwrap_or_default();
        let uri = path.split_once('?').map_or(path.as_str(), |(uri, _)| uri);
        let mut out = out;
        let (status, document) = if uri == "/file/respond" {
            let params = query::parse_query(path.split_once('?').unwrap().1).unwrap();
            let scope = query::single(&params, "scope").unwrap().unwrap_or("scope");
            let id = query::required(&params, "id").unwrap();
            match fs::open(scope, id) {
                Ok(file) => {
                    let options = ServeOptions {
                        disposition: Disposition::Inline,
                        cache: CacheControl::PrivateRevalidate,
                        filename: None,
                        media_type: None,
                    };
                    match serve_file(&request, out, &file, &options) {
                        Ok(()) => return,
                        Err((param, error)) => {
                            out = param;
                            (error.status, json!({"error": error.message}))
                        }
                    }
                }
                Err(error) => file_status(error),
            }
        } else if let Some(operation) = path.strip_prefix("/db/") {
            (200, sql(operation, &request))
        } else if path.starts_with("/file/") {
            match file_operation(&request, &path) {
                Ok(document) => (200, document),
                Err(error) => file_status(error),
            }
        } else if path == "/source" {
            (200, json!({"source":identity::current().service_package()}))
        } else if path.starts_with("/identity") {
            let context = identity::current();
            let local = &context.local;
            let caller = match &context.caller {
                identity::Caller::Direct(actor) => Some((&actor.name, &actor.subject)),
                identity::Caller::Delegated(delegation) => {
                    Some((&delegation.agent.name, &delegation.agent.subject))
                }
                identity::Caller::LocalService(service) => match &service.origin {
                    identity::Origin::Direct(actor) => Some((&actor.name, &actor.subject)),
                    identity::Origin::Delegated(delegation) => {
                        Some((&delegation.agent.name, &delegation.agent.subject))
                    }
                    identity::Origin::Anonymous => None,
                },
                identity::Caller::Anonymous => None,
            };
            (
                200,
                json!({"local": [local.name, local.subject], "caller": caller,
                    "delegated": matches!(context.caller, identity::Caller::Delegated(_))}),
            )
        } else {
            (
                200,
                match call(
                    &request
                        .headers()
                        .get("x-target")
                        .first()
                        .map(|bytes| String::from_utf8(bytes.clone()).unwrap())
                        .unwrap_or_else(|| "~".into()),
                    "/std/native",
                ) {
                    Ok(bytes) => json!({"ok": String::from_utf8(bytes).unwrap()}),
                    Err(error) => json!({"error": error}),
                },
            )
        };
        let response = OutgoingResponse::new(Fields::new());
        response.set_status_code(status).unwrap();
        let body = response.body().unwrap();
        ResponseOutparam::set(out, Ok(response));
        body.write()
            .unwrap()
            .write_all(&serde_json::to_vec(&document).unwrap())
            .unwrap();
        OutgoingBody::finish(body, None).unwrap();
    }
}
impl wasip2::exports::cli::run::Guest for Handler {
    fn run() -> Result<(), ()> {
        let context = identity::current();
        assert!(matches!(context.caller, identity::Caller::Anonymous));
        assert!(!context.local.subject.is_empty());
        let bytes = call("~", "/std/native").map_err(|_| ())?;
        db::execute_batch("CREATE TABLE IF NOT EXISTS cli_result(body BLOB)").map_err(|_| ())?;
        db::execute("INSERT INTO cli_result VALUES (?)", &[bytes.into()]).map_err(|_| ())?;
        Ok(())
    }
}
wasip2::http::proxy::export!(Handler);
wasip2::cli::command::export!(Handler);
