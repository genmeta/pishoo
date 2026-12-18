//! Device administration is checked against transport identity on every request.
use std::sync::Arc;

use access_control::{SubjectId, Visitor};
use axum::{
    Router,
    body::Body,
    response::{IntoResponse, Response},
    routing::any,
};
use http::{Method, Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, mpsc};

use crate::{Error, Result, identity::IdentityHome};

mod migrations;
mod storage;
mod users;
pub(crate) use storage::open;

pub(crate) async fn recover(db: &Arc<Mutex<Connection>>) -> Result<()> {
    users::recover(&mut *db.lock().await)
}

pub(crate) fn router(
    home: IdentityHome,
    db: Arc<Mutex<Connection>>,
    commands: mpsc::Sender<&'static str>,
    reconcile_notify: Arc<Notify>,
) -> Router<Router> {
    let database = db.clone();
    let handler = move |request: Request<Body>| {
        let (home, db, commands, reconcile_notify) = (
            home.clone(),
            db.clone(),
            commands.clone(),
            reconcile_notify.clone(),
        );
        async move {
            let response = match handle(&home, &db, &commands, &reconcile_notify, request).await {
                Ok(response) => response,
                Err(error) => crate::error::respond(error),
            };
            let mut response = response;
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
            response
        }
    };
    Router::new()
        .route("/sys", any(handler.clone()))
        .route("/sys/{*path}", any(handler))
        .merge(permissions_router(database))
}

/// Project device authority into the existing permission catalog for administrators.
fn permissions_router(database: Arc<Mutex<Connection>>) -> Router<Router> {
    use tower::ServiceExt;

    Router::new().route(
        "/std/acl/permission/list",
        any(move |axum::extract::State(catalog): axum::extract::State<Router>, request: Request<Body>| {
            let database = database.clone();
            async move {
                let result: Result<Response> = async {
                    if request.method() != Method::GET {
                        return Ok(catalog
                            .oneshot(request)
                            .await
                            .expect("Router is infallible"));
                    }
                    let details =
                        form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
                            .any(|(key, value)| key == "details" && value == "1");
                    let endpoint = request
                        .extensions()
                        .get::<dhttp::Endpoint>()
                        .ok_or(Error::MissingHandshake)?;
                    let (target, visitor) = caller(&request, endpoint)?;
                    let response = catalog
                        .oneshot(request)
                        .await
                        .expect("Router is infallible");
                    if !response.status().is_success() {
                        return Ok(response);
                    }
                    let Some(visitor) = visitor else {
                        return Ok(response);
                    };
                    let group = {
                        let db = database.lock().await;
                        if !storage::administrator(&db, &target)?
                            || !storage::administrator(&db, &visitor)?
                        {
                            return Ok(response);
                        }
                        let endpoints = json!({
                            "/sys/version": ["GET"],
                            "/sys/info": ["GET"],
                            "/sys/admin/list": ["GET"],
                            "/sys/admin/{name}": ["PUT", "DELETE"],
                            "/sys/user/list": ["GET"],
                            "/sys/user/{name}": ["PUT", "DELETE"],
                            "/sys/reload": ["POST"],
                            "/sys/restart": ["POST"]
                        });
                        if details {
                            let members = db
                                .prepare("SELECT name FROM administrator ORDER BY name")?
                                .query_map([], |row| row.get::<_, String>(0))?
                                .collect::<std::result::Result<Vec<_>, _>>()?;
                            json!({"title":{"en":"System administration","zh-CN":"系统管理"},
                            "endpoints":endpoints,"management":"administrator","members":members})
                        } else {
                            json!({"title":{"en":"System administration","zh-CN":"系统管理"},"endpoints":endpoints})
                        }
                    };
                    let (mut parts, body) = response.into_parts();
                    let bytes = axum::body::to_bytes(body, usize::MAX)
                        .await
                        .map_err(|error| Error::InvalidConfig(error.to_string()))?;
                    let mut value: Value = serde_json::from_slice(&bytes)
                        .map_err(|error| Error::InvalidConfig(error.to_string()))?;
                    value
                        .as_object_mut()
                        .ok_or_else(|| Error::InvalidConfig("invalid permission catalog".into()))?
                        .insert("pishoo · 系统管理 / System administration".into(), group);
                    parts.headers.remove(header::CONTENT_LENGTH);
                    Ok(Response::from_parts(parts, Body::from(value.to_string())))
                }
                .await;
                let mut response = result.unwrap_or_else(crate::error::respond);
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
                response
            }
        }),
    )
}

pub(crate) async fn register_host(
    database: &Arc<Mutex<Connection>>,
    profile: &crate::identity::IdentityProfile,
    endpoint: &dhttp::Endpoint,
) -> Result<()> {
    if Some(profile.name()) != endpoint.name() {
        return Err(Error::IdentityMismatch);
    }
    let mut db = database.lock().await;
    if storage::device_initialized(&db)? {
        return Ok(());
    }
    let local = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
    let owner = identity(local.name(), local.certificates())?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    storage::register_first_administrator(&tx, &owner)?;
    tx.commit()?;
    Ok(())
}

fn identity(name: &str, certificates: &[qtls::CertificateDer<'_>]) -> Result<Visitor> {
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(certificates)
        .map_err(|_| Error::Denied)?;
    Ok(Visitor::new(
        name,
        SubjectId::parse(ski.owner_hash().as_str()).map_err(|_| Error::Denied)?,
    ))
}

fn caller(
    request: &Request<Body>,
    endpoint: &dhttp::Endpoint,
) -> Result<(Visitor, Option<Visitor>)> {
    let local = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
    let target = identity(local.name(), local.certificates())?;
    if let Some(handshake) = request.extensions().get::<dhttp::HandshakeSummary>() {
        let local = handshake.local.as_ref().ok_or(Error::MissingHandshake)?;
        if identity(local.name(), local.certificates())? != target {
            return Err(Error::IdentityMismatch);
        }
        let visitor = handshake
            .remote
            .as_ref()
            .map(|remote| identity(remote.name(), remote.certificates()))
            .transpose()?;
        return Ok((target, visitor));
    }
    if let Some(local) = request.extensions().get::<dhttp::LocalAuthority>() {
        let visitor = identity(local.name(), local.certificates())?;
        if visitor != target {
            return Err(Error::Denied);
        }
        return Ok((target, Some(visitor)));
    }
    Err(Error::MissingHandshake)
}

fn required<'a>(body: &'a Value, field: &str) -> Result<&'a str> {
    body.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::BadRequest(format!("{field} must be a nonempty string")))
}

fn allow(methods: &'static str) -> Response {
    let mut response = crate::error::respond(Error::MethodNotAllowed);
    response
        .headers_mut()
        .insert(header::ALLOW, http::HeaderValue::from_static(methods));
    response
}

async fn handle(
    home: &IdentityHome,
    database: &Arc<Mutex<Connection>>,
    commands: &mpsc::Sender<&'static str>,
    reconcile_notify: &Notify,
    request: Request<Body>,
) -> Result<Response> {
    let endpoint = request
        .extensions()
        .get::<dhttp::Endpoint>()
        .ok_or(Error::MissingHandshake)?
        .clone();
    let (target, visitor) = caller(&request, &endpoint)?;
    let visitor = visitor.ok_or(Error::Denied)?;
    // Recheck after accepting the body so revocation is visible to mutations.
    storage::authorize(&*database.lock().await, &target, &visitor)?;
    crate::routes::signatures::record_authorized(&request)?;
    let raw_path = request.uri().path();
    let (path, name, allow_methods) = match raw_path {
        "/sys/version" | "/sys/info" | "/sys/admin/list" | "/sys/user/list" => {
            (raw_path, None, "GET")
        }
        "/sys/reload" | "/sys/restart" => (raw_path, None, "POST"),
        _ => {
            let (root, name) = raw_path
                .strip_prefix("/sys/admin/")
                .map(|name| ("/sys/admin", name))
                .or_else(|| {
                    raw_path
                        .strip_prefix("/sys/user/")
                        .map(|name| ("/sys/user", name))
                })
                .ok_or(Error::RouteNotFound)?;
            (root, Some(storage::canonical(name)?), "PUT, DELETE")
        }
    };
    let path = path.to_owned();
    let method = request.method().clone();
    let supported = match allow_methods {
        "GET" => method == Method::GET,
        "POST" => method == Method::POST,
        _ => matches!(method, Method::PUT | Method::DELETE),
    };
    if !supported {
        return Ok(allow(allow_methods));
    }
    let query = request.uri().query().map(str::to_owned);
    if query.is_some() && path != "/sys/info" {
        return Err(Error::BadRequest("unexpected query".into()));
    }
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .map_err(|_| {
            Error::BadRequest("system request exceeds 1 MiB or body could not be read".into())
        })?;
    if method != Method::PUT && !bytes.is_empty() {
        return Err(Error::BadRequest("unexpected request body".into()));
    }
    let body = if method == Method::PUT {
        let mut body: Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::BadRequest("invalid JSON".into()))?;
        let object = body
            .as_object_mut()
            .ok_or_else(|| Error::BadRequest("expected JSON object".into()))?;
        if object.contains_key("name") {
            return Err(Error::BadRequest("name is supplied by the path".into()));
        }
        object.insert("name".into(), name.as_deref().unwrap().into());
        body
    } else {
        Value::Null
    };
    if path == "/sys/user" && method == Method::PUT {
        let root = dhttp::DHTTP_ROOT_CA_DER;
        let user = users::NewUser::parse(home, &body, root)?;
        {
            let db = database.lock().await;
            storage::authorize(&db, &target, &visitor)?;
            if user.existing(home, &db)? {
                return Ok(axum::Json(user.result(false)).into_response());
            }
        }
        let stage = user.stage(home, root).await?;
        let mut db = database.lock().await;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        storage::authorize(&tx, &target, &visitor)?;
        let result = user.publish(home, tx, stage)?;
        reconcile_notify.notify_one();
        return Ok(axum::Json(result).into_response());
    }
    let mut db = database.lock().await;
    storage::authorize(&db, &target, &visitor)?;
    let value = match path.as_str() {
        "/sys/version" => {
            if method != Method::GET {
                return Ok(allow("GET"));
            }
            json!({"version":env!("CARGO_PKG_VERSION")})
        }
        "/sys/info" => {
            if method != Method::GET {
                return Ok(allow("GET"));
            }
            let mut info = json!({"version":env!("CARGO_PKG_VERSION"),"os":std::env::consts::OS,"arch":std::env::consts::ARCH,"identity":target.name()});
            for (key, fields) in form_urlencoded::parse(query.as_deref().unwrap_or("").as_bytes()) {
                if key != "include" {
                    return Err(Error::BadRequest("unexpected info query".into()));
                }
                for field in fields.split(',') {
                    match field {
                        "administrators" | "admins" => info[field] = administrators(&db)?,
                        "users" => info[field] = managed_users(&db, home)?,
                        _ => return Err(Error::BadRequest("unknown info field".into())),
                    }
                }
            }
            info
        }
        "/sys/admin/list" => json!({"items":administrators(&db)?}),
        "/sys/user/list" => json!({"items":managed_users(&db, home)?}),
        "/sys/admin" => {
            let name = name.as_deref().unwrap();
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            storage::authorize(&tx, &target, &visitor)?;
            if method == Method::DELETE {
                let removing_last = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM administrator WHERE name=?1) AND (SELECT count(*) FROM administrator)=1",
                    [name], |row| row.get::<_, bool>(0),
                )?;
                if removing_last {
                    return Err(storage::conflict("last_administrator_required"));
                }
                tx.execute("DELETE FROM administrator WHERE name=?1", [name])?;
                tx.commit()?;
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            if body
                .as_object()
                .unwrap()
                .keys()
                .any(|key| !matches!(key.as_str(), "name" | "subject_id"))
            {
                return Err(Error::BadRequest("unknown administrator field".into()));
            }
            let subject = required(&body, "subject_id")?;
            SubjectId::parse(subject).map_err(|error| Error::BadRequest(error.to_string()))?;
            storage::put_admin(&tx, name, subject)?;
            tx.commit()?;
            json!({"name":name,"subject_id":subject})
        }
        "/sys/user" => {
            users::delete(home, &mut db, name.as_deref().unwrap()).await?;
            reconcile_notify.notify_one();
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        "/sys/reload" | "/sys/restart" => {
            if method != Method::POST {
                return Ok(allow("POST"));
            }
            if !bytes.is_empty() {
                return Err(Error::BadRequest(
                    "control request must have an empty body".into(),
                ));
            }
            let command = if path.ends_with("/reload") {
                "reload"
            } else {
                "restart"
            };
            let permit =
                commands
                    .clone()
                    .try_reserve_owned()
                    .map_err(|_| Error::PackagePolicy {
                        code: "system_control_unavailable",
                        status: StatusCode::SERVICE_UNAVAILABLE,
                    })?;
            let bytes =
                bytes::Bytes::from(json!({"status":"accepted","command":command}).to_string());
            // Hand the response to the transport before requesting process control.
            let body = Body::from_stream(async_stream::stream! {
                yield Ok::<_, std::convert::Infallible>(bytes);
                permit.send(command);
            });
            return Ok((
                StatusCode::ACCEPTED,
                [(header::CONTENT_TYPE, "application/json")],
                body,
            )
                .into_response());
        }
        _ => return Err(Error::RouteNotFound),
    };
    Ok(axum::Json(value).into_response())
}

fn administrators(db: &Connection) -> Result<Value> {
    let rows = db
        .prepare("SELECT name,subject_id FROM administrator ORDER BY name")?
        .query_map([], |row| {
            Ok(json!({"name":row.get::<_,String>(0)?,"subject_id":row.get::<_,String>(1)?}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows.into())
}

fn managed_users(db: &Connection, home: &IdentityHome) -> Result<Value> {
    let mut rows = db
        .prepare("SELECT name,subject_id,phase FROM managed_user ORDER BY name")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (r.get::<_, String>(1)?, r.get::<_, String>(2)?),
            ))
        })?
        .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()?;
    for profile in crate::server::local_profiles(home)? {
        if !rows.contains_key(profile.name()) {
            use qtls::PemObject;
            let certificates = std::fs::read(profile.cert_path()).and_then(|pem| {
                qtls::CertificateDer::pem_slice_iter(&pem)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(std::io::Error::other)
            });
            if let Some(subject) = certificates
                .ok()
                .and_then(|chain| identity(profile.name(), &chain).ok())
            {
                rows.insert(
                    profile.name().to_owned(),
                    (subject.subject_id().as_str().to_owned(), "active".into()),
                );
            }
        }
    }
    Ok(Value::Array(
        rows.into_iter()
            .map(|(name, (subject, phase))| json!({"name":name,"subject_id":subject,"phase":phase}))
            .collect(),
    ))
}

#[cfg(test)]
#[path = "../tests/unit/system/tests.rs"]
mod tests;
