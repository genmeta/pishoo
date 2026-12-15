//! Read, validate and manage identity service configuration.
use std::{collections::HashSet, net::SocketAddr, sync::Arc};

use axum::{
    Json, Router,
    body::Body,
    response::{IntoResponse, Response},
    routing::get,
};
use http::{Method, Request, StatusCode, header};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::{Error, Result, identity::IdentityProfile, routes::reserved};

mod identity;

#[cfg(test)]
pub(crate) use identity::LEGACY_SETTING;
pub(crate) use identity::{
    IDENTITY_DATABASE, initialize, initialize_config, multi_version, open_config,
};

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ServerConfig {
    pub(crate) listen: String,
    pub(crate) proxy_locations: Vec<ProxyLocation>,
}
#[derive(Debug)]
pub(crate) struct ProxyLocation {
    pub(crate) location: String,
    pub(crate) proxy_pass: http::uri::Parts,
}
impl PartialEq for ProxyLocation {
    fn eq(&self, other: &Self) -> bool {
        self.location == other.location
            && self.proxy_pass.scheme == other.proxy_pass.scheme
            && self.proxy_pass.authority == other.proxy_pass.authority
            && self.proxy_pass.path_and_query == other.proxy_pass.path_and_query
    }
}
impl Clone for ProxyLocation {
    fn clone(&self) -> Self {
        let mut proxy_pass = http::uri::Parts::default();
        proxy_pass.scheme = self.proxy_pass.scheme.clone();
        proxy_pass.authority = self.proxy_pass.authority.clone();
        proxy_pass.path_and_query = self.proxy_pass.path_and_query.clone();
        Self {
            location: self.location.clone(),
            proxy_pass,
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/setup/tests.rs"]
mod tests;

pub(crate) fn load_server_config(profile: &IdentityProfile) -> Result<ServerConfig> {
    initialize_config(profile)
        .and_then(|()| {
            let mut conn = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            read_server_config(&mut conn)
        })
        .map_err(|error| {
            Error::InvalidConfig(format!(
                "configuration database {}: {error}",
                profile.join(IDENTITY_DATABASE).display()
            ))
        })
}

pub(crate) fn load_enabled_config(profile: &IdentityProfile) -> Result<Option<ServerConfig>> {
    if !identity::has_host_config(profile)? {
        return Ok(None);
    }
    let config = load_server_config(profile)?;
    Ok((config.listen != "off").then_some(config))
}

// Read and validate a single configuration snapshot.
pub(crate) fn read_server_config(conn: &mut Connection) -> Result<ServerConfig> {
    let tx = conn.transaction()?;
    let config = read_config(&tx)?;
    check_proxy_mounts(&tx, &config.proxy_locations)?;
    tx.commit()?;
    Ok(config)
}

pub(crate) fn read_config(conn: &Connection) -> Result<ServerConfig> {
    identity::require_version(conn)?;
    use rusqlite::OptionalExtension;
    let listen: Option<String> = conn
        .query_row("SELECT value FROM setting WHERE key='listen'", [], |r| {
            r.get(0)
        })
        .optional()?;
    let listen = match listen {
        None => "off".into(),
        Some(listen) if valid_listen(&listen) => listen,
        Some(listen) if listen == "off" => {
            return Err(Error::InvalidConfig(
                "disabled listening must have no KV record".into(),
            ));
        }
        Some(_) => return Err(Error::InvalidConfig("invalid listen mode".into())),
    };
    let values = conn
        .prepare("SELECT location,proxy_pass FROM proxy_location ORDER BY location")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(ServerConfig {
        listen,
        proxy_locations: parse_proxies(values)?,
    })
}

// /std and /sys are reserved; App and ordinary Lib mounts are checked independently.
pub(crate) fn check_proxy_mounts(conn: &Connection, proxies: &[ProxyLocation]) -> Result<()> {
    if proxies.iter().any(|proxy| {
        crate::routes::reserved(proxy.location.strip_prefix("= ").unwrap_or(&proxy.location))
    }) {
        return Err(Error::InvalidConfig(
            "proxy cannot occupy a reserved system path".into(),
        ));
    }
    let mut apps = conn.prepare(if multi_version(conn)? {
        "SELECT DISTINCT name FROM package_release WHERE has_app=1 ORDER BY name"
    } else {
        "SELECT name FROM package WHERE has_app=1 ORDER BY name"
    })?;
    for name in apps.query_map([], |row| row.get::<_, String>(0))? {
        let name = name?;
        if let Some(proxy) = proxies.iter().find(|proxy| {
            let path = proxy.location.strip_prefix("= ").unwrap_or(&proxy.location);
            path.strip_prefix("/app/")
                .and_then(|tail| crate::package::app_mount(&name, tail))
                .is_some()
        }) {
            return Err(Error::InvalidConfig(format!(
                "proxy {} conflicts with installed App /app/{name}",
                proxy.location
            )));
        }
    }
    let mut libs = conn.prepare(
        if multi_version(conn)? {
            "SELECT DISTINCT name FROM package JOIN package_release USING(name) WHERE has_lib=1 AND (author IS NULL OR author NOT IN ('std.dhttp.net','dev.genmeta.tech.dhttp.net')) ORDER BY name"
        } else {
            "SELECT name FROM package WHERE has_lib=1 AND (author IS NULL OR author NOT IN ('std.dhttp.net','dev.genmeta.tech.dhttp.net')) ORDER BY name"
        },
    )?;
    for name in libs.query_map([], |row| row.get::<_, String>(0))? {
        let mount = format!("/{}", name?);
        if let Some(proxy) = proxies.iter().find(|proxy| {
            let path = proxy.location.strip_prefix("= ").unwrap_or(&proxy.location);
            path == mount || path.starts_with(&format!("{mount}/"))
        }) {
            return Err(Error::InvalidConfig(format!(
                "proxy {} conflicts with installed Lib {mount}",
                proxy.location
            )));
        }
    }
    Ok(())
}

fn upgrade_settings(conn: &Connection) -> Result<()> {
    let config = read_config(conn)?;
    check_proxy_mounts(conn, &config.proxy_locations)
}

fn valid_listen(value: &str) -> bool {
    matches!(value, "loopback" | "internal" | "external" | "all")
}

fn parse_proxies(values: Vec<(String, String)>) -> Result<Vec<ProxyLocation>> {
    let mut proxy_locations = Vec::new();
    let mut seen = HashSet::new();
    for (location, upstream) in values {
        let path = location.strip_prefix("= ").unwrap_or(&location);
        if !valid_path(path) || !seen.insert(location.clone()) || reserved(path) {
            return Err(Error::InvalidConfig(format!(
                "invalid or reserved proxy location: {location}"
            )));
        }
        let bare_address = upstream.parse::<SocketAddr>().ok();
        let uri = bare_address
            .map(|address| format!("http://{address}"))
            .unwrap_or_else(|| upstream.clone());
        let proxy_pass: http::Uri = uri
            .parse()
            .map_err(|_| Error::InvalidConfig("invalid proxy URI".into()))?;
        let address = proxy_pass
            .authority()
            .and_then(|authority| authority.as_str().parse::<SocketAddr>().ok());
        if proxy_pass.scheme_str() != Some("http")
            || address.is_none_or(|address| !address.ip().is_loopback() || address.port() == 0)
            || upstream.contains(['?', '#', '$'])
        {
            return Err(Error::InvalidConfig(
                "proxy_pass must identify a local HTTP/TCP endpoint".into(),
            ));
        }
        let mut proxy_pass = proxy_pass.into_parts();
        if bare_address.is_some()
            || uri
                .split_once("://")
                .is_some_and(|(_, rest)| !rest.contains('/'))
        {
            proxy_pass.path_and_query = None;
        }
        proxy_locations.push(ProxyLocation {
            location,
            proxy_pass,
        });
    }
    proxy_locations.sort_by(|a, b| a.location.cmp(&b.location));
    Ok(proxy_locations)
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.contains(['?', '#', '%', '\\'])
        && !path.split('/').any(|p| p == "." || p == "..")
        && !path.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub(crate) fn config_router(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    reconcile_notify: Arc<Notify>,
) -> Router {
    let handler = move |request: Request<Body>| {
        let (profile, endpoint, reconcile_notify) =
            (profile.clone(), endpoint.clone(), reconcile_notify.clone());
        async move {
            let mut response = config_request(profile, endpoint, reconcile_notify, request)
                .await
                .unwrap_or_else(|error| {
                    let status = match &error {
                        Error::Io(io) if io.kind() == std::io::ErrorKind::InvalidInput => {
                            StatusCode::CONFLICT
                        }
                        _ => error.status(),
                    };
                    crate::error::respond_status(status, error)
                });
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
            response
                .headers_mut()
                .insert("supported-versions", "v1".parse().unwrap());
            response
        }
    };
    Router::new()
        .route(
            "/std/sys/listen",
            get(handler.clone()).patch(handler.clone()),
        )
        .route("/std/sys/mount/list", get(handler.clone()))
        .route(
            "/std/sys/mount",
            axum::routing::put(handler.clone()).delete(handler),
        )
}

async fn config_request(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    reconcile_notify: Arc<Notify>,
    request: Request<Body>,
) -> Result<Response> {
    crate::routes::require_owner(&endpoint, request.extensions().get())?;
    if request.headers().contains_key("accept-versions") {
        let mut supported = false;
        for versions in request.headers().get_all("accept-versions") {
            let versions = versions
                .to_str()
                .map_err(|_| Error::BadRequest("invalid Accept-Versions".into()))?;
            supported |= versions.split(',').any(|version| version.trim() == "v1");
        }
        if !supported {
            return Ok(StatusCode::HTTP_VERSION_NOT_SUPPORTED.into_response());
        }
    }

    let method = request.method().clone();
    let uri = request.uri().clone();
    if !matches!(
        method,
        Method::GET | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return Ok((
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, PUT, PATCH, DELETE")],
        )
            .into_response());
    }
    let reading = method == Method::GET || method == Method::DELETE;
    if !reading
        && !request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        return Ok(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response());
    }
    let bytes = match axum::body::to_bytes(request.into_body(), if reading { 0 } else { 64 * 1024 })
        .await
    {
        Ok(bytes) => bytes,
        Err(error) => {
            use std::error::Error as _;
            if error
                .source()
                .is_some_and(|source| source.is::<http_body_util::LengthLimitError>())
            {
                return Ok(if reading {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::PAYLOAD_TOO_LARGE
                }
                .into_response());
            }
            return Err(Error::BadRequest("failed to read request body".into()));
        }
    };
    let payload = if reading {
        None
    } else {
        Some(
            serde_json::from_slice::<Value>(&bytes)
                .map_err(|_| Error::BadRequest("invalid JSON".into()))?,
        )
    };
    let deleting = method == Method::DELETE;
    let value = tokio::task::spawn_blocking(move || {
        let value = config_database(&profile, &method, &uri, payload)?;
        if method != Method::GET {
            reconcile_notify.notify_one();
        }
        Ok::<_, Error>(value)
    })
    .await??;
    Ok(if deleting {
        StatusCode::NO_CONTENT.into_response()
    } else {
        Json(value).into_response()
    })
}

pub(crate) fn config_database(
    profile: &IdentityProfile,
    method: &Method,
    uri: &http::Uri,
    payload: Option<Value>,
) -> Result<Value> {
    if !matches!(
        uri.path(),
        "/std/sys/listen" | "/std/sys/mount" | "/std/sys/mount/list"
    ) {
        return Err(Error::RouteNotFound);
    }
    let deletion = if let Some(query) = uri.query() {
        if uri.path() != "/std/sys/mount" || *method != Method::DELETE {
            return Err(Error::BadRequest("unsupported query parameters".into()));
        }
        let params = form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>();
        if params.len() != 2
            || params.iter().filter(|(key, _)| key == "location").count() != 1
            || params.iter().filter(|(key, _)| key == "proxy_pass").count() != 1
        {
            return Err(Error::BadRequest(
                "unmount requires exactly location and proxy_pass".into(),
            ));
        }
        let location = params
            .iter()
            .find(|(key, _)| key == "location")
            .unwrap()
            .1
            .to_string();
        let upstream = params
            .iter()
            .find(|(key, _)| key == "proxy_pass")
            .unwrap()
            .1
            .to_string();
        Some(parse_proxy_json(&json!([{"location":location,"proxy_pass":upstream}]))?.remove(0))
    } else {
        None
    };
    if uri.path() == "/std/sys/mount" && *method == Method::DELETE && deletion.is_none() {
        return Err(Error::BadRequest(
            "unmount requires location and proxy_pass".into(),
        ));
    }
    let config = if *method == Method::GET {
        if payload.is_some() {
            return Err(Error::BadRequest("GET does not accept a body".into()));
        }
        let mut conn = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        read_server_config(&mut conn)?
    } else {
        let proxy = match *method {
            Method::PATCH if uri.path() == "/std/sys/listen" => {
                validate_listen_patch(
                    payload
                        .as_ref()
                        .ok_or_else(|| Error::BadRequest("missing configuration".into()))?,
                )?;
                None
            }
            Method::PUT if uri.path() == "/std/sys/mount" => Some(
                parse_proxy_json(&Value::Array(vec![
                    payload
                        .clone()
                        .ok_or_else(|| Error::BadRequest("missing configuration".into()))?,
                ]))?
                .remove(0),
            ),
            Method::DELETE if payload.is_none() => None,
            _ => return Err(Error::MethodNotAllowed),
        };
        initialize_config(profile)?;
        let mut conn = open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        upgrade_settings(&tx)?;
        if *method == Method::DELETE {
            if let Some(rule) = deletion {
                let current = read_config(&tx)?;
                if let Some(existing) = current
                    .proxy_locations
                    .iter()
                    .find(|existing| existing.location == rule.location)
                {
                    if upstream_text(existing) != upstream_text(&rule) {
                        return Err(Error::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "mount upstream changed",
                        )));
                    }
                    tx.execute(
                        "DELETE FROM proxy_location WHERE location=?1",
                        [&rule.location],
                    )?;
                }
            } else {
                tx.execute("DELETE FROM setting WHERE key='listen'", [])?;
            }
        } else if let Some(rule) = proxy {
            tx.execute(
                "DELETE FROM proxy_location WHERE location=?1",
                [&rule.location],
            )?;
            tx.execute(
                "INSERT INTO proxy_location(location,proxy_pass) VALUES(?1,?2)",
                rusqlite::params![rule.location, upstream_text(&rule)],
            )?;
        } else if payload.as_ref().unwrap()["listen"].as_str() == Some("off") {
            tx.execute("DELETE FROM setting WHERE key='listen'", [])?;
        } else {
            tx.execute("INSERT INTO setting(key,value) VALUES('listen',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [payload.as_ref().unwrap()["listen"].as_str().unwrap()])?;
        }
        let config = read_config(&tx)?;
        check_proxy_mounts(&tx, &config.proxy_locations)?;
        tx.commit()?;
        config
    };
    if *method == Method::DELETE {
        return Ok(Value::Null);
    }
    let forwards = config
        .proxy_locations
        .iter()
        .map(|proxy| json!({"location":proxy.location,"proxy_pass":upstream_text(proxy)}))
        .collect::<Vec<_>>();
    Ok(if uri.path() == "/std/sys/listen" {
        json!({"listen":config.listen})
    } else {
        json!({"items":forwards})
    })
}

fn validate_listen_patch(payload: &Value) -> Result<()> {
    let object = payload
        .as_object()
        .filter(|object| object.len() == 1)
        .ok_or_else(|| {
            Error::BadRequest("listen PATCH requires exactly one listen field".into())
        })?;
    for (key, value) in object {
        let valid = match key.as_str() {
            "listen" => value
                .as_str()
                .is_some_and(|mode| matches!(mode, "internal" | "external" | "all" | "off")),
            _ => false,
        };
        if !valid {
            return Err(Error::BadRequest(format!("invalid listen field: {key}")));
        }
    }
    Ok(())
}

fn parse_proxy_json(payload: &Value) -> Result<Vec<ProxyLocation>> {
    let values = payload
        .as_array()
        .ok_or_else(|| Error::BadRequest("mount requires an array".into()))?
        .iter()
        .map(|value| {
            let object = value
                .as_object()
                .filter(|object| object.len() == 2)
                .ok_or_else(|| Error::BadRequest("invalid proxy fields".into()))?;
            let location = object
                .get("location")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::BadRequest("proxy location must be a string".into()))?;
            let upstream = object
                .get("proxy_pass")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::BadRequest("proxy_pass must be a string".into()))?;
            Ok((location.to_owned(), upstream.to_owned()))
        })
        .collect::<Result<Vec<_>>>()?;
    parse_proxies(values).map_err(|error| Error::BadRequest(error.to_string()))
}

fn upstream_text(proxy: &ProxyLocation) -> String {
    format!(
        "{}://{}{}",
        proxy.proxy_pass.scheme.as_ref().unwrap(),
        proxy.proxy_pass.authority.as_ref().unwrap(),
        proxy
            .proxy_pass
            .path_and_query
            .as_ref()
            .map_or("", |path| path.as_str()),
    )
}
