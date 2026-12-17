use pishoo_sdk::http::client::{PendingBody, RequestBuilder, ReviewMode, Step, Target};
use serde_json::{Value, json};
use std::io::Write;
use wasip2::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

mod compat_wire {
    use super::Fields;

    pub(super) fn agrees(fields: &Fields, version: &str) -> bool {
        match fields.get("pishoo-package-version").as_slice() {
            [] => true,
            [pin] => pin == version.as_bytes(),
            _ => false,
        }
    }
}

fn peer_info(selected: Option<&str>, report: &mut Value) -> Result<Value, (u16, Value)> {
    let invalid = |_| (502, json!({"error":"invalid_peer_response","peer":PEER}));
    // Only the outer call selects our own release. The next hop is bound to
    // this component's signed dependency, never to the incoming HTTP header.
    let path = format!("/{PEER}/info");
    let mut request = RequestBuilder::new(Target::Local, Method::Get, &path)
        .review_mode(ReviewMode::Break)
        .timeouts(Some(3000), Some(5000), Some(3000));
    let mut sent = json!({"If-Reviewed":"break"});
    if let Some(version) = selected {
        request = request.header("accept-versions", version);
        sent["Accept-Versions"] = version.into();
    }
    // Record only the demo's own request fields. Outer credentials never belong here.
    report["peer_request"] = json!({"method":"GET", "url":path, "headers":sent});
    let response = request.send_raw().map_err(invalid)?;
    let status = response.status();
    report["peer_status"] = status.into();
    let fields = response.headers();
    let mut headers = json!({});
    for key in ["Server", "Version", "Supported-Versions"] {
        if let [value] = fields.get(key).as_slice() {
            headers[key] = String::from_utf8_lossy(value).into_owned().into();
        }
    }
    let valid_version = headers["Version"]
        .as_str()
        .is_some_and(|v| !v.is_empty() && compat_wire::agrees(&fields, v));
    drop(fields);
    let mut body = PendingBody::new(response, 8192).map_err(invalid)?;
    let bytes = loop {
        match body.poll_bytes().map_err(invalid)? {
            Step::Pending(wait) => wait.block(),
            Step::Ready(bytes) => break bytes,
        }
    };
    if status != 200 {
        let mut error = serde_json::from_slice::<Value>(&bytes)
            .unwrap_or_else(|_| json!({"error":"peer_rejected","peer":PEER}));
        // The outer Lib ran even when the peer could not be selected.
        if let Some(object) = error.as_object_mut() {
            object.insert("headers".into(), headers);
        }
        return Err((status, error));
    }
    let mut info: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if !valid_version || info["name"] != PEER || headers["Version"] != info["version"] {
        return Err((502, json!({"error":"peer_version_mismatch","peer":PEER})));
    }
    info["headers"] = headers;
    Ok(info)
}

struct Demo;
impl wasip2::exports::http::incoming_handler::Guest for Demo {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        let uri = request.path_with_query().unwrap_or_default();
        let path = uri.split('?').next().unwrap_or_default();
        // Standard Libs receive a path relative to the /std mount.
        let route = NAME.strip_prefix("std/").unwrap();
        let me = json!({"name":NAME,"version":env!("CARGO_PKG_VERSION")});
        let (status, value) = if !matches!(request.method(), Method::Get) {
            (405, json!({"error":"method_not_allowed"}))
        } else if path == format!("/{route}/info") {
            (200, me)
        } else if path == format!("/{route}") {
            // Decode only the independent second-hop selector. The router
            // parses the requirement. Never let the query set a header name or path.
            let query = uri.split_once('?').map(|(_, value)| value);
            let choice = query.and_then(|q| {
                let mut pairs = form_urlencoded::parse(q.as_bytes());
                let (name, value) = pairs.next()?;
                (name == "peer"
                    && pairs.next().is_none()
                    && !value.is_empty()
                    && value.len() <= 1024
                    && value.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
                .then_some(value)
            });
            if query.is_some() && choice.is_none() {
                (400, json!({"self":me,"error":"invalid_peer_version"}))
            } else {
                let mut report = json!({"self":me});
                let (status, key, body) = match peer_info(choice.as_deref(), &mut report) {
                    Ok(peer) => (200, "peer", peer),
                    Err((status, error)) => (status, "peer_error", error),
                };
                report[key] = body;
                (status, report)
            }
        } else {
            (404, json!({"error":"route_not_found"}))
        };
        let headers = Fields::new();
        headers
            .set("content-type", &[b"application/json".to_vec()])
            .unwrap();
        headers
            .set("cache-control", &[b"no-store".to_vec()])
            .unwrap();
        let response = OutgoingResponse::new(headers);
        response.set_status_code(status).unwrap();
        let body = response.body().unwrap();
        ResponseOutparam::set(out, Ok(response));
        let mut stream = body.write().unwrap();
        let sent = stream
            .write_all(&serde_json::to_vec(&value).unwrap())
            .and_then(|_| Write::flush(&mut stream));
        drop(stream);
        if sent.is_ok() {
            let _ = OutgoingBody::finish(body, None);
        }
    }
}

wasip2::http::proxy::export!(Demo);

#[used]
#[unsafe(link_section = "jade:routes")]
static ROUTE_BYTES: [u8; ROUTES.len()] = *ROUTES.as_bytes().first_chunk().unwrap();
