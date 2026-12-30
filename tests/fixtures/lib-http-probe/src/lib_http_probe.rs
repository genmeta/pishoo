mod config;

use std::io::{Read, Write};

use pishoo_sdk::{
    http,
    identity::{self, Caller, Origin},
};
use serde_json::{Value, json};
use wasip2::http::{outgoing_handler, types::*};

struct Probe;

fn fetch(path: &str) -> Result<Value, ()> {
    let request = OutgoingRequest::new(Fields::new());
    request.set_method(&Method::Get).map_err(|_| ())?;
    request.set_scheme(Some(&Scheme::Https)).map_err(|_| ())?;
    request.set_authority(Some("~")).map_err(|_| ())?;
    request.set_path_with_query(Some(path)).map_err(|_| ())?;
    OutgoingBody::finish(request.body().map_err(|_| ())?, None).map_err(|_| ())?;
    let future = outgoing_handler::handle(request, None).map_err(|_| ())?;
    future.subscribe().block();
    let response = future.get().ok_or(())?.map_err(|_| ())?.map_err(|_| ())?;
    let status = response.status();
    let body = response.consume().map_err(|_| ())?;
    let mut bytes = Vec::new();
    body.stream()
        .map_err(|_| ())?
        .take(64 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    let value = serde_json::from_slice::<Value>(&bytes)
        .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
    Ok(json!({"status":status,"body":value}))
}

fn call_dependencies() -> Result<Value, ()> {
    let context = identity::current();
    let caller = context
        .direct_caller()
        .map(|principal| json!({"name":principal.name,"subject":principal.subject}));
    Ok(json!({
        "caller":caller,
        "profile":fetch("/std/profile")?,
        "inspector":fetch("/std/http-inspector/identity")?,
    }))
}

fn inspect_caller() -> Value {
    match identity::current().caller {
        Caller::LocalService(service) => {
            let origin = match service.origin {
                Origin::Direct(principal) => {
                    json!({"name":principal.name,"subject":principal.subject})
                }
                _ => Value::Null,
            };
            json!({"service":service.package,"origin":origin})
        }
        _ => json!({"error":"expected a local service caller"}),
    }
}

// Used by the host's isolated network tests. Never take a destination
// or credentials from the incoming request.
fn ordinary(path: &str) -> Result<Value, http::HttpError> {
    const URL: &str = "https://api.example.com/exchange/a%2Fb?k=1&k=2";
    let response = match path {
        "/sdk/plain" => http::get("http://api.example.com:443")?,
        "/sdk/post" => http::post(URL)?
            .header("x-tag", "one")
            .header("x-tag", "two")
            .json(&json!({"test": true}))?,
        "/sdk/early" => http::post(URL)?.body(vec![42; 2 * 1024 * 1024])?,
        "/sdk/bytes" => http::request(Method::Put, URL)?.body(vec![0, 255])?,
        _ => http::get(URL)?,
    }
    .send()?;
    let status = response.status();
    if path == "/sdk/drop" {
        return Ok(json!({"status": status}));
    }
    if path == "/sdk/json" || (status == 200 && path == "/sdk/post") {
        let tags: Vec<_> = response
            .headers()
            .into_iter()
            .filter_map(|(name, value)| (name == "x-tag").then_some(value))
            .collect();
        return Ok(json!({"status": status, "tags": tags, "body": response.json::<Value>(64)?}));
    }
    Ok(json!({"status": status, "bytes": response.bytes(4)?}))
}

impl wasip2::exports::http::incoming_handler::Guest for Probe {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        let path = request.path_with_query().unwrap_or_default();
        let path = path.split('?').next().unwrap();
        let value = if path == "/sdk/config" {
            match config::policy_origin() {
                Ok(_) => json!({"configured": true}),
                Err(code) => json!({"error": code}),
            }
        } else if path.starts_with("/sdk/") {
            ordinary(path).unwrap_or_else(
                |error| json!({"error": format!("{:?}", error.kind()), "status": error.status()}),
            )
        } else if path == "/http-inspector/identity" {
            inspect_caller()
        } else {
            call_dependencies().unwrap_or_else(|_| json!({"error":"local HTTP failed"}))
        };
        let fields = Fields::new();
        fields.append("content-type", b"application/json").unwrap();
        let response = OutgoingResponse::new(fields);
        let body = response.body().unwrap();
        ResponseOutparam::set(out, Ok(response));
        if let Ok(mut stream) = body.write() {
            stream
                .write_all(&serde_json::to_vec(&value).unwrap())
                .unwrap();
        }
        OutgoingBody::finish(body, None).unwrap();
    }
}

impl wasip2::exports::cli::run::Guest for Probe {
    fn run() -> Result<(), ()> {
        std::fs::write(
            "/db/response.json",
            serde_json::to_vec(&call_dependencies()?).unwrap(),
        )
        .map_err(|_| ())
    }
}
wasip2::http::proxy::export!(Probe);
wasip2::cli::command::export!(Probe);
