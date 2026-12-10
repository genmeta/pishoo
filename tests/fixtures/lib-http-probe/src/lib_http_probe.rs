use std::io::{Read, Write};

use pishoo_sdk::identity::{self, Caller, Origin};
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

impl wasip2::exports::http::incoming_handler::Guest for Probe {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        let value = if request.path_with_query().as_deref() == Some("/http-inspector/identity") {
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
