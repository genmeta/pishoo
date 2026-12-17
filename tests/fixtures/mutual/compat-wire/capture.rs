//! Only linked by the local Demo test build. Observe one invocation without
//! changing the signed guest, its request, its status or its response body.
#[cfg(not(debug_assertions))]
compile_error!("Demo request capture is for debug hosts only");

use axum::{
    Router,
    body::Body,
    middleware::{Next, from_fn},
    response::Response,
};
use http::{HeaderValue, Method, Request};
use serde_json::json;
use std::sync::{Arc, OnceLock};

#[derive(Default)]
pub(super) struct Capture(Option<Arc<OnceLock<HeaderValue>>>);

impl Capture {
    pub(super) fn attach(api: Router, lib: &super::Lib, request: &Request<Body>) -> (Router, Self) {
        let info = match (
            lib.id.as_str(),
            lib.openapi.info.version.as_str(),
            request.uri().path(),
        ) {
            (
                "dev.genmeta.tech.dhttp.net/std/demo/message",
                "0.3.8" | "0.3.9" | "0.3.10" | "0.3.11" | "0.3.12",
                "/std/demo/message",
            ) => "/std/demo/group/info",
            (
                "dev.genmeta.tech.dhttp.net/std/demo/group",
                "0.1.5" | "0.1.6" | "0.1.7" | "0.1.8",
                "/std/demo/group",
            ) => "/std/demo/message/info",
            _ => return (api, Self::default()),
        };
        if request.method() != Method::GET {
            return (api, Self::default());
        }
        let captured = Arc::new(OnceLock::new());
        let slot = captured.clone();
        let api = api.layer(from_fn(move |req: Request<Body>, next: Next| {
            if req.method() == Method::GET && req.uri().path_and_query().is_some_and(|p| p.as_str() == info) {
                let mut headers = json!({});
                for name in ["Accept-Versions", "Accept-Version", "If-Reviewed"] {
                    if let Some(value) = req.headers().get(name).and_then(|v| v.to_str().ok()) {
                        headers[name] = value.into();
                    }
                }
                let sent = json!({"method":req.method().as_str(),"url":req.uri().path(),"headers":headers});
                if let Ok(value) = HeaderValue::from_str(&sent.to_string()) {
                    let _ = slot.set(value);
                }
            }
            next.run(req)
        }));
        (api, Self(Some(captured)))
    }

    pub(super) fn finish(self, mut response: Response) -> Response {
        if let Some(value) = self.0.as_ref().and_then(|slot| slot.get()) {
            response
                .headers_mut()
                .insert("demo-peer-request", value.clone());
        }
        response
    }
}
