use std::sync::Arc;

use access_control::{AccessService, Action, SubjectId, Visitor};
use axum::{Router, body::Body as AxumBody};
use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;

use super::{
    access::authorize,
    proxy::{clean_hop_headers, proxy_uri},
    *,
};
use crate::{
    Error,
    setup::{ProxyLocation, ServerConfig},
};

fn anonymous_request() -> Request<AxumBody> {
    let name = "owner.dhttp.net";
    let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    let local = dhttp::LocalAuthority::new(
        &qtls::default_provider(),
        Arc::from(name),
        vec![cert.cert.der().clone()],
        qtls::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap(),
        vec![1],
    )
    .unwrap();
    let mut request = Request::builder()
        .uri("https://owner.dhttp.net/protected?x=1")
        .body(AxumBody::empty())
        .unwrap();
    request.extensions_mut().insert(dhttp::HandshakeSummary {
        alpn: None,
        local: Some(local),
        remote: None,
    });
    // Old middleware or a forwarded request must not supply authentication.
    request.extensions_mut().insert(Visitor::new(
        "forged.dhttp.net",
        SubjectId::parse(&"b".repeat(64)).unwrap(),
    ));
    request
}

async fn authorization_app(effect: access_control::Effect) -> (Arc<AccessService>, Router) {
    let access = Arc::new(
        crate::test_support::access(
            "sqlite::memory:",
            "owner.dhttp.net",
            &SubjectId::parse(&"a".repeat(64)).unwrap(),
        )
        .await
        .unwrap(),
    );
    access
        .set_rule(
            access_control::Method::Unspecified,
            "/protected",
            effect,
            access_control::Grantee::Anony,
        )
        .await
        .unwrap();
    let app = Router::new()
        .route(
            "/protected",
            axum::routing::get(|request: Request<AxumBody>| async move {
                assert!(
                    request.extensions().get::<Visitor>().is_none(),
                    "anonymous request retains no stale Visitor"
                );
                StatusCode::NO_CONTENT
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            access.clone(),
            authorize,
        ));
    (access, app)
}

#[path = "tests/authorization.rs"]
mod authorization;
#[path = "tests/capabilities.rs"]
mod capabilities;
#[path = "tests/routing.rs"]
mod routing;
#[path = "tests/timeouts.rs"]
mod timeouts;

#[path = "tests/websocket.rs"]
pub(crate) mod websocket;
