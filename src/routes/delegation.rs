//! CORS for a named Workspace origin explicitly trusted by this identity.
//! The PUT still runs through the ordinary visitor and resource ACL checks.
use std::sync::Arc;

use access_control::AccessService;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

use super::*;

const ORIGIN_GRANT: &str = "/std/comm/message/delegation/origin";

fn origin_name(value: &str) -> Option<String> {
    let host = value.strip_prefix("https://")?;
    if !(host.ends_with('~') || host.ends_with(".dhttp.net")) {
        return None;
    }
    dhttp_home::normalize_name(host)
}

pub(crate) async fn cors(
    axum::extract::State(access): axum::extract::State<Arc<AccessService>>,
    request: Request<AxumBody>,
    next: axum::middleware::Next,
) -> Response {
    let headers = request.headers();
    let preflight = request.method() == Method::OPTIONS
        && headers
            .get("access-control-request-method")
            .is_some_and(|v| v == "PUT")
        && headers
            .get("access-control-request-headers")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(',')
                    .any(|h| h.trim().eq_ignore_ascii_case("pishoo-message-delegation"))
            });
    let marked =
        request.method() == Method::PUT && headers.contains_key("pishoo-message-delegation");
    let path = request.uri().path();
    if !(preflight || marked)
        || !path
            .strip_prefix("/std/comm/message/")
            .is_some_and(|s| !s.is_empty() && !s.contains('/'))
    {
        return next.run(request).await;
    }
    let Some(origin) = headers.get(header::ORIGIN).cloned() else {
        return next.run(request).await;
    };
    let Some(name) = origin.to_str().ok().and_then(origin_name) else {
        return reject(Error::Denied);
    };
    let Some(endpoint) = request.extensions().get::<dhttp::Endpoint>() else {
        return reject(Error::Denied);
    };
    if name == endpoint.name() {
        return next.run(request).await;
    }
    let grant = Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "SELECT 1 FROM access_rules r JOIN contacts c ON c.name=r.grantee WHERE r.api=?1 AND r.method='PUT' AND r.effect='allow' AND r.grantee=?2 AND c.status=2 LIMIT 1",
        [ORIGIN_GRANT.into(), name.into()],
    );
    if !matches!(access.database().query_one_raw(grant).await, Ok(Some(_))) {
        return reject(Error::Denied);
    }
    if !preflight {
        let handshake = request.extensions().get::<dhttp::HandshakeSummary>();
        let owner = handshake
            .and_then(|h| h.local.as_ref().zip(h.remote.as_ref()))
            .is_some_and(|(l, r)| {
                l.name() == r.name()
                    && dhttp_home::certificate::extract_dhttp_subject_key_identifier(
                        l.certificates(),
                    )
                    .ok()
                    .zip(
                        dhttp_home::certificate::extract_dhttp_subject_key_identifier(
                            r.certificates(),
                        )
                        .ok(),
                    )
                    .is_some_and(|(a, b)| a.owner_hash() == b.owner_hash())
            });
        if !owner {
            return reject(Error::Denied);
        }
    }
    let mut response = if preflight {
        let mut response = StatusCode::NO_CONTENT.into_response();
        response
            .headers_mut()
            .insert("access-control-allow-methods", "PUT".parse().unwrap());
        response.headers_mut().insert(
            "access-control-allow-headers",
            "Content-Type, Pishoo-Message-Delegation, If-Reviewed"
                .parse()
                .unwrap(),
        );
        response
    } else {
        next.run(request).await
    };
    response
        .headers_mut()
        .insert("access-control-allow-origin", origin);
    response
        .headers_mut()
        .insert("access-control-allow-credentials", "true".parse().unwrap());
    response
        .headers_mut()
        .append(header::VARY, "Origin".parse().unwrap());
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}
