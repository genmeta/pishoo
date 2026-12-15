//! CORS for a named Workspace origin explicitly trusted by this identity.
//! Browser delegation is restricted to the origin of the represented workspace.

use super::*;

const ORIGIN_GRANT: &str = "/std/comm/message/delegation/origin";

fn origin_name(value: &str) -> Option<String> {
    let host = value.strip_prefix("https://")?;
    if !(host.ends_with('~') || host.ends_with(".dhttp.net")) {
        return None;
    }
    crate::identity::normalize_name(host)
}

pub(crate) async fn cors(request: Request<AxumBody>, next: axum::middleware::Next) -> Response {
    let headers = request.headers();
    let path = request.uri().path();
    let Some(target) = path
        .strip_prefix(super::DHTTP_PREFIX)
        .and_then(|p| p.split('/').next())
    else {
        return next.run(request).await;
    };
    let preflight = request.method() == Method::OPTIONS
        && headers
            .get("access-control-request-headers")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| {
                s.split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("pishoo-as"))
            });
    let marked = headers.contains_key("pishoo-as") && !headers.contains_key("signature-input");
    if !marked && !preflight {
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
    if Some(name.as_str()) == endpoint.name() {
        return next.run(request).await;
    }
    if crate::identity::normalize_name(target.split(':').next().unwrap_or("")) != Some(name.clone())
    {
        return reject(Error::Denied);
    }
    let method = if preflight {
        let Some(method) = headers.get("access-control-request-method").cloned() else {
            return reject(Error::Denied);
        };
        method
    } else {
        request.method().as_str().parse().unwrap()
    };
    if !matches!(
        method.to_str().ok(),
        Some("GET" | "HEAD" | "PUT" | "POST" | "PATCH" | "DELETE")
    ) {
        return reject(Error::Denied);
    }
    let allowed = request.extensions().get::<crate::identity::IdentityProfile>()
        .and_then(|profile| super::agents::database(profile).ok())
        .and_then(|db| db.query_row(
            "SELECT EXISTS(SELECT 1 FROM access_rule r JOIN contact c ON c.name=r.grantee
             WHERE r.api=?1 AND r.method='PUT' AND r.effect='allow' AND r.grantee=?2 AND c.status='active')",
            rusqlite::params![ORIGIN_GRANT, name],
            |row| row.get::<_, bool>(0),
        ).ok()).unwrap_or(false);
    if !allowed {
        return reject(Error::Denied);
    }
    if !preflight {
        let handshake = request.extensions().get::<dhttp::HandshakeSummary>();
        let owner = handshake
            .and_then(|h| h.local.as_ref().zip(h.remote.as_ref()))
            .is_some_and(|(l, r)| {
                l.name() == r.name()
                    && dhttp_identity::identity::extract_dhttp_subject_key_identifier(
                        l.certificates(),
                    )
                    .ok()
                    .zip(
                        dhttp_identity::identity::extract_dhttp_subject_key_identifier(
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
            .insert("access-control-allow-methods", method);
        response.headers_mut().insert(
            "access-control-allow-headers",
            if cfg!(feature="multi-version") {"Content-Type, Pishoo-As, If-Reviewed, Idempotency-Key, If-Match, Accept, Accept-Version, Pishoo-Package-Version"} else {"Content-Type, Pishoo-As, If-Reviewed, Idempotency-Key, If-Match, Accept"}
                .parse()
                .unwrap(),
        );
        response
    } else {
        next.run(request).await
    };
    if cfg!(feature = "multi-version") {
        response.headers_mut().append(
            "access-control-expose-headers",
            http::HeaderValue::from_static("Version, Pishoo-Package-Version"),
        );
    }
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
