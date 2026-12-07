use std::sync::Arc;

use access_control::{
    AccessService, Action, AuthResult, Headers, PendingReviewResponse, SubjectId, Visitor,
};
use axum::{
    Router,
    response::{IntoResponse, Response},
};
use http::StatusCode;

use crate::{Error, package::standard_package};

// Authorization failures must not outlive the policy decision in a cache.
// Successful guest/proxy responses retain their own cache semantics.
fn reject(error: Error) -> Response {
    (
        [(http::header::CACHE_CONTROL, "no-store")],
        super::reject(error),
    )
        .into_response()
}

pub(crate) async fn authorize(
    axum::extract::State(access): axum::extract::State<Arc<AccessService>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if request.uri().path().starts_with("/std/contact")
        && !matches!(*request.method(), http::Method::HEAD | http::Method::GET)
        && request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|v| v == "cross-site")
    {
        return reject(Error::Denied);
    }
    request.headers_mut().remove("pishoo-source-lib");
    request.extensions_mut().remove::<Visitor>();
    let to_visitor = |name: &str, certs: &[qtls::CertificateDer<'_>]| -> Option<Visitor> {
        let subject = super::agents::subject(certs).ok()?;
        Some(Visitor::new(name, SubjectId::new(subject.as_bytes()).ok()?))
    };
    let visitor = if let Some(handshake) = request.extensions().get::<dhttp::HandshakeSummary>() {
        if handshake.local.is_none() {
            return reject(Error::MissingHandshake);
        }
        match &handshake.remote {
            Some(remote) => match to_visitor(remote.name(), remote.certificates()) {
                Some(visitor) => Some(visitor),
                None => return reject(Error::Denied),
            },
            None => None,
        }
    } else if let Some(local) = request.extensions().get::<dhttp::LocalAuthority>() {
        match to_visitor(local.name(), local.certificates()) {
            Some(visitor) => Some(visitor),
            None => return reject(Error::Denied),
        }
    } else {
        return reject(Error::MissingHandshake);
    };
    if let Some(visitor) = &visitor {
        request.extensions_mut().insert(visitor.clone());
    }
    // The host supplies the direct Lib only for calls within this identity.
    let standard = |id: &str| standard_package(id).is_some_and(|name| name.starts_with("std/"));
    let service = request.extensions().get::<Arc<crate::sandbox::Lib>>();
    let probe = request.headers().get("pishoo-check-access").is_some();
    if probe
        && !(request
            .headers()
            .get_all("pishoo-check-access")
            .iter()
            .count()
            == 1
            && request.headers()["pishoo-check-access"] == "1"
            && match service.and_then(|lib| standard_package(&lib.id)) {
                Some("std/comm/message") => request.uri().path().starts_with("/std/comm/message/"),
                Some("std/medical") => {
                    request.method() == http::Method::DELETE
                        && request
                            .uri()
                            .path()
                            .strip_prefix("/std/medical/record/")
                            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
                }
                _ => false,
            })
    {
        return reject(Error::Denied);
    }
    let standard_read = service.is_some_and(|lib| standard(&lib.id))
        && request.method() == http::Method::GET
        && request.uri().path().starts_with("/std/");
    let select_provider = |request: &axum::extract::Request| {
        let extensions = request.extensions();
        let sandbox = extensions.get::<Arc<std::sync::RwLock<crate::sandbox::Sandbox>>>()?;
        let endpoint = extensions.get::<dhttp::Endpoint>()?;
        crate::sandbox::select_library(&sandbox.read().unwrap(), endpoint, request)
            .ok()
            .map(|(lib, _)| lib)
    };
    let service_authorized_provider =
        service
            .and_then(|_| select_provider(&request))
            .filter(|lib| {
                standard_read && standard(&lib.id)
                    || lib
                        .openapi
                        .extensions
                        .get("pishoo-service-authorization")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
            });
    if let Some(provider) = service_authorized_provider.filter(|_| !probe) {
        request
            .extensions_mut()
            .insert(crate::sandbox::AuthorizedProvider(provider));
        return next.run(request).await;
    }
    // Contact authorizes directory writes in its own handler.
    let contact_path = request.uri().path();
    let item = contact_path
        .strip_prefix("/std/contact/")
        .filter(|p| !p.contains('/') && !matches!(*p, "list" | "requests"));
    if service.is_some()
        && ((request.method() == http::Method::GET
            && (contact_path == "/std/contact" || item.is_some()))
            || (request.method() == http::Method::PUT
                && (contact_path == "/std/contact" || item.is_some_and(|p| p.contains("~%23"))))
            || (request.method() == http::Method::DELETE
                && item.is_some_and(|p| p.contains("~%23"))))
    {
        return next.run(request).await;
    }
    // A frontend is one read-only resource. Keep the original URI for routing,
    // while pages, assets and deep links share its root GET authorization.
    let app = matches!(request.method(), &http::Method::GET | &http::Method::HEAD)
        .then(|| request.uri().path().strip_prefix("/app/"))
        .flatten()
        .and_then(|tail| {
            let installed = request
                .extensions()
                .get::<Arc<std::sync::RwLock<crate::sandbox::Sandbox>>>()
                .and_then(|sandbox| {
                    sandbox
                        .read()
                        .unwrap()
                        .apps
                        .keys()
                        .filter_map(|id| {
                            crate::package::app_mount(id, tail).map(|mount| (mount, id))
                        })
                        .max_by_key(|(mount, _)| mount.len())
                        .map(|(_, id)| crate::package::app_name(id).to_owned())
                });
            let local = request
                .extensions()
                .get::<dhttp_home::identity::IdentityProfile>()
                .and_then(|profile| crate::development::preview_mount(profile, tail, true))
                .map(|(name, _)| crate::package::app_name(&name).to_owned());
            installed
                .into_iter()
                .chain(local)
                .max_by_key(String::len)
                .or_else(|| {
                    tail.split('/')
                        .next()
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned)
                })
        })
        .map(|name| format!("/app/{name}"));
    let app_head = app.is_some() && request.method() == http::Method::HEAD;
    #[cfg(feature = "released-wire")]
    let mut compatibility = None;
    let mut scoped = None;
    #[cfg(feature = "released-wire")]
    let provider = request
        .uri()
        .path()
        .starts_with("/std/comm/")
        .then(|| select_provider(&request))
        .flatten();
    #[cfg(feature = "released-wire")]
    let published_provider = provider.as_ref().is_some_and(|lib| {
        matches!(
            (standard_package(&lib.id), lib.openapi.info.version.as_str()),
            (Some("std/comm/message"), "0.3.7") | (Some("std/comm/group"), "0.1.4")
        )
    });
    #[cfg(not(feature = "released-wire"))]
    let published_provider = false;
    let mut operation = (request.method().clone(), request.uri().path().to_owned());
    if let Some(app) = app {
        operation = (http::Method::GET, app);
    } else if !published_provider {
        #[cfg(feature = "released-wire")]
        {
            let file_provider = provider.filter(|lib| {
                !probe
                    && operation.0 == http::Method::POST
                    && operation.1 == "/std/comm/message"
                    && standard_package(&lib.id) == Some("std/comm/message")
                    && lib
                        .openapi
                        .extensions
                        .get("pishoo-resource-acl")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
            });
            operation = match super::released::operation(
                &mut request,
                visitor.as_ref(),
                file_provider.is_some(),
            )
            .await
            {
                Ok(Some(op)) => op,
                Ok(None) => {
                    let Some(provider) = file_provider else {
                        return reject(Error::Denied);
                    };
                    request
                        .extensions_mut()
                        .insert(crate::sandbox::AuthorizedProvider(provider));
                    return next.run(request).await;
                }
                Err(error) => return reject(error),
            };
        }
        let local = request
            .extensions()
            .get::<dhttp::Endpoint>()
            .map(dhttp::Endpoint::name);
        scoped = match super::grants::decide(
            &access,
            &operation.0,
            &operation.1,
            visitor.as_ref(),
            local,
        )
        .await
        {
            Ok(decision) => decision,
            Err(error) => return reject(error),
        };
        #[cfg(feature = "released-wire")]
        if scoped.is_none() {
            let mapped = match super::released::compatibility_operation(
                &access,
                operation.0.clone(),
                operation.1.clone(),
                visitor.as_ref(),
                local,
            )
            .await
            {
                Ok(op) => op,
                Err(error) => return reject(error),
            };
            if mapped != operation {
                let (verb, path) = &operation;
                if verb == http::Method::GET && path.contains("~%23") && path.ends_with("/history")
                {
                    request
                        .headers_mut()
                        .insert("pishoo-member-history", "1".parse().unwrap());
                }
                compatibility = Some((operation, mapped.clone()));
                operation = mapped;
            }
        }
    }
    let (method, path) = operation;
    let stream = if method == http::Method::GET
        && (path == "/std/comm/message/history" || path.starts_with("/std/forward/"))
        && !probe
    {
        match stream_rules(&access, &path).await {
            Ok(snapshot) => Some((path.clone(), snapshot)),
            Err(error) => return reject(Error::InvalidConfig(error.to_string())),
        }
    } else {
        None
    };
    if scoped
        .as_ref()
        .is_some_and(|decision| decision.member_history)
    {
        request
            .headers_mut()
            .insert("pishoo-member-history", "1".parse().unwrap());
    }
    let headers = Headers {
        method,
        path,
        fields: request.headers().clone(),
    };
    let allowed = match access
        .auth_scoped(
            headers,
            visitor.as_ref().map(Visitor::name),
            visitor.as_ref().map(Visitor::subject_id),
            scoped.map(|decision| (decision.effect, decision.grantee)),
        )
        .await
    {
        Ok(AuthResult::Allowed) => true,
        Ok(AuthResult::Denied) => false,
        Ok(AuthResult::Reviewing(review)) => {
            // Project the wire contract independently of the pinned daccess
            // DTO, so both old and updated DTO releases produce the same reply.
            let location = format!("/std/acl/status?id={}", review.id());
            let mut body = serde_json::to_value(PendingReviewResponse::from(review))
                .expect("review response contains only serializable values");
            body.as_object_mut().unwrap().remove("error");
            body["status"] = "pending_review".into();
            body["status_url"] = location.clone().into();
            let mut response = (StatusCode::ACCEPTED, axum::Json(body)).into_response();
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            response
                .headers_mut()
                .insert(http::header::LOCATION, location.parse().unwrap());
            response
                .headers_mut()
                .insert("pishoo-review-hops", http::HeaderValue::from_static("0"));
            response.headers_mut().insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from_static("3"),
            );
            return response;
        }
        Ok(AuthResult::Waiting(review)) => {
            let (status, error) =
                match tokio::time::timeout(std::time::Duration::from_secs(300), review).await {
                    Ok(Ok(Action::Allow)) => (StatusCode::OK, ""),
                    Ok(Ok(Action::Deny)) => (StatusCode::FORBIDDEN, "review_denied"),
                    Ok(Err(_)) => (StatusCode::SERVICE_UNAVAILABLE, "review_unavailable"),
                    Err(_) => (StatusCode::GATEWAY_TIMEOUT, "review_timeout"),
                };
            if status != StatusCode::OK {
                return (
                    status,
                    [(http::header::CACHE_CONTROL, "no-store")],
                    axum::Json(serde_json::json!({"error": error})),
                )
                    .into_response();
            }
            true
        }
        Err(sea_orm::DbErr::Type(message)) => {
            return (
                StatusCode::BAD_REQUEST,
                [(http::header::CACHE_CONTROL, "no-store")],
                message,
            )
                .into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, "authorization failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(http::header::CACHE_CONTROL, "no-store")],
            )
                .into_response();
        }
    };
    if !allowed {
        return reject(Error::Denied);
    }
    // A concrete rule may have been installed while an older permission was
    // awaiting review. Recheck the mapping before dispatching the action.
    #[cfg(feature = "released-wire")]
    if let Some(((method, path), selected)) = compatibility {
        let local = request
            .extensions()
            .get::<dhttp::Endpoint>()
            .map(dhttp::Endpoint::name);
        match super::released::compatibility_operation(
            &access,
            method,
            path,
            visitor.as_ref(),
            local,
        )
        .await
        {
            Ok(current) if current == selected => (),
            Ok(_) => {
                return (
                    StatusCode::CONFLICT,
                    [(http::header::CACHE_CONTROL, "no-store")],
                    "communication policy changed; retry",
                )
                    .into_response();
            }
            Err(error) => return reject(error),
        }
    }
    if probe {
        return (
            StatusCode::NO_CONTENT,
            [(http::header::CACHE_CONTROL, "no-store")],
        )
            .into_response();
    }
    if let Err(error) = super::resource::rule_target(&mut request).await {
        return reject(error);
    }
    let owner_subject = if app_head {
        let authority = request
            .extensions()
            .get::<dhttp::HandshakeSummary>()
            .and_then(|handshake| handshake.local.as_ref())
            .or_else(|| request.extensions().get::<dhttp::LocalAuthority>());
        authority.zip(visitor.as_ref()).and_then(|(local, caller)| {
            let subject = super::agents::subject(local.certificates()).ok()?;
            (caller.name() == local.name()
                && caller.subject_id().as_bytes() == subject.as_bytes())
            .then(|| http::HeaderValue::from_str(&subject).ok())
            .flatten()
        })
    } else {
        None
    };
    if let Some(version) = request
        .extensions()
        .get::<super::signatures::Verified>()
        .and_then(|proof| proof.0["appointment_id"].as_str())
    {
        let Some(profile) = request
            .extensions()
            .get::<dhttp_home::identity::IdentityProfile>()
        else {
            return reject(Error::Denied);
        };
        match super::signatures::appointment_active(profile, version) {
            Ok(true) => (),
            Ok(false) => return reject(Error::Denied),
            Err(error) => return reject(error),
        }
    }
    let mut response = next.run(request).await;
    if let Some((path, snapshot)) = stream
        && response.status().is_success()
    {
        response = super::guard_event_stream(
            response,
            async_stream::stream! {
                loop {
                    yield stream_rules(&access, &path).await.is_ok_and(|current| current == snapshot);
                }
            },
        );
    }
    if app_head {
        // Let an App read its current transport identity through its existing
        // page request. Never cache identity-dependent response metadata.
        let name = visitor.as_ref().map_or("", Visitor::name);
        let Ok(name) = http::HeaderValue::from_str(name) else {
            return reject(Error::Denied);
        };
        response.headers_mut().insert("pishoo-viewer-name", name);
        response.headers_mut().remove("pishoo-owner-subject");
        if let Some(subject) = owner_subject {
            response
                .headers_mut()
                .insert("pishoo-owner-subject", subject);
        }
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
    }
    response
}

pub(crate) fn access_router(access: Arc<AccessService>) -> Router {
    access_control::management_router(access)
}

// A live event stream must stop before delivering the next frame when the
// relevant policy changes. Reconnection uses the normal ACL and saved cursor.
async fn stream_rules(
    access: &AccessService,
    path: &str,
) -> Result<Vec<(String, String, String)>, sea_orm::DbErr> {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    let rows=access.database().query_all_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
        "SELECT api,grantee,method||':'||effect AS decision FROM access_rules WHERE method IN ('GET','*') AND (api='/' OR api=?1 OR instr(?1,api||'/')=1) ORDER BY api,grantee,method",
        [path.into()])).await?;
    rows.into_iter()
        .map(|r| {
            Ok((
                r.try_get("", "api")?,
                r.try_get("", "grantee")?,
                r.try_get("", "decision")?,
            ))
        })
        .collect()
}
