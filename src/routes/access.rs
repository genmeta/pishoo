use std::sync::Arc;

use access_control::{
    AccessService, Action, AuthResult, Grantee, Headers, PendingReviewResponse, SubjectId, Visitor,
};
use axum::{
    Router,
    response::{IntoResponse, Response},
};
use http::{Method, StatusCode};

use super::resource::{GROUP, MESSAGE, conversation, identity_segment};
use crate::{Error, sandbox::LibraryRejection};

fn local_authority(request: &axum::extract::Request) -> Option<&dhttp::LocalAuthority> {
    request
        .extensions()
        .get::<dhttp::HandshakeSummary>()
        .and_then(|handshake| handshake.local.as_ref())
        .or_else(|| request.extensions().get::<dhttp::LocalAuthority>())
}

fn owner_subject(local: &dhttp::LocalAuthority, visitor: &Visitor) -> Option<SubjectId> {
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
        .ok()?;
    (visitor.name() == local.name() && visitor.subject_id().as_str() == ski.owner_hash().as_str())
        .then(|| visitor.subject_id().clone())
}

fn group_acl_rule(local: &str, mutation: &Method, tail: &str) -> Option<()> {
    let local_short = identity_segment(local, &[]).ok()?;
    let (grantee, tail) = tail.split_once('/')?;
    let Grantee::One(grantee) = grantee.parse().ok()? else {
        return None;
    };
    let grantee_short = identity_segment(&grantee, &[]).ok()?;
    if grantee != format!("{grantee_short}.dhttp.net") || grantee_short == local_short {
        return None;
    }

    let (method, resource) = tail.split_at(tail.find('/')?);
    let access_control::Method::Specified(rule_method) = method.parse().ok()? else {
        return None;
    };
    let (is_group, tail) = [GROUP, MESSAGE].into_iter().find_map(|base| {
        let tail = resource.strip_prefix(base)?.strip_prefix('/')?;
        Some((base == GROUP, tail))
    })?;
    let (group, suffix) = tail.split_once('/').unwrap_or((tail, ""));
    let (owner, _) = group
        .split_once("~%23")
        .or_else(|| group.split_once("~%24"))?;
    if conversation(group, &[]).ok()? != group {
        return None;
    }
    // Task collaboration is a single group-scoped operation. The reverse
    // grant lets the bound authority deliver an assignment to this member.
    if is_group && group.contains("~%24") && rule_method == Method::POST && suffix == "task" {
        return (owner == local_short || owner == grantee_short).then_some(());
    }
    if owner != local_short {
        return None;
    }

    let allowed = match (is_group, rule_method, suffix) {
        (true, Method::GET, "")
        | (true, Method::HEAD, "avatar")
        | (false, Method::GET | Method::POST, "")
        | (false, Method::HEAD, "file") => true,
        (true, Method::GET, "member") => mutation == Method::DELETE,
        (true, Method::PATCH, suffix) => {
            suffix.strip_prefix("member/")
                == Some(identity_segment(&grantee, &["list"]).ok()?.as_str())
        }
        _ => false,
    };
    allowed.then_some(())
}

// Only attached by the runtime to a local call made by the standard Group
// package. A caller cannot set this scope with a request header.
#[derive(Clone)]
pub(crate) enum TaskGroupCall {
    Collaborate(String),
    Membership(String),
    Private(String),
}

impl TaskGroupCall {
    pub(crate) fn from_request(method: &Method, path: &str) -> Option<Self> {
        // At guest invocation the standard mount has already been removed.
        let (room, suffix) = path.strip_prefix("/comm/group/")?.split_once('/')?;
        if !room.contains("~%24") || conversation(room, &[]).ok()? != room {
            return None;
        }
        match (method, suffix) {
            (&Method::POST, "private") => {
                let (owner, slug) = room.split_once("~%24")?;
                (!slug.contains('.')).then(|| Self::Private(owner.to_owned()))
            }
            (&Method::POST, "task") => Some(Self::Collaborate(room.to_owned())),
            (&Method::PUT | &Method::PATCH, s)
                if s.strip_prefix("member/")
                    .is_some_and(|name| !name.is_empty() && !name.contains('/')) =>
            {
                Some(Self::Membership(room.to_owned()))
            }
            _ => None,
        }
    }

    // group_acl_rule has already validated the method, suffix and owner.
    pub(super) fn permits(&self, caller: &str, tail: &str) -> bool {
        let Some((target, grant)) = tail.split_once('/') else {
            return false;
        };
        if target != caller {
            return false;
        }
        match self {
            Self::Private(owner) => {
                // Remote contact may receive only read and delivery rights
                // for the fixed conversation created by this Group call.
                let Some((method, path)) = grant.split_once('/') else {
                    return false;
                };
                let Some((service, resource)) = path
                    .strip_prefix("std/comm/")
                    .and_then(|p| p.split_once('/'))
                else {
                    return false;
                };
                let (group, suffix) = resource.split_once('/').unwrap_or((resource, ""));
                let Some(number) = group.strip_prefix(&format!("{owner}~%24dm.")) else {
                    return false;
                };
                !number.is_empty()
                    && !number.starts_with('0')
                    && number.bytes().all(|b| b.is_ascii_digit())
                    && matches!(
                        (method, service, suffix),
                        ("GET", "group", "")
                            | ("GET" | "POST", "message", "")
                            | ("HEAD", "message", "file")
                    )
            }
            Self::Membership(room) => {
                grant == format!("POST{GROUP}/{room}/task")
                    && room
                        .split_once("~%24")
                        .is_some_and(|(host, _)| caller == format!("{host}.dhttp.net"))
            }
            Self::Collaborate(room) => {
                let Some((_, path)) = grant.split_once('/') else {
                    return false;
                };
                let Some(target) = path
                    .strip_prefix("std/comm/group/")
                    .or_else(|| path.strip_prefix("std/comm/message/"))
                else {
                    return false;
                };
                let Some((owner, task)) = room.split_once("~%24") else {
                    return false;
                };
                let root = task.split('.').next().unwrap_or_default();
                target.starts_with(&format!("{owner}~%24{root}."))
            }
        }
    }
}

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
    if request.headers().contains_key("pishoo-act-as")
        || request.headers().contains_key("pishoo-message-delegation")
    {
        return reject(Error::Denied);
    }
    request.extensions_mut().remove::<Visitor>();
    let visitor = if let Some(handshake) = request.extensions().get::<dhttp::HandshakeSummary>() {
        if handshake.local.is_none() {
            return reject(Error::MissingHandshake);
        }
        match &handshake.remote {
            Some(remote) => match dhttp_identity::identity::extract_dhttp_subject_key_identifier(
                remote.certificates(),
            )
            .ok()
            .and_then(|ski| SubjectId::parse(ski.owner_hash().as_str()).ok())
            {
                Some(subject) => Some(Visitor::new(remote.name(), subject)),
                None => return reject(Error::Denied),
            },
            None => None,
        }
    } else if let Some(local) = request.extensions().get::<dhttp::LocalAuthority>() {
        match dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
            .ok()
            .and_then(|ski| SubjectId::parse(ski.owner_hash().as_str()).ok())
        {
            Some(subject) => Some(Visitor::new(local.name(), subject)),
            None => return reject(Error::Denied),
        }
    } else {
        return reject(Error::MissingHandshake);
    };
    if let Some(visitor) = &visitor {
        request.extensions_mut().insert(visitor.clone());
    }
    // The host supplies the direct Lib only for calls within this identity.
    let standard = |id: &str| {
        id.split_once('/').is_some_and(|(author, name)| {
            crate::package::is_standard_author(author) && name.starts_with("std/")
        })
    };
    let service = request.extensions().get::<Arc<crate::sandbox::Lib>>();
    // Existing broad grants must not silently acquire unsigned deployment.
    // Still run normal authorization below, including the contact subject check.
    if request.uri().path() == crate::package::DEPLOY_PATH
        && matches!(*request.method(), Method::POST | Method::DELETE)
    {
        let Some(caller) = visitor.as_ref() else {
            return reject(Error::Denied);
        };
        let Some(endpoint) = request.extensions().get::<dhttp::Endpoint>() else {
            return reject(Error::MissingHandshake);
        };
        if service.is_some() {
            return reject(Error::Denied);
        }
        if endpoint.name() == Some(caller.name()) {
            if let Err(error) = super::require_owner(endpoint, Some(caller)) {
                return reject(error);
            }
        } else {
            let rules = match access.list_rules_for_api(crate::package::DEPLOY_PATH).await {
                Ok(rules) => rules,
                Err(error) => return reject(error.into()),
            };
            if !rules.iter().any(|rule| {
                rule.grantee == caller.name()
                    && rule.method == access_control::Method::Specified(request.method().clone())
                    && rule.effect == access_control::Effect::Allow
            }) {
                return reject(Error::Denied);
            }
        }
    }
    let probe = request.headers().get("pishoo-check-access").is_some();
    if probe
        && !(request
            .headers()
            .get_all("pishoo-check-access")
            .iter()
            .count()
            == 1
            && request.headers()["pishoo-check-access"] == "1"
            && service.is_some_and(|lib| {
                lib.id.split_once('/').is_some_and(|(author, name)| {
                    crate::package::is_standard_author(author)
                        && match name {
                            "std/comm/message" => {
                                request.uri().path().starts_with("/std/comm/message/")
                            }
                            "std/medical" => {
                                request.method() == http::Method::DELETE
                                    && request
                                        .uri()
                                        .path()
                                        .strip_prefix("/std/medical/record/")
                                        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
                            }
                            _ => false,
                        }
                })
            }))
    {
        return reject(Error::Denied);
    }
    // The decision handler reads only the verified applicant's contact record.
    if !probe
        && service.is_none()
        && visitor.is_some()
        && request.method() == http::Method::GET
        && request.uri().path() == "/std/contact"
    {
        #[cfg(not(feature = "compat-wire"))]
        if request.uri().query().is_some() {
            return reject(Error::BadRequest("unexpected contact query".into()));
        }
        return next.run(request).await;
    }
    if !probe
        && visitor.is_some()
        && request.method() == http::Method::GET
        && service.is_some_and(|lib| crate::contact::contact_reader(lib))
        && request
            .uri()
            .path()
            .strip_prefix("/std/contact/")
            .is_some_and(|name| !name.is_empty() && name != "list" && !name.contains('/'))
    {
        return next.run(request).await;
    }
    if matches!(*request.method(), Method::PUT | Method::DELETE)
        && let Some(tail) = request.uri().path().strip_prefix("/std/acl/rule/")
    {
        let Some((local, visitor)) = local_authority(&request).zip(visitor.as_ref()) else {
            return reject(Error::Denied);
        };
        let is_owner = owner_subject(local, visitor).is_some();
        if service.is_some() || !is_owner {
            if probe
                || request.uri().query().is_some()
                || !service.is_some_and(|lib| {
                    lib.id.split_once('/').is_some_and(|(author, name)| {
                        crate::package::is_standard_author(author) && name == "std/comm/group"
                    })
                })
                || group_acl_rule(local.name(), request.method(), tail).is_none()
            {
                return reject(Error::Denied);
            }
            if is_owner
                || request
                    .extensions()
                    .get::<TaskGroupCall>()
                    .is_some_and(|scope| scope.permits(visitor.name(), tail))
            {
                return next.run(request).await;
            }
            let Some(appointment) = request
                .extensions()
                .get::<super::signatures::Verified>()
                .and_then(|proof| proof.0["appointment_id"].as_str())
            else {
                return reject(Error::Denied);
            };
            let Some(profile) = request
                .extensions()
                .get::<crate::identity::IdentityProfile>()
            else {
                return reject(Error::Denied);
            };
            return match super::signatures::appointment_active(profile, appointment) {
                Ok(true) => next.run(request).await,
                Ok(false) => reject(Error::Denied),
                Err(error) => reject(error),
            };
        }
    }
    let standard_read = service.is_some_and(|lib| standard(&lib.id))
        && request.method() == http::Method::GET
        && request.uri().path().starts_with("/std/");
    let group_task_write = matches!(
        request.extensions().get::<TaskGroupCall>(),
        Some(TaskGroupCall::Collaborate(_))
    ) && request.method() == Method::POST
        && request.uri().path() == "/std/task"
        && service.is_some_and(|lib| {
            standard(&lib.id)
                && lib
                    .id
                    .split_once('/')
                    .is_some_and(|(_, pkg)| pkg == "std/comm/group")
        });
    if !probe
        && service.is_some()
        && request.extensions().get::<dhttp::Endpoint>().is_some()
        && let Some(sandbox) = request
            .extensions()
            .get::<Arc<std::sync::RwLock<crate::sandbox::Sandbox>>>()
    {
        let selected = crate::sandbox::select_library(&sandbox.read().unwrap(), &request);
        match selected {
            Ok(selection)
                if standard_read && standard(&selection.lib.id)
                    || group_task_write
                        && standard(&selection.lib.id)
                        && selection
                            .lib
                            .id
                            .split_once('/')
                            .is_some_and(|(_, pkg)| pkg == "std/task")
                    || selection
                        .lib
                        .openapi
                        .extensions
                        .get("pishoo-service-authorization")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true) =>
            {
                request
                    .extensions_mut()
                    .insert(crate::sandbox::AuthorizedProvider(selection.lib));
                return next.run(request).await;
            }
            // A trusted standard GET can fail during selection, before
            // there is an instance to authorize. Preserve that rejection
            // for a declared standard dependency. Never dispatch it again.
            Err(
                rejection @ (LibraryRejection::Unavailable(_)
                | LibraryRejection::DependencyConflict(_)
                | LibraryRejection::Other(Error::PackagePolicy {
                    code: "dependency_version_conflict" | "invalid_package_version",
                    ..
                })),
            ) if standard_read
                && service.is_some_and(|source| {
                    sandbox
                        .read()
                        .unwrap()
                        .declares_standard_get(source, request.uri().path())
                }) =>
            {
                return (
                    [(http::header::CACHE_CONTROL, "no-store")],
                    rejection.into_response(),
                )
                    .into_response();
            }
            Err(LibraryRejection::Other(
                error @ Error::PackagePolicy {
                    code: "package_load_failed",
                    ..
                },
            )) if standard_read => {
                return reject(error);
            }
            _ => {}
        }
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
                        .mounted_app(tail)
                        .map(|(id, _, _)| crate::package::app_name(id).to_owned())
                });
            installed.or_else(|| {
                tail.split('/')
                    .next()
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
            })
        })
        .map(|name| format!("/app/{name}"));
    let app_head = app.is_some() && request.method() == http::Method::HEAD;
    let (method, path) = if let Some(app) = app {
        (http::Method::GET, app)
    } else {
        let original = (request.method().clone(), request.uri().path().to_owned());
        #[cfg(feature = "compat-wire")]
        let original = {
            let local = request
                .extensions()
                .get::<dhttp::Endpoint>()
                .and_then(|endpoint| endpoint.name().map(str::to_owned));
            match crate::compat::operation(&mut request, visitor.as_ref(), local.as_deref()).await {
                Ok(Some(op)) => op,
                Ok(None) => original,
                Err(error) => return reject(error),
            }
        };
        original
    };
    let stream_version = (method == http::Method::GET
        && (path == "/std/comm/message/list" || path.starts_with("/std/forward/"))
        && !probe)
        .then(|| access.policy_version());
    let mut stream_auth = stream_version.map(|version| {
        (
            version,
            Headers {
                method: method.clone(),
                path: path.clone(),
                fields: http::HeaderMap::new(),
            },
        )
    });
    if let Some((_, headers)) = &mut stream_auth {
        // A SSE recheck must not persist a new review.
        headers
            .fields
            .insert("if-reviewed", http::HeaderValue::from_static("waiting"));
    }
    #[cfg(feature = "compat-wire")]
    let released_read = crate::compat::is_released_read(&method, &path, &request);
    let headers = Headers {
        method,
        path,
        fields: request.headers().clone(),
    };
    #[cfg(feature = "compat-wire")]
    let result = if released_read {
        access
            .auth_translated(
                headers,
                visitor.as_ref(),
                (http::Method::POST, "/std/comm/message".into()),
            )
            .await
    } else {
        access.auth(headers, visitor.as_ref()).await
    };
    #[cfg(not(feature = "compat-wire"))]
    let result = access.auth(headers, visitor.as_ref()).await;
    let allowed = match result {
        Ok(AuthResult::Allowed) => true,
        Ok(AuthResult::Denied) => false,
        Ok(AuthResult::Reviewing(review)) => {
            let body = PendingReviewResponse::from(review);
            let location = body.status_url.clone();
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
                let mut response = crate::error::failure(
                    status,
                    error,
                    status.canonical_reason().unwrap_or("Review failed"),
                );
                response.headers_mut().insert(
                    http::header::CACHE_CONTROL,
                    http::HeaderValue::from_static("no-store"),
                );
                return response;
            }
            true
        }
        Err(access_control::Error::InvalidInput(message)) => {
            return reject(Error::BadRequest(message));
        }
        Err(error) => return reject(Error::from(error)),
    };
    if !allowed {
        return reject(Error::Denied);
    }
    if probe {
        return (
            StatusCode::NO_CONTENT,
            [(http::header::CACHE_CONTROL, "no-store")],
        )
            .into_response();
    }
    let owner_subject = if app_head {
        local_authority(&request)
            .zip(visitor.as_ref())
            .and_then(|(local, visitor)| owner_subject(local, visitor))
            .and_then(|subject| http::HeaderValue::from_str(subject.as_str()).ok())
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
            .get::<crate::identity::IdentityProfile>()
        else {
            return reject(Error::Denied);
        };
        match super::signatures::appointment_active(profile, version) {
            Ok(true) => (),
            Ok(false) => return reject(Error::Denied),
            Err(error) => return reject(error),
        }
    }
    if let Err(error) = super::signatures::record_authorized(&request) {
        return reject(error);
    }
    let mut response = next.run(request).await;
    if let Some((mut version, headers)) = stream_auth
        && response.status().is_success()
        && response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(super::event_stream_content_type)
    {
        use http_body_util::BodyExt;
        let (parts, mut body) = response.into_parts();
        let stream_visitor = visitor.clone();
        let body = axum::body::Body::from_stream(async_stream::stream! {
            while let Some(frame)=body.frame().await {
                let current = access.policy_version();
                if current != version {
                    version = current;
                    #[cfg(feature = "compat-wire")]
                    let result = if released_read {
                        access.auth_translated(headers.clone(), stream_visitor.as_ref(), (http::Method::POST, "/std/comm/message".into())).await
                    } else {
                        access.auth(headers.clone(), stream_visitor.as_ref()).await
                    };
                    #[cfg(not(feature = "compat-wire"))]
                    let result = access.auth(headers.clone(), stream_visitor.as_ref()).await;
                    if !matches!(result, Ok(AuthResult::Allowed)) { break; }
                }
                match frame {
                    Ok(frame)=>if let Ok(data)=frame.into_data() {yield Ok(data);},
                    Err(error)=>{yield Err(error);break;}
                }
            }
        });
        response = Response::from_parts(parts, body);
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

pub(crate) fn access_router(
    apis: &mut crate::routes::api::Catalog,
    access: Arc<AccessService>,
) -> Router {
    super::management::router(apis, access)
}
