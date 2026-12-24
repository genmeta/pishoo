//! Wire compatibility for released clients and cross-identity communication.
use axum::{Extension, Json, extract::State};
use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    Error, Result,
    contact::{Application, Contacts, Failure, apply_contact},
    routes::identity_segment,
};

// These published frontends send Pishoo-Package-Version with a concrete
// dependency version. Scope the extra client constraint to the actual signed
// bytes, never a package name, version prefix or an unsigned development build.
pub(crate) fn sends_exact_pin(archive: &str, dependency: &str) -> bool {
    match archive {
        // Workspace 0.4.2
        "d56492048c7950fc62aab02bafdcfc491409b88081ef9942584d0f4db50bf081" => {
            matches!(
                dependency,
                "std/profile" | "std/comm/message" | "std/comm/group"
            )
        }
        // Introduction 0.1.7
        "e5731c71780ee9b91ccc574ff55013c43240053297bf2bfe26df84a5ef53c4ae" => {
            dependency == "std/profile"
        }
        _ => false,
    }
}

// Published genmeta and Workspace clients read this on unversioned package requests.
pub(crate) fn package_host_version(headers: &mut http::HeaderMap) {
    headers.insert(
        "pishoo-version",
        http::HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
    );
}

pub(crate) async fn contact_protocol<F>(
    expected_subject: Option<&str>,
    catalog: impl Fn(&'static str, Option<String>) -> F,
) -> std::result::Result<(bool, String), Failure>
where
    F: Future<Output = std::result::Result<(StatusCode, String), Failure>>,
{
    let unavailable = |status| {
        matches!(
            status,
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        )
    };
    let failed = |status: StatusCode| {
        Failure(
            if status.is_client_error() || status.is_server_error() {
                status
            } else {
                StatusCode::BAD_GATEWAY
            },
            format!("remote permission catalog returned {status}"),
        )
    };
    let (status, subject) = catalog(
        "/std/acl/permission/list",
        expected_subject.map(str::to_owned),
    )
    .await?;
    if status == StatusCode::OK {
        return Ok((false, subject));
    }
    if !unavailable(status) {
        return Err(failed(status));
    }
    let (status, subject) = catalog("/std/acl/permissions", Some(subject)).await?;
    match status {
        StatusCode::OK => Ok((true, subject)),
        status if unavailable(status) => Ok((false, subject)),
        status => Err(failed(status)),
    }
}

pub(crate) fn contact_receipt_query(
    query: &str,
    visitor: &access_control::Visitor,
) -> std::result::Result<Option<String>, Failure> {
    let invalid = || {
        Failure(
            StatusCode::BAD_REQUEST,
            "invalid contact receipt query".into(),
        )
    };
    let mut name = None;
    let mut application_id = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        if value.is_empty() {
            return Err(invalid());
        }
        match key.as_ref() {
            "name" if name.is_none() => name = Some(value),
            "application_id"
                if application_id.is_none()
                    && value.len() <= 128
                    && !value.chars().any(char::is_control) =>
            {
                application_id = Some(value.into_owned());
            }
            _ => return Err(invalid()),
        }
    }
    if let Some(name) = name {
        if crate::identity::normalize_name(&name).as_deref() != Some(visitor.name()) {
            return Err(Failure(
                StatusCode::FORBIDDEN,
                "contact receipt name does not match authenticated applicant".into(),
            ));
        }
    } else if application_id.is_none() {
        return Err(invalid());
    }
    Ok(application_id)
}

pub(crate) fn catalog_path(path: &str) -> &str {
    match path {
        "/std/acl/permissions" => "/std/acl/permission/list",
        _ => path,
    }
}

#[derive(Deserialize)]
pub(crate) struct ContactEnvelope {
    from: String,
    to: String,
    application_id: Option<String>,
    #[serde(flatten)]
    application: Application,
}

pub(crate) async fn incoming_contact(
    State(state): State<Contacts>,
    Extension(visitor): Extension<access_control::Visitor>,
    service: Option<Extension<std::sync::Arc<crate::sandbox::Lib>>>,
    Json(input): Json<ContactEnvelope>,
) -> std::result::Result<(StatusCode, Json<Value>), Failure> {
    let name = state.endpoint.name().ok_or(Error::MissingHandshake)?;
    let from = crate::identity::normalize_name(&input.from);
    let to = crate::identity::normalize_name(&input.to);
    if service.is_some()
        || from.as_deref() != Some(visitor.name())
        || to.as_deref() != Some(name)
        || visitor.name() == name
    {
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "contact envelope identity mismatch".into(),
        ));
    }
    let mut application = input.application;
    normalize_released_offers(&mut application.offers)?;
    let (_, mut value) = apply_contact(&state, &visitor, visitor.name(), application).await?;
    if value["status"] == "applicant" {
        value["status"] = "pending".into();
    }
    if let Some(id) = input.application_id {
        value["application_id"] = id.into();
    }
    Ok((StatusCode::OK, value))
}

pub(crate) fn outgoing_contact(
    from: &str,
    to: &str,
    mut payload: Value,
) -> std::result::Result<(&'static str, Value), Failure> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| {
        Failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create released contact envelope".into(),
        )
    })?;
    if let Some(offers) = payload
        .get_mut("offers")
        .and_then(serde_json::Value::as_object_mut)
    {
        for methods in offers.values_mut() {
            *methods = serde_json::json!({
                "allow": methods.take(),
                "review": [],
                "deny": [],
            });
        }
    }
    payload["application_id"] = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
        .into();
    payload["from"] = from.into();
    payload["to"] = to.into();
    payload["class"] = "Human".into();
    Ok(("/std/contact", payload))
}

fn normalize_released_offers(offers: &mut Value) -> std::result::Result<(), Failure> {
    let invalid = || {
        Failure(
            StatusCode::BAD_REQUEST,
            "invalid contact permission map".into(),
        )
    };
    let Some(offers) = offers.as_object_mut() else {
        return Ok(());
    };
    for entry in offers.values_mut() {
        let Some(granted) = entry.as_object() else {
            continue;
        };
        if granted
            .keys()
            .any(|key| !matches!(key.as_str(), "allow" | "review" | "deny"))
            || granted.values().any(|methods| {
                methods
                    .as_array()
                    .is_none_or(|items| items.iter().any(|item| !item.is_string()))
            })
        {
            return Err(invalid());
        }
        *entry = granted
            .get("allow")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
    }
    Ok(())
}

/// The released path identifies the provider even when the current OpenAPI
/// advertises only the replacement operations.
pub(crate) fn provider(method: &Method, path: &str) -> Option<&'static str> {
    match (method, path) {
        (&Method::POST, "/comm/message") => Some("std/comm/message"),
        (&Method::GET, "/profile/nickname" | "/profile/introduction") => Some("std/profile"),
        _ if group_edge(method, path).is_some() => Some("std/comm/group"),
        _ => None,
    }
}

fn group_edge<'a>(method: &Method, path: &'a str) -> Option<(&'a str, &'a str)> {
    let group = path.strip_prefix("/comm/group/")?;
    let (topic, tail) = group.split_once('/').unwrap_or((group, ""));
    if topic.is_empty() || topic.contains("~%24") {
        return None;
    }
    let member_profile = tail
        .strip_prefix("member/")
        .and_then(|field| field.split_once('/'))
        .is_some_and(|(name, field)| {
            !name.is_empty() && matches!(field, "avatar" | "nickname" | "introduction")
        });
    match (method, tail) {
        (&Method::GET, "") if topic != "list" && !topic.contains("~%23") => Some((topic, tail)),
        (&Method::POST, "broadcast" | "member") | (&Method::GET, "member") => Some((topic, tail)),
        (&Method::GET, "member/list" | "avatar") if !topic.contains("~%23") => Some((topic, tail)),
        (&Method::GET, _) if member_profile => Some((topic, tail)),
        _ => None,
    }
}

async fn released_json(request: &mut http::Request<axum::body::Body>) -> Result<Value> {
    use axum::body::{Body, to_bytes};
    let bytes = to_bytes(std::mem::take(request.body_mut()), 3 * 1024 * 1024)
        .await
        .map_err(|_| Error::BadRequest("invalid released communication body".into()))?;
    let json = serde_json::from_slice(&bytes)
        .map_err(|_| Error::BadRequest("invalid released communication JSON".into()))?;
    *request.body_mut() = Body::from(bytes);
    Ok(json)
}

pub(crate) async fn operation(
    request: &mut http::Request<axum::body::Body>,
    visitor: Option<&access_control::Visitor>,
    owner: Option<&str>,
) -> Result<Option<(Method, String)>> {
    let Some(visitor) = visitor.filter(|visitor| Some(visitor.name()) != owner) else {
        return Ok(None);
    };
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    let who = identity_segment(visitor.name(), &["list"])?;
    let (method, destination) = match (&method, path.as_str()) {
        (&Method::POST, "/std/contact") => (Method::POST, format!("/std/contact/{who}")),
        (&Method::POST, "/std/comm/message") => {
            let document = released_json(request).await?;
            match document["type"].as_str() {
                Some("text" | "image" | "file") => {
                    let group = ["from", "to"]
                        .into_iter()
                        .filter_map(|key| document[key].as_str())
                        .find(|name| name.contains("~#"));
                    let destination =
                        group.map_or_else(|| who.clone(), |name| name.replace('#', "%23"));
                    (Method::POST, format!("/std/comm/message/{destination}"))
                }
                Some("group_history") => {
                    let group = document["topic"]
                        .as_str()
                        .filter(|value| value.contains("~#"))
                        .ok_or_else(|| Error::BadRequest("missing released group name".into()))?
                        .replace('#', "%23");
                    (Method::GET, format!("/std/comm/message/{group}"))
                }
                Some("file_read" | "file_info") => {
                    let method = if document["type"] == "file_read" {
                        Method::GET
                    } else {
                        Method::HEAD
                    };
                    let file = if let Some(id) = document["id"]
                        .as_str()
                        .or_else(|| document["file_id"].as_str())
                    {
                        if id.is_empty() || id.contains(['/', '%', '?', '#']) {
                            return Err(Error::BadRequest("invalid released attachment id".into()));
                        }
                        format!("/{id}")
                    } else if document["index"].as_i64().is_some_and(|id| id > 0) {
                        // The released index lookup resolves the attachment in Message.
                        String::new()
                    } else {
                        return Err(Error::BadRequest(
                            "missing released attachment reference".into(),
                        ));
                    };
                    (method, format!("/std/comm/message/{who}/file{file}"))
                }
                _ => return Ok(None),
            }
        }
        (&Method::GET, "/std/comm/message/list") => {
            let mut conversation = None;
            for (key, value) in
                form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
            {
                if key == "name" && conversation.replace(value.replace('#', "%23")).is_some() {
                    return Err(Error::BadRequest("duplicate released message name".into()));
                }
            }
            let Some(conversation) = conversation else {
                return Ok(None);
            };
            if conversation.is_empty()
                || conversation.contains(['/', '?', '#'])
                || conversation == "list"
            {
                return Err(Error::BadRequest("invalid released message name".into()));
            }
            (Method::GET, format!("/std/comm/message/{conversation}"))
        }
        _ => {
            let Some((topic, tail)) = path
                .strip_prefix("/std")
                .and_then(|path| group_edge(&method, path))
            else {
                return Ok(None);
            };
            let owner = identity_segment(owner.ok_or(Error::MissingHandshake)?, &[])?;
            let group = |host: &str| {
                if topic.contains("~%23") {
                    topic.to_owned()
                } else {
                    format!("{host}~%23{topic}")
                }
            };
            match (method, tail) {
                (Method::GET, "") => (Method::GET, format!("/std/comm/group/{}", group(&owner))),
                (Method::POST, "broadcast") => {
                    (Method::POST, format!("/std/comm/message/{}", group(&owner)))
                }
                (Method::POST, "member") => {
                    let document = released_json(request).await?;
                    let (host, member) = if document["type"] == "invite" {
                        (&who, &owner)
                    } else {
                        (&owner, &who)
                    };
                    (
                        Method::PUT,
                        format!("/std/comm/group/{}/member/{member}", group(host)),
                    )
                }
                (Method::GET, "member") => (
                    Method::GET,
                    format!("/std/comm/group/{}/member/{who}", group(&owner)),
                ),
                (Method::GET, "member/list" | "avatar") => (
                    Method::GET,
                    format!("/std/comm/group/{}/{tail}", group(&owner)),
                ),
                (Method::GET, field) => {
                    let member = field
                        .strip_prefix("member/")
                        .unwrap()
                        .split_once('/')
                        .unwrap()
                        .0;
                    (
                        Method::GET,
                        format!("/std/comm/group/{}/member/{member}/profile", group(&owner)),
                    )
                }
                _ => unreachable!("group_edge matched released methods"),
            }
        }
    };
    Ok(Some((
        method,
        crate::routes::canonical_communication_path(&destination)?,
    )))
}

pub(crate) fn is_released_read(
    method: &http::Method,
    path: &str,
    request: &http::Request<axum::body::Body>,
) -> bool {
    matches!(*method, http::Method::GET | http::Method::HEAD)
        && ((request.method() == http::Method::POST && request.uri().path() == "/std/comm/message")
            || path
                .strip_prefix("/std/comm/message/")
                .is_some_and(|resource| {
                    resource
                        .split_once("/file/")
                        .is_some_and(|(conversation, id)| {
                            !conversation.is_empty()
                                && !conversation.contains('/')
                                && !id.is_empty()
                                && !id.contains('/')
                        })
                        || (!resource.contains('/')
                            && resource.contains("~%23")
                            && request.uri().query().is_some_and(|query| {
                                form_urlencoded::parse(query.as_bytes())
                                    .any(|(name, _)| name == "after")
                            }))
                }))
}
