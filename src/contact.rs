//! Contact resources on the identity's Access database.
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use access_control::{AccessService, ContactStatus, NewContact, SubjectId, Visitor};
use axum::{Router, body::Body, response::IntoResponse};
use dhttp_home::identity::IdentityProfile;
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};

mod access;
mod capabilities;
mod delivery;
mod directory;
mod listing;

type Failure = (u16, String);

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn fail(status: u16, message: impl Into<String>) -> Failure {
    (status, message.into())
}

fn name(raw: &str) -> Result<String, Failure> {
    let raw = raw.trim().to_ascii_lowercase();
    let expanded = if raw.ends_with('~') {
        format!(
            "{}.dhttp.net",
            raw.trim_end_matches('~').trim_end_matches('.')
        )
    } else if raw.ends_with(".dhttp.net") {
        raw
    } else {
        format!("{raw}.dhttp.net")
    };
    if expanded.len() > 253
        || expanded.trim_end_matches(".dhttp.net").is_empty()
        || !expanded.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
    {
        return Err(fail(400, "invalid identity name"));
    }
    Ok(expanded)
}
fn parameter(target: &str, key: &str) -> Result<Option<String>, Failure> {
    let mut result = None;
    for (k, v) in form_urlencoded::parse(target.split_once('?').map_or("", |(_, q)| q).as_bytes()) {
        if k == key {
            if result.is_some() {
                return Err(fail(400, "duplicate parameter"));
            }
            result = Some(v.into_owned());
        }
    }
    Ok(result)
}

fn integer(target: &str, key: &str, default: i64) -> Result<i64, Failure> {
    parameter(target, key)?.map_or(Ok(default), |v| {
        v.parse().map_err(|_| fail(400, "invalid number"))
    })
}
fn page(target: &str) -> Result<(i64, i64), Failure> {
    let p = integer(target, "page", 1)?;
    let size = integer(target, "page_size", 20)?;
    if p < 1
        || !(1..=100).contains(&size)
        || p.checked_sub(1).and_then(|p| p.checked_mul(size)).is_none()
    {
        return Err(fail(400, "invalid pagination"));
    }
    Ok((p, size))
}
fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, Failure> {
    value[key]
        .as_str()
        .ok_or_else(|| fail(400, format!("invalid {key}")))
}

fn database_error(error: sea_orm::DbErr) -> Failure {
    match error {
        sea_orm::DbErr::RecordNotFound(_) => fail(404, error.to_string()),
        sea_orm::DbErr::RecordNotUpdated => fail(409, error.to_string()),
        sea_orm::DbErr::Type(_) => fail(400, error.to_string()),
        _ => fail(500, error.to_string()),
    }
}

fn is_standard(service: &str) -> bool {
    service.split_once('/').is_some_and(|(author, package)| {
        crate::package::is_standard_author(author) && package.starts_with("std/")
    })
}

pub(crate) fn contact_router(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    access: Arc<AccessService>,
) -> Router {
    crate::routes::access_router(access.clone())
        .route(
            "/std/contact/{name}",
            axum::routing::any(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .layer(axum::middleware::from_fn(
            move |request: Request<Body>, next: axum::middleware::Next| {
                let (profile, endpoint, access) =
                    (profile.clone(), endpoint.clone(), access.clone());
                async move {
                    let path = request.uri().path();
                    if path != "/std/contact" && !path.starts_with("/std/contact/") {
                        return next.run(request).await;
                    }
                    let result = dispatch(&profile, &endpoint, &access, request).await;
                    let mut response = match result {
                        Ok((204, _)) => StatusCode::NO_CONTENT.into_response(),
                        Ok((status, value)) => {
                            let tag = directory::etag(&value);
                            let mut response =
                                (StatusCode::from_u16(status).unwrap(), axum::Json(value))
                                    .into_response();
                            if let Some(tag) = tag {
                                response
                                    .headers_mut()
                                    .insert(http::header::ETAG, tag.parse().unwrap());
                            }
                            response
                        }
                        Err((status, message)) => {
                            let status = StatusCode::from_u16(status)
                                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                            (status, axum::Json(json!({"error":message}))).into_response()
                        }
                    };
                    response
                        .headers_mut()
                        .insert(http::header::CACHE_CONTROL, "no-store".parse().unwrap());
                    response
                }
            },
        ))
}

async fn dispatch(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    access: &Arc<AccessService>,
    request: Request<Body>,
) -> Result<(u16, Value), Failure> {
    let owner = access::owner(endpoint)?;
    let visitor = request
        .extensions()
        .get::<Visitor>()
        .cloned()
        .ok_or_else(|| fail(403, "verified caller required"))?;
    let service = request
        .extensions()
        .get::<Arc<crate::sandbox::Lib>>()
        .map(|lib| lib.id.clone());
    let represented = request
        .extensions()
        .get::<crate::routes::signatures::Verified>()
        .is_some_and(|proof| proof.0["represented"] == owner.name());
    let workspace = service.is_none() && (visitor == owner || represented);
    let method = request.method().clone();
    if method != Method::GET
        && request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|v| v == "cross-site")
    {
        return Err(fail(403, "cross-origin request denied"));
    }
    let uri = request.uri().clone();
    let target = uri.path_and_query().unwrap().as_str();
    let tag = request
        .headers()
        .get("if-match")
        .and_then(|header| header.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(request.into_body(), 65536)
        .await
        .map_err(|_| fail(400, "invalid contact body"))?;
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).map_err(|_| fail(400, "invalid contact JSON"))?
    };
    if uri.path() == "/std/contact/list" && method == Method::GET {
        let kind = parameter(target, "kind")?.unwrap_or_else(|| "name".into());
        if !matches!(kind.as_str(), "name" | "group" | "all") {
            return Err(fail(400, "invalid contact kind"));
        }
        let (profile, target) = (profile.clone(), target.to_string());
        let list = tokio::task::spawn_blocking(move || listing::read(&profile, &target, &kind))
            .await
            .map_err(|e| fail(500, e.to_string()))??;
        return Ok((200, list));
    }
    if uri.path() == "/std/contact" {
        if method == Method::DELETE && uri.query().is_none() {
            if !workspace {
                return Err(fail(403, "verified workspace actor required"));
            }
            let raw = body["names"]
                .as_array()
                .filter(|names| !names.is_empty())
                .ok_or_else(|| fail(400, "names are required"))?;
            let mut names = raw
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .ok_or_else(|| fail(400, "invalid contact"))
                        .and_then(name)
                })
                .collect::<Result<Vec<_>, _>>()?;
            names.sort_unstable();
            names.dedup();
            for target in &names {
                let segment = crate::routes::identity_segment(target, &["list"])
                    .map_err(|e| fail(400, e.to_string()))?;
                let headers = access_control::Headers {
                    method: Method::DELETE,
                    path: format!("/std/contact/{segment}"),
                    fields: Default::default(),
                };
                if !matches!(
                    access
                        .auth(headers, Some(visitor.name()), Some(visitor.subject_id()))
                        .await
                        .map_err(database_error)?,
                    access_control::AuthResult::Allowed
                ) {
                    return Err(fail(403, "contact deletion denied"));
                }
            }
            access
                .delete_contacts(&names)
                .await
                .map_err(database_error)?;
            return Ok((204, Value::Null));
        }
        #[cfg(feature = "released-wire")]
        if let Some(provider) = service.as_deref().filter(|provider| is_standard(provider)) {
            if method == Method::GET {
                let target =
                    parameter(target, "name")?.ok_or_else(|| fail(400, "contact name required"))?;
                if !target.contains("~#") {
                    let record = access
                        .find_contact_by_name(&name(&target)?)
                        .await
                        .map_err(database_error)?;
                    return Ok((200, person_identity(&record)?));
                }
                let mut value =
                    directory::entry(access.database(), &directory::group_name(&target)?).await?;
                value["id"] = value["updated_at"].clone();
                return Ok((200, value));
            }
            if method == Method::PUT && directory::is_group_provider(provider) {
                let group = directory::group_name(string(&body, "name")?)?;
                if body["type"] == "remove_group" {
                    let current = directory::entry(access.database(), &group).await;
                    match current {
                        Err((404, _)) => (),
                        Err(error) => return Err(error),
                        Ok(value)
                            if value["bound_subject"] == body["bound_subject"]
                                && value["updated_at"] == body["id"] =>
                        {
                            directory::remove(access, &group, directory::etag(&value).as_deref())
                                .await?;
                        }
                        Ok(_) => (),
                    }
                    return Ok((200, json!({"status":"ok"})));
                }
                let mut value = directory::put(
                    access,
                    &group,
                    string(&body, "bound_subject")?,
                    provider,
                    now(),
                )
                .await?;
                value["id"] = value["updated_at"].clone();
                return Ok((200, value));
            }
        }
        return Err(fail(405, "method not allowed"));
    }
    if uri.query().is_some() {
        return Err(fail(400, "unexpected contact query"));
    }
    let resource = uri
        .path()
        .strip_prefix("/std/contact/")
        .filter(|path| !path.is_empty() && !path.contains('/') && *path != "list")
        .ok_or_else(|| fail(404, "contact not found"))?;
    if resource.contains("~%23") {
        let group = directory::group_name(&resource.replace("~%23", "~#"))?;
        return match method {
            Method::GET if workspace || service.as_deref().is_some_and(is_standard) => {
                let mut value = directory::entry(access.database(), &group).await?;
                if !workspace
                    && service
                        .as_deref()
                        .is_some_and(|id| !directory::is_group_provider(id))
                {
                    value.as_object_mut().unwrap().remove("alias");
                }
                Ok((200, value))
            }
            Method::PATCH if workspace => {
                Ok((200, directory::patch(access, &group, &body, now()).await?))
            }
            Method::PUT if service.as_deref().is_some_and(directory::is_group_provider) => {
                if body.as_object().is_none_or(|obj| obj.len() != 1) {
                    return Err(fail(400, "expected bound_subject"));
                }
                Ok((
                    200,
                    directory::put(
                        access,
                        &group,
                        string(&body, "bound_subject")?,
                        service.as_deref().unwrap(),
                        now(),
                    )
                    .await?,
                ))
            }
            Method::DELETE if service.as_deref().is_some_and(directory::is_group_provider) => {
                directory::remove(access, &group, tag.as_deref()).await?;
                Ok((204, Value::Null))
            }
            _ => Err(fail(403, "verified owner or standard service required")),
        };
    }
    let person = name(resource)?;
    match method {
        Method::GET => {
            let local_service = service.is_some();
            let shared = !local_service
                && (workspace || access::shared_detail(access, &visitor, resource).await?);
            if !local_service && !shared && visitor.name() != person {
                return Err(fail(403, "verified contact subject required"));
            }
            let record = access
                .find_contact_by_name(&person)
                .await
                .map_err(database_error)?;
            if local_service {
                return Ok((200, person_identity(&record)?));
            }
            if !shared && visitor.subject_id() != &record.subject_id {
                return Err(fail(403, "verified contact subject required"));
            }
            Ok((200, contact_value(record, shared)?))
        }
        Method::POST if service.is_none() && visitor.name() == person && visitor != owner => {
            let data: Incoming = if body.is_null() {
                Incoming::default()
            } else {
                serde_json::from_value(body).map_err(|_| fail(400, "invalid contact request"))?
            };
            access
                .record_outbound_contact(NewContact {
                    name: person.clone(),
                    subject_id: visitor.subject_id().clone(),
                    class: String::new(),
                    description: data.description,
                    requested_access: data.requested_access,
                    offers: data.offers,
                    created_at: now(),
                    updated_at: now(),
                })
                .await
                .map_err(database_error)?;
            let record = access
                .find_contact_by_name(&person)
                .await
                .map_err(database_error)?;
            if &record.subject_id != visitor.subject_id() {
                return Err(fail(409, "contact subject changed"));
            }
            Ok((
                200,
                json!({"name":owner.name(),"subject_id":String::from_utf8_lossy(owner.subject_id().as_bytes()),
                "status":ContactStatus::try_from(record.status).map_err(|_|fail(500,"invalid contact status"))?}),
            ))
        }
        Method::PUT if workspace => send(profile, endpoint, access, &visitor, &person, body).await,
        Method::PATCH if workspace => {
            let record = access
                .find_contact_by_name(&person)
                .await
                .map_err(database_error)?;
            let fields = body
                .as_object()
                .ok_or_else(|| fail(400, "invalid contact patch"))?;
            if let Some(status) = fields.get("status") {
                if fields
                    .keys()
                    .any(|field| !matches!(field.as_str(), "status" | "capabilities"))
                {
                    return Err(fail(400, "expected status and optional capabilities"));
                }
                let status = match status.as_str() {
                    Some("active") => ContactStatus::Active,
                    Some("denied") => ContactStatus::Denied,
                    Some("blocked") => ContactStatus::Blocked,
                    _ => return Err(fail(400, "invalid contact decision")),
                };
                let selected = selection(&body, "capabilities")?;
                if status == ContactStatus::Blocked
                    || (status == ContactStatus::Active
                        && record.status == ContactStatus::Blocked as i32)
                {
                    if !selected.is_empty() {
                        return Err(fail(400, "relationship update cannot grant capabilities"));
                    }
                    access
                        .patch_contact(
                            &person,
                            access_control::ContactPatch::LocalUpdate {
                                status: Some(status),
                                alias: None,
                            },
                        )
                        .await
                        .map_err(database_error)?;
                    return Ok((204, Value::Null));
                }
                if status == ContactStatus::Denied && !selected.is_empty() {
                    return Err(fail(400, "denial cannot grant capabilities"));
                }
                let groups = if selected.is_empty() {
                    Vec::new()
                } else {
                    capabilities::expand(&capabilities::catalog(profile)?, selected)?
                };
                capabilities::authorize_grants(access, &visitor, &person, &groups).await?;
                let rules = grants(&groups, &person)?;
                access
                    .decide_contact(&person, &record.subject_id, status, &rules)
                    .await
                    .map_err(database_error)?;
            } else {
                if fields.len() != 1 {
                    return Err(fail(400, "expected alias"));
                }
                let alias = string(&body, "alias")?.to_owned();
                access
                    .patch_contact(
                        &person,
                        access_control::ContactPatch::LocalUpdate {
                            status: None,
                            alias: Some(alias),
                        },
                    )
                    .await
                    .map_err(database_error)?;
            }
            Ok((204, Value::Null))
        }
        Method::DELETE if workspace && body.is_null() => {
            access
                .delete_contacts(&[person])
                .await
                .map_err(database_error)?;
            Ok((204, Value::Null))
        }
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE => {
            Err(fail(403, "contact operation denied"))
        }
        _ => Err(fail(405, "method not allowed")),
    }
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Incoming {
    description: String,
    requested_access: access_control::RequestedAccess,
    offers: access_control::GrantedAccess,
}

fn selection<'a>(body: &'a Value, key: &str) -> Result<&'a [Value], Failure> {
    match body.get(key) {
        None => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        _ => Err(fail(400, "invalid capability selection")),
    }
}

fn grants(
    groups: &[Value],
    person: &str,
) -> Result<Vec<(access_control::Method, String)>, Failure> {
    let mut rules = Vec::new();
    for group in groups {
        for (method, path) in crate::routes::grants::grant_rule_paths(group, person)
            .map_err(|e| fail(400, e.to_string()))?
        {
            let method = method
                .parse()
                .map_err(|_| fail(400, "invalid capability method"))?;
            rules.push((method, path));
        }
    }
    Ok(rules)
}

async fn send(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    access: &Arc<AccessService>,
    visitor: &Visitor,
    target: &str,
    body: Value,
) -> Result<(u16, Value), Failure> {
    if target == endpoint.name() {
        return Err(fail(400, "cannot contact yourself"));
    }
    if !body.is_null()
        && body.as_object().is_none_or(|fields| {
            fields.keys().any(|field| {
                !matches!(
                    field.as_str(),
                    "description" | "requested_capabilities" | "offered_capabilities"
                )
            })
        })
    {
        return Err(fail(400, "invalid contact request fields"));
    }
    let current = match access.find_contact_by_name(target).await {
        Ok(record) if !matches!(record.status, 0 | 2 | 7) => {
            return Err(fail(409, "local contact is unavailable"));
        }
        Ok(record) => Some(record),
        Err(sea_orm::DbErr::RecordNotFound(_)) => None,
        Err(error) => return Err(database_error(error)),
    };
    let known = current
        .as_ref()
        .and_then(|record| std::str::from_utf8(record.subject_id.as_bytes()).ok());
    if current.is_some() && known.is_none() {
        return Err(fail(409, "invalid contact subject"));
    }
    let mut expected = known.map(str::to_owned);
    let description = body
        .get("description")
        .map_or(Ok(""), |_| string(&body, "description"))?;
    if description.chars().count() > 80 || description.chars().any(char::is_control) {
        return Err(fail(400, "invalid description"));
    }
    let requested = selection(&body, "requested_capabilities")?;
    let offered = selection(&body, "offered_capabilities")?;
    let requested = if requested.is_empty() {
        json!({})
    } else {
        let (_, catalog, subject) = delivery::remote(
            endpoint,
            target,
            Method::GET,
            "/std/acl/permissions",
            None,
            known,
        )
        .await?;
        expected = Some(subject);
        let mut groups = capabilities::expand(&catalog, requested)?;
        capabilities::bind_peer(&mut groups, endpoint.name())?;
        capabilities::requested(&groups)
    };
    let groups = if offered.is_empty() {
        Vec::new()
    } else {
        capabilities::selected(
            profile,
            endpoint,
            &Value::Array(offered.to_vec()),
            endpoint.name(),
        )
        .await?
    };
    capabilities::authorize_grants(access, visitor, target, &groups).await?;
    let offered_rules = grants(&groups, target)?;
    let mut offers = groups;
    capabilities::bind_peer(&mut offers, target)?;
    let offers = capabilities::offered(&offers);
    let peer_path = crate::routes::identity_segment(endpoint.name(), &["list"])
        .map_err(|e| fail(400, e.to_string()))?;
    let payload = json!({"description":description,"requested_access":requested,"offers":offers});
    let (_, response, subject) = delivery::remote(
        endpoint,
        target,
        Method::POST,
        &format!("/std/contact/{peer_path}"),
        Some(&payload),
        expected.as_deref(),
    )
    .await?;
    if response["name"] != target || response["subject_id"] != subject {
        return Err(fail(409, "contact result does not match verified peer"));
    }
    match response["status"].as_str() {
        Some("pending" | "denied") => (),
        Some("active") => {
            access
                .confirm_contact(
                    NewContact {
                        name: target.to_owned(),
                        subject_id: SubjectId::new(subject.as_bytes())
                            .map_err(|_| fail(409, "invalid contact subject"))?,
                        class: String::new(),
                        description: String::new(),
                        requested_access: Default::default(),
                        offers: Default::default(),
                        created_at: now(),
                        updated_at: now(),
                    },
                    &offered_rules,
                )
                .await
                .map_err(database_error)?;
        }
        _ => return Err(fail(502, "invalid contact result")),
    }
    Ok((200, response))
}

fn person_identity(record: &access_control::ContactRecord) -> Result<Value, Failure> {
    let status =
        ContactStatus::try_from(record.status).map_err(|_| fail(500, "invalid contact status"))?;
    Ok(json!({"name":record.name,"status":status,
        "subject_id":String::from_utf8_lossy(record.subject_id.as_bytes())}))
}

fn contact_value(record: access_control::ContactRecord, full: bool) -> Result<Value, Failure> {
    let status =
        ContactStatus::try_from(record.status).map_err(|_| fail(500, "invalid contact status"))?;
    let mut value = json!({"kind":"name","name":record.name,
        "subject_id":String::from_utf8_lossy(record.subject_id.as_bytes()),"status":status,
        "granted_access":record.granted_access});
    if full {
        value["alias"] = json!(record.alias);
        value["class"] = record.class.into();
        value["description"] = record.description.into();
        value["created_at"] = record.created_at.into();
        value["updated_at"] = record.updated_at.into();
        value["requested_access"] = json!(record.requested_access);
        value["offers"] = json!(record.offers);
    }
    Ok(value)
}
