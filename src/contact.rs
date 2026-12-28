//! Contact resources and synchronous DHTTP applications.
use std::{sync::Arc, time::Duration};

use access_control::{AccessService, SubjectId, Visitor};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    response::{IntoResponse, Response},
};
use futures::{StreamExt, stream};
use http::{StatusCode, Uri};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Error, identity::IdentityProfile, setup::open_config};

mod access;
mod delivery;

pub(crate) use self::access::bound_subject;
use self::access::{contact_name, install_rules, validate_rules};

#[derive(Clone)]
pub(crate) struct Contacts {
    profile: IdentityProfile,
    pub(crate) endpoint: dhttp::Endpoint,
    access: Arc<AccessService>,
}

#[derive(Debug)]
pub(crate) struct Failure(pub(crate) StatusCode, pub(crate) String);

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = crate::error::status_failure(self.0, self.1);
        response
            .headers_mut()
            .insert(http::header::CACHE_CONTROL, "no-store".parse().unwrap());
        response
    }
}

impl From<rusqlite::Error> for Failure {
    fn from(error: rusqlite::Error) -> Self {
        if matches!(&error, rusqlite::Error::SqliteFailure(code, _) if code.code == rusqlite::ErrorCode::ConstraintViolation)
        {
            return Self(StatusCode::CONFLICT, error.to_string());
        }
        Self::from(Error::from(error))
    }
}

impl From<access_control::Error> for Failure {
    fn from(error: access_control::Error) -> Self {
        Self::from(Error::from(error))
    }
}

fn contact_subject(raw: &str) -> Result<SubjectId> {
    SubjectId::parse(raw)
        .map_err(|_| Failure(StatusCode::CONFLICT, "invalid contact subject".into()))
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::public(error.status(), error)
    }
}

impl Failure {
    fn public(status: StatusCode, error: impl std::fmt::Display) -> Self {
        Self(status, crate::error::public_message(status, error))
    }
}

type Result<T> = std::result::Result<T, Failure>;

#[derive(Serialize, Deserialize)]
pub(crate) struct Application {
    #[serde(default)]
    description: String,
    #[serde(default = "empty_rules")]
    requested_access: Value,
    #[serde(default = "empty_rules")]
    pub(crate) offers: Value,
}

fn empty_rules() -> Value {
    json!({})
}

#[derive(Deserialize)]
struct Update {
    #[serde(default, deserialize_with = "present")]
    alias: Option<Option<String>>,
    action: Option<String>,
    #[serde(default, deserialize_with = "present")]
    granted_access: Option<Value>,
}

// Missing fields use the published default. An explicit null is validated
// by the field's own type or rule validator.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    value: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(value).map(Some)
}

const CONTACT_FACT: &str = "SELECT json_object('name',name,'subject_id',subject_id,'alias',alias,
    'description',description,'status',CASE WHEN status IN ('applicant','recipient') AND expired_after<=unixepoch()
    THEN 'expired' ELSE status END,'requested_access',json(requests_json),'offers',json(offers_json),
    'valid_before',CASE WHEN status IN ('active','rejected') THEN NULL ELSE expired_after END,
    'created_at',created_at,'updated_at',updated_at) FROM contact";

const APPLICATION_TTL: i64 = 86400;

pub(crate) fn contact_router(
    apis: &mut crate::routes::api::Catalog,
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    access: Arc<AccessService>,
) -> Router {
    let state = Contacts {
        profile,
        endpoint,
        access,
    };
    let router = crate::routes::api::native_routes! { apis;
        "/std/contact/list" => get(list, Owner, "List contacts");
        "/std/contact" => get(application_receipt, Authenticated, "Read your contact application receipt");
        "/std/contact/{name}" => get(detail, Owner, "Read a contact"),
            post(apply, Acl, "Apply to become a contact"),
            patch(update, Owner, "Update a contact or decide an application"),
            delete(remove, Owner, "Remove a contact");
    };
    #[cfg(feature = "compat-wire")]
    let router = router.route(
        "/std/contact",
        axum::routing::post(crate::compat::incoming_contact),
    );
    router
        .with_state(state)
        .layer(axum::middleware::from_fn(crate::routes::no_store))
}

async fn list(
    State(state): State<Contacts>,
    Extension(visitor): Extension<Visitor>,
) -> Result<Json<Value>> {
    crate::routes::require_owner(&state.endpoint, Some(&visitor))?;
    refresh_recipients(&state, None).await?;
    let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut statement = db.prepare(&format!("{CONTACT_FACT} ORDER BY name"))?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let contacts = rows
        .into_iter()
        .map(|row| serde_json::from_str::<Value>(&row).unwrap())
        .collect::<Vec<_>>();
    Ok(Json(json!({"items":contacts})))
}

async fn application_receipt(
    State(state): State<Contacts>,
    Extension(visitor): Extension<Visitor>,
    service: Option<Extension<Arc<crate::sandbox::Lib>>>,
    uri: Uri,
) -> Result<Json<Value>> {
    if service.is_some() {
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "direct applicant required".into(),
        ));
    }
    #[cfg(not(feature = "compat-wire"))]
    if uri.query().is_some() {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "unexpected contact query".into(),
        ));
    }
    #[cfg(feature = "compat-wire")]
    let application_id = uri
        .query()
        .map(|query| crate::compat::contact_receipt_query(query, &visitor))
        .transpose()?
        .flatten();
    let owner = state
        .endpoint
        .local_authority()
        .map_err(Error::from)?
        .ok_or(Error::MissingHandshake)?;
    let (status, deadline) = {
        let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.query_row(
            "SELECT CASE WHEN status='applicant' AND expired_after<=unixepoch() THEN 'expired' ELSE status END,
                    expired_after FROM contact
             WHERE name=?1 AND subject_id=?2 AND status<>'recipient'",
            params![visitor.name(), visitor.subject_id().as_str()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)),
        ).optional()?.ok_or_else(|| Failure(StatusCode::NOT_FOUND, "application not found".into()))?
    };
    let value = json!({
        "name":owner.name(), "subject_id":crate::routes::agents::subject(&owner)?,
        "status":status, "valid_before":deadline,
    });
    #[cfg(feature = "compat-wire")]
    let value = if uri.query().is_some() {
        let mut value = value;
        match status.as_str() {
            "applicant" => value["status"] = "pending".into(),
            "rejected" => value["status"] = "denied".into(),
            _ => {}
        }
        if let Some(id) = application_id {
            value["application_id"] = id.into();
        }
        value
    } else {
        value
    };
    Ok(Json(value))
}

async fn refresh_recipients(state: &Contacts, name: Option<&str>) -> Result<()> {
    let recipients = {
        let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut rows = db.prepare(
            "SELECT name,subject_id,updated_at,expired_after FROM contact
             WHERE status='recipient' AND expired_after>unixepoch()
               AND (?1 IS NULL OR name=?1)
             ORDER BY updated_at,name",
        )?;
        rows.query_map([name], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
    };
    if recipients.is_empty() {
        return Ok(());
    }
    let checks = stream::iter(recipients)
        .map(|(name, subject, updated_at, deadline)| async move {
            let receipt = tokio::time::timeout(
                Duration::from_secs(2),
                delivery::decision(&state.endpoint, &name, &subject),
            )
            .await;
            (name, subject, updated_at, deadline, receipt)
        })
        .buffer_unordered(8);
    futures::pin_mut!(checks);
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut resolved = Vec::new();
    while let Ok(Some((name, subject, updated_at, deadline, result))) =
        tokio::time::timeout_at(until, checks.next()).await
    {
        if let Ok(Ok(receipt)) = result
            && receipt.status != "recipient"
        {
            resolved.push((name, subject, updated_at, deadline, receipt.status));
        }
    }
    for (name, subject, updated_at, deadline, status) in resolved {
        let binding = contact_subject(&subject)?;
        let result = state
            .access
            .change_contact(&name, |db| -> Result<_> {
                let changed = db.execute(
                    "UPDATE contact SET status=?1,updated_at=unixepoch()
                 WHERE name=?2 AND subject_id=?3 AND updated_at=?4 AND expired_after=?5
                   AND status='recipient' AND expired_after>unixepoch()",
                    params![status, name, subject, updated_at, deadline],
                )?;
                if changed != 1 {
                    // Discard stale observations. In particular, an absent contact here
                    // is not a request to remove the user's newer named permissions.
                    return Err(Failure(
                        StatusCode::PRECONDITION_FAILED,
                        "stale contact receipt".into(),
                    ));
                }
                Ok(((), Some(binding)))
            })
            .await;
        if !matches!(result, Err(Failure(StatusCode::PRECONDITION_FAILED, _))) {
            result?;
        }
    }
    Ok(())
}

pub(crate) fn contact_reader(lib: &crate::sandbox::Lib) -> bool {
    lib.id.split_once('/').is_some_and(|(author, package)| {
        crate::package::is_standard_author(author)
            && matches!(
                package,
                "std/comm/message" | "std/comm/group" | "std/checkup"
            )
    })
}

async fn detail(
    State(state): State<Contacts>,
    Extension(visitor): Extension<Visitor>,
    service: Option<Extension<Arc<crate::sandbox::Lib>>>,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    let service = service.is_some_and(|Extension(lib)| contact_reader(&lib));
    if !service {
        crate::routes::require_owner(&state.endpoint, Some(&visitor))?;
    }
    let name = contact_name(&name)?;
    let read = || {
        fact(
            &open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?,
            &name,
        )
    };
    let mut contact = read()?;
    if contact["status"] == "recipient" {
        refresh_recipients(&state, Some(&name)).await?;
        contact = read()?;
    }
    Ok(Json(if service {
        #[cfg(feature = "compat-wire")]
        let status = match contact["status"].as_str() {
            Some("applicant" | "recipient") => json!("pending"),
            _ => contact["status"].clone(),
        };
        #[cfg(not(feature = "compat-wire"))]
        let status = contact["status"].clone();
        json!({"name":contact["name"], "status":status, "subject_id":contact["subject_id"]})
    } else {
        contact
    }))
}

fn fact(db: &Connection, name: &str) -> Result<Value> {
    optional_fact(db, name)?
        .ok_or_else(|| Failure(StatusCode::NOT_FOUND, "contact not found".into()))
}

fn optional_fact(db: &Connection, name: &str) -> Result<Option<Value>> {
    let row: Option<String> = db
        .query_row(&format!("{CONTACT_FACT} WHERE name=?1"), [name], |row| {
            row.get(0)
        })
        .optional()?;
    Ok(row.map(|row| serde_json::from_str(&row).expect("valid contact JSON")))
}

fn same_application(previous: &Value, application: &Application) -> bool {
    previous["description"] == application.description
        && previous["requested_access"] == application.requested_access
        && previous["offers"] == application.offers
}

fn pending_conflict() -> Failure {
    Failure(
        StatusCode::CONFLICT,
        "another contact application is awaiting a decision".into(),
    )
}

async fn apply(
    State(state): State<Contacts>,
    Extension(visitor): Extension<Visitor>,
    service: Option<Extension<Arc<crate::sandbox::Lib>>>,
    Path(name): Path<String>,
    Json(application): Json<Application>,
) -> Result<(StatusCode, Json<Value>)> {
    if service.is_some() {
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "direct contact application required".into(),
        ));
    }
    apply_contact(&state, &visitor, &contact_name(&name)?, application).await
}

pub(crate) async fn apply_contact(
    state: &Contacts,
    visitor: &Visitor,
    target: &str,
    application: Application,
) -> Result<(StatusCode, Json<Value>)> {
    if application.description.chars().count() > 80 {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "description exceeds 80 characters".into(),
        ));
    }
    validate_rules(&application.requested_access)?;
    validate_rules(&application.offers)?;

    let local = state.endpoint.name().ok_or(Error::MissingHandshake)?;
    let outgoing = visitor.name() == local;
    let (subject, status, deadline, observed) = if outgoing {
        crate::routes::require_owner(&state.endpoint, Some(visitor))?;
        if target == local {
            return Err(Failure(
                StatusCode::BAD_REQUEST,
                "cannot contact yourself".into(),
            ));
        }
        let (known, observed) = {
            let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            if let Some(previous) = optional_fact(&db, target)? {
                match previous["status"].as_str() {
                    Some("applicant") => return Err(pending_conflict()),
                    Some("recipient") if !same_application(&previous, &application) => {
                        return Err(pending_conflict());
                    }
                    _ => {}
                }
                (
                    previous["subject_id"].as_str().map(str::to_owned),
                    Some(previous),
                )
            } else {
                (None, None)
            }
        };
        let receipt =
            delivery::send(&state.endpoint, target, &application, known.as_deref()).await?;
        let deadline = receipt
            .valid_before
            .map(|expires| expires.min(chrono::Utc::now().timestamp() + APPLICATION_TTL));
        if receipt.status == "recipient"
            && deadline.is_some_and(|value| value <= chrono::Utc::now().timestamp())
        {
            return Err(Failure(
                StatusCode::GONE,
                "remote contact application expired".into(),
            ));
        }
        (receipt.subject, receipt.status, deadline, observed)
    } else {
        if visitor.name() != target {
            return Err(Failure(
                StatusCode::FORBIDDEN,
                "applicant does not match contact name".into(),
            ));
        }
        (
            visitor.subject_id().as_str().to_owned(),
            "applicant",
            Some(chrono::Utc::now().timestamp() + APPLICATION_TTL),
            None,
        )
    };
    let bound = contact_subject(&subject)?;

    let mut value = state.access.change_contact(target, |tx| -> Result<_> {
        let previous = optional_fact(tx, target)?;
        if outgoing && previous != observed {
            return Err(Failure(StatusCode::CONFLICT, "contact changed during delivery".into()));
        }
        if status == "recipient" && deadline.is_some_and(|d| d <= chrono::Utc::now().timestamp()) {
            return Err(Failure(StatusCode::GONE, "remote contact application expired".into()));
        }
        let mut write = true;
        let mut install_offer = outgoing;
        if let Some(previous) = previous {
            if previous["subject_id"] != subject {
                return Err(Failure(StatusCode::CONFLICT, "contact subject changed".into()));
            }
            match previous["status"].as_str() {
                Some("applicant") if outgoing => return Err(pending_conflict()),
                Some("recipient") if !outgoing || !same_application(&previous, &application) => {
                    return Err(pending_conflict());
                }
                // Polling the same application must not restore a revoked offer.
                Some("recipient") => install_offer = false,
                Some("applicant") if same_application(&previous, &application) => write = false,
                Some("active") => write = false,
                _ => {}
            }
        }
        if write {
            tx.execute(
                "INSERT INTO contact (name,subject_id,description,status,requests_json,offers_json,expired_after,created_at,updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,unixepoch(),unixepoch())
                 ON CONFLICT (name) DO UPDATE SET description=excluded.description,status=excluded.status,
                    requests_json=excluded.requests_json,offers_json=excluded.offers_json,
                    expired_after=excluded.expired_after,updated_at=max(contact.updated_at+1,excluded.updated_at)",
                params![target, subject, application.description, status, application.requested_access.to_string(),
                    application.offers.to_string(), deadline],
            )?;
            if install_offer {
                install_rules(tx, target, &application.offers)?;
            }
        }
        Ok((fact(tx, target)?, Some(bound)))
    }).await?;
    if !outgoing {
        value["name"] = local.into();
        value["subject_id"] = crate::routes::agents::subject(
            &state
                .endpoint
                .local_authority()
                .map_err(Error::from)?
                .ok_or(Error::MissingHandshake)?,
        )?
        .into();
        if value["valid_before"].is_null() {
            value["valid_before"] = json!(chrono::Utc::now().timestamp() + APPLICATION_TTL);
        }
    }
    Ok((
        if value["status"] == "active" {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        },
        Json(value),
    ))
}

async fn update(
    State(state): State<Contacts>,
    Extension(visitor): Extension<Visitor>,
    Path(name): Path<String>,
    Json(update): Json<Update>,
) -> Result<Json<Value>> {
    crate::routes::require_owner(&state.endpoint, Some(&visitor))?;
    let name = contact_name(&name)?;
    let value = state
        .access
        .change_contact(&name, |tx| -> Result<_> {
            let current = fact(tx, &name)?;
            if let Some(alias) = update.alias {
                tx.execute(
                    "UPDATE contact SET alias=?1,updated_at=unixepoch() WHERE name=?2",
                    params![alias, name],
                )?;
            }
            if let Some(action) = update.action {
                if current["status"] != "applicant" {
                    return Err(Failure(
                        StatusCode::CONFLICT,
                        "contact is not awaiting local approval".into(),
                    ));
                }
                let status = match action.as_str() {
                    "approve" => {
                        let rules = update
                            .granted_access
                            .as_ref()
                            .unwrap_or(&current["requested_access"]);
                        validate_rules(rules)?;
                        install_rules(tx, &name, rules)?;
                        "active"
                    }
                    "reject" => "rejected",
                    _ => {
                        return Err(Failure(
                            StatusCode::BAD_REQUEST,
                            "invalid contact action".into(),
                        ));
                    }
                };
                tx.execute(
                    "UPDATE contact SET status=?1,updated_at=unixepoch() WHERE name=?2",
                    params![status, name],
                )?;
            }
            Ok((
                fact(tx, &name)?,
                Some(contact_subject(
                    current["subject_id"].as_str().unwrap_or_default(),
                )?),
            ))
        })
        .await?;
    Ok(Json(value))
}

async fn remove(
    State(state): State<Contacts>,
    Extension(visitor): Extension<Visitor>,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    crate::routes::require_owner(&state.endpoint, Some(&visitor))?;
    let name = contact_name(&name)?;
    state
        .access
        .change_contact(&name, |db| -> Result<_> {
            if db.execute("DELETE FROM contact WHERE name=?1", [&name])? == 0 {
                return Err(Failure(StatusCode::NOT_FOUND, "contact not found".into()));
            }
            Ok(((), None))
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[path = "../tests/unit/contact/direct.rs"]
mod tests;
