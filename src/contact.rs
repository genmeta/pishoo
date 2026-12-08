//! Contact resources and synchronous DHTTP applications.
use std::sync::Arc;

use access_control::{AccessService, SubjectId, Visitor};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::get,
};
use http::StatusCode;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    application_id: Option<String>,
    #[serde(default)]
    description: String,
    #[serde(default = "empty_rules")]
    requested_access: Value,
    #[serde(default = "empty_rules")]
    offers: Value,
}

fn empty_rules() -> Value {
    json!({})
}

#[derive(Deserialize)]
struct Update {
    #[serde(default, deserialize_with = "explicit_alias")]
    alias: Option<Option<String>>,
    action: Option<String>,
    granted_access: Option<Value>,
}

fn explicit_alias<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(value).map(Some)
}

const CONTACT_FACT: &str = "SELECT json_object('name',name,'subject_id',subject_id,'alias',alias,
    'description',description,'status',CASE WHEN status='pending' AND expired_after<=unixepoch()
    THEN 'expired' ELSE status END,'requested_access',json(requests_json),'offers',json(offers_json),
    'valid_before',expired_after,'created_at',created_at,'updated_at',updated_at) FROM contact";

pub(crate) fn contact_router(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    access: Arc<AccessService>,
) -> Router {
    let state = Contacts {
        profile,
        endpoint,
        access,
    };
    let router = Router::new().route("/std/contact/list", get(list)).route(
        "/std/contact/{name}",
        get(detail).post(apply).patch(update).delete(remove),
    );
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

pub(crate) fn contact_reader(lib: &crate::sandbox::Lib) -> bool {
    lib.id.split_once('/').is_some_and(|(author, package)| {
        crate::package::is_standard_author(author)
            && matches!(package, "std/comm/message" | "std/comm/group")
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
    let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let contact = fact(&db, &contact_name(&name)?)?;
    Ok(Json(if service {
        json!({"name":contact["name"], "status":contact["status"], "subject_id":contact["subject_id"]})
    } else {
        contact
    }))
}

fn fact(db: &Connection, name: &str) -> Result<Value> {
    let row: String = db
        .query_row(&format!("{CONTACT_FACT} WHERE name=?1"), [name], |row| {
            row.get(0)
        })
        .optional()?
        .ok_or_else(|| Failure(StatusCode::NOT_FOUND, "contact not found".into()))?;
    Ok(serde_json::from_str(&row).unwrap())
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
    mut application: Application,
) -> Result<(StatusCode, Json<Value>)> {
    if application.description.chars().count() > 80 {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "description exceeds 80 characters".into(),
        ));
    }
    if application.application_id.as_deref().is_some_and(|id| {
        id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "invalid application_id".into(),
        ));
    }
    validate_rules(&application.requested_access)?;
    validate_rules(&application.offers)?;

    let local = state.endpoint.name().ok_or(Error::MissingHandshake)?;
    let outgoing = visitor.name() == local;
    let subject = if outgoing {
        crate::routes::require_owner(&state.endpoint, Some(visitor))?;
        if target == local {
            return Err(Failure(
                StatusCode::BAD_REQUEST,
                "cannot contact yourself".into(),
            ));
        }
        let known = bound_subject(&state.profile, target)?;
        if application.application_id.is_none() {
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes)
                .map_err(|error| Failure::public(StatusCode::INTERNAL_SERVER_ERROR, error))?;
            application.application_id = Some(
                bytes
                    .into_iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            );
        }
        delivery::send(&state.endpoint, target, &application, known.as_deref()).await?
    } else {
        if visitor.name() != target {
            return Err(Failure(
                StatusCode::FORBIDDEN,
                "applicant does not match contact name".into(),
            ));
        }
        visitor.subject_id().as_str().to_owned()
    };
    let bound = SubjectId::parse(&subject)
        .map_err(|_| Failure(StatusCode::CONFLICT, "invalid contact subject".into()))?;

    let mut value = {
        let mut db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let status = if outgoing { "active" } else { "pending" };
        let changed = tx.execute(
            "INSERT INTO contact (name,subject_id,description,status,requests_json,offers_json,expired_after,created_at,updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,unixepoch()+86400,unixepoch(),unixepoch())
             ON CONFLICT (name) DO UPDATE SET description=excluded.description,
                status=CASE WHEN contact.status='active' THEN 'active' ELSE excluded.status END,
                requests_json=excluded.requests_json,offers_json=excluded.offers_json,
                expired_after=excluded.expired_after,updated_at=excluded.updated_at
             WHERE contact.subject_id=excluded.subject_id AND contact.status<>'rejected'",
            params![target, subject, application.description, status, application.requested_access.to_string(), application.offers.to_string()],
        )?;
        if changed == 0 {
            let known = fact(&tx, target)?;
            return Err(if known["subject_id"] != subject {
                Failure(StatusCode::CONFLICT, "contact subject changed".into())
            } else {
                Failure(StatusCode::FORBIDDEN, "contact was rejected".into())
            });
        }
        if outgoing {
            install_rules(&tx, target, &application.offers)?;
        }
        let value = fact(&tx, target)?;
        tx.commit()?;
        value
    };

    state
        .access
        .set_subject(target, bound)
        .await
        .map_err(Error::from)?;
    if outgoing {
        state.access.reload_policies().await.map_err(Error::from)?;
    } else {
        value["name"] = local.into();
        value["subject_id"] = crate::routes::agents::subject(
            &state
                .endpoint
                .local_authority()
                .map_err(Error::from)?
                .ok_or(Error::MissingHandshake)?,
        )?
        .into();
    }
    if let Some(id) = application.application_id {
        value["application_id"] = id.into();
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
    let rewrite_rules = update.action.as_deref() == Some("approve");
    let value = {
        let mut db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = fact(&tx, &name)?;
        if let Some(alias) = update.alias {
            tx.execute(
                "UPDATE contact SET alias=?1,updated_at=unixepoch() WHERE name=?2",
                params![alias, name],
            )?;
        }
        if let Some(action) = update.action {
            if current["status"] != "pending" {
                return Err(Failure(
                    StatusCode::CONFLICT,
                    "contact is not pending".into(),
                ));
            }
            let status = match action.as_str() {
                "approve" => {
                    let rules = update
                        .granted_access
                        .as_ref()
                        .unwrap_or(&current["requested_access"]);
                    validate_rules(rules)?;
                    install_rules(&tx, &name, rules)?;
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
            tx.execute("UPDATE contact SET status=?1,expired_after=NULL,updated_at=unixepoch() WHERE name=?2", params![status, name])?;
        }
        let value = fact(&tx, &name)?;
        tx.commit()?;
        value
    };
    if rewrite_rules {
        state.access.reload_policies().await.map_err(Error::from)?;
    }
    Ok(Json(value))
}

async fn remove(
    State(state): State<Contacts>,
    Extension(visitor): Extension<Visitor>,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    crate::routes::require_owner(&state.endpoint, Some(&visitor))?;
    let name = contact_name(&name)?;
    let db = open_config(&state.profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    fact(&db, &name)?;
    state
        .access
        .remove_rules_for_grantee(&name)
        .await
        .map_err(Error::from)?;
    if db.execute("DELETE FROM contact WHERE name=?1", [&name])? == 0 {
        return Err(Failure(StatusCode::NOT_FOUND, "contact not found".into()));
    }
    state.access.remove_subject(&name).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[path = "../tests/unit/contact/direct.rs"]
mod tests;
