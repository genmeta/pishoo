//! The owner appoints a contact by its verified name and stable certificate subject.
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use axum::{
    Json, Router,
    body::Body,
    response::{IntoResponse, Response},
};
use http::{Method, Request, StatusCode, header};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::{Error, Result, identity::IdentityProfile};

pub(crate) fn subject(authority: &dhttp::LocalAuthority) -> Result<String> {
    let ski =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(authority.certificates())
            .map_err(|_| Error::Denied)?;
    Ok(ski.owner_hash().as_str().to_owned())
}

pub(super) fn database(profile: &IdentityProfile) -> Result<Connection> {
    crate::setup::open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)
}

pub(super) fn active(
    db: &Connection,
    owner: &str,
    owner_subject: &str,
    agent: &str,
    agent_subject: &str,
) -> Result<Option<String>> {
    Ok(db.query_row("SELECT version FROM identity_delegation WHERE owner_name=?1 AND owner_subject=?2 AND agent_name=?3 AND agent_subject=?4 AND revoked_at IS NULL",
        params![owner,owner_subject,agent,agent_subject],|r|r.get(0)).optional()?)
}

pub(super) fn bound_contact(db: &Connection, name: &str) -> Result<String> {
    db.query_row(
        "SELECT CAST(subject_id AS TEXT) FROM contact WHERE name=?1 AND status='active'",
        [name],
        |r| r.get(0),
    )
    .optional()?
    .ok_or(Error::Denied)
}

pub(super) fn random_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| Error::InvalidConfig(e.to_string()))?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn conflict(code: &'static str) -> Error {
    Error::PackagePolicy {
        code,
        status: StatusCode::CONFLICT,
    }
}

pub(crate) fn router(
    apis: &mut crate::routes::api::Catalog,
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
) -> Router {
    let handler = move |request: Request<Body>| {
        let profile = profile.clone();
        let endpoint = endpoint.clone();
        async move {
            let result = handle(&profile, &endpoint, request).await;
            let mut response = result.unwrap_or_else(crate::error::respond);
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
            response
        }
    };
    super::api::native_routes! { apis;
        "/std/sys/identity/agent/list" => get(handler.clone(), Owner, "List appointed agents");
        "/std/sys/identity/agent/{name}" => put(handler.clone(), Owner, "Appoint an agent"),
            delete(handler, Owner, "Revoke an appointment");
    }
}

async fn handle(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    request: Request<Body>,
) -> Result<Response> {
    let local = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
    let owner = local.name();
    let owner_subject = subject(&local)?;
    crate::routes::require_owner(endpoint, request.extensions().get())?;
    if request
        .extensions()
        .get::<std::sync::Arc<crate::sandbox::Lib>>()
        .is_some()
        || request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|s| s == "cross-site")
    {
        return Err(Error::Denied);
    }
    let method = request.method().clone();
    let mut db = database(profile)?;
    if method == Method::GET {
        let mut query=db.prepare("SELECT agent_name,agent_subject,version,appointed_at FROM identity_delegation WHERE owner_name=? AND owner_subject=? AND revoked_at IS NULL ORDER BY agent_name")?;
        let rows=query.query_map(params![owner,owner_subject],|r|Ok(json!({
            "name":r.get::<_,String>(0)?,"subject_id":r.get::<_,String>(1)?,"version":r.get::<_,String>(2)?,"appointed_at":r.get::<_,i64>(3)?
        })))?.collect::<rusqlite::Result<Vec<Value>>>()?;
        return Ok(Json(json!({"items":rows})).into_response());
    }
    let agent = request
        .uri()
        .path()
        .rsplit('/')
        .next()
        .and_then(crate::identity::normalize_name)
        .filter(|n| n != owner)
        .ok_or_else(|| Error::BadRequest("invalid agent identity".into()))?;
    let change = request.extensions().get::<Arc<AtomicU64>>().cloned();
    if method == Method::DELETE {
        let version = request
            .headers()
            .get(header::IF_MATCH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix('"')?.strip_suffix('"'))
            .ok_or_else(|| Error::BadRequest("If-Match must identify the appointment".into()))?;
        let changed=db.execute("UPDATE identity_delegation SET revoked_at=unixepoch() WHERE owner_name=?1 AND owner_subject=?2 AND agent_name=?3 AND version=?4 AND revoked_at IS NULL",
            params![owner,owner_subject,agent,version])?;
        if changed != 1 {
            return Err(conflict("appointment_changed"));
        }
        if let Some(change) = change {
            change.fetch_add(1, Ordering::Release);
        }
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Appointment {
        subject_id: String,
    }
    let bytes = axum::body::to_bytes(request.into_body(), 4096)
        .await
        .map_err(|_| Error::BadRequest("invalid appointment body".into()))?;
    let input: Appointment = serde_json::from_slice(&bytes)
        .map_err(|_| Error::BadRequest("a contact subject_id is required".into()))?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if bound_contact(&tx, &agent)? != input.subject_id {
        return Err(conflict("contact_subject_changed"));
    }
    let mut revoked = false;
    let version = if let Some(previous) =
        active(&tx, owner, &owner_subject, &agent, &input.subject_id)?
    {
        previous
    } else {
        let version = random_id()?;
        revoked = tx.execute("UPDATE identity_delegation SET revoked_at=unixepoch() WHERE owner_name=?1 AND owner_subject=?2 AND agent_name=?3 AND revoked_at IS NULL",params![owner,owner_subject,agent])? != 0;
        tx.execute(
            "INSERT INTO identity_delegation VALUES (?1,?2,?3,?4,?5,unixepoch(),NULL)",
            params![version, owner, owner_subject, agent, input.subject_id],
        )?;
        version
    };
    tx.commit()?;
    if revoked && let Some(change) = change {
        change.fetch_add(1, Ordering::Release);
    }
    Ok(Json(json!({"name":agent,"subject_id":input.subject_id,"version":version})).into_response())
}
