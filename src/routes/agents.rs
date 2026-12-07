//! The owner appoints a contact by its verified name and stable certificate subject.
use axum::{
    Json, Router,
    body::Body,
    response::{IntoResponse, Response},
};
use dhttp_home::identity::IdentityProfile;
use http::{Method, Request, StatusCode, header};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::{Error, Result};

pub(super) fn subject(certificates: &[qtls::CertificateDer<'_>]) -> Result<String> {
    let ski = dhttp_home::certificate::extract_dhttp_subject_key_identifier(certificates)
        .map_err(|_| Error::Denied)?;
    Ok(ski.owner_hash().as_str().to_owned())
}

pub(super) fn database(profile: &IdentityProfile) -> Result<Connection> {
    crate::setup::open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)
}

pub(super) fn active(
    db: &Connection,
    owner_subject: &str,
    agent: &str,
    agent_subject: &str,
) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT version FROM identity_delegation WHERE owner_subject=?1 AND agent_name=?2 AND agent_subject=?3",
            params![owner_subject, agent, agent_subject],
            |r| r.get(0),
        )
        .optional()?)
}

pub(super) fn bound_contact(db: &Connection, name: &str) -> Result<String> {
    db.query_row(
        "SELECT CAST(subject_id AS TEXT) FROM acl.contacts WHERE name=?1 AND status=2",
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

pub(crate) fn router(profile: IdentityProfile, endpoint: dhttp::Endpoint) -> Router {
    let handler = move |request: Request<Body>| {
        let profile = profile.clone();
        let endpoint = endpoint.clone();
        async move {
            let result = handle(&profile, &endpoint, request).await;
            let mut response =
                result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response());
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
            response
        }
    };
    Router::new()
        .route(
            "/std/sys/identity/agents",
            axum::routing::get(handler.clone()),
        )
        .route(
            "/std/sys/identity/agents/{name}",
            axum::routing::put(handler.clone()).delete(handler),
        )
}

async fn handle(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    request: Request<Body>,
) -> Result<Response> {
    let owner = endpoint.name();
    let owner_subject = subject(endpoint.local_authority()?.certificates())?;
    let visitor = request
        .extensions()
        .get::<access_control::Visitor>()
        .ok_or(Error::Denied)?;
    if visitor.name() != owner
        || visitor.subject_id().as_bytes() != owner_subject.as_bytes()
        || request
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
        let mut query = db.prepare(
            "SELECT agent_name,agent_subject,version,appointed_at FROM identity_delegation WHERE owner_subject=? ORDER BY agent_name",
        )?;
        let rows = query
            .query_map([&owner_subject], |r| {
                Ok(json!({
                    "name":r.get::<_,String>(0)?,"subject_id":r.get::<_,String>(1)?,"version":r.get::<_,String>(2)?,"appointed_at":r.get::<_,i64>(3)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<Value>>>()?;
        return Ok(Json(json!({"items":rows})).into_response());
    }
    let agent = request
        .uri()
        .path()
        .rsplit('/')
        .next()
        .and_then(dhttp_home::normalize_name)
        .filter(|n| n != owner)
        .ok_or_else(|| Error::BadRequest("invalid agent identity".into()))?;
    if method == Method::DELETE {
        let version = request
            .headers()
            .get(header::IF_MATCH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix('"')?.strip_suffix('"'))
            .ok_or_else(|| Error::BadRequest("If-Match must identify the appointment".into()))?;
        let changed = db.execute(
            "DELETE FROM identity_delegation WHERE owner_subject=?1 AND agent_name=?2 AND version=?3",
            params![owner_subject, agent, version],
        )?;
        if changed != 1 {
            return Err(conflict("appointment_changed"));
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
    let version = if let Some(previous) =
        active(&tx, &owner_subject, &agent, &input.subject_id)?
    {
        previous
    } else {
        let version = random_id()?;
        tx.execute(
            "INSERT INTO identity_delegation(agent_name,owner_subject,agent_subject,version,appointed_at) VALUES (?1,?2,?3,?4,unixepoch())
             ON CONFLICT(agent_name) DO UPDATE SET owner_subject=excluded.owner_subject,agent_subject=excluded.agent_subject,version=excluded.version,appointed_at=excluded.appointed_at",
            params![agent, owner_subject, input.subject_id, version],
        )?;
        version
    };
    tx.commit()?;
    Ok(Json(json!({"name":agent,"subject_id":input.subject_id,"version":version})).into_response())
}
