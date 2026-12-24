//! Signed terminal management is intentionally separate from installation.
use super::*;
use crate::{
    routes::{
        self,
        signatures::{self, Verified},
    },
    sandbox::permissions::management::Owner,
};
use axum::{
    body::Body,
    response::{IntoResponse, Response},
};
use http::Request;

pub(crate) fn direct_owner(endpoint: &dhttp::Endpoint, request: &Request<Body>) -> Result<Owner> {
    if request
        .extensions()
        .get::<Arc<crate::sandbox::Lib>>()
        .is_some()
        || request
            .extensions()
            .get::<Verified>()
            .is_some_and(|v| !v.0["represented"].is_null() || !v.0["appointment_id"].is_null())
    {
        return Err(Error::Denied);
    }
    let handshake = request
        .extensions()
        .get::<dhttp::HandshakeSummary>()
        .ok_or(Error::Denied)?;
    let local = handshake.local.as_ref().ok_or(Error::Denied)?;
    let remote = handshake.remote.as_ref().ok_or(Error::Denied)?;
    routes::require_owner(endpoint, request.extensions().get())?;
    let subject = routes::agents::subject(local)?;
    let peer =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(remote.certificates())
            .map_err(|_| Error::Denied)?;
    if remote.name() != local.name()
        || peer.owner_hash().as_str() != subject
        || endpoint.name() != Some(local.name())
    {
        return Err(Error::Denied);
    }
    Ok(Owner {
        name: local.name().into(),
        subject,
    })
}

pub(super) async fn handle(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    sandbox: Arc<RwLock<Sandbox>>,
    request: Request<Body>,
    version: routes::ManagementVersion,
) -> Result<Response> {
    let owner = direct_owner(&endpoint, &request)?;
    let proof = &request
        .extensions()
        .get::<Verified>()
        .ok_or(Error::Denied)?
        .0;
    if proof["tag"] != signatures::NETWORK_TAG
        || proof["path"] != request.uri().path()
        || proof["operator_subject"] != owner.subject
        || proof["operator"] != owner.name
        || request.method() != http::Method::POST
        || request.uri().query().is_some()
    {
        return Err(Error::Denied);
    }
    if let Some(rejection) = version.rejection() {
        return Ok(rejection);
    }
    if request
        .headers()
        .get(routes::ACCEPT_VERSION)
        .is_none_or(|raw| raw != concat!("=", env!("CARGO_PKG_VERSION")))
    {
        return Err(Error::BadRequest("exact host version required".into()));
    }
    let commit = request.uri().path() == signatures::COMMIT;
    let import = request
        .headers()
        .get(http::header::IF_MATCH)
        .map(|h| {
            h.to_str()
                .ok()
                .and_then(|s| s.strip_prefix("\"network-import-"))
                .and_then(|s| s.strip_suffix('"'))
                .filter(|s| digest(s))
                .map(str::to_owned)
                .ok_or_else(|| Error::BadRequest("invalid local import precondition".into()))
        })
        .transpose()?;
    let bytes = match routes::management_body(request, true, Some(Duration::from_secs(15))).await {
        Ok(bytes) => bytes,
        Err(response) => return Ok(response),
    };
    let value = tokio::task::spawn_blocking(move || {
        sandbox
            .read()
            .unwrap()
            .manage_network(&profile, &owner, commit, &bytes, import.as_deref())
    })
    .await??;
    Ok(axum::Json(value).into_response())
}
