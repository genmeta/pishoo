//! Fixed RFC 9421 profiles. The ordinary signer never signs Owner decisions.
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use axum::{
    body::{Body, Bytes},
    middleware::Next,
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, Method, Request, Uri};
use rusqlite::params;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::agents;
use crate::{Error, Result, identity::IdentityProfile};

pub(crate) const PROOF: &str = "pishoo-operation-proof";
pub(crate) const VERIFIED: &str = "pishoo-verified-request";
pub(crate) const SIGN: &str = "pishoo-sign-request";
pub(crate) const AS: &str = "pishoo-as";

const NETWORK_BODY_LIMIT: usize = 64 * 1024;
pub(crate) const NETWORK_TAG: &str = "pishoo.network.v1";
pub(crate) const INSPECT: &str = "/std/sys/network/inspect";
pub(crate) const COMMIT: &str = "/std/sys/network/commit";

fn network_request(request: &Request<Body>) -> bool {
    // Classify the raw path before normalization. A query must not select
    // the generic signature profile and its much larger body reader.
    request.method() == Method::POST && matches!(request.uri().path(), INSPECT | COMMIT)
}

fn oversized() -> Error {
    Error::PackagePolicy {
        code: "payload_too_large",
        status: http::StatusCode::PAYLOAD_TOO_LARGE,
    }
}

async fn network_body(request: &mut Request<Body>) -> Result<Bytes> {
    use http_body_util::BodyExt;
    let mut bytes = bytes::BytesMut::new();
    while let Some(frame) = request.body_mut().frame().await {
        let data = frame
            .map_err(|_| Error::BadRequest("invalid network request body".into()))?
            .into_data()
            .map_err(|_| Error::Denied)?;
        if data.len() > NETWORK_BODY_LIMIT - bytes.len() {
            return Err(oversized());
        }
        bytes.extend_from_slice(&data);
    }
    Ok(bytes.freeze())
}

/// Only the verifier can install this fact. A subsequent forward consumes it locally.
#[derive(Clone)]
pub(crate) struct Verified(pub(crate) Value);

#[derive(Clone)]
struct Recorded(Arc<AtomicBool>);

pub(crate) fn record_authorized(request: &Request<Body>) -> Result<()> {
    let (Some(proof), Some(recorded)) = (
        request.extensions().get::<Verified>(),
        request.extensions().get::<Recorded>(),
    ) else {
        return Ok(());
    };
    if !recorded.0.load(Ordering::Acquire) {
        let profile = request
            .extensions()
            .get::<IdentityProfile>()
            .ok_or(Error::Denied)?;
        store(profile, "in", &proof.0, None)?;
        recorded.0.store(true, Ordering::Release);
    }
    Ok(())
}

pub(super) fn appointment_active(profile: &IdentityProfile, version: &str) -> Result<bool> {
    let db = crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM identity_delegation WHERE version=? AND revoked_at IS NULL)",
        [version],
        |r| r.get(0),
    )?)
}

const SIGNED_FIELDS: &[&str] = &[
    "pishoo-as",
    "content-type",
    "idempotency-key",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "if-range",
    "range",
    "if-reviewed",
    "accept",
    // The shared Accept-Version slot comes next, via lib_version::signed_fields.
];

const SIGNED_AFTER_VERSION: &[&str] = &[
    "expected-package-id",
    "prefer",
    "upload-offset",
    "content-range",
    "content-encoding",
    "content-digest",
];

pub(super) fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(|v| v.to_str().map_err(|_| Error::Denied))
        .transpose()?;
    if values.next().is_some() {
        return Err(Error::Denied);
    }
    Ok(value)
}

fn set(headers: &mut HeaderMap, key: &'static str, value: &str) -> Result<()> {
    headers.insert(
        key,
        value
            .parse()
            .map_err(|_| Error::BadRequest("invalid HTTP signature field".into()))?,
    );
    Ok(())
}

fn digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)))
}

fn base(method: &Method, uri: &Uri, headers: &HeaderMap, params: &str) -> Result<(String, String)> {
    let mut fields = vec!["@method", "@target-uri"];
    let mut lines = vec![
        format!("\"@method\": {method}"),
        format!("\"@target-uri\": {uri}"),
    ];
    for key in SIGNED_FIELDS
        .iter()
        .copied()
        .chain(super::lib_version::signed_fields(headers)?)
        .chain(SIGNED_AFTER_VERSION.iter().copied())
    {
        if let Some(value) = header(headers, key)? {
            fields.push(key);
            lines.push(format!("\"{key}\": {}", value.trim_matches([' ', '\t'])));
        }
    }
    let names = fields
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let input = format!("({names}){params}");
    lines.push(format!("\"@signature-params\": {input}"));
    Ok((format!("op={input}"), lines.join("\n")))
}

fn params(created: i64, nonce: &str, key: &str, tag: &str) -> String {
    format!(
        ";created={created};expires={};nonce=\"{nonce}\";keyid=\"{key}\";tag=\"{tag}\"",
        created + 60
    )
}

fn ordinary(represented: bool) -> &'static str {
    if represented {
        "pishoo.agent.v1"
    } else {
        "pishoo.request.v1"
    }
}

fn signature(authority: &dhttp::LocalAuthority, input: &[u8]) -> Result<Vec<u8>> {
    for scheme in [
        qtls::SignatureScheme::RSA_PSS_SHA512,
        qtls::SignatureScheme::ECDSA_NISTP256_SHA256,
        qtls::SignatureScheme::ECDSA_NISTP384_SHA384,
        qtls::SignatureScheme::ED25519,
    ] {
        match authority.sign(scheme, input) {
            Ok(signature) => return Ok(signature),
            Err(qtls::SignError::UnsupportedScheme { .. }) => continue,
            Err(_) => break,
        }
    }
    Err(Error::Denied)
}

fn store(
    profile: &IdentityProfile,
    direction: &str,
    proof: &Value,
    parent: Option<&str>,
) -> Result<()> {
    let mut db = agents::database(profile)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM signed_http_operation WHERE created_at<unixepoch()-2592000",
        [],
    )?;
    tx.execute(
        "DELETE FROM signed_http_operation WHERE rowid IN (
         SELECT rowid FROM signed_http_operation WHERE created_at<unixepoch()-65
         ORDER BY created_at,rowid LIMIT (SELECT max(0,count(*)-9999) FROM signed_http_operation))",
        [],
    )?;
    let count: i64 = tx.query_row("SELECT count(*) FROM signed_http_operation", [], |row| {
        row.get(0)
    })?;
    if count >= 10000 {
        return Err(Error::PackagePolicy {
            code: "signed_operation_capacity",
            status: http::StatusCode::SERVICE_UNAVAILABLE,
        });
    }
    let inserted = tx.execute("INSERT INTO signed_http_operation(direction,signer_subject,request_id,evidence_json,parent_request_id,created_at)
        VALUES (?1,?2,?3,?4,?5,unixepoch()) ON CONFLICT(direction,signer_subject,request_id) DO NOTHING",
        params![direction,proof["operator_subject"].as_str(),proof["request_id"].as_str(),proof.to_string(),parent])?;
    if inserted != 1 {
        return Err(Error::Denied);
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn receipt(
    profile: &IdentityProfile,
    direction: &str,
    proof: &Value,
    status: http::StatusCode,
) -> Result<()> {
    let changed=agents::database(profile)?.execute("UPDATE signed_http_operation SET http_status=?1 WHERE direction=?2 AND signer_subject=?3 AND request_id=?4",
        params![status.as_u16(),direction,proof["operator_subject"].as_str(),proof["request_id"].as_str()])?;
    if changed != 1 {
        return Err(Error::InvalidConfig(
            "signed HTTP request record missing".into(),
        ));
    }
    Ok(())
}

pub(crate) fn clear(headers: &mut HeaderMap) {
    for key in [
        PROOF,
        VERIFIED,
        AS,
        SIGN,
        "signature",
        "signature-input",
        "content-digest",
    ] {
        headers.remove(key);
    }
}

pub(crate) fn sign(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    parts: &mut http::request::Parts,
    body: &[u8],
    represented: Option<(&str, &str)>,
    parent: Option<&str>,
) -> Result<Value> {
    clear(&mut parts.headers);
    let local = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
    let subject = agents::subject(&local)?;
    if let Some((name, bound)) = represented {
        set(
            &mut parts.headers,
            AS,
            &format!("\"{name}\";subject=\"{bound}\""),
        )?;
    }
    if !body.is_empty() || parts.headers.contains_key("content-type") {
        if !body.is_empty() && !parts.headers.contains_key("content-type") {
            return Err(Error::BadRequest(
                "signed body requires Content-Type".into(),
            ));
        }
        set(&mut parts.headers, "content-digest", &digest(body))?;
    }
    let nonce = agents::random_id()?;
    let created = chrono::Utc::now().timestamp();
    let (input, signed) = base(
        &parts.method,
        &parts.uri,
        &parts.headers,
        &params(created, &nonce, &subject, ordinary(represented.is_some())),
    )?;
    let sig = format!(
        "op=:{}:",
        STANDARD.encode(signature(&local, signed.as_bytes())?)
    );
    set(&mut parts.headers, "signature-input", &input)?;
    set(&mut parts.headers, "signature", &sig)?;
    let proof = json!({"request_id":nonce,"operator":local.name(),"operator_subject":subject,"represented":represented.map(|v|v.0),
        "represented_subject":represented.map(|v|v.1),"method":parts.method.as_str(),"target_uri":parts.uri.to_string(),"content_digest":header(&parts.headers,"content-digest")?,
        "signature_input":input,"signature":sig,"signed_content":signed,"public_key":STANDARD.encode(local.public_key().as_ref()),"certificates":local.certificates().iter().map(|c|STANDARD.encode(c.as_ref())).collect::<Vec<_>>(),"created":created});
    store(profile, "out", &proof, parent)?;
    Ok(proof)
}

async fn verify(request: &mut Request<Body>, profile: &IdentityProfile) -> Result<(Value, bool)> {
    if request.headers().contains_key("x-http-method-override")
        || request.headers().contains_key(http::header::TRAILER)
    {
        return Err(Error::Denied);
    }
    let handshake = request
        .extensions()
        .get::<dhttp::HandshakeSummary>()
        .ok_or(Error::Denied)?;
    let local = handshake.local.as_ref().ok_or(Error::Denied)?;
    let remote = handshake.remote.as_ref().ok_or(Error::Denied)?;
    let owner = local.name().to_owned();
    let owner_subject = agents::subject(local)?;
    let operator = remote.name().to_owned();
    let subject =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(remote.certificates())
            .map_err(|_| Error::Denied)?
            .owner_hash()
            .as_str()
            .to_owned();
    let public_key = remote.public_key().as_ref().to_vec();
    let certificates = remote
        .certificates()
        .iter()
        .map(|c| STANDARD.encode(c.as_ref()))
        .collect::<Vec<_>>();
    let headers = request.headers();
    let represented = header(headers, AS)?;
    if represented.is_some_and(|value| value != format!("\"{owner}\";subject=\"{owner_subject}\""))
    {
        return Err(Error::Denied);
    }
    let represented = represented.is_some();
    let network = network_request(request);
    let tag = if network {
        if represented
            || owner != operator
            || owner_subject != subject
            || request
                .extensions()
                .get::<Arc<crate::sandbox::Lib>>()
                .is_some()
            || headers.contains_key("content-encoding")
            || headers.contains_key("pishoo-package-version")
        {
            return Err(Error::Denied);
        }
        NETWORK_TAG
    } else {
        ordinary(represented)
    };
    let input = header(headers, "signature-input")?.ok_or(Error::Denied)?;
    let (_, parameters) = input.split_once(");created=").ok_or(Error::Denied)?;
    let (created, _) = parameters.split_once(';').ok_or(Error::Denied)?;
    let created: i64 = created.parse().map_err(|_| Error::Denied)?;
    let now = chrono::Utc::now().timestamp();
    if !(now - 60..=now + 5).contains(&created) {
        return Err(Error::Denied);
    }
    let nonce = parameters
        .split_once(";nonce=\"")
        .and_then(|(_, r)| r.split_once('"'))
        .map(|p| p.0)
        .filter(|n| n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(Error::Denied)?
        .to_owned();
    let authority = request
        .uri()
        .authority()
        .map(|v| v.as_str())
        .or(header(headers, "host")?)
        .unwrap_or(&owner);
    if super::outbound::target_authority(authority)? != authority
        || authority.split(':').next() != Some(&owner)
    {
        return Err(Error::Denied);
    }
    let target: Uri = format!(
        "https://{}{}",
        authority,
        request.uri().path_and_query().ok_or(Error::Denied)?
    )
    .parse()
    .map_err(|_| Error::Denied)?;
    let (expected, signed) = base(
        request.method(),
        &target,
        headers,
        &params(created, &nonce, &subject, tag),
    )?;
    if input != expected {
        return Err(Error::Denied);
    }
    let wire = header(headers, "signature")?
        .ok_or(Error::Denied)?
        .to_owned();
    let raw = wire
        .strip_prefix("op=:")
        .and_then(|s| s.strip_suffix(':'))
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or(Error::Denied)?;
    if !dhttp_identity::identity::verify_signature(
        public_key.as_slice().into(),
        signed.as_bytes(),
        &raw,
    )
    .map_err(|_| Error::Denied)?
    {
        return Err(Error::Denied);
    }
    let received = header(headers, "content-digest")?.map(str::to_owned);
    let content_type = headers.contains_key("content-type");
    let body = if network {
        tokio::time::timeout(std::time::Duration::from_secs(15), network_body(request))
            .await
            .map_err(|_| Error::Deadline)??
    } else {
        axum::body::to_bytes(std::mem::take(request.body_mut()), 20 * 1024 * 1024)
            .await
            .map_err(|_| Error::BadRequest("invalid signed request body".into()))?
    };
    if (received.is_some() || !body.is_empty() || content_type)
        && ((!body.is_empty() && !content_type) || received != Some(digest(&body)))
    {
        return Err(Error::Denied);
    }
    *request.body_mut() = Body::from(body);
    let db = crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let appointment = if represented {
        Some(
            agents::active(&db, &owner, &owner_subject, &operator, &subject)?
                .ok_or(Error::Denied)?,
        )
    } else {
        None
    };
    let known = appointment.is_some() || (owner == operator && owner_subject == subject) || db.query_row(
        "SELECT EXISTS(SELECT 1 FROM contact WHERE name=?1 AND subject_id=?2 AND status='active')",
        params![operator, subject], |row| row.get::<_, bool>(0),
    )?;
    let replay = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM signed_http_operation WHERE direction='in' AND signer_subject=?1 AND request_id=?2)",
        params![subject, nonce], |row| row.get::<_, bool>(0),
    )?;
    if replay {
        return Err(Error::Denied);
    }
    let proof = json!({"request_id":nonce,"operator":operator,"operator_subject":subject,"represented":represented.then_some(owner),
        "represented_subject":represented.then_some(owner_subject),"appointment_id":appointment,"method":request.method().as_str(),
        "target_uri":target.to_string(),"signature_input":expected,"signature":wire,"signed_content":signed,"content_digest":received,
        "public_key":STANDARD.encode(public_key),"certificates":certificates,"created":created});
    let mut proof = proof;
    if network {
        proof["tag"] = tag.into();
        proof["path"] = request.uri().path().into();
    }
    Ok((proof, known))
}

pub(crate) async fn ingress(mut request: Request<Body>, next: Next) -> Response {
    if network_request(&request) {
        if !crate::package::network_enabled() {
            return super::reject(Error::RouteNotFound);
        }
        if request.headers().contains_key(SIGN)
            || request.headers().contains_key(AS)
            || !request.headers().contains_key("signature-input")
        {
            return super::reject(Error::Denied);
        }
        match header(request.headers(), "content-length") {
            Ok(Some(raw)) => match raw.parse::<u64>() {
                Ok(n) if n > NETWORK_BODY_LIMIT as u64 => return super::reject(oversized()),
                Ok(_) => (),
                Err(_) => return super::reject(Error::BadRequest("invalid body length".into())),
            },
            Ok(None) => (),
            Err(e) => return super::reject(e),
        }
        if request.uri().query().is_some() {
            return super::reject(Error::Denied);
        }
    }
    request.headers_mut().remove("pishoo-member-history");
    request.headers_mut().remove(PROOF);
    request.headers_mut().remove(VERIFIED);
    request.headers_mut().remove(SIGN);
    let signed = request.headers().contains_key("signature")
        || request.headers().contains_key("signature-input");
    if !signed {
        if request.headers().contains_key(AS)
            && !request.uri().path().starts_with(super::DHTTP_PREFIX)
        {
            return super::reject(Error::Denied);
        }
        return next.run(request).await;
    }
    let Some(profile) = request.extensions().get::<IdentityProfile>().cloned() else {
        return super::reject(Error::Denied);
    };
    let delegation = request.extensions().get::<Arc<AtomicU64>>().cloned();
    let version = delegation
        .as_ref()
        .map(|version| version.load(Ordering::Acquire));
    let (proof, known) = match verify(&mut request, &profile).await {
        Ok(p) => p,
        Err(e) => return super::reject(e),
    };
    clear(request.headers_mut());
    request.headers_mut().insert(VERIFIED, "1".parse().unwrap());
    if !proof["represented"].is_null() {
        let encoded = STANDARD.encode(proof.to_string());
        if set(request.headers_mut(), PROOF, &encoded).is_err() {
            return super::reject(Error::Denied);
        }
    }
    let recorded = Recorded(Arc::new(AtomicBool::new(false)));
    request.extensions_mut().insert(recorded.clone());
    request.extensions_mut().insert(Verified(proof.clone()));
    if known && let Err(error) = record_authorized(&request) {
        return super::reject(error);
    }
    let mut response = next.run(request).await;
    if recorded.0.load(Ordering::Acquire)
        && let Err(error) = receipt(&profile, "in", &proof, response.status())
    {
        tracing::error!(%error, "could not update signed operation receipt");
    }
    if let (Some(appointment), Some(delegation), Some(version)) =
        (proof["appointment_id"].as_str(), delegation, version)
        && response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(super::event_stream_content_type)
    {
        let appointment = appointment.to_owned();
        response =
            response.map(|body| delegated_stream(body, profile, appointment, delegation, version));
    }
    response
}

fn delegated_stream(
    mut stream: Body,
    profile: IdentityProfile,
    appointment: String,
    delegation: Arc<AtomicU64>,
    mut version: u64,
) -> Body {
    use http_body_util::BodyExt;

    Body::from_stream(async_stream::stream! {
        // Check immediately and periodically even when there are no SSE events.
        let mut checks = tokio::time::interval(std::time::Duration::from_secs(1));
        checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = checks.tick() => {
                    let current = delegation.load(Ordering::Acquire);
                    if current == version { continue; }
                    version = current;
                    let profile = profile.clone();
                    let appointment = appointment.clone();
                    let active = tokio::task::spawn_blocking(move || {
                        appointment_active(&profile, &appointment)
                    }).await;
                    if !matches!(active, Ok(Ok(true))) {
                        break;
                    }
                }
                frame = stream.frame() => match frame {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            yield Ok::<Bytes, axum::Error>(data);
                        }
                    }
                    Some(Err(error)) => {
                        yield Err(error);
                        break;
                    }
                    None => break,
                }
            }
        }
    })
}

#[cfg(test)]
#[path = "../../tests/unit/routes/signatures.rs"]
mod tests;
#[cfg(test)]
pub(crate) use tests::terminal;
