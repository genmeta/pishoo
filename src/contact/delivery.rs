use std::time::Duration;

use http::{Method, StatusCode, header};
use http_body_util::{BodyExt, Full};
use serde_json::Value;

use super::{Application, Failure, Result};
use crate::Error;

type Request = http::Request<Full<bytes::Bytes>>;
type PeerResponse = (http::Response<dhttp::Body>, String);

pub(super) struct Receipt {
    pub subject: String,
    pub status: &'static str,
    pub valid_before: Option<i64>,
}

fn receipt(
    identity: (&str, Option<&str>),
    response: (StatusCode, Value, String),
) -> Result<Receipt> {
    let (status, body, subject) = response;
    if !matches!(
        status,
        StatusCode::OK | StatusCode::CREATED | StatusCode::ACCEPTED
    ) {
        return Err(Failure(
            if status.is_client_error() || status.is_server_error() {
                status
            } else {
                StatusCode::BAD_GATEWAY
            },
            format!("remote contact application returned {status}"),
        ));
    }
    let (name, body_subject) = identity;
    if body["name"] != name || body["subject_id"] != body_subject.unwrap_or(&subject) {
        return Err(Failure(
            StatusCode::BAD_GATEWAY,
            "invalid contact application receipt".into(),
        ));
    }
    let status = match body["status"].as_str() {
        Some("applicant") => "recipient",
        Some("active") => "active",
        Some("rejected") => "rejected",
        Some("expired") => "expired",
        #[cfg(feature = "compat-wire")]
        Some("pending") => "recipient",
        #[cfg(feature = "compat-wire")]
        Some("denied") => "rejected",
        _ => {
            return Err(Failure(
                StatusCode::BAD_GATEWAY,
                "missing contact application result".into(),
            ));
        }
    };
    let valid_before = body["valid_before"].as_i64();
    if status == "recipient" && valid_before.is_none_or(|deadline| deadline <= 0) {
        return Err(Failure(
            StatusCode::BAD_GATEWAY,
            "missing contact application expiry".into(),
        ));
    }
    Ok(Receipt {
        subject,
        status,
        valid_before,
    })
}

pub(super) async fn send(
    endpoint: &dhttp::Endpoint,
    target: &str,
    application: &Application,
    expected_subject: Option<&str>,
) -> Result<Receipt> {
    let name = endpoint.name().ok_or(Error::MissingHandshake)?;
    send_with(name, target, application, expected_subject, |request| {
        exchange(endpoint, target, request)
    })
    .await
}

async fn send_with<F: Future<Output = Result<PeerResponse>>>(
    name: &str,
    target: &str,
    application: &Application,
    expected_subject: Option<&str>,
    exchange: impl Fn(Request) -> F,
) -> Result<Receipt> {
    let local = crate::routes::identity_segment(name, &["list"])?;
    tokio::time::timeout(Duration::from_secs(15), async {
        let payload = serde_json::to_value(application).expect("application contains JSON values");
        let path = format!("/std/contact/{local}");
        #[cfg(feature = "compat-wire")]
        let (released, subject) = peer_protocol(&exchange, target, expected_subject).await?;
        #[cfg(feature = "compat-wire")]
        let expected_subject = Some(subject.as_str());
        #[cfg(feature = "compat-wire")]
        let (path, payload) = if released {
            let (path, payload) = crate::compat::outgoing_contact(name, target, payload)?;
            (path.to_owned(), payload)
        } else {
            (path, payload)
        };
        let response = request(
            &exchange,
            target,
            Method::POST,
            &path,
            Some(&payload),
            expected_subject,
        )
        .await?;
        let response = receipt_body(response).await?;
        #[cfg(feature = "compat-wire")]
        if released
            && response.0.is_success()
            && response.1["application_id"] != payload["application_id"]
        {
            return Err(Failure(
                StatusCode::BAD_GATEWAY,
                "invalid released contact application receipt".into(),
            ));
        }
        let receipt = receipt((target, None), response)?;
        match receipt.status {
            "rejected" => Err(Failure(
                StatusCode::FORBIDDEN,
                "remote contact application denied".into(),
            )),
            "expired" => Err(Failure(
                StatusCode::GONE,
                "remote contact application expired".into(),
            )),
            _ => Ok(receipt),
        }
    })
    .await
    .map_err(|_| {
        Failure(
            StatusCode::GATEWAY_TIMEOUT,
            "contact request timed out (outcome unknown)".into(),
        )
    })?
}

pub(super) async fn decision(
    endpoint: &dhttp::Endpoint,
    target: &str,
    subject: &str,
) -> Result<Receipt> {
    #[cfg(feature = "compat-wire")]
    let applicant = endpoint
        .local_authority()
        .map_err(Error::from)?
        .ok_or(Error::MissingHandshake)?;
    #[cfg(feature = "compat-wire")]
    let applicant_subject = crate::routes::agents::subject(&applicant)?;
    decision_with(
        #[cfg(feature = "compat-wire")]
        (applicant.name(), &applicant_subject),
        target,
        subject,
        |request| exchange(endpoint, target, request),
    )
    .await
}

async fn decision_with<F: Future<Output = Result<PeerResponse>>>(
    #[cfg(feature = "compat-wire")] applicant: (&str, &str),
    target: &str,
    subject: &str,
    exchange: impl Fn(Request) -> F,
) -> Result<Receipt> {
    let path = "/std/contact";
    #[cfg(feature = "compat-wire")]
    let (owned_path, owned_subject, identity) = {
        let (released, subject) = peer_protocol(&exchange, target, Some(subject)).await?;
        if released {
            let query = form_urlencoded::Serializer::new(String::new())
                .append_pair("name", applicant.0)
                .finish();
            // The released self-contact view describes the authenticated
            // applicant. The pinned transport still authenticates the recipient.
            (
                format!("{path}?{query}"),
                subject,
                (applicant.0, Some(applicant.1)),
            )
        } else {
            (path.to_owned(), subject, (target, None))
        }
    };
    #[cfg(feature = "compat-wire")]
    let (path, subject) = (owned_path.as_str(), owned_subject.as_str());
    #[cfg(not(feature = "compat-wire"))]
    let identity = (target, None);
    let response = request(&exchange, target, Method::GET, path, None, Some(subject)).await?;
    receipt(identity, receipt_body(response).await?)
}

#[cfg(feature = "compat-wire")]
async fn peer_protocol<F: Future<Output = Result<PeerResponse>>>(
    exchange: &impl Fn(Request) -> F,
    target: &str,
    expected_subject: Option<&str>,
) -> Result<(bool, String)> {
    crate::compat::contact_protocol(expected_subject, |path, subject| async move {
        let (response, subject) = request(
            exchange,
            target,
            Method::GET,
            path,
            None,
            subject.as_deref(),
        )
        .await?;
        Ok((response.status(), subject))
    })
    .await
}

async fn request<F: Future<Output = Result<PeerResponse>>>(
    exchange: &impl Fn(Request) -> F,
    target: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
    expected_subject: Option<&str>,
) -> Result<PeerResponse> {
    let mut request = http::Request::builder()
        .method(method)
        .uri(format!("https://{target}{path}"))
        .header("if-reviewed", "break");
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(subject) = expected_subject {
        let owner = dhttp_identity::certificate::OwnerHash::try_from(subject)
            .map_err(|_| Failure(StatusCode::CONFLICT, "invalid contact subject".into()))?;
        request = request.extension(owner);
    }
    let request = request
        .body(Full::new(body.map_or_else(Default::default, |value| {
            value.to_string().into()
        })))
        .map_err(|_| Failure(StatusCode::BAD_REQUEST, "invalid contact URI".into()))?;
    let (response, subject) = exchange(request).await?;
    if expected_subject.is_some_and(|expected| expected != subject) {
        return Err(Failure(
            StatusCode::CONFLICT,
            "contact subject changed".into(),
        ));
    }
    Ok((response, subject))
}

async fn exchange(
    endpoint: &dhttp::Endpoint,
    target: &str,
    request: Request,
) -> Result<PeerResponse> {
    let response = endpoint.send(request).await.map_err(|error| {
        if matches!(error, dhttp::Error::RemoteIdentityChanged) {
            Failure(StatusCode::CONFLICT, "contact subject changed".into())
        } else {
            Failure::public(StatusCode::BAD_GATEWAY, error)
        }
    })?;
    let authority = response
        .extensions()
        .get::<dhttp::RemoteAuthority>()
        .filter(|authority| authority.name() == target)
        .ok_or_else(|| {
            Failure(
                StatusCode::BAD_GATEWAY,
                "missing authenticated contact identity".into(),
            )
        })?;
    let subject =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(authority.certificates())
            .map_err(|_| {
                Failure(
                    StatusCode::BAD_GATEWAY,
                    "invalid authenticated contact identity".into(),
                )
            })?
            .owner_hash()
            .as_str()
            .to_owned();
    Ok((response, subject))
}

async fn receipt_body((response, subject): PeerResponse) -> Result<(StatusCode, Value, String)> {
    let status = response.status();
    if !status.is_success() {
        return Ok((status, Value::Null, subject));
    }
    let mut response = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = response.frame().await {
        let data = frame
            .map_err(|error| Failure::public(StatusCode::BAD_GATEWAY, error))?
            .into_data()
            .map_err(|_| {
                Failure(
                    StatusCode::BAD_GATEWAY,
                    "contact receipt trailers unsupported".into(),
                )
            })?;
        if data.len() > 65536 - bytes.len() {
            return Err(Failure(
                StatusCode::BAD_GATEWAY,
                "contact receipt exceeds 64 KiB".into(),
            ));
        }
        bytes.extend_from_slice(&data);
    }
    let body = serde_json::from_slice(&bytes).map_err(|_| {
        Failure(
            StatusCode::BAD_GATEWAY,
            "invalid contact receipt JSON".into(),
        )
    })?;
    Ok((status, body, subject))
}

#[cfg(test)]
#[path = "../../tests/unit/contact/delivery.rs"]
mod tests;
