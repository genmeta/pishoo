use std::time::Duration;

use http::{Method, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;

use super::{Application, Failure, Result};
use crate::Error;

pub(super) struct Receipt {
    pub subject: String,
    pub status: &'static str,
    pub valid_before: Option<i64>,
}

fn receipt(target: &str, response: (StatusCode, Value, String)) -> Result<Receipt> {
    let (status, body, subject) = response;
    if !matches!(
        status,
        StatusCode::OK | StatusCode::CREATED | StatusCode::ACCEPTED
    ) {
        return Err(Failure(
            status,
            format!("remote contact application returned {status}"),
        ));
    }
    if body["name"] != target || body["subject_id"] != subject {
        return Err(Failure(
            StatusCode::BAD_GATEWAY,
            "invalid contact application receipt".into(),
        ));
    }
    let status = match body["status"].as_str() {
        Some("applicant" | "pending") => "recipient",
        Some("active") => "active",
        Some("denied" | "rejected") => "rejected",
        Some("expired") => "expired",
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
    let local = crate::routes::identity_segment(name, &["list"])?;
    tokio::time::timeout(Duration::from_secs(15), async {
        let payload = serde_json::to_value(application).expect("application contains JSON values");
        let response = exchange(
            endpoint,
            target,
            Method::POST,
            &format!("/std/contact/{local}"),
            Some(&payload),
            expected_subject,
        )
        .await?;
        #[cfg(feature = "compat-wire")]
        let response = if matches!(
            response.0,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            let (path, payload) = crate::compat::outgoing_contact(name, target, payload)?;
            let legacy = exchange(
                endpoint,
                target,
                Method::POST,
                path,
                Some(&payload),
                Some(&response.2),
            )
            .await?;
            if legacy.0.is_success() && legacy.1["application_id"] != payload["application_id"] {
                return Err(Failure(
                    StatusCode::BAD_GATEWAY,
                    "invalid released contact application receipt".into(),
                ));
            }
            legacy
        } else {
            response
        };
        let receipt = receipt(target, response)?;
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
    let response = exchange(
        endpoint,
        target,
        Method::GET,
        "/std/contact",
        None,
        Some(subject),
    )
    .await?;
    receipt(target, response)
}

async fn exchange(
    endpoint: &dhttp::Endpoint,
    target: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
    expected_subject: Option<&str>,
) -> Result<(StatusCode, Value, String)> {
    let uri = format!("https://{target}{path}")
        .parse()
        .map_err(|_| Failure(StatusCode::BAD_REQUEST, "invalid contact URI".into()))?;
    let mut request = endpoint.request(method, uri).header(
        "if-reviewed".parse().unwrap(),
        http::HeaderValue::from_static("break"),
    );
    if body.is_some() {
        request = request.header(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
    }
    if let Some(subject) = expected_subject {
        let owner = dhttp_identity::certificate::OwnerHash::try_from(subject)
            .map_err(|_| Failure(StatusCode::CONFLICT, "invalid contact subject".into()))?;
        request = request.owner(owner);
    }
    let transport_failure = |error: dhttp::Error| {
        if matches!(error, dhttp::Error::RemoteIdentityChanged) {
            Failure(StatusCode::CONFLICT, "contact subject changed".into())
        } else {
            Failure::public(StatusCode::BAD_GATEWAY, error)
        }
    };
    let response = match body {
        Some(body) => request.bytes(body.to_string()).await,
        None => request.await,
    }
    .map_err(transport_failure)?;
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
