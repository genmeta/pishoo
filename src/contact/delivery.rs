//! Direct delivery to the verified Contact peer.
use std::time::Duration;

use http::Method;
use http_body_util::BodyExt;
use serde_json::Value;
use tokio::io::AsyncWriteExt;

use super::{Failure, fail};

async fn remote_response(
    endpoint: &dhttp::Endpoint,
    target: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
    expected: Option<&str>,
) -> Result<(u16, Value, String), Failure> {
    let emitted = std::sync::atomic::AtomicBool::new(false);
    tokio::time::timeout(Duration::from_secs(15), async {
        let uri: http::Uri = format!("https://{target}{path}")
            .parse()
            .map_err(|_| fail(400, "invalid contact URI"))?;
        let mut request = endpoint
            .request(method, uri)
            .header("if-reviewed".parse().unwrap(), "break".parse().unwrap());
        if let Some(expected) = expected {
            let hash = dhttp_home::certificate::OwnerHash::try_from(expected)
                .map_err(|_| fail(409, "invalid contact identity"))?;
            request = request.expect_remote_owner_hash(hash);
        }
        let response = if let Some(body) = body {
            let (mut writer, response) = request
                .header(
                    http::header::CONTENT_TYPE,
                    "application/json".parse().unwrap(),
                )
                .body(dhttp::WndBuf::new(65536))
                .await
                .map_err(|e| fail(502, e.to_string()))?;
            writer
                .write_all(&serde_json::to_vec(body).unwrap())
                .await
                .map_err(|e| fail(502, e.to_string()))?;
            emitted.store(true, std::sync::atomic::Ordering::Relaxed);
            writer
                .shutdown()
                .await
                .map_err(|_| fail(504, "contact request outcome unknown"))?;
            response
                .await
                .map_err(|_| fail(504, "contact request outcome unknown"))?
        } else {
            let (mut writer, response) = request
                .body(dhttp::WndBuf::new(65536))
                .await
                .map_err(|e| fail(502, e.to_string()))?;
            writer
                .shutdown()
                .await
                .map_err(|e| fail(502, e.to_string()))?;
            emitted.store(true, std::sync::atomic::Ordering::Relaxed);
            response
                .await
                .map_err(|_| fail(504, "contact request outcome unknown"))?
        };
        let authority = response
            .extensions()
            .get::<dhttp::RemoteAuthority>()
            .ok_or_else(|| fail(502, "missing authenticated contact identity"))?;
        if authority.name() != target {
            return Err(fail(502, "contact authority mismatch"));
        }
        let sid =
            dhttp_home::certificate::extract_dhttp_subject_key_identifier(authority.certificates())
                .map_err(|_| fail(502, "invalid contact identity"))?
                .owner_hash()
                .as_str()
                .to_owned();
        let status = response.status().as_u16();
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| fail(502, e.to_string()))?;
            let data = frame
                .into_data()
                .map_err(|_| fail(502, "contact response trailers are unsupported"))?;
            if data.len() > 1024 * 1024 - bytes.len() {
                return Err(fail(502, "contact response too large"));
            }
            bytes.extend_from_slice(&data);
        }
        let value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(_) if !matches!(status, 200 | 201) => Value::Null,
            Err(_) => return Err(fail(502, "invalid remote JSON")),
        };
        Ok((status, value, sid))
    })
    .await
    .map_err(|_| {
        if emitted.load(std::sync::atomic::Ordering::Relaxed) {
            fail(504, "contact request outcome unknown")
        } else {
            fail(504, "contact connection timed out")
        }
    })?
}

pub(super) async fn remote(
    endpoint: &dhttp::Endpoint,
    target: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
    expected: Option<&str>,
) -> Result<(u16, Value, String), Failure> {
    let response = remote_response(endpoint, target, method, path, body, expected).await?;
    if !matches!(response.0, 200 | 201) {
        let reason = response.1["error"]
            .as_str()
            .filter(|value| value.len() <= 512)
            .unwrap_or("remote contact operation rejected");
        return Err(fail(response.0, reason));
    }
    Ok((response.0, response.1, response.2))
}
