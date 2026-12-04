use axum::{body::Body as AxumBody, response::Response};
use dhttp_home::identity::IdentityProfile;
use http::{Request, Uri, header};
use http_body_util::BodyExt;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::{DHTTP_PREFIX, agents, proxy::clean_hop_headers, reject, signatures};
use crate::{Error, Result};

pub(crate) async fn forward_dhttp(
    endpoint: dhttp::Endpoint,
    request: Request<AxumBody>,
) -> Response {
    let result: Result<Response> = async {
        // authorize installs Visitor from the authenticated peer after checking
        // access to the incoming forward path. The outbound identity is the host.
        let local = if let Some(handshake) = request.extensions().get::<dhttp::HandshakeSummary>() {
            if handshake.remote.is_none()
                || request
                    .extensions()
                    .get::<access_control::Visitor>()
                    .is_none()
            {
                return Err(Error::Denied);
            }
            handshake.local.as_ref().ok_or(Error::MissingHandshake)?
        } else {
            request
                .extensions()
                .get::<dhttp::LocalAuthority>()
                .ok_or(Error::MissingHandshake)?
        };
        let actual = endpoint.local_authority()?;
        let local_ski =
            dhttp_home::certificate::extract_dhttp_subject_key_identifier(local.certificates())
                .map_err(|_| Error::Denied)?;
        let actual_ski =
            dhttp_home::certificate::extract_dhttp_subject_key_identifier(actual.certificates())
                .map_err(|_| Error::Denied)?;
        if local.name() != actual.name() || local_ski.owner_hash() != actual_ski.owner_hash() {
            return Err(Error::Denied);
        }
        if request.headers().contains_key(header::TRAILER) {
            return Err(Error::BadRequest(
                "DHTTP request trailers are not supported".into(),
            ));
        }

        let (uri, authority) = outbound_uri(request.uri())?;
        if request.headers().contains_key("pishoo-message-delegation") {
            return Err(Error::Denied);
        }
        let represented = request
            .headers()
            .get(signatures::AS)
            .map(|v| v.to_str().map_err(|_| Error::Denied))
            .transpose()?
            .map(str::to_owned);
        let verified = request
            .extensions()
            .get::<signatures::Verified>()
            .map(|fact| fact.0.clone());
        let nested = verified
            .as_ref()
            .is_some_and(|proof| proof["represented"] == endpoint.name());
        let signed = represented.is_some() || nested;
        let profile = request.extensions().get::<IdentityProfile>().cloned();
        let (mut parts, mut body) = request.into_parts();
        parts.uri = uri;
        clean_hop_headers(&mut parts.headers);
        parts.headers.insert(
            header::HOST,
            authority
                .parse()
                .map_err(|_| Error::BadRequest("invalid DHTTP target".into()))?,
        );
        let mut proof = None;
        let mut bound = None;
        if signed {
            let profile = profile.as_ref().ok_or(Error::Denied)?;
            let target = authority.split(':').next().ok_or(Error::Denied)?;
            let owner = endpoint.local_authority()?;
            let owner_subject = agents::subject(&owner)?;
            if let Some(intent) = &represented {
                let visitor = parts
                    .extensions
                    .get::<access_control::Visitor>()
                    .ok_or(Error::Denied)?;
                if visitor.name() != owner.name()
                    || visitor.subject_id().as_bytes() != owner_subject.as_bytes()
                    || dhttp_home::normalize_name(intent).as_deref() != Some(target)
                    || parts
                        .extensions
                        .get::<std::sync::Arc<crate::sandbox::Lib>>()
                        .is_some()
                {
                    return Err(Error::Denied);
                }
            }
            let subject = agents::bound_contact(&agents::database(profile)?, target)?;
            let pin = dhttp_home::certificate::OwnerHash::try_from(subject.as_str())
                .map_err(|_| Error::Denied)?;
            // An older host may route the original method without understanding its intent.
            let probe = endpoint
                .get(
                    format!("https://{authority}/std/acl/permissions")
                        .parse()
                        .map_err(|_| Error::Denied)?,
                )
                .expect_remote_owner_hash(pin.clone())
                .await?;
            if !probe.status().is_success()
                || probe
                    .headers()
                    .get("pishoo-http-signatures")
                    .is_none_or(|v| v != "1")
            {
                return Err(Error::BadRequest(
                    "target does not support signed requests".into(),
                ));
            }
            bound = Some(pin);
            let bytes = axum::body::to_bytes(body, 20 * 1024 * 1024)
                .await
                .map_err(|_| Error::BadRequest("invalid signed request body".into()))?;
            parts.headers.remove(header::ORIGIN);
            parts.headers.remove("sec-fetch-site");
            proof = Some(signatures::sign(
                profile,
                &endpoint,
                &mut parts,
                &bytes,
                represented.as_ref().map(|_| (target, subject.as_str())),
                verified.as_ref().and_then(|v| v["request_id"].as_str()),
            )?);
            body = AxumBody::from(bytes);
        } else {
            signatures::clear(&mut parts.headers);
        }
        parts.extensions.clear();
        let outbound = Request::from_parts(parts, dhttp::WndBuf::new(64 * 1024));
        let mut exchange = endpoint.from_request(outbound);
        if let Some(pin) = bound {
            exchange = exchange.expect_remote_owner_hash(pin);
        } else if authority.split(':').next() == Some(endpoint.name()) {
            let local = endpoint.local_authority()?;
            let ski =
                dhttp_home::certificate::extract_dhttp_subject_key_identifier(local.certificates())
                    .map_err(|_| Error::Denied)?;
            exchange = exchange.expect_remote_owner_hash(ski.owner_hash().clone());
        }
        let (mut writer, response) = exchange.await?;
        let upload = scopeguard::guard(
            tokio::spawn(async move {
                if let Err(error) = upload_body(body, &mut writer).await {
                    // Dropping the unfinished RequestWriter resets the upstream
                    // request; do not treat unsupported trailers as a clean EOF.
                    tracing::warn!(%error, "DHTTP proxy upload failed");
                }
            }),
            |task| task.abort(),
        );
        let mut response = response.await?;
        // The two stream directions remain independent after response delivery.
        drop(scopeguard::ScopeGuard::into_inner(upload));
        if let (Some(proof), Some(profile)) = (proof, profile) {
            signatures::receipt(&profile, "out", &proof, response.status())?;
        }
        clean_hop_headers(response.headers_mut());
        if matches!(response.status().as_u16(), 202 | 400) {
            let hops = response
                .headers()
                .get("pishoo-review-hops")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(0)
                .saturating_add(1);
            response
                .headers_mut()
                .insert("pishoo-review-hops", hops.into());
        }
        Ok(response.map(AxumBody::new))
    }
    .await;
    result.unwrap_or_else(reject)
}

async fn upload_body(
    mut body: AxumBody,
    writer: &mut (impl AsyncWrite + Unpin + Send),
) -> Result<()> {
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| Error::Io(std::io::Error::other(error)))?;
        match frame.into_data() {
            Ok(data) => writer.write_all(&data).await?,
            Err(_) => {
                return Err(Error::BadRequest(
                    "DHTTP request trailers are not supported".into(),
                ));
            }
        }
    }
    writer.shutdown().await?;
    Ok(())
}

pub(super) fn target_authority(target: &str) -> Result<String> {
    let (name, sequence) = match target.split_once(':') {
        Some((name, sequence)) => (name, Some(sequence)),
        None => (target, None),
    };
    let name = dhttp_home::normalize_name(name)
        .ok_or_else(|| Error::BadRequest("invalid DHTTP target".into()))?;
    Ok(match sequence {
        Some(sequence) => {
            let number = sequence
                .parse::<u64>()
                .map_err(|_| Error::BadRequest("invalid DHTTP target sequence".into()))?;
            dhttp_home::certificate::CertificateSequence::try_from(number)
                .map_err(|_| Error::BadRequest("invalid DHTTP target sequence".into()))?;
            format!("{name}:{number}")
        }
        None => name,
    })
}

fn outbound_uri(uri: &Uri) -> Result<(Uri, String)> {
    let path = uri
        .path()
        .strip_prefix(DHTTP_PREFIX)
        .ok_or(Error::RouteNotFound)?;
    let (target, suffix) = path.split_once('/').unwrap_or((path, ""));
    let authority = target_authority(target)?;
    let path = super::resource::canonical(&format!("/{suffix}"))?;
    let path = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path,
    };
    let uri = format!("https://{authority}{path}")
        .parse()
        .map_err(|_| Error::BadRequest("invalid DHTTP target URI".into()))?;
    Ok((uri, authority))
}

#[cfg(test)]
#[path = "../../tests/unit/routes/outbound/tests.rs"]
mod tests;
