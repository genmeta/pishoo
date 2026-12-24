use axum::{body::Body as AxumBody, response::Response};
use dhttp_identity::certificate::OwnerHash;
use http::{Request, Uri, header};
use http_body_util::{BodyExt, StreamBody};

use super::{DHTTP_PREFIX, agents, proxy::clean_hop_headers, reject, signatures};
use crate::{Error, Result, identity::IdentityProfile};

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
        let actual = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
        let local_ski =
            dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
                .map_err(|_| Error::Denied)?;
        let actual_ski =
            dhttp_identity::identity::extract_dhttp_subject_key_identifier(actual.certificates())
                .map_err(|_| Error::Denied)?;
        if local.name() != actual.name() || local_ski.owner_hash() != actual_ski.owner_hash() {
            return Err(Error::Denied);
        }
        if request.headers().contains_key(header::TRAILER) {
            return Err(Error::BadRequest(
                "DHTTP request trailers are not supported".into(),
            ));
        }

        let (uri, authority) = forward_target(&endpoint, &request)?;
        if request.headers().contains_key("pishoo-message-delegation") {
            return Err(Error::Denied);
        }
        let represented = signatures::header(request.headers(), signatures::AS)?.map(str::to_owned);
        let verified = request
            .extensions()
            .get::<signatures::Verified>()
            .map(|fact| fact.0.clone());
        let nested = verified
            .as_ref()
            .is_some_and(|proof| proof["represented"] == actual.name());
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
            let owner = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
            let owner_subject = agents::subject(&owner)?;
            if let Some(intent) = &represented {
                let visitor = parts
                    .extensions
                    .get::<access_control::Visitor>()
                    .ok_or(Error::Denied)?;
                if visitor.name() != owner.name()
                    || visitor.subject_id().as_str() != owner_subject
                    || crate::identity::normalize_name(intent).as_deref() != Some(target)
                    || parts
                        .extensions
                        .get::<std::sync::Arc<crate::sandbox::Lib>>()
                        .is_some()
                {
                    return Err(Error::Denied);
                }
            }
            let subject = agents::bound_contact(&agents::database(profile)?, target)?;
            let pin = dhttp_identity::certificate::OwnerHash::try_from(subject.as_str())
                .map_err(|_| Error::Denied)?;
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
        let bound = bound.or_else(|| {
            (parts.uri.host() == endpoint.name()).then(|| actual_ski.owner_hash().clone())
        });
        set_target_subject(&mut parts, profile.as_ref(), bound)?;
        let outbound = Request::from_parts(parts, StreamBody::new(request_frames(body)));
        let (sending, response) = endpoint.exchange(outbound).await?;
        let upload = scopeguard::guard(
            tokio::spawn(async move {
                if let Err(error) = sending.await {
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
        response.extensions_mut().insert(super::Upstream);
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

fn set_target_subject(
    parts: &mut http::request::Parts,
    profile: Option<&IdentityProfile>,
    bound: Option<OwnerHash>,
) -> Result<()> {
    let target = parts.uri.host().ok_or(Error::Denied)?;
    let bound = match (bound, profile) {
        (None, Some(profile)) => crate::contact::bound_subject(profile, target)?
            .as_deref()
            .map(OwnerHash::try_from)
            .transpose()
            .map_err(|_| Error::Denied)?,
        (bound, _) => bound,
    };
    parts.extensions.clear();
    if let Some(bound) = bound {
        parts.extensions.insert(bound);
    }
    Ok(())
}

fn request_frames(
    mut body: AxumBody,
) -> impl futures::Stream<Item = std::io::Result<http_body::Frame<bytes::Bytes>>> {
    async_stream::try_stream! {
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(std::io::Error::other)?;
            let data = frame.into_data().map_err(|_| std::io::Error::new(
                std::io::ErrorKind::InvalidData, "DHTTP request trailers are not supported"
            ))?;
            yield http_body::Frame::data(data);
        }
    }
}

pub(super) fn target_authority(target: &str) -> Result<String> {
    let (name, sequence) = match target.split_once(':') {
        Some((name, sequence)) => (name, Some(sequence)),
        None => (target, None),
    };
    let name = crate::identity::normalize_name(name)
        .ok_or_else(|| Error::BadRequest("invalid DHTTP target".into()))?;
    Ok(match sequence {
        Some(sequence) => {
            let number = sequence
                .parse::<u64>()
                .map_err(|_| Error::BadRequest("invalid DHTTP target sequence".into()))?;
            dhttp_identity::certificate::CertificateSequence::try_from(number)
                .map_err(|_| Error::BadRequest("invalid DHTTP target sequence".into()))?;
            format!("{name}:{number}")
        }
        None => name,
    })
}

// A fresh handshake back to this identity would turn an ACL-authorized
// visitor or Lib into the direct Owner and erase the service boundary.
// Check the canonical name independently of any certificate sequence.
fn forward_target(
    endpoint: &dhttp::Endpoint,
    request: &Request<AxumBody>,
) -> Result<(Uri, String)> {
    let (uri, authority) = outbound_uri(request.uri())?;
    if uri.host() == endpoint.name() {
        if request.headers().contains_key(signatures::AS) {
            return Err(Error::Denied);
        }
        require_direct_owner(endpoint, request)?;
    }
    Ok((uri, authority))
}

fn require_direct_owner(endpoint: &dhttp::Endpoint, request: &Request<AxumBody>) -> Result<()> {
    if request
        .extensions()
        .get::<std::sync::Arc<crate::sandbox::Lib>>()
        .is_some()
        || request
            .extensions()
            .get::<signatures::Verified>()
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
    super::require_owner(endpoint, request.extensions().get())?;
    let subject = agents::subject(local)?;
    let peer =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(remote.certificates())
            .map_err(|_| Error::Denied)?;
    if remote.name() != local.name()
        || peer.owner_hash().as_str() != subject
        || endpoint.name() != Some(local.name())
    {
        return Err(Error::Denied);
    }
    Ok(())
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
