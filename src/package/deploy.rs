//! Install or remove a development release with a method-specific grant.
use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{
    Json,
    body::Body,
    response::{IntoResponse, Response},
};
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use jade_waz::archive::{WAZ_LIMIT, read_v2, waz_manifest};
use sha2::{Digest, Sha256};

use super::{Sandbox, format, signing, store};
use crate::{Error, Result, identity::IdentityProfile};
use jade_waz::deploy::{BATCH_TYPE, split};

pub(crate) const DEPLOY_PATH: &str = "/std/sys/deploy";

pub(super) async fn receive(
    profile: IdentityProfile,
    endpoint: &dhttp::Endpoint,
    sandbox: Arc<RwLock<Sandbox>>,
    request: Request<Body>,
) -> Result<Response> {
    let caller = request
        .extensions()
        .get::<access_control::Visitor>()
        .ok_or(Error::Denied)?
        .name()
        .to_owned();
    if sandbox.read().unwrap().tasks.is_closed() {
        return Err(Error::Denied);
    }
    let headers = request.headers();
    if request.uri().query().is_some()
        || headers.contains_key(header::TRAILER)
        || headers.contains_key("expected-package-id")
    {
        return Err(Error::BadRequest(
            "unexpected deployment query, precondition or trailers".into(),
        ));
    }
    if headers.get_all(header::CONTENT_TYPE).iter().count() != 1
        || headers.contains_key(header::CONTENT_ENCODING)
    {
        return Ok(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response());
    }
    let mime = headers[header::CONTENT_TYPE].as_bytes();
    let batch = mime.eq_ignore_ascii_case(BATCH_TYPE.as_bytes());
    let undeploy = request.method() == http::Method::DELETE;
    let limit = match *request.method() {
        http::Method::DELETE if mime.eq_ignore_ascii_case(b"application/json") => 4096,
        http::Method::POST if batch || mime.eq_ignore_ascii_case(b"application/zip") => WAZ_LIMIT,
        _ => return Ok(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response()),
    };
    let too_large = || signing::policy("package_too_large", StatusCode::PAYLOAD_TOO_LARGE);
    let bad_length = || Error::BadRequest("invalid deployment Content-Length".into());
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let length = lengths
        .next()
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(bad_length)
        })
        .transpose()?;
    if lengths.next().is_some() {
        return Err(bad_length());
    }
    if length.is_some_and(|size| size > limit) {
        return Err(too_large());
    }
    let bytes = tokio::time::timeout(Duration::from_secs(120), async {
        let mut body = request.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let data = frame
                .map_err(|_| Error::BadRequest("incomplete deployment body".into()))?
                .into_data()
                .map_err(|_| Error::BadRequest("deployment trailers are unsupported".into()))?;
            if data.len() > limit - bytes.len() {
                return Err(too_large());
            }
            bytes.extend_from_slice(&data);
        }
        if length.is_some_and(|size| size != bytes.len()) {
            return Err(bad_length());
        }
        Ok(bytes)
    })
    .await
    .map_err(|_| Error::Deadline)??;
    if undeploy {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Undeploy {
            id: String,
            version: String,
        }
        let Undeploy { id, version } = serde_json::from_slice(&bytes)
            .map_err(|_| Error::BadRequest("invalid undeploy request".into()))?;
        super::valid_id(&id)?;
        if super::package_name(&id) == id || !super::release_version(&version) {
            return Err(Error::BadRequest(
                "expected a full package ID and release version".into(),
            ));
        }
        let receipt =
            serde_json::json!({"id":id, "version":version, "removed":true, "data_retained":true});
        super::remove_packages(
            profile,
            sandbox,
            super::releases::Removal::Development { id, version },
        )
        .await?;
        return Ok(Json(receipt).into_response());
    }
    let (packages, receipt) =
        tokio::task::spawn_blocking(move || parse(&bytes, batch, &caller)).await??;
    store::deploy(&profile, endpoint, &sandbox, packages).await?;
    Ok(Json(receipt).into_response())
}

fn parse(
    bytes: &[u8],
    batch: bool,
    caller: &str,
) -> Result<(Vec<store::Release>, serde_json::Value)> {
    let archives = if batch {
        split(bytes).map_err(|e| Error::BadRequest(e.into()))?
    } else {
        vec![bytes]
    };
    let mut packages = Vec::with_capacity(archives.len());
    let mut names = std::collections::BTreeMap::new();
    let mut remaining = WAZ_LIMIT;
    for (index, waz) in archives.iter().enumerate() {
        let files = read_v2(waz).map_err(|e| Error::InvalidComponent(e.to_string()))?;
        remaining = remaining
            .checked_sub(files.values().map(Vec::len).sum())
            .ok_or_else(|| signing::policy("package_too_large", StatusCode::PAYLOAD_TOO_LARGE))?;
        if waz_manifest(&files)
            .map_err(|e| Error::InvalidComponent(e.to_string()))?
            .get("signature")
            .is_some()
        {
            return Err(signing::policy(
                "unsigned_build_required",
                StatusCode::UNPROCESSABLE_ENTITY,
            ));
        }
        let (mut manifest, api) = format::validate_contents(&files)?;
        // Record the actual archive digest for every local release, including
        // dependencies. Only a verified store release has a signer fingerprint.
        manifest.release.package_sha256 = Some(format!("{:x}", Sha256::digest(waz)));
        let release = &manifest.release;
        super::check_host(release.display.pishoo_version.as_deref())?;
        // Standard Libs receive host privileges based on publisher identity.
        // An unsigned manifest cannot grant those privileges to another caller.
        if release.has_lib
            && release
                .author
                .as_deref()
                .is_some_and(|author| super::is_standard_author(author) && author != caller)
        {
            return Err(signing::policy(
                "standard_publisher_required",
                StatusCode::FORBIDDEN,
            ));
        }
        if names.insert(release.name.clone(), index).is_some() {
            return Err(Error::BadRequest("duplicate development package".into()));
        }
        packages.push(store::Release::development(
            store::Archive {
                files,
                manifest,
                openapi: api,
            },
            index == 0,
        ));
    }
    // Only the root and its transitive dependencies belong to a deployment.
    // Traverse the submitted manifests independently of Jade and handle cycles.
    let mut pending = vec![0];
    let mut visited = std::collections::HashSet::new();
    while let Some(index) = pending.pop() {
        if !visited.insert(index) {
            continue;
        }
        for edge in &packages[index].registration().dependencies {
            if let Some(&child) = names.get(&edge.name) {
                pending.push(child);
            }
        }
    }
    if visited.len() != packages.len() {
        return Err(Error::BadRequest("unrelated development package".into()));
    }
    let root = packages[0].registration();
    let mut receipt = serde_json::json!({
        "id":root.id, "version":root.version.as_str(),
        "package_sha256":root.package_sha256,
    });
    if batch {
        receipt["batch_sha256"] = format!("{:x}", Sha256::digest(bytes)).into();
    }
    Ok((packages, receipt))
}
