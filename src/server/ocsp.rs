//! Startup and renewal policy for the shared DHTTP OCSP implementation.
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use dhttp::ocsp::{cache_atomic, expiry as ocsp_expiry, fetch_with_roots};
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;

use crate::{Error, Result, identity::IdentityProfile};

pub(super) const OCSP_PERIOD: Duration = Duration::from_secs(72 * 60 * 60);
const OCSP_RETRY: Duration = Duration::from_secs(20 * 60);
const WALL_CLOCK_CHECK: Duration = Duration::from_secs(60);

pub(super) fn spawn_renewal(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    key: Arc<qtls::PrivateKeyDer<'static>>,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(tokio::spawn(async move {
        renewal_loop(profile.name(), SystemTime::now, || {
            renew_ocsp(&profile, &endpoint, &key)
        })
        .await;
    }))
}

async fn renewal_loop<F: Future<Output = Result<()>>>(
    name: &str,
    now: impl Fn() -> SystemTime,
    mut renew: impl FnMut() -> F,
) {
    let mut delay = OCSP_PERIOD;
    loop {
        wait_for_renewal(delay, &now).await;
        delay = match renew().await {
            Ok(()) => {
                tracing::info!(identity = name, "OCSP refreshed");
                OCSP_PERIOD
            }
            Err(error) => {
                tracing::warn!(identity = name, %error, "OCSP refresh failed");
                OCSP_RETRY
            }
        };
    }
}

async fn wait_for_renewal(delay: Duration, now: impl Fn() -> SystemTime) {
    let deadline = now() + delay;
    let timer = Instant::now() + delay;
    loop {
        // The wall clock advances during suspend; the monotonic limit also
        // bounds the wait if the wall clock moves backward.
        let remaining = deadline
            .duration_since(now())
            .unwrap_or_default()
            .min(timer.saturating_duration_since(Instant::now()));
        if remaining.is_zero() {
            return;
        }
        tokio::time::sleep(remaining.min(WALL_CLOCK_CHECK)).await;
    }
}

pub(crate) fn cache_ocsp(profile: &IdentityProfile, response: &[u8]) -> Result<()> {
    cache_atomic(profile, response)?;
    if rustix::process::geteuid().is_root() {
        use rustix::fs::{Mode, OFlags, open};

        let cache = std::fs::File::from(
            open(
                profile.ocsp_path(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(std::io::Error::from)?,
        );
        crate::fs::inherit_owner(&cache, &profile.path().symlink_metadata()?)?;
    }
    Ok(())
}

pub(crate) async fn fetch_ocsp(certificates: &[dhttp::CertificateDer<'_>]) -> Result<Vec<u8>> {
    fetch_with_roots(certificates, &[])
        .await
        .map_err(|error| Error::InvalidIdentity(error.to_string()))
}

pub(super) fn fresh_for_startup(
    response: &[u8],
    certificates: &[dhttp::CertificateDer<'_>],
    now: qtls::UnixTime,
) -> bool {
    ocsp_expiry(response, certificates, now).is_ok_and(|expiry| {
        expiry.saturating_sub(std::time::Duration::from_secs(now.as_secs())) > OCSP_PERIOD
    })
}

pub(super) async fn renew_ocsp(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    key: &qtls::PrivateKeyDer<'static>,
) -> Result<()> {
    // Renew the loaded certificate's proof; certificate/key rotation still requires restart.
    let authority = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
    let cached = profile.load_ocsp().await.ok();
    let now = qtls::UnixTime::now();
    let mut response = authority.ocsp();
    let mut expiry = ocsp_expiry(response, authority.certificates(), now).ok();
    // Keep the longest still-valid proof, including a cache updated outside this process.
    // Prefer existing bytes on ties so an equal lifetime does not replace the cache.
    if let Some(existing) = cached.as_deref()
        && let Ok(existing_expiry) = ocsp_expiry(existing, authority.certificates(), now)
        && expiry.is_none_or(|expiry| existing_expiry >= expiry)
    {
        response = existing;
        expiry = Some(existing_expiry);
    }
    // Leave a full 72-hour renewal window after the next periodic check.
    let fetched = if expiry.is_some_and(|expiry| {
        expiry.saturating_sub(Duration::from_secs(now.as_secs())) > OCSP_PERIOD * 2
    }) {
        None
    } else {
        Some(fetch_ocsp(authority.certificates()).await?)
    };
    if let Some(fetched) = fetched.as_deref() {
        let fetched_expiry = ocsp_expiry(fetched, authority.certificates(), qtls::UnixTime::now())?;
        if expiry.is_none_or(|expiry| fetched_expiry > expiry) {
            response = fetched;
        }
    }
    if cached.as_deref() != Some(response) {
        cache_ocsp(profile, response)?;
    }
    if authority.ocsp() != response {
        let replacement = profile.endpoint_with_credentials(
            authority.certificates().to_vec(),
            key.clone_key(),
            response.to_vec(),
        )?;
        endpoint.replace_identity(replacement.identity().ok_or(Error::MissingHandshake)?)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/server/tests/ocsp_schedule.rs"]
mod schedule_tests;
