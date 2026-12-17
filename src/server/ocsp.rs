//! Startup and renewal policy for the shared DHTTP OCSP implementation.
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use der::Decode;
use dhttp::ocsp::{cache_atomic, fetch_with_roots};
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;

use crate::{Error, Result, identity::IdentityProfile};

const MAX_RENEWAL_AGE: Duration = Duration::from_secs(72 * 60 * 60);
const WALL_CLOCK_CHECK: Duration = Duration::from_secs(60);
const RETRY_SECONDS: [u64; 5] = [10, 30, 60, 120, 300];

#[derive(Clone, Copy)]
pub(super) struct OcspRetry {
    pub(super) due: Instant,
    step: usize,
}

impl OcspRetry {
    pub(super) fn next(previous: Option<Self>) -> Self {
        let step = previous.map_or(0, |retry| (retry.step + 1).min(RETRY_SECONDS.len() - 1));
        Self {
            due: Instant::now() + Duration::from_secs(RETRY_SECONDS[step]),
            step,
        }
    }

    pub(super) fn delay(&self) -> Duration {
        Duration::from_secs(RETRY_SECONDS[self.step])
    }
}

// DHTTP also reports local credential errors through fetch_with_roots.
// A retry needs an issuer, an unexpired leaf and an OCSP responder.
pub(super) fn can_retry_startup(certificates: &[dhttp::CertificateDer<'_>]) -> bool {
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    let [leaf, _, ..] = certificates else {
        return false;
    };
    let Ok((_, leaf)) = x509_parser::parse_x509_certificate(leaf.as_ref()) else {
        return false;
    };
    leaf.validity().not_after.timestamp() >= chrono::Utc::now().timestamp()
        && leaf.extensions().iter().any(|extension| {
            let ParsedExtension::AuthorityInfoAccess(aia) = extension.parsed_extension() else {
                return false;
            };
            aia.accessdescs.iter().any(|access| {
                access.access_method == x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP
                    && matches!(access.access_location, GeneralName::URI(_))
            })
        })
}

pub(super) fn spawn_renewal(
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    key: Arc<qtls::PrivateKeyDer<'static>>,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(tokio::spawn(async move {
        renewal_loop(profile.name(), SystemTime::now, |now| {
            renew_ocsp(&profile, &endpoint, &key, now)
        })
        .await;
    }))
}

async fn renewal_loop<F: Future<Output = Result<SystemTime>>>(
    name: &str,
    now: impl Fn() -> SystemTime,
    mut renew: impl FnMut(SystemTime) -> F,
) {
    let mut retry = None;
    loop {
        // Inspect the loaded staple immediately, including after a restart.
        match renew(now()).await {
            Ok(deadline) => {
                retry = None;
                wait_for_renewal(deadline, &now).await;
            }
            Err(error) => {
                let next = OcspRetry::next(retry);
                tracing::warn!(identity = name, %error, retry_seconds = next.delay().as_secs(), "OCSP refresh failed");
                retry = Some(next);
                tokio::select! {
                    _ = wait_for_renewal(now() + next.delay(), &now) => {}
                    _ = network_recovered() => {}
                }
            }
        };
    }
}

async fn wait_for_renewal(deadline: SystemTime, now: impl Fn() -> SystemTime) {
    let timer = Instant::now() + deadline.duration_since(now()).unwrap_or_default();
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

// Only interrupt a retry when a new non-loopback binding appears. Losing a
// binding or shutting down the network must not trigger a burst of requests.
pub(super) async fn network_recovered() {
    match dhttp::watch_bindings() {
        Ok(bindings) => wait_for_binding(bindings).await,
        Err(_) => std::future::pending().await,
    }
}

async fn wait_for_binding(
    mut bindings: tokio::sync::watch::Receiver<Arc<[dhttp::NetworkBinding]>>,
) {
    let mut previous = bindings.borrow_and_update().clone();
    while bindings.changed().await.is_ok() {
        let current = bindings.borrow_and_update().clone();
        if current
            .iter()
            .any(|binding| !binding.address.ip().is_loopback() && !previous.contains(binding))
        {
            return;
        }
        previous = current;
    }
    std::future::pending().await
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

#[derive(Clone, Copy, Debug)]
struct Schedule {
    renew_at: SystemTime,
    expires_at: SystemTime,
}

impl Schedule {
    fn new(this_update: Duration, next_update: Duration) -> Self {
        let lifetime = next_update.saturating_sub(this_update);
        Self {
            renew_at: SystemTime::UNIX_EPOCH + this_update + (lifetime / 2).min(MAX_RENEWAL_AGE),
            expires_at: SystemTime::UNIX_EPOCH + next_update,
        }
    }

    fn verified(
        response: &[u8],
        certificates: &[dhttp::CertificateDer<'_>],
        now: qtls::UnixTime,
    ) -> Result<Self> {
        // qtls owns validation. Read both timestamps from the same leaf entry
        // it verified, never from an unrelated response in the staple.
        qtls::validate_ocsp(response, certificates, now)
            .map_err(|error| Error::InvalidIdentity(error.to_string()))?;
        let invalid = || Error::InvalidIdentity("invalid OCSP validity window".into());
        let leaf = x509_cert::Certificate::from_der(certificates.first().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let bytes = x509_ocsp::OcspResponse::from_der(response)
            .map_err(|_| invalid())?
            .response_bytes
            .ok_or_else(invalid)?;
        let basic = x509_ocsp::BasicOcspResponse::from_der(bytes.response.as_bytes())
            .map_err(|_| invalid())?;
        let single = basic
            .tbs_response_data
            .responses
            .iter()
            .find(|single| single.cert_id.serial_number == leaf.tbs_certificate.serial_number)
            .ok_or_else(invalid)?;
        Ok(Self::new(
            single.this_update.0.to_unix_duration(),
            single.next_update.ok_or_else(invalid)?.0.to_unix_duration(),
        ))
    }
}

pub(super) async fn renew_ocsp(
    profile: &IdentityProfile,
    endpoint: &dhttp::Endpoint,
    key: &qtls::PrivateKeyDer<'static>,
    now: SystemTime,
) -> Result<SystemTime> {
    // Renew the loaded certificate's proof; certificate/key rotation still requires restart.
    let authority = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
    let certs = authority.certificates();
    let cached = profile.load_ocsp().await.ok();
    let at = qtls::UnixTime::since_unix_epoch(
        now.duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default(),
    );
    let live = Schedule::verified(authority.ocsp(), certs, at).ok();
    let cache_differs = cached.as_deref() != Some(authority.ocsp());

    // Install a longer proof supplied on disk even if the responder is offline.
    // If it too is due, the loop will immediately check the new proof.
    let (response, schedule) = if cache_differs
        && let Some(bytes) = cached
        && let Ok(disk) = Schedule::verified(&bytes, certs, at)
        && live.is_none_or(|live| disk.expires_at > live.expires_at)
    {
        (bytes, disk)
    } else if let Some(live) = live
        && now < live.renew_at
    {
        if cache_differs {
            cache_ocsp(profile, authority.ocsp())?;
        }
        return Ok(live.renew_at);
    } else {
        let fetched = fetch_ocsp(certs).await?;
        let schedule = Schedule::verified(&fetched, certs, qtls::UnixTime::now())?;
        if live.is_some_and(|live| schedule.expires_at <= live.expires_at) {
            return Err(Error::InvalidIdentity(
                "OCSP response did not extend nextUpdate".into(),
            ));
        }
        cache_ocsp(profile, &fetched)?;
        (fetched, schedule)
    };
    let replacement =
        profile.endpoint_with_credentials(certs.to_vec(), key.clone_key(), response)?;
    endpoint.replace_identity(replacement.identity().ok_or(Error::MissingHandshake)?)?;
    tracing::info!(identity = profile.name(), renew_at = ?schedule.renew_at, "OCSP refreshed");
    Ok(schedule.renew_at)
}

#[cfg(test)]
#[path = "../../tests/unit/server/tests/ocsp_schedule.rs"]
mod schedule_tests;
