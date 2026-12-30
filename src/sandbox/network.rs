//! Bind ordinary HTTP and HTTPS to the declarations of the exact loaded release.
use std::{fs::File, sync::Arc};

use http::{Method, uri::PathAndQuery};
use jade_waz::archive::Network;
use rusqlite::OpenFlags;
use rustix::fs::FlockOperation;
use tokio_util::sync::CancellationToken;
use wasmtime_wasi_http::{Error as HttpError, Result as HttpResult};

use super::host::{dial::Checked, target::Origin};
use crate::{
    Error, Result,
    identity::IdentityProfile,
    package::{
        ReleaseBinding, ReleaseOrigin, check_network_release, digest, identity_lock, package_name,
    },
    setup::open_config,
};

pub(super) struct Source {
    pub profile: IdentityProfile,
    id: String,
    pub package: String,
    pub version: String,
    pub channel: &'static str,
    release: ReleaseBinding,
    pub retired: CancellationToken,
}

impl Source {
    pub(super) fn new(
        profile: IdentityProfile,
        id: String,
        version: String,
        release: ReleaseBinding,
        retired: CancellationToken,
    ) -> Result<Arc<Self>> {
        let channel = match &release.origin {
            ReleaseOrigin::Store { publisher, signer } if digest(publisher) && digest(signer) => {
                "store"
            }
            ReleaseOrigin::Development => "development",
            _ => return Err(Error::Denied),
        };
        let package = package_name(&id);
        if package == id
            || !matches!(release.network, Network::V1 { .. })
            || !release.package_sha256.as_deref().is_some_and(digest)
            || !release.component_sha256.as_deref().is_some_and(digest)
        {
            return Err(Error::Denied);
        }
        Ok(Arc::new(Self {
            profile,
            package: package.to_owned(),
            id,
            version,
            channel,
            release,
            retired,
        }))
    }

    pub(super) fn rejection(&self, origin: &str, reason: &'static str) {
        tracing::debug!(
            stage = "egress_policy",
            identity = self.profile.name(),
            package = self.package,
            version = self.version,
            channel = self.channel,
            origin,
            reason,
            "ordinary HTTP request denied"
        );
    }

    pub(super) fn prepare(
        self: &Arc<Self>,
        subject: &str,
        origin: Origin,
        method: &Method,
        resource: &PathAndQuery,
    ) -> HttpResult<Destination> {
        let Network::V1 { domains } = &self.release.network else {
            return Err(HttpError::HttpRequestDenied);
        };
        if self.retired.is_cancelled() || !digest(subject) {
            return Err(HttpError::HttpRequestDenied);
        }
        // Only the declaration check knows whether this exact origin is absent.
        let checked = Checked::new(origin.clone(), method, resource, domains, |origin| {
            self.rejection(origin, "origin_not_declared");
        })?;
        Ok(Destination {
            source: self.clone(),
            subject: subject.to_owned(),
            origin,
            checked,
        })
    }
}

pub(super) struct Destination {
    pub source: Arc<Source>,
    pub subject: String,
    pub origin: Origin,
    pub checked: Checked,
}

// Cold connections and expired DNS answers need a check before resolution.
// Carry only the open read-only handle across network I/O, never a lock or
// transaction. A warm connection goes straight to the dispatch check.
pub(super) struct Registration(rusqlite::Connection);

impl Destination {
    async fn verify<T: Send + 'static>(
        &self,
        previous: Option<Registration>,
        finish: impl FnOnce(Registration, File) -> T + Send + 'static,
    ) -> HttpResult<T> {
        let source = self.source.clone();
        let domain = self.checked.declaration().to_owned();
        tokio::task::spawn_blocking(move || -> Result<T> {
            if source.retired.is_cancelled() {
                return Err(Error::Denied);
            }
            let lock = identity_lock(&source.profile, FlockOperation::LockShared)?;
            let db = match previous {
                Some(db) => db,
                None => Registration(open_config(
                    &source.profile,
                    OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?),
            };
            check_network_release(&db.0, &source.id, &source.version, &source.release, &domain)?;
            Ok(finish(db, lock))
        })
        .await
        .map_err(|_| HttpError::HttpRequestDenied)?
        .map_err(|_| {
            self.source
                .rejection(self.checked.declaration(), "release_check_failed");
            HttpError::HttpRequestDenied
        })
    }

    pub fn before_lookup(&self) -> impl Future<Output = HttpResult<Registration>> {
        self.verify(None, |db, _| db)
    }

    // A concurrent installer may commit during DNS or TLS. Keep the shared
    // identity lock through synchronous dispatch, including across processes.
    pub fn lock_current(
        &self,
        previous: Option<Registration>,
    ) -> impl Future<Output = HttpResult<File>> {
        self.verify(previous, |_, lock| lock)
    }
}
