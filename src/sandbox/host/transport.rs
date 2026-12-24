//! Ordinary transport. The WASI adapter supplies a fresh grant per request.
//! The pool never follows a Location, retries a request, or resolves a URI.
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use http::{Request, Response, StatusCode, uri::Scheme};
use http_body_util::{BodyExt, StreamBody};
use tokio::time::{Instant, timeout, timeout_at};
use wasmtime_wasi_http::{Error, RequestOptions, Result, WasiBody};

use super::{
    bindings::pishoo::host::identity::Caller,
    credentials::{self, Prepared},
    dial,
    target::Origin,
};
use crate::sandbox::permissions::{Grant, Source};
use Error::HttpRequestDenied as Denied;
use connection::{Checkout, Connection};

mod connection;
mod fields;
pub(in crate::sandbox) mod http2;
mod limits;

struct Key {
    // Source is immutable and owned by exactly one loaded Lib. Comparing the
    // live Arc also separates reloads of identical bytes and equal names in
    // different identity homes, beyond publisher/channel/version/build.
    source: Arc<Source>,
    subject: String,
    origin: Origin,
    policy_id: Option<i64>,
    policy: Vec<u8>,
    material: Option<Arc<Prepared>>,
}

impl Key {
    fn same_target(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.source, &other.source)
            && self.subject == other.subject
            && self.origin == other.origin
            && self.policy_id == other.policy_id
    }

    fn matches(&self, other: &Self) -> bool {
        self.same_target(other) && self.policy == other.policy && self.material == other.material
    }

    fn prepare(grant: &Grant, caller: &Caller, request: &Request<WasiBody>) -> Result<Self> {
        grant.recheck()?;
        if grant.http2_only && grant.origin.scheme != Scheme::HTTPS {
            return Err(Error::HttpProtocolError);
        }
        let checked = &grant.checked;
        let material = grant
            .selection()
            .map(|selection| {
                selection
                    .prepare(caller, checked.method(), checked.path(), request.headers())
                    .map(Arc::new)
                    .map_err(|_| Denied)
            })
            .transpose()?;
        Ok(Self {
            source: grant.source.clone(),
            subject: grant.subject.clone(),
            origin: grant.origin.clone(),
            policy_id: grant.policy_id,
            policy: grant.policy_key().to_owned(),
            material,
        })
    }
}

#[derive(Default)]
pub(in crate::sandbox) struct Pool {
    connections: Mutex<VecDeque<Connection>>,
    slots: limits::Slots,
}

impl Pool {
    /// Remove idle senders for this identity's rotated policy. Drivers of
    /// active streams remain attached to the original revocation token.
    pub(in crate::sandbox) fn retire_policy(&self, source: &Source, policy_id: i64) {
        self.connections.lock().unwrap().retain(|connection| {
            let key = &connection.key;
            key.source.profile.path() != source.profile.path() || key.policy_id != Some(policy_id)
        });
    }

    fn take(&self, key: &Key) -> Option<Connection> {
        let mut pool = self.connections.lock().unwrap();
        // Remove stale credential snapshots. Dropping just the sender allows
        // existing streams to drain. Explicit revocation stops the driver.
        pool.retain(|entry| {
            entry.alive() && (!entry.key.same_target(key) || entry.key.matches(key))
        });
        let index = pool
            .iter()
            .rposition(|entry| entry.key.matches(key) && entry.available())?;
        pool.remove(index)
    }

    fn keep(&self, connection: Connection) {
        const MAX_ENTRIES: usize = 64;
        let mut pool = self.connections.lock().unwrap();
        if pool.len() >= MAX_ENTRIES {
            pool.pop_front();
        }
        pool.push_back(connection);
    }

    pub(in crate::sandbox) async fn send(
        &self,
        grant: &Grant,
        caller: &Caller,
        mut request: Request<WasiBody>,
        resolver: &impl dial::Resolver,
        options: RequestOptions,
    ) -> Result<Response<WasiBody>> {
        let framing = fields::validate_request(grant, &mut request)?;
        let key = Key::prepare(grant, caller, &request)?;
        if let Some(p) = &key.material {
            p.check_fields(&framing.announced).map_err(|_| Denied)?;
        }
        let connect = limit(grant.limits[0], options.connect_timeout, 10);
        let first = limit(grant.limits[1], options.first_byte_timeout, 30);
        let revoked = grant.cancelled.clone();
        let exchange = async {
            // Exclusive checkout until a stream has been assigned. An
            // interrupted DNS refresh cannot return its sender to the pool.
            let deadline = Instant::now()
                .checked_add(connect)
                .ok_or(Error::ConfigurationError)?;
            let mut connection = timeout_at(deadline, async {
                let candidates = if let Some(mut cached) = self.take(&key) {
                    match cached.checkout(grant, resolver, deadline).await? {
                        Checkout::Ready => return Ok(cached),
                        Checkout::Redial(approved) => {
                            // Drop only the stale sender. Existing HTTP/2
                            // streams retain their driver until they drain.
                            drop(cached);
                            grant.recheck()?;
                            approved
                        }
                    }
                } else {
                    None
                };
                Connection::open(grant, caller, key, resolver, deadline, candidates).await
            })
            .await
            .map_err(|_| Error::ConnectionTimeout)??;
            let pending = {
                let _lock = grant.recheck_for_dispatch()?;
                let pending = connection.dispatch(grant, caller, request, framing)?;
                // Rotation can evict this sender as soon as the lock drops.
                self.keep(connection);
                pending
            };
            timeout(first, pending)
                .await
                .map_err(|_| Error::HttpResponseTimeout)?
        };
        let response = tokio::select! {
            biased;
            _ = revoked.cancelled() => return Err(Denied),
            result = exchange => result?,
        };
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return Err(Error::HttpUpgradeFailed);
        }
        let (mut parts, mut body) = response.into_parts();
        fields::response(&mut parts.headers);
        parts.extensions.clear();
        let frames = async_stream::try_stream! {
            loop {
                let next = tokio::select! {
                    biased;
                    _ = revoked.cancelled() => Some(Err(Denied)),
                    frame = body.frame() => frame,
                };
                let Some(frame) = next else { break };
                let mut frame = frame?;
                if let Some(fields) = frame.trailers_mut() {
                    fields::response(fields);
                }
                yield frame;
            }
        };
        Ok(Response::from_parts(
            parts,
            StreamBody::new(Box::pin(frames)).boxed_unsync(),
        ))
    }
}

fn limit(configured: Option<i64>, requested: Option<Duration>, default_seconds: u64) -> Duration {
    let budget = configured
        .map(|ms| Duration::from_millis(ms as u64))
        .unwrap_or(Duration::from_secs(default_seconds));
    requested.unwrap_or(budget).min(budget)
}
