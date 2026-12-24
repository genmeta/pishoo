//! The WASI adapter checks the selected release for every HTTPS request.
//! The pool never follows a Location, retries a request, or resolves a URI.
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use tokio::time::{Instant, timeout, timeout_at};
use wasmtime_wasi_http::{Error, RequestOptions, Result, WasiBody};

use super::{dial, target::Origin, tls};
use crate::sandbox::network::{Destination, Source};
use Error::HttpRequestDenied as Denied;
use connection::{Checkout, Connection};

mod connection;
mod fields;
pub(in crate::sandbox) mod http2;
mod limits;
#[cfg(test)]
pub(in crate::sandbox) use limits::Limits;

struct Key {
    // Source is immutable and owned by exactly one loaded Lib. Comparing the
    // live Arc also separates reloads of identical bytes and equal names in
    // different identity homes, beyond publisher/channel/version/build.
    source: Arc<Source>,
    subject: String,
    origin: Origin,
}

impl Key {
    fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.source, &other.source)
            && self.subject == other.subject
            && self.origin == other.origin
    }
}

#[derive(Default)]
pub(in crate::sandbox) struct Pool {
    connections: Mutex<VecDeque<Connection>>,
    slots: limits::Slots,
    limits: limits::Limits,
    #[cfg(test)]
    fixture: Mutex<Option<testing::Peer>>,
}

#[cfg(test)]
#[path = "../../../tests/unit/sandbox/host/https_peer.rs"]
mod testing;

impl Pool {
    fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        #[cfg(test)]
        if let Some(config) = self.test_config() {
            return Ok(config);
        }
        tls::config()
    }

    fn take(&self, key: &Key) -> Option<Connection> {
        let mut pool = self.connections.lock().unwrap();
        pool.retain(Connection::alive);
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
        destination: &Destination,
        mut request: Request<WasiBody>,
        resolver: &impl dial::Resolver,
        options: RequestOptions,
    ) -> Result<Response<WasiBody>> {
        let framing = fields::validate_request(destination, &mut request)?;
        let key = Key {
            source: destination.source.clone(),
            subject: destination.subject.clone(),
            origin: destination.origin.clone(),
        };
        let connect = limit(options.connect_timeout, Duration::from_secs(10));
        let first = limit(options.first_byte_timeout, self.limits.first_byte);
        let retired = destination.source.retired.clone();
        let exchange = async {
            // Exclusive checkout until a stream has been assigned. An
            // interrupted DNS refresh cannot return its sender to the pool.
            let deadline = Instant::now()
                .checked_add(connect)
                .ok_or(Error::ConfigurationError)?;
            let mut registration = None;
            let mut connection = timeout_at(deadline, async {
                let candidates = if let Some(mut cached) = self.take(&key) {
                    match cached
                        .checkout(destination, resolver, deadline, &mut registration)
                        .await?
                    {
                        Checkout::Ready => return Ok(cached),
                        Checkout::Redial(approved) => {
                            // Drop only the stale sender. Existing HTTP/2
                            // streams retain their driver until they drain.
                            drop(cached);
                            approved
                        }
                    }
                } else {
                    None
                };
                if registration.is_none() {
                    registration = Some(destination.before_lookup().await?);
                }
                Connection::open(
                    destination,
                    key,
                    resolver,
                    deadline,
                    candidates,
                    self.tls_config()?,
                )
                .await
            })
            .await
            .map_err(|_| Error::ConnectionTimeout)??;
            let pending = {
                let _lock = timeout_at(deadline, destination.lock_current(registration))
                    .await
                    .map_err(|_| Error::ConnectionTimeout)??;
                let pending = connection.dispatch(destination, request, framing)?;
                self.keep(connection);
                pending
            };
            timeout(first, pending)
                .await
                .map_err(|_| Error::HttpResponseTimeout)?
        };
        let response = tokio::select! {
            biased;
            _ = retired.cancelled() => return Err(Denied),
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
                    _ = retired.cancelled() => Some(Err(Denied)),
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

fn limit(requested: Option<Duration>, budget: Duration) -> Duration {
    requested.unwrap_or(budget).min(budget)
}
