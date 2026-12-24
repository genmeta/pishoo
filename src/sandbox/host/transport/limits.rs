//! One exchange owns one slot through the response body, including trailers.
//! Use the P2 completion worker for cancellation while the guest isn't reading.
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use http::{Request, Response, header};
use http_body::Body;
use http_body_util::{BodyExt, StreamBody};
use tokio::{
    sync::watch,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use wasmtime_wasi_http::{Error, RequestOptions, Result, WasiBody};

use super::{Caller, Grant, Origin, Pool, Source, dial, fields, limit};
use crate::sandbox::{
    HttpInvocation,
    permissions::{Denial, Host, MAX_LIMITS},
};
use Error::HttpRequestDenied as Denied;

type Completion = Box<dyn Future<Output = Result<()>> + Send>;

#[derive(Clone, Hash, PartialEq, Eq)]
struct Target {
    identity: PathBuf,
    subject: String,
    package: String,
    origin: Origin,
    // Includes the publisher/build scope and binding. Multiple releases
    // sharing the same publisher policy share its concurrency limit.
    policy: Vec<u8>,
}

#[derive(Default, Clone)]
pub(super) struct Slots(Arc<Mutex<HashMap<Target, i64>>>);

struct Permit {
    slots: Slots,
    target: Target,
    // HTTP/1 can have a partially buffered upload inside hyper. Exclusively
    // retain its driver until this exchange finishes or aborts.
    driver: Option<CancellationToken>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(driver) = self.driver.take() {
            driver.cancel();
        }
        let mut slots = self.slots.0.lock().unwrap();
        let count = slots.get_mut(&self.target).unwrap();
        *count -= 1;
        if *count == 0 {
            slots.remove(&self.target);
        }
    }
}

pub(super) struct Exchange {
    permit: Mutex<Option<Permit>>,
    pub stopped: CancellationToken,
    error: Mutex<Option<Error>>,
    write: watch::Sender<Option<Instant>>,
    max_request: u64,
}

impl Slots {
    fn reserve(&self, grant: &Grant) -> Result<Arc<Exchange>> {
        if grant
            .limits
            .iter()
            .zip(MAX_LIMITS)
            .any(|(value, max)| value.is_some_and(|v| v < 1 || v > max))
        {
            return Err(Error::ConfigurationError);
        }
        let target = Target {
            identity: grant.source.profile.path().to_owned(),
            subject: grant.subject.clone(),
            package: grant.source.package.clone(),
            origin: grant.origin.clone(),
            policy: grant.policy_key().to_owned(),
        };
        let mut slots = self.0.lock().unwrap();
        let count = slots.entry(target.clone()).or_default();
        if *count >= grant.limits[6].unwrap_or(16) {
            return Err(Error::ConnectionLimitReached);
        }
        *count += 1;
        Ok(Arc::new(Exchange {
            permit: Mutex::new(Some(Permit {
                slots: self.clone(),
                target,
                driver: None,
            })),
            stopped: CancellationToken::new(),
            error: Mutex::new(None),
            write: watch::channel(None).0,
            max_request: grant.limits[4].unwrap_or(20 << 20) as u64,
        }))
    }
}

impl Exchange {
    pub fn attach(&self, token: CancellationToken) -> Result<()> {
        self.permit.lock().unwrap().as_mut().ok_or(Denied)?.driver = Some(token);
        Ok(())
    }

    pub fn progress(&self) {
        self.write.send_replace(Some(Instant::now()));
    }

    pub fn no_pending_write(&self) {
        self.write.send_replace(None);
    }

    fn release(&self, complete: bool) {
        let mut permit = self.permit.lock().unwrap();
        if let Some(mut active) = permit.take() {
            if complete && self.write.borrow().is_none() {
                active.driver = None;
            }
            drop(active);
            self.stopped.cancel();
        }
    }

    fn fail(&self, error: Error) {
        self.error.lock().unwrap().get_or_insert(error);
        self.release(false);
    }

    fn error(&self) -> Error {
        self.error.lock().unwrap().take().unwrap_or(Denied)
    }

    async fn watch(&self, cancel: &CancellationToken, revoked: &CancellationToken, idle: Duration) {
        let mut writes = self.write.subscribe();
        loop {
            let deadline = (*writes.borrow_and_update()).map(|t| t + idle);
            tokio::select! {
                biased;
                _ = self.stopped.cancelled() => return,
                _ = cancel.cancelled() => break,
                _ = revoked.cancelled() => break,
                _ = writes.changed() => (),
                _ = async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.fail(Error::ConnectionWriteTimeout);
                    return;
                }
            }
        }
        self.release(false);
    }

    fn bound_request(
        self: &Arc<Self>,
        mut request: Request<WasiBody>,
    ) -> Result<Request<WasiBody>> {
        let max = self.max_request;
        if request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .or_else(|| request.body().size_hint().exact())
            .is_some_and(|n| n > max)
        {
            return Err(Error::HttpRequestBodySize(Some(max)));
        }
        request.extensions_mut().insert(self.clone());
        if request.body().is_end_stream() {
            return Ok(request);
        }
        let exchange = self.clone();
        let (parts, mut body) = request.into_parts();
        let frames = async_stream::try_stream! {
            let mut left = max;
            while let Some(frame) = body.frame().await {
                let frame = frame?;
                if exchange.stopped.is_cancelled() { Err(Denied)?; }
                if let Some(data) = frame.data_ref() {
                    left = left.checked_sub(data.len() as u64).ok_or_else(|| {
                        exchange.fail(Error::HttpRequestBodySize(Some(max)));
                        Error::HttpRequestBodySize(Some(max))
                    })?;
                    if !data.is_empty() {
                        exchange.progress();
                    }
                }
                yield frame;
            }
            exchange.no_pending_write();
        };
        Ok(Request::from_parts(
            parts,
            StreamBody::new(Box::pin(frames)).boxed_unsync(),
        ))
    }
}

impl Pool {
    pub(in crate::sandbox) async fn outgoing(
        &self,
        source: &Arc<Source>,
        context: Arc<HttpInvocation>,
        origin: Origin,
        mut request: Request<WasiBody>,
        options: RequestOptions,
        done: Completion,
    ) -> Result<(Response<WasiBody>, Completion)> {
        let started = Instant::now();
        let owner = &context.identity.local;
        let caller = &context.identity.caller;
        let resource = request
            .uri()
            .path_and_query()
            .ok_or(Error::HttpRequestUriInvalid)?;
        let method = request.method().clone();
        let channel = if source.publisher.is_some() {
            "store"
        } else {
            "development"
        };
        let grant = match source.authorize(&owner.subject, origin.clone(), &method, resource) {
            Ok(grant) => grant,
            Err(denial) => {
                if matches!(denial, Denial::Missing)
                    && let Host::Domain(domain) = &origin.host
                    && matches!(caller, Caller::Direct(actor)
                        if owner.name == actor.name && owner.subject == actor.subject)
                    && !context.cancelled.is_cancelled()
                    && fields::framing(&mut request).is_ok()
                {
                    source.record_missing(domain);
                }
                tracing::debug!(identity = owner.name, package = source.package, version = source.version,
                    channel, target = ?origin, %method, missing = matches!(denial, Denial::Missing),
                    elapsed_ms = started.elapsed().as_millis(), "ordinary request denied before DNS");
                return Err(denial.into());
            }
        };
        let exchange = self.slots.reserve(&grant)?;
        let guard = scopeguard::guard(exchange.clone(), |e| e.release(false));
        let idle = options.between_bytes_timeout;
        let read = limit(grant.limits[2], idle, 30);
        let write = limit(grant.limits[3], idle, 30);
        let max = grant.limits[5].unwrap_or(1 << 30) as u64;
        let request = exchange.bound_request(request)?;
        let response = tokio::select! {
            biased;
            _ = exchange.watch(&context.cancelled, &grant.cancelled, write) => return Err(exchange.error()),
            response = self.send(&grant, caller, request, &dial::System, options) => {
                if exchange.stopped.is_cancelled() { return Err(exchange.error()); }
                response?
            }
        };
        tracing::debug!(identity = owner.name, package = source.package, version = source.version,
            channel, target = ?origin, %method, status = response.status().as_u16(),
            elapsed_ms = started.elapsed().as_millis(), "ordinary response");
        let (parts, mut body) = response.into_parts();
        let cancelled = context.cancelled.clone();
        let revoked = grant.cancelled.clone();
        let frames = async_stream::try_stream! {
            let exchange = guard;
            let mut left = max;
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = exchange.stopped.cancelled() => Some(Err(exchange.error())),
                    _ = cancelled.cancelled() => Some(Err(Denied)),
                    _ = revoked.cancelled() => Some(Err(Denied)),
                    frame = timeout(read, body.frame()) => frame.unwrap_or(Some(Err(Error::ConnectionReadTimeout))),
                };
                let Some(frame) = frame else { break };
                let frame = frame?;
                if let Some(data) = frame.data_ref() {
                    left = left.checked_sub(data.len() as u64)
                        .ok_or(Error::HttpResponseBodySize(Some(max)))?;
                }
                yield frame;
            }
            exchange.release(true);
        };
        let done: Completion = Box::new(async move {
            exchange
                .watch(&context.cancelled, &grant.cancelled, write)
                .await;
            Box::into_pin(done).await
        });
        Ok((
            Response::from_parts(parts, StreamBody::new(Box::pin(frames)).boxed_unsync()),
            done,
        ))
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/sandbox/host/exchange.rs"]
mod metrics;
