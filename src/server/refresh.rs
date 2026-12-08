use std::{future::pending, pin::Pin};

pub(super) async fn refresh_network(resolver: &ddns::Resolver) {
    match dhttp::refresh().await {
        Ok(()) => tracing::info!("DHTTP network refreshed"),
        Err(error) => tracing::warn!(%error, "DHTTP network refresh failed"),
    }
    resolver.refresh().await;
}

pub(super) struct RefreshState<F> {
    in_flight: Option<Pin<Box<F>>>,
    pending: bool,
}

impl<F: Future> RefreshState<F> {
    pub(super) fn new() -> Self {
        Self {
            in_flight: None,
            pending: false,
        }
    }

    pub(super) fn request(&mut self, start: impl FnOnce() -> F) {
        if self.in_flight.is_some() {
            self.pending = true;
        } else {
            self.in_flight = Some(Box::pin(start()));
        }
    }

    pub(super) async fn wait(&mut self) -> F::Output {
        match &mut self.in_flight {
            Some(refresh) => refresh.await,
            None => pending().await,
        }
    }

    pub(super) fn finish(&mut self, start: impl FnOnce() -> F) {
        self.in_flight = std::mem::take(&mut self.pending).then(|| Box::pin(start()));
    }
}

#[cfg(test)]
#[path = "../../tests/unit/server/tests/refresh.rs"]
mod tests;
