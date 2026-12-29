//! Drive the process event loop and release its resources before exiting.
use std::{io, sync::Arc};

use tokio::sync::{Notify, mpsc};

use super::{
    reconcile::{Reconciler, account_homes_for_scope},
    refresh::{RefreshState, refresh_network},
};
use crate::{
    Error, Result,
    identity::{IdentityHome, service_home_scope},
    sandbox::WasmRuntime,
};

pub async fn run() -> Result<()> {
    crate::setup::proxy_response_timeout()?;
    let mut signals = Signals::new()?;
    let scope = service_home_scope();
    let home =
        IdentityHome::load(scope).map_err(|error| Error::InvalidConfig(error.to_string()))?;
    let runtime = Arc::new(WasmRuntime::new()?);
    let database = crate::system::open(&home)?;
    let (commands, mut control) = mpsc::channel(8);
    let notify = Arc::new(Notify::new());
    let mut servers = Reconciler::new(home, database, runtime, commands, notify.clone());

    dhttp::init().await?;
    let mut resolver = None;
    let result: Result<bool> = async {
        let resolver =
            resolver.insert(ddns::Resolver::new(dhttp::Scopes::ALL).map_err(io::Error::other)?);
        let user_homes = account_homes_for_scope(scope)?;
        servers.reconcile(user_homes.as_deref()).await?;
        let mut refresh = RefreshState::new();
        let network = || refresh_network(resolver);
        loop {
            tokio::select! {
                signal = signals.recv() => match signal? {
                    Signal::Stop => return Ok(false),
                    Signal::Reload => {
                        servers.reload(true).await;
                        refresh.request(network);
                    }
                },
                Some(command) = control.recv() => {
                    if command == "restart" { return Ok(true); }
                    servers.reload(false).await;
                }
                _ = notify.notified() => {}
                _ = servers.wait_for_ocsp_retry() => {
                    if let Err(error) = servers.retry_ocsp(scope).await {
                        tracing::warn!(%error, "Server discovery failed during OCSP retry");
                    }
                    continue;
                }
                _ = refresh.wait() => {
                    refresh.finish(network);
                    continue;
                }
            }
            let discovery = match account_homes_for_scope(scope) {
                Ok(user_homes) => servers.reconcile(user_homes.as_deref()).await,
                Err(error) => Err(error),
            };
            if let Err(error) = discovery {
                tracing::warn!(%error, "Server discovery failed; retaining active identities");
            }
        }
    }
    .await;

    let mut shutdown = servers.close().await;
    if let Some(resolver) = resolver
        && let Err(error) = resolver.shutdown().await
    {
        tracing::error!(%error, "DNS shutdown failed");
        shutdown = Err(error.into());
    }
    if let Err(error) = dhttp::shutdown().await {
        tracing::error!(%error, "DHTTP shutdown failed");
        shutdown = Err(error.into());
    }
    let restart = result?;
    shutdown?;
    if restart {
        restart_process()?;
    }
    Ok(())
}

fn restart_process() -> io::Result<()> {
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command.args(std::env::args_os().skip(1));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec())
    }
    #[cfg(not(unix))]
    {
        command.spawn().map(|_| ())
    }
}

enum Signal {
    Stop,
    #[cfg_attr(not(unix), allow(dead_code))]
    Reload,
}

#[cfg(unix)]
struct Signals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    reload: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Signals {
    fn new() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            reload: signal(SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) -> io::Result<Signal> {
        Ok(tokio::select! {
            _ = self.interrupt.recv() => Signal::Stop,
            _ = self.terminate.recv() => Signal::Stop,
            _ = self.reload.recv() => Signal::Reload,
        })
    }
}

#[cfg(not(unix))]
struct Signals;

#[cfg(not(unix))]
impl Signals {
    fn new() -> io::Result<Self> {
        Ok(Self)
    }

    async fn recv(&mut self) -> io::Result<Signal> {
        tokio::signal::ctrl_c().await.map(|()| Signal::Stop)
    }
}
