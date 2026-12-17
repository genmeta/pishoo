//! Discover and reconcile hosted identities across the configured homes.
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use axum::Router;
use futures::{StreamExt, stream::FuturesUnordered};
use tokio::{
    sync::{Mutex, Notify, mpsc},
    time::Instant,
};

use super::{LoadError, Server, ocsp::OcspRetry};
use crate::{
    Error, Result,
    identity::{HomeScope, IdentityHome, IdentityProfile, service_home_scope},
    sandbox::{Sandbox, WasmRuntime},
    setup::{ServerConfig, load_enabled_config},
    system,
};

// getent uses the distribution's configured account sources (including NSS).
// Minimal systems without getent still have their local passwd database.
#[cfg(target_os = "linux")]
fn account_homes() -> Result<Vec<PathBuf>> {
    let records = match std::process::Command::new("getent").arg("passwd").output() {
        Ok(output) if output.status.success() => String::from_utf8(output.stdout)
            .map_err(|error| Error::InvalidConfig(format!("invalid account database: {error}")))?,
        Ok(output) => {
            return Err(Error::InvalidConfig(format!(
                "account discovery failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::read_to_string("/etc/passwd")?
        }
        Err(error) => return Err(error.into()),
    };
    Ok(parse_account_homes(&records))
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_account_homes(records: &str) -> Vec<PathBuf> {
    let mut homes = records
        .lines()
        .filter_map(|line| line.split(':').nth(5))
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .collect::<Vec<_>>();
    homes.sort();
    homes.dedup();
    homes
}

// Paths and discovery results are local to each scan; Server retains the actual profile.
pub(super) fn discover_profiles(
    home: &IdentityHome,
    user_homes: Option<&[PathBuf]>,
) -> Result<Vec<IdentityProfile>> {
    let Some(user_homes) = user_homes else {
        return home.discover_identity_profiles().map_err(Into::into);
    };
    let mut homes = vec![home.clone()];
    for user_home in user_homes {
        match user_home.symlink_metadata() {
            Ok(metadata) if metadata.file_type().is_dir() => {
                homes.push(IdentityHome::for_user_home_dir(user_home));
            }
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        }
    }
    homes.sort_by(|a, b| a.as_path().cmp(b.as_path()));
    homes.dedup_by(|a, b| a.as_path() == b.as_path());
    let mut profiles = BTreeMap::<String, IdentityProfile>::new();
    for home in homes {
        match home.as_path().symlink_metadata() {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        }
        for profile in home.discover_identity_profiles()? {
            if let Some(previous) = profiles.get(profile.name()) {
                return Err(Error::InvalidConfig(format!(
                    "duplicate identity {} in {} and {}",
                    profile.name(),
                    previous.path().display(),
                    profile.path().display()
                )));
            }
            profiles.insert(profile.name().to_owned(), profile);
        }
    }
    Ok(profiles.into_values().collect())
}

pub(super) fn account_homes_for_scope(scope: HomeScope) -> Result<Option<Vec<PathBuf>>> {
    #[cfg(target_os = "linux")]
    if scope == HomeScope::Global {
        return Ok(Some(account_homes()?));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = scope;
    Ok(None)
}

pub(crate) fn local_profiles(home: &IdentityHome) -> Result<Vec<IdentityProfile>> {
    let user_homes = account_homes_for_scope(service_home_scope())?;
    discover_profiles(home, user_homes.as_deref())
}

pub(super) struct Reconciler {
    home: IdentityHome,
    database: Arc<Mutex<rusqlite::Connection>>,
    runtime: Arc<WasmRuntime>,
    system_router: Router<Router>,
    notify: Arc<Notify>,
    ocsp_retries: BTreeMap<PathBuf, OcspRetry>,
    pub(super) servers: BTreeMap<String, Server>,
}

impl Reconciler {
    pub(super) fn new(
        home: IdentityHome,
        database: Arc<Mutex<rusqlite::Connection>>,
        runtime: Arc<WasmRuntime>,
        commands: mpsc::Sender<&'static str>,
        notify: Arc<Notify>,
    ) -> Self {
        let system_router =
            system::router(home.clone(), database.clone(), commands, notify.clone());
        Self {
            home,
            database,
            runtime,
            system_router,
            notify,
            ocsp_retries: BTreeMap::new(),
            servers: BTreeMap::new(),
        }
    }

    pub(super) async fn reconcile(&mut self, user_homes: Option<&[PathBuf]>) -> Result<()> {
        system::recover(&self.database).await?;
        // Finish discovery before removing any running server.
        let profiles: BTreeMap<_, _> = discover_profiles(&self.home, user_homes)?
            .into_iter()
            .map(|profile| (profile.name().to_owned(), profile))
            .collect();
        let removed: Vec<_> = self
            .servers
            .iter()
            .filter(|(name, server)| {
                profiles.get(*name).map(IdentityProfile::path) != Some(server.profile.path())
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in removed {
            self.stop(&name).await;
            tracing::info!(identity = %name, "Server removed");
        }
        self.apply_profiles(profiles.into_values(), false).await;
        Ok(())
    }

    pub(super) async fn wait_for_ocsp_retry(&mut self) {
        let Some(due) = self.ocsp_retries.values().map(|retry| retry.due).min() else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = tokio::time::sleep_until(due) => {}
            _ = super::ocsp::network_recovered() => {
                let now = Instant::now();
                for retry in self.ocsp_retries.values_mut() {
                    retry.due = now;
                }
            }
        }
    }

    pub(super) async fn retry_ocsp(&mut self, scope: HomeScope) -> Result<()> {
        // If discovery fails, keep the pending identities without spinning on an elapsed timer.
        let now = Instant::now();
        let discovery = async {
            let user_homes = account_homes_for_scope(scope)?;
            system::recover(&self.database).await?;
            discover_profiles(&self.home, user_homes.as_deref())
        }
        .await;
        let profiles = discovery.inspect_err(|_| {
            for retry in self
                .ocsp_retries
                .values_mut()
                .filter(|retry| retry.due <= now)
            {
                retry.due = Instant::now() + retry.delay();
            }
        })?;
        self.apply_profiles(profiles, true).await;
        Ok(())
    }

    async fn apply_profiles(
        &mut self,
        profiles: impl IntoIterator<Item = IdentityProfile>,
        retry_only: bool,
    ) {
        // Only carry forward retries for profiles still discovered at the original path.
        let mut pending = std::mem::take(&mut self.ocsp_retries);
        for profile in profiles {
            let path = profile.path().to_owned();
            let previous = pending.remove(&path);
            if retry_only {
                let Some(retry) = previous else { continue };
                if retry.due > Instant::now() {
                    self.ocsp_retries.insert(path, retry);
                    continue;
                }
            }
            let name = profile.name().to_owned();
            match self.reconcile_profile(&name, profile).await {
                Err(LoadError::Ocsp(error)) => {
                    let retry = OcspRetry::next(previous);
                    let retry_seconds = retry.delay().as_secs();
                    self.ocsp_retries.insert(path, retry);
                    tracing::warn!(identity = %name, %error, retry_seconds, "OCSP unavailable at startup, will retry");
                }
                Err(LoadError::Other(error)) => {
                    tracing::warn!(identity = %name, %error, "Server configuration was not applied");
                }
                Ok(()) => {}
            }
        }
    }

    async fn reconcile_profile(
        &mut self,
        name: &str,
        profile: IdentityProfile,
    ) -> std::result::Result<(), LoadError> {
        match (self.servers.get_mut(name), load_enabled_config(&profile)?) {
            (Some(server), Some(config)) if server.config != config => {
                if let Err(error) = apply_config(server, config) {
                    if server.listener.is_none() {
                        self.stop(name).await;
                    }
                    return Err(error.into());
                }
                tracing::info!(identity = name, "Server configuration applied");
            }
            (Some(_), None) => {
                self.stop(name).await;
                tracing::info!(identity = name, "Server disabled");
            }
            (None, Some(config)) => {
                if let Some(mut server) = load_profile(
                    profile,
                    config,
                    self.runtime.clone(),
                    self.system_router.clone(),
                    self.notify.clone(),
                )
                .await?
                {
                    if let Err(error) = server.listen() {
                        if let Err(cleanup) = server.close().await {
                            tracing::warn!(identity = name, %cleanup, "Server cleanup failed");
                        }
                        return Err(error.into());
                    }
                    self.servers.insert(name.to_owned(), server);
                    tracing::info!(identity = name, "Server enabled");
                }
            }
            _ => {}
        }
        if let Some(server) = self.servers.get(name)
            && let Err(error) =
                system::register_host(&self.database, &server.profile, &server.endpoint).await
        {
            tracing::warn!(identity = name, %error, "Initial administrator registration failed");
        }
        Ok(())
    }

    async fn stop(&mut self, name: &str) {
        let mut server = self.servers.remove(name).expect("running server");
        if let Err(error) = server.close().await {
            tracing::warn!(identity = name, %error, "Server cleanup failed");
        }
    }

    pub(super) async fn reload(&self, reuse_loaded: bool) {
        for server in self.servers.values() {
            let sandbox = server.sandbox.clone();
            let profile = server.profile.clone();
            let result = tokio::task::spawn_blocking(move || {
                Sandbox::refresh_running(&sandbox, &profile, reuse_loaded)
            })
            .await
            .map_err(Error::from)
            .and_then(|result| result);
            if let Err(error) = result {
                tracing::warn!(identity = server.name(), %error, "Package reload failed");
            }
        }
    }

    pub(super) async fn close(mut self) -> Result<()> {
        let mut closing: FuturesUnordered<_> = self
            .servers
            .iter_mut()
            .map(|(name, server)| async move { (name, server.close().await) })
            .collect();
        let mut shutdown = Ok(());
        while let Some((name, result)) = closing.next().await {
            if let Err(error) = result {
                tracing::error!(identity = name, %error, "Server shutdown failed");
                shutdown = Err(error);
            }
        }
        shutdown
    }
}

pub(super) async fn load_profile(
    profile: IdentityProfile,
    config: ServerConfig,
    runtime: Arc<WasmRuntime>,
    system_router: Router<Router>,
    notify: Arc<Notify>,
) -> std::result::Result<Option<Server>, LoadError> {
    let name = profile.name().to_owned();
    match Server::load(profile, config, runtime, system_router, notify).await {
        Ok(server) => Ok(Some(server)),
        Err(LoadError::Other(error @ Error::InvalidIdentity(_))) => {
            tracing::warn!(identity = %name, %error, "Skipping identity");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub(super) fn apply_config(server: &mut Server, config: ServerConfig) -> Result<()> {
    let scope_changed = server.config.listen != config.listen;
    let previous = std::mem::replace(&mut server.config, config);
    if scope_changed {
        server.listener.take();
        server.publisher.take();
        if let Err(error) = server.listen() {
            server.config = previous;
            if let Err(rollback) = server.listen() {
                tracing::error!(identity = server.name(), %rollback,
                    "Could not restore previous listener and publisher");
            }
            return Err(error);
        }
    }
    *server.proxy_locations.write().unwrap() = server.config.proxy_locations.clone();
    Ok(())
}
