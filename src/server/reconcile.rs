//! Reconcile the hosted identities in one identity home.
use std::{collections::BTreeMap, sync::Arc};

use axum::Router;
use futures::{StreamExt, stream::FuturesUnordered};
use tokio::sync::{Mutex, Notify, mpsc};

use super::Server;
use crate::{
    Error, Result,
    identity::{IdentityHome, IdentityProfile},
    sandbox::{Sandbox, WasmRuntime},
    setup::{ServerConfig, load_enabled_config},
    system,
};

pub(crate) fn local_profiles(home: &IdentityHome) -> Result<Vec<IdentityProfile>> {
    Ok(home.discover_identity_profiles()?)
}

pub(super) struct Reconciler {
    home: IdentityHome,
    database: Arc<Mutex<rusqlite::Connection>>,
    runtime: Arc<WasmRuntime>,
    system_router: Router<Router>,
    notify: Arc<Notify>,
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
            servers: BTreeMap::new(),
        }
    }

    pub(super) async fn reconcile(&mut self) -> Result<()> {
        system::recover(&self.database).await?;
        // Finish discovery before removing any running server.
        let profiles: BTreeMap<_, _> = local_profiles(&self.home)?
            .into_iter()
            .map(|profile| (profile.name().to_owned(), profile))
            .collect();
        let removed: Vec<_> = self
            .servers
            .keys()
            .filter(|name| !profiles.contains_key(*name))
            .cloned()
            .collect();
        for name in removed {
            self.stop(&name).await;
            tracing::info!(identity = %name, "Server removed");
        }
        for (name, profile) in profiles {
            if let Err(error) = self.reconcile_profile(&name, profile).await {
                tracing::warn!(identity = %name, %error, "Server configuration was not applied");
            }
        }
        Ok(())
    }

    async fn reconcile_profile(&mut self, name: &str, profile: IdentityProfile) -> Result<()> {
        match (self.servers.get_mut(name), load_enabled_config(&profile)?) {
            (Some(server), Some(config)) if server.config != config => {
                if let Err(error) = apply_config(server, config) {
                    if server.listener.is_none() {
                        self.stop(name).await;
                    }
                    return Err(error);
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
                        return Err(error);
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
) -> Result<Option<Server>> {
    let name = profile.name().to_owned();
    match Server::load(profile, config, runtime, system_router, notify).await {
        Ok(server) => Ok(Some(server)),
        Err(error @ Error::InvalidIdentity(_)) => {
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
