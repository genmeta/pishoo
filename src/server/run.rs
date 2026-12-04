//! Drive the process event loop and serial reconciliation of identity servers.
use std::{collections::BTreeMap, sync::Arc, time::SystemTime};

use dhttp_home::{DhttpHome, identity::IdentityProfile};
use futures::{StreamExt, stream::FuturesUnordered};
use tokio::time::Instant;

use super::{OCSP_PERIOD, Server, current_router, ocsp::renew_ocsp};
use crate::{
    Error, Result, dns,
    sandbox::WasmRuntime,
    setup::{ServerConfig, read_server_config},
};

pub(super) fn ocsp_ticks() -> tokio::time::Interval {
    let mut interval = tokio::time::interval_at(Instant::now() + OCSP_PERIOD, OCSP_PERIOD);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}

fn wake_due_ocsp(ticks: &mut tokio::time::Interval, now: SystemTime, deadline: SystemTime) -> bool {
    if now < deadline {
        return false;
    }
    ticks.reset_immediately();
    true
}

pub async fn run() -> Result<()> {
    #[cfg(target_os = "linux")]
    let multiuser = rustix::process::geteuid().is_root();
    #[cfg(not(target_os = "linux"))]
    let multiuser = false;
    let home = if multiuser {
        DhttpHome::load(dhttp_home::HomeScope::Global)
            .map_err(|e| Error::InvalidConfig(e.to_string()))?
    } else {
        DhttpHome::load(dhttp_home::HomeScope::User)
            .map_err(|e| Error::InvalidConfig(e.to_string()))?
    };
    let runtime = Arc::new(WasmRuntime::new()?);
    let system_db = crate::system::open(&home)?;
    let (system_commands, mut system_control) = tokio::sync::mpsc::channel(8);
    let mdns = dns::install()?;
    let addresses = qprotocol::AddressBook::global();
    let mut inner_events = addresses.subscribe_punch(dhttp::Scope::Internal);
    let mut outer = addresses.subscribe_ddns();
    let mut servers = BTreeMap::<String, Server>::new();
    let mut jobs = FuturesUnordered::new();
    // Startup failures share the same DNS and application cleanup path as shutdown.
    let result: Result<bool> = async {
        // OCSP bootstrap uses ordinary HTTPS and qtls's configured trust roots.
        dhttp::DhttpNetwork::init().await?;
        let user_homes = multiuser.then(account_homes).transpose()?;
        // Startup and later scans isolate per-identity load/listen failures alike.
        // A stale or damaged profile must not prevent healthy identities from serving.
        reconcile_device(&mdns, &home, user_homes.as_deref(), &mut servers, runtime.clone(), &system_db, &system_commands).await?;
        let mut config_ticks = tokio::time::interval_at(
            Instant::now() + std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );
        config_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut contact_ticks = tokio::time::interval(std::time::Duration::from_secs(3));
        contact_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut contact_runs = FuturesUnordered::new();
        let mut ocsp_ticks = ocsp_ticks();
        let mut ocsp_deadline = SystemTime::now() + OCSP_PERIOD;
        let mut ocsp_updates = FuturesUnordered::new();
        let interrupt = tokio::signal::ctrl_c();
        tokio::pin!(interrupt);
        #[cfg(unix)]
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        #[cfg(unix)]
        let mut reload = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        let mut removed_bounds = Vec::new();
        loop {
            let endpoints = servers.values()
                .filter(|s| matches!(s.config.listen.as_str(), "internal" | "all"))
                .map(|s| s.endpoint.clone()).collect::<Vec<_>>();
            let mut next_due = match dns::maintain_mdns(&mdns, &endpoints, &removed_bounds).await {
                Ok(()) => None,
                Err(error) => {
                    tracing::warn!(%error, "DNS maintenance failed");
                    Some(Instant::now() + std::time::Duration::from_secs(5))
                }
            };
            removed_bounds.clear();
            let snapshot = outer.borrow_and_update().clone();
            for server in servers.values() {
                if let Some(publisher) = &server.publisher {
                    jobs.push(dns::publish(server.name().to_owned(), publisher.clone(), snapshot.clone()));
                }
            }
            loop {
                tokio::select! {
                    result = &mut interrupt => { result?; return Ok(false); }
                    _ = async { #[cfg(unix)] { terminate.recv().await; } #[cfg(not(unix))] { std::future::pending::<()>().await; } } => return Ok(false),
                    Some(command) = system_control.recv() => {
                        if command == "restart" { return Ok(true); }
                        for server in servers.values() {
                            if let Err(error) = server.sandbox.write().unwrap().load_libs(&server.profile) {
                                tracing::warn!(identity=server.name(), %error, "System reload failed for identity");
                            }
                        }
                        config_ticks.reset_immediately();
                    }
                    result = jobs.next(), if !jobs.is_empty() => {
                        if let Some(Some(due)) = result {
                            next_due = Some(next_due.map_or(due, |previous| previous.min(due)));
                        }
                    }
                    _ = contact_ticks.tick(), if contact_runs.is_empty() => {
                        for server in servers.values() {
                            let endpoint = server.endpoint.clone();
                            let access = server.access.clone();
                            let profile = server.profile.clone();
                            let contact_db = server.contact_db.clone();
                            contact_runs.push(async move {
                                if let Err(error) = crate::contact::contact_jobs(&profile, &endpoint, &access, &contact_db).await {
                                    tracing::warn!(identity = endpoint.name(), %error, "Contact delivery failed");
                                }
                            });
                        }
                    }
                    _ = contact_runs.next(), if !contact_runs.is_empty() => {},
                    _ = async {
                        #[cfg(unix)]
                        { reload.recv().await; }
                        #[cfg(not(unix))]
                        { std::future::pending::<()>().await; }
                    } => {
                        // Apply through the same serial reconciliation after active DNS/OCSP work.
                        config_ticks.reset_immediately();
                    }
                    _ = config_ticks.tick(), if jobs.is_empty() && ocsp_updates.is_empty() => {
                        // Staple expiry advances during suspension even if the timer clock stops.
                        if wake_due_ocsp(&mut ocsp_ticks, SystemTime::now(), ocsp_deadline) {
                            continue;
                        }
                        let result = async {
                            let user_homes = multiuser.then(account_homes).transpose()?;
                            reconcile_device(&mdns, &home, user_homes.as_deref(), &mut servers, runtime.clone(), &system_db, &system_commands).await
                        }.await;
                        match result {
                            Ok(true) => break,
                            Ok(false) => {},
                            Err(error) => tracing::warn!(%error,
                                "Server discovery failed; retaining active identities"),
                        }
                    }
                    _ = ocsp_ticks.tick(), if ocsp_updates.is_empty() => {
                        ocsp_deadline = SystemTime::now() + OCSP_PERIOD;
                        for server in servers.values() {
                            let profile = server.profile.clone();
                            let endpoint = server.endpoint.clone();
                            ocsp_updates.push(async move {
                                let result = renew_ocsp(&profile, &endpoint).await;
                                (profile.name().to_owned(), result)
                            });
                        }
                    }
                    Some((name, result)) = ocsp_updates.next(), if jobs.is_empty() && !ocsp_updates.is_empty() => {
                        let server = servers.get_mut(&name).expect("loaded identity remains registered");
                        let result = match result {
                            Ok(endpoint) => apply_ocsp(server, endpoint).await,
                            Err(error) => Err(error),
                        };
                        match result {
                            Ok(()) => tracing::info!(identity = %name, "OCSP refreshed"),
                            Err(error) => tracing::warn!(identity = %name, %error, "OCSP refresh failed"),
                        }
                        // Publish the current credentials after the preceding DNS batch ends.
                        break;
                    }
                    event = inner_events.recv(), if jobs.is_empty() => {
                        let event = event.ok_or_else(|| std::io::Error::other("DNS address subscription ended"))?;
                        if let qprotocol::AddressEvent::BoundRemoved { bound } = event { removed_bounds.push(bound); }
                        while let Ok(event) = inner_events.try_recv() {
                            if let qprotocol::AddressEvent::BoundRemoved { bound } = event { removed_bounds.push(bound); }
                        }
                        break;
                    }
                    changed = outer.changed(), if jobs.is_empty() => { changed.map_err(std::io::Error::other)?; break; }
                    _ = async { if let Some(due) = next_due { tokio::time::sleep_until(due).await; } }, if jobs.is_empty() && next_due.is_some() => { break; }
                }
            }
        }
    }.await;
    // Remove all local mDNS response records before waiting for outstanding work.
    for server in servers.values() {
        remove_mdns_name(&mdns, server.name());
    }
    // No new batches after the run body exits, including failure during startup.
    while jobs.next().await.is_some() {}
    let mut shutdown = Ok(());
    for server in servers.values_mut() {
        if let Err(error) = server.close().await {
            tracing::error!(identity = server.name(), %error, "server shutdown failed");
            shutdown = Err(error);
        }
    }
    if let Err(error) = mdns.shutdown().await {
        tracing::error!(%error, "mDNS shutdown failed");
        shutdown = Err(Error::Io(std::io::Error::other(error)));
    }
    let restart = result?;
    shutdown?;
    if restart {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            return Err(std::process::Command::new(std::env::current_exe()?)
                .args(std::env::args_os().skip(1))
                .exec()
                .into());
        }
        #[cfg(not(unix))]
        {
            std::process::Command::new(std::env::current_exe()?)
                .args(std::env::args_os().skip(1))
                .spawn()?;
        }
    }
    Ok(())
}

pub(super) async fn reconcile_device(
    mdns: &ddns::mdns::MdnsResolverSet,
    home: &DhttpHome,
    user_homes: Option<&[std::path::PathBuf]>,
    servers: &mut BTreeMap<String, Server>,
    runtime: Arc<WasmRuntime>,
    system_db: &Arc<tokio::sync::Mutex<rusqlite::Connection>>,
    commands: &tokio::sync::mpsc::Sender<&'static str>,
) -> Result<bool> {
    crate::system::recover(home, system_db).await?;
    reconcile_profiles(
        mdns,
        home,
        user_homes,
        servers,
        runtime,
        system_db,
        |server| {
            server.system_router =
                crate::system::router(home.clone(), system_db.clone(), commands.clone()).merge(
                    crate::system::permissions_router(
                        server.profile.clone(),
                        server.access.clone(),
                        system_db.clone(),
                    ),
                );
            *server.router.write().unwrap() = current_router(server);
        },
    )
    .await
}

pub(super) async fn load_profile(
    profile: IdentityProfile,
    runtime: Arc<WasmRuntime>,
) -> Result<Option<Server>> {
    let name = profile.name().to_owned();
    // Credentials alone do not opt a browser/client identity into hosting.
    // Startup and runtime discovery share this check before any identity loading.
    if !profile.join(".volume/sys/setting/database").try_exists()?
        && !profile.config_db_path().try_exists()?
    {
        return Ok(None);
    }
    // Only an absent current configuration or a recognized historical schema
    // needs initialization. A read error on the current database is conclusive.
    let path = profile.join(".volume/sys/setting/database");
    let initialize = if path.try_exists()? {
        let db = rusqlite::Connection::open_with_flags(
            path.parent()
                .expect("setting database has a parent")
                .canonicalize()?
                .join("database"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        matches!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))?,
            0..=2
        )
    } else {
        true
    };
    let settings = if initialize {
        crate::configure(&profile, None, true)?
    } else {
        crate::setup::config_database(
            &profile,
            &http::Method::GET,
            &http::Uri::from_static("/std/sys/listen"),
            None,
        )?
    };
    if settings["listen"] == "off" {
        return Ok(None);
    }
    match Server::load(profile, runtime).await {
        Ok(mut server) if server.config.listen == "off" => {
            server.close().await?;
            Ok(None)
        }
        Ok(server) => Ok(Some(server)),
        Err(error @ Error::InvalidIdentity(_)) => {
            tracing::warn!(identity = %name, %error, "skipping identity");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

// getent uses the distribution's configured account sources (including NSS).
// Minimal systems without getent still have their local passwd database.
fn account_homes() -> Result<Vec<std::path::PathBuf>> {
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

pub(super) fn parse_account_homes(records: &str) -> Vec<std::path::PathBuf> {
    let mut homes = records
        .lines()
        .filter_map(|line| line.split(':').nth(5))
        .map(std::path::PathBuf::from)
        .filter(|home| home.is_absolute())
        .collect::<Vec<_>>();
    homes.sort();
    homes.dedup();
    homes
}

// Paths and discovery results are local to each scan; Server retains the actual profile.
pub(super) fn discover_profiles(
    home: &DhttpHome,
    user_homes: Option<&[std::path::PathBuf]>,
) -> Result<Vec<IdentityProfile>> {
    let Some(user_homes) = user_homes else {
        return home.discover_identity_profiles().map_err(Into::into);
    };
    let mut homes = vec![home.clone()];
    for user_home in user_homes {
        match user_home.symlink_metadata() {
            Ok(metadata) if metadata.file_type().is_dir() => {
                homes.push(DhttpHome::for_user_home_dir(user_home));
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

pub(crate) fn local_profiles(home: &DhttpHome) -> Result<Vec<IdentityProfile>> {
    #[cfg(target_os = "linux")]
    let user_homes = rustix::process::geteuid()
        .is_root()
        .then(account_homes)
        .transpose()?;
    #[cfg(not(target_os = "linux"))]
    let user_homes: Option<Vec<std::path::PathBuf>> = None;
    discover_profiles(home, user_homes.as_deref())
}

// mDNS responders are process-owned; retire this name on every interface before
// waiting for application cleanup. Shared responders and other names remain live.
fn remove_mdns_name(mdns: &ddns::mdns::MdnsResolverSet, name: &str) {
    for instance in mdns.snapshot() {
        instance.remove_name(name);
    }
}

// Reconcile each identity serially; a failed discovery never removes active resources.
pub(super) async fn reconcile_profiles(
    mdns: &ddns::mdns::MdnsResolverSet,
    home: &DhttpHome,
    user_homes: Option<&[std::path::PathBuf]>,
    servers: &mut BTreeMap<String, Server>,
    runtime: Arc<WasmRuntime>,
    system_db: &Arc<tokio::sync::Mutex<rusqlite::Connection>>,
    configure_system_router: impl Fn(&mut Server),
) -> Result<bool> {
    let profiles = discover_profiles(home, user_homes)?;
    let mut changed = false;
    let removed = servers
        .keys()
        .filter(|name| {
            !profiles.iter().any(|profile| {
                profile.name() == name.as_str() && profile.path() == servers[*name].profile.path()
            })
        })
        .cloned()
        .collect::<Vec<_>>();
    for name in removed {
        let mut server = servers.remove(&name).unwrap();
        changed = true;
        remove_mdns_name(mdns, &name);
        if let Err(error) = server.close().await {
            tracing::warn!(identity = %name, %error, "Server removal cleanup failed");
        }
        tracing::info!(identity = %name, "Server removed");
    }
    for profile in profiles {
        let name = profile.name().to_owned();
        let result = async {
            if servers.contains_key(&name) {
                // End the read transaction before applying changes or awaiting I/O.
                let config = {
                    let mut conn = servers[&name].config_db.lock().unwrap();
                    read_server_config(&mut conn)?
                };
                if config.listen == "off" {
                    let mut server = servers.remove(&name).unwrap();
                    changed = true;
                    remove_mdns_name(mdns, &name);
                    server.close().await?;
                    tracing::info!(identity = %name, "Server disabled");
                } else {
                    let server = servers.get_mut(&name).unwrap();
                    if !same_config(&server.config, &config) {
                        let result = apply_config(server, config).await;
                        if !matches!(server.config.listen.as_str(), "internal" | "all")
                            || server.listener.is_none()
                        {
                            remove_mdns_name(mdns, &name);
                        }
                        // If re-registration and rollback both fail, release the resources
                        // and retry loading this identity on the next scan.
                        if server.config.listen != "off" && server.listener.is_none() {
                            let mut server = servers.remove(&name).unwrap();
                            changed = true;
                            if let Err(error) = server.close().await {
                                tracing::warn!(identity = %name, %error, "Server cleanup failed");
                            }
                        }
                        result?;
                        changed = true;
                        tracing::info!(identity = %name, "Server configuration applied");
                    }
                }
            } else if let Some(mut server) = load_profile(profile, runtime.clone()).await? {
                configure_system_router(&mut server);
                match server.listen().await {
                    Ok(listener) => server.listener = Some(listener),
                    Err(error) => {
                        server.close().await?;
                        return Err(error);
                    }
                }
                servers.insert(name.clone(), server);
                changed = true;
                tracing::info!(identity = %name, "Server enabled");
            }
            if let Some(server) = servers.get(&name) {
                if let Err(error) = crate::system::register_host(system_db, &server.profile, &server.endpoint).await {
                    tracing::warn!(identity=%name, %error, "Initial administrator registration failed; retrying on next scan");
                }
            }
            Ok::<_, Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(identity = %name, %error, "Server configuration was not applied; retrying on next scan");
        }
    }
    Ok(changed)
}

fn same_config(a: &ServerConfig, b: &ServerConfig) -> bool {
    a.listen == b.listen
        && a.proxy_locations.len() == b.proxy_locations.len()
        && a.proxy_locations
            .iter()
            .zip(&b.proxy_locations)
            .all(|(a, b)| {
                a.location == b.location
                    && a.proxy_pass.scheme == b.proxy_pass.scheme
                    && a.proxy_pass.authority == b.proxy_pass.authority
                    && a.proxy_pass.path_and_query == b.proxy_pass.path_and_query
            })
}

async fn apply_config(server: &mut Server, config: ServerConfig) -> Result<()> {
    let scope_changed = server.config.listen != config.listen;
    let publisher = if scope_changed {
        dns::authority(&server.endpoint)
            .map_err(|error| Error::InvalidIdentity(error.to_string()))?;
        if matches!(config.listen.as_str(), "external" | "all") {
            Some(dns::publisher(&server.endpoint)?)
        } else {
            None
        }
    } else {
        server.publisher.clone()
    };
    let previous = std::mem::replace(&mut server.config, config);
    if scope_changed {
        // Dropping the resource unregisters this name without closing shared connections.
        server.listener.take();
        match server.listen().await {
            Ok(listener) => server.listener = Some(listener),
            Err(error) => {
                server.config = previous;
                match server.listen().await {
                    Ok(listener) => server.listener = Some(listener),
                    Err(rollback) => tracing::error!(identity = server.name(), %rollback,
                        "could not restore previous listener"),
                }
                return Err(error);
            }
        }
    }
    server.publisher = publisher;
    *server.router.write().unwrap() = current_router(server);
    Ok(())
}

pub(super) async fn apply_ocsp(server: &mut Server, endpoint: dhttp::Endpoint) -> Result<()> {
    if server.endpoint.local_authority()?.ocsp() == endpoint.local_authority()?.ocsp() {
        return Ok(());
    }
    let publisher = if matches!(server.config.listen.as_str(), "external" | "all") {
        Some(dns::publisher(&endpoint)?)
    } else {
        None
    };
    server.endpoint = endpoint;
    server.publisher = publisher;
    *server.router.write().unwrap() = current_router(server);
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/server/tests/ocsp_schedule.rs"]
mod ocsp_schedule_tests;
