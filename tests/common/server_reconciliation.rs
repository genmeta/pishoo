//! Keep isolated discovery scenarios supplied with a device authority database.
use std::{collections::BTreeMap, sync::Arc};

use crate::{
    Result, WasmRuntime,
    identity::IdentityHome,
    server::{Server, reconcile::Reconciler},
};

pub(super) async fn reconcile_profiles(
    home: &IdentityHome,
    servers: &mut BTreeMap<String, Server>,
    runtime: Arc<WasmRuntime>,
) -> Result<()> {
    // Discovery tests deliberately remove or invalidate the home being scanned.
    let device = tempfile::tempdir()?;
    let database = crate::system::open(&IdentityHome::new(device.path().into()))?;
    let (commands, _control) = tokio::sync::mpsc::channel(1);
    let mut reconciler = Reconciler::new(
        home.clone(),
        database,
        runtime,
        commands,
        Arc::new(tokio::sync::Notify::new()),
    );
    reconciler.servers = std::mem::take(servers);
    let result = reconciler.reconcile().await;
    *servers = reconciler.servers;
    result
}
