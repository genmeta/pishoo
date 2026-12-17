use std::path::Path;

use bytes::Bytes;
use http::Request;
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};

use super::*;
use crate::{
    Body,
    package::{
        disk_bytes, install_lib, installed_libs, read_package, remove_lib,
        tests::{package_component, runtime_fixture},
        validate_lib,
    },
};

#[path = "tests/api.rs"]
mod api;
#[path = "tests/deployment.rs"]
mod deployment;
#[path = "tests/execution.rs"]
mod execution;
#[path = "tests/resources.rs"]
mod resources;
#[path = "tests/store_network.rs"]
mod store_network;
#[path = "tests/versions.rs"]
mod versions;

// Independent fixture routers own a collection initialized from each test's
// supplied resources. Live management tests share one Sandbox between routers.
pub(crate) fn api_router(sandbox: &Sandbox, endpoint: dhttp::Endpoint) -> axum::Router {
    Sandbox::api_router(
        Arc::new(RwLock::new(sandbox.clone())),
        endpoint.clone(),
        axum::Router::new(),
    )
}

// Synthetic routers can seed individual resources without an identity database.
impl RuntimePackages {
    pub(crate) fn lib(&self, id: &str) -> Option<&Arc<Lib>> {
        self.active(id)?.lib.as_ref()
    }
    pub(crate) fn app(&self, id: &str) -> Option<(&str, &Arc<std::fs::File>)> {
        let package = self.by_id.get(id)?;
        Some((
            &package.default,
            package.releases.get(&package.default)?.app.as_ref()?,
        ))
    }
    pub(crate) fn libs_count(&self) -> usize {
        self.default_libs().count()
    }
    pub(crate) fn apps_count(&self) -> usize {
        self.defaults().filter(|(_, s)| s.app.is_some()).count()
    }
    pub(crate) fn lib_ids(&self) -> impl Iterator<Item = &str> {
        self.defaults()
            .filter_map(|(id, s)| s.lib.as_ref().map(|_| id))
    }
    pub(crate) fn libs_snapshot(&self) -> HashMap<String, Arc<Lib>> {
        self.defaults()
            .filter_map(|(id, s)| Some((id.into(), s.lib.clone()?)))
            .collect()
    }
    pub(crate) fn failed(&self, id: &str, version: &str) -> bool {
        self.slot(id, version).is_some_and(|s| !s.errors.is_empty())
    }
    pub(crate) fn no_failures(&self) -> bool {
        self.by_id
            .values()
            .all(|p| p.releases.values().all(|s| s.errors.is_empty()))
    }
    fn fixture_slot(&mut self, id: String, version: &str) -> &mut ReleaseSlot {
        let p = self.by_id.entry(id).or_default();
        if p.default != version {
            p.default = version.into();
            p.releases.clear();
        }
        p.releases.entry(version.into()).or_default()
    }
    pub(crate) fn insert_lib(&mut self, id: String, lib: Arc<Lib>) {
        self.fixture_slot(id, &lib.openapi.info.version).lib = Some(lib.clone());
    }
    pub(crate) fn insert_app(&mut self, id: String, (version, dir): (String, Arc<std::fs::File>)) {
        self.fixture_slot(id, &version).app = Some(dir);
    }
    pub(crate) fn remove_app(&mut self, id: &str) {
        let package = self.by_id.get_mut(id).unwrap();
        package.releases.get_mut(&package.default).unwrap().app = None;
    }
    pub(crate) fn clear_lib(&mut self) {
        self.by_id.clear();
    }
}
