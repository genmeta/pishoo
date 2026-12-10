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

// Independent fixture routers own a collection initialized from each test's
// supplied resources. Live management tests share one Sandbox between routers.
pub(crate) fn api_router(sandbox: &Sandbox, endpoint: dhttp::Endpoint) -> axum::Router {
    Sandbox::api_router(
        Arc::new(RwLock::new(Sandbox {
            libs: sandbox.libs.clone(),
            apps: sandbox.apps.clone(),
            failures: sandbox.failures.clone(),
            runtime: sandbox.runtime.clone(),
            tasks: sandbox.tasks.clone(),
        })),
        endpoint.clone(),
        axum::Router::new(),
    )
}
