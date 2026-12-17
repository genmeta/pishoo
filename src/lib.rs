//! Identity-bound HTTP services, components and management routes.
#[cfg(feature = "compat-wire")]
mod compat;
mod contact;
mod error;
mod file;
mod fs;
pub mod identity;
pub mod log;
mod package;
mod routes;
mod sandbox;
mod server;
mod setup;
mod static_files;
mod system;

#[cfg(test)]
#[path = "../tests/common/test_support.rs"]
mod test_support;

pub use error::Error;
pub use package::{
    install::{DevInstall, dev_install, dev_install_packages},
    validate_lib, validate_openapi,
};
pub use sandbox::WasmRuntime;
pub use server::run;

type Body = dhttp::Body;
type Result<T> = std::result::Result<T, Error>;

/// Local service configuration used by gmutils; Pishoo owns schema initialization.
pub fn configure(
    profile: &crate::identity::IdentityProfile,
    mode: Option<&str>,
    initialize: bool,
) -> Result<serde_json::Value> {
    if mode.is_none()
        && let Some(listen) = setup::legacy_listen(profile)?
    {
        return Ok(serde_json::json!({"listen": listen}));
    }
    if initialize {
        setup::initialize_config(profile)?;
    }
    setup::config_database(
        profile,
        &if mode.is_some() {
            http::Method::PATCH
        } else {
            http::Method::GET
        },
        &"/std/sys/listen".parse().unwrap(),
        mode.map(|listen| serde_json::json!({"listen":listen})),
    )
}
