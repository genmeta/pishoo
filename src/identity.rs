//! Host access to the shared DHTTP identity layout.
pub use dhttp::home::{
    HomeScope, IdentityHome, IdentityProfile, normalize_identity_name as normalize_name,
};

/// Select the primary identity home used for serving and process logging.
pub fn service_home_scope() -> HomeScope {
    if cfg!(target_os = "linux")
        && rustix::process::geteuid().is_root()
        && std::env::var_os("DHTTP_HOME").is_none()
    {
        HomeScope::Global
    } else {
        HomeScope::User
    }
}
