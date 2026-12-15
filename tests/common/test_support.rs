//! Shared identity and network fixtures, compiled only for unit tests.
#[path = "test_support/credentials.rs"]
pub(crate) mod credentials;
#[path = "test_support/identity.rs"]
pub(crate) mod identity;

// Generic exact-selection tests use the primary protocol of each build.
pub(crate) const SELECT_VERSION: &str = if cfg!(feature = "multi-version") {
    "accept-version"
} else {
    "pishoo-package-version"
};
pub(crate) const EXECUTED_VERSION: &str = if cfg!(feature = "multi-version") {
    "version"
} else {
    "pishoo-package-version"
};

/// Open Stage 1 daccess against a temporary test identity database.
pub(crate) async fn access(
    uri: &str,
    name: &str,
    subject: &access_control::SubjectId,
) -> Result<access_control::AccessService, access_control::Error> {
    let connection = if uri == "sqlite::memory:" {
        rusqlite::Connection::open_in_memory()?
    } else {
        let filename = uri.strip_prefix("sqlite://").unwrap_or(uri);
        let filename = filename.split_once('?').map_or(filename, |(path, _)| path);
        let candidate = std::path::Path::new(filename);
        let path = if let Some(system) = candidate
            .parent()
            .filter(|dir| dir.ends_with("access"))
            .and_then(std::path::Path::parent)
            .filter(|dir| dir.ends_with("sys"))
        {
            let path = system.join("database");
            if !path.exists() {
                let identity = system.parent().and_then(std::path::Path::parent).unwrap();
                let profile = crate::identity::IdentityProfile::try_from(identity.to_path_buf())
                    .expect("test identity path");
                crate::setup::initialize_config(&profile)
                    .expect("initialize test identity database");
            }
            path
        } else {
            candidate.to_path_buf()
        };
        rusqlite::Connection::open(path)?
    };
    access_control::AccessService::from_connection(
        connection,
        name,
        subject.clone(),
        Default::default(),
    )
}
