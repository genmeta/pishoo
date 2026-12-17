//! Shared identity and network fixtures, compiled only for unit tests.
#[path = "test_support/credentials.rs"]
pub(crate) mod credentials;
#[path = "test_support/identity.rs"]
pub(crate) mod identity;

pub(crate) const SELECT_VERSION: &str = "accept-versions";
pub(crate) const EXECUTED_VERSION: &str = "version";

/// Open daccess against a temporary test identity database.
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

/// The last published identity layout. Build it without calling the current initializer.
pub(crate) fn v4_database(profile: &crate::identity::IdentityProfile) -> rusqlite::Connection {
    let path = profile.join(crate::setup::IDENTITY_DATABASE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")
        .unwrap();
    access_control::init_schema(&db).unwrap();
    db.execute_batch(include_str!("../../src/setup/sql/identity.sql"))
        .unwrap();
    db.execute_batch(include_str!(
        "../../src/setup/sql/migrations/v4_package.sql"
    ))
    .unwrap();
    db
}
