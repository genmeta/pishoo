//! Shared identity and network fixtures, compiled only for unit tests.
#[path = "test_support/credentials.rs"]
pub(crate) mod credentials;
#[path = "test_support/identity.rs"]
pub(crate) mod identity;

pub(crate) const SELECT_VERSION: &str = "accept-version";
pub(crate) const EXECUTED_VERSION: &str = "version";

/// Capture only the events in the caller's scoped subscriber, using the real log format.
pub(crate) fn diagnostics(
    path: &std::path::Path,
) -> impl tracing::Subscriber + Send + Sync + 'static {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .event_format(crate::log::NginxErrorFormat)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(std::sync::Mutex::new(std::fs::File::create(path).unwrap()))
        .finish()
}

/// Open daccess against a temporary test identity database.
pub(crate) async fn access(
    uri: &str,
    name: &str,
    subject: &access_control::SubjectId,
) -> Result<access_control::AccessService, access_control::Error> {
    let connection = if uri == "sqlite::memory:" {
        let db = rusqlite::Connection::open_in_memory()?;
        // An ACL miss on a bound visitor also reads the identity's contact table.
        db.execute_batch(include_str!("../../src/setup/sql/identity.sql"))?;
        db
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

/// Released 0.9.3 and 0.9.4 used daccess 0.3.0, before permission sets.
pub(crate) fn v4_database(profile: &crate::identity::IdentityProfile) -> rusqlite::Connection {
    let path = profile.join(crate::setup::IDENTITY_DATABASE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")
        .unwrap();
    db.execute_batch(include_str!("../../src/setup/sql/migrations/v4_access.sql"))
        .unwrap();
    db.execute_batch(include_str!("../../src/setup/sql/identity.sql"))
        .unwrap();
    db.execute_batch(include_str!(
        "../../src/setup/sql/migrations/v4_package.sql"
    ))
    .unwrap();
    db
}

pub(crate) fn old_db(
    profile: &crate::identity::IdentityProfile,
    name: &str,
    sql: &str,
) -> rusqlite::Connection {
    let path = profile.join(format!(".volume/sys/{name}"));
    std::fs::create_dir_all(&path).unwrap();
    let db = rusqlite::Connection::open(path.join("database")).unwrap();
    db.execute_batch(sql).unwrap();
    db
}

/// Released 0.9.2 stores settings and catalog grants in separate databases.
pub(crate) fn legacy_catalog(profile: &crate::identity::IdentityProfile) -> rusqlite::Connection {
    old_db(
        profile,
        "setting",
        "CREATE TABLE setting(key,value); CREATE TABLE proxy_location(location,proxy_pass);",
    );
    old_db(profile, "access",
        "CREATE TABLE contacts(id INTEGER PRIMARY KEY,name,subject_id,alias,description,status,requests,offers,expired_after,created_at,updated_at);
         CREATE TABLE access_rules(id,grantee,method,api,effect,created_at,updated_at);
         CREATE TABLE access_reviews(id,visitor,visitor_sid,method,api,stage,reason,expired_after,created_at,updated_at,remember,decided_at,grant_expires_at,consumed_at,invalidated_at);",
    )
}
