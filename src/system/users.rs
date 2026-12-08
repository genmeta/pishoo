//! Import into a private staging profile, then durably publish a managed identity.
use std::{io::Write, path::Path};

use qtls::PemObject;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::storage::{canonical, conflict, private_directory};
use crate::{
    Error, Result,
    identity::{IdentityHome, IdentityProfile},
};

pub(super) fn profile(home: &IdentityHome, name: &str) -> IdentityProfile {
    IdentityProfile::try_from(
        home.join(name.trim_end_matches(dhttp_identity::name::DhttpName::SUFFIX)),
    )
    .unwrap()
}

fn write_private(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn verify_chain(
    certs: &[qtls::CertificateDer<'_>],
    name: &str,
    root_der: &[u8],
) -> Result<String> {
    let bad = || Error::BadRequest("invalid identity certificate chain".into());
    let first = certs.first().ok_or_else(bad)?;
    if certs.len() > 8 {
        return Err(bad());
    }
    let root = qtls::CertificateDer::from(root_der);
    let anchor = webpki::anchor_from_trusted_cert(&root).map_err(|_| bad())?;
    let leaf = webpki::EndEntityCert::try_from(first).map_err(|_| bad())?;
    leaf.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &certs[1..],
        qtls::UnixTime::now(),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|_| bad())?;
    leaf.verify_is_valid_for_subject_name(&qtls::ServerName::try_from(name).map_err(|_| bad())?)
        .map_err(|_| bad())?;
    let ski =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(certs).map_err(|_| bad())?;
    if ski.chain().usage() != dhttp_identity::certificate::CertificateUsage::ClientAndServer {
        return Err(bad());
    }
    Ok(ski.owner_hash().as_str().to_owned())
}

pub(super) struct NewUser<'a> {
    pub(super) destination: IdentityProfile,
    subject: String,
    certificate: &'a str,
    key: &'a str,
    certs: Vec<qtls::CertificateDer<'static>>,
    ocsp: Option<&'a Value>,
}

impl<'a> NewUser<'a> {
    pub(super) fn parse(home: &IdentityHome, body: &'a Value, root_der: &[u8]) -> Result<Self> {
        let object = body
            .as_object()
            .ok_or_else(|| Error::BadRequest("user requires a JSON object".into()))?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "name" | "certificate" | "private_key" | "ocsp"
            )
        }) {
            return Err(Error::BadRequest("unknown user field".into()));
        }
        let name = canonical(super::required(body, "name")?)?;
        let certificate = super::required(body, "certificate")?;
        let key = super::required(body, "private_key")?;
        let certs = qtls::CertificateDer::pem_slice_iter(certificate.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| Error::BadRequest("invalid certificate PEM".into()))?;
        let subject = verify_chain(&certs, &name, root_der)?;
        let parsed = qtls::PrivateKeyDer::from_pem_slice(key.as_bytes())
            .map_err(|_| Error::BadRequest("invalid private key PEM".into()))?;
        let signing_key = qtls::default_provider()
            .key_provider
            .load_private_key(parsed)
            .map_err(|_| Error::BadRequest("unsupported private key".into()))?;
        let (_, leaf) = x509_parser::parse_x509_certificate(certs[0].as_ref())
            .map_err(|_| Error::BadRequest("invalid leaf certificate".into()))?;
        if signing_key
            .public_key()
            .is_none_or(|public_key| public_key.as_ref() != leaf.public_key().raw)
        {
            return Err(Error::BadRequest(
                "private key does not match certificate".into(),
            ));
        }
        Ok(Self {
            destination: profile(home, &name),
            subject,
            certificate,
            key,
            certs,
            ocsp: body.get("ocsp"),
        })
    }

    pub(super) fn existing(&self, home: &IdentityHome, db: &Connection) -> Result<bool> {
        existing_user(home, db, &self.destination, &self.subject)
    }

    pub(super) fn result(&self, created: bool) -> Value {
        json!({"name":self.destination.name(),"subject_id":self.subject,"created":created})
    }

    pub(super) async fn stage(
        &self,
        home: &IdentityHome,
        root_der: &[u8],
    ) -> Result<tempfile::TempDir> {
        let ocsp = match self.ocsp {
            Some(value) => {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(
                        value
                            .as_str()
                            .ok_or_else(|| Error::BadRequest("ocsp must be base64".into()))?,
                    )
                    .map_err(|_| Error::BadRequest("ocsp must be base64".into()))?
            }
            None => dhttp::ocsp::fetch_with_roots(&self.certs, &[root_der])
                .await
                .map_err(|error| Error::InvalidIdentity(error.to_string()))?,
        };
        qtls::validate_ocsp(&ocsp, &self.certs, qtls::UnixTime::now())
            .map_err(|_| Error::BadRequest("invalid OCSP response".into()))?;
        let staging = tempfile::Builder::new()
            .prefix(".pishoo-user-")
            .tempdir_in(home.as_path())?;
        let staged = profile(
            &IdentityHome::new(staging.path().into()),
            self.destination.name(),
        );
        private_directory(&staged.ssl_dir())?;
        write_private(&staged.cert_path(), self.certificate.as_bytes(), 0o400)?;
        write_private(&staged.key_path(), self.key.as_bytes(), 0o400)?;
        write_private(&staged.ocsp_path(), &ocsp, 0o600)?;
        crate::configure(&staged, Some("all"), true)?;
        sync_tree(staged.path())?;
        Ok(staging)
    }

    pub(super) fn publish(
        &self,
        home: &IdentityHome,
        tx: rusqlite::Transaction<'_>,
        staging: tempfile::TempDir,
    ) -> Result<Value> {
        if self.existing(home, &tx)? {
            return Ok(self.result(false));
        }
        let staged = profile(
            &IdentityHome::new(staging.path().into()),
            self.destination.name(),
        );
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            staged.path(),
            rustix::fs::CWD,
            self.destination.path(),
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|error| {
            if error == rustix::io::Errno::EXIST {
                conflict("identity_path_already_exists")
            } else {
                std::io::Error::from(error).into()
            }
        })?;
        let committed = (|| {
            sync_directory(home.as_path())?;
            tx.execute(
            "INSERT INTO managed_user(name,subject_id,profile_path,phase) VALUES(?1,?2,?3,'active')",
            params![self.destination.name(), self.subject, self.destination.path().to_string_lossy()],
        )?;
            tx.commit()?;
            Ok::<_, Error>(())
        })();
        if let Err(error) = committed {
            std::fs::remove_dir_all(self.destination.path())?;
            sync_directory(home.as_path())?;
            return Err(error);
        }
        Ok(self.result(true))
    }
}

fn existing_user(
    home: &IdentityHome,
    db: &Connection,
    destination: &IdentityProfile,
    subject: &str,
) -> Result<bool> {
    let name = destination.name();
    let previous: Option<(String, String)> = db
        .query_row(
            "SELECT subject_id,phase FROM managed_user WHERE name=?1",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((owner, phase)) = previous {
        if owner != subject || phase != "active" {
            return Err(conflict("user_creation_in_progress_or_owner_changed"));
        }
        check_profile(destination.path(), subject)?;
        return Ok(true);
    }
    match destination.path().symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(_) => return Err(conflict("identity_path_already_exists")),
    }
    let registered: Option<String> = db
        .query_row(
            "SELECT subject_id FROM administrator WHERE name=?1",
            [name],
            |row| row.get(0),
        )
        .optional()?;
    if registered.as_deref().is_some_and(|owner| owner != subject) {
        return Err(conflict("administrator_owner_changed"));
    }
    if crate::server::local_profiles(home)?
        .iter()
        .any(|p| p.name() == name)
    {
        return Err(conflict("identity_already_exists"));
    }
    Ok(false)
}

fn sync_directory(path: &Path) -> Result<()> {
    std::fs::File::open(path)?.sync_all()?;
    Ok(())
}

fn sync_tree(path: &Path) -> Result<()> {
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_tree(&entry.path())?;
        } else {
            std::fs::File::open(entry.path())?.sync_all()?;
        }
    }
    sync_directory(path)
}

fn check_profile(path: &Path, subject: &str) -> Result<()> {
    if !path.symlink_metadata()?.file_type().is_dir() {
        return Err(conflict("managed_identity_path_changed"));
    }
    let pem = std::fs::read(path.join("ssl/fullchain.crt"))?;
    let certificates = x509_parser::pem::Pem::iter_from_buffer(&pem)
        .map(|item| item.map(|pem| qtls::CertificateDer::from(pem.contents)))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| conflict("managed_identity_owner_changed"))?;
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(&certificates)
        .map_err(|_| conflict("managed_identity_owner_changed"))?;
    if ski.owner_hash().as_str() != subject {
        return Err(conflict("managed_identity_owner_changed"));
    }
    Ok(())
}

/// One damaged identity must not prevent healthy identities from serving.
pub(super) fn recover(db: &mut Connection) -> Result<()> {
    let rows = db.prepare("SELECT name,phase,subject_id,profile_path FROM managed_user WHERE phase<>'active' ORDER BY name")?
        .query_map([], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?,row.get::<_,String>(3)?)))?
        .collect::<std::result::Result<Vec<_>,_>>()?;
    for (name, phase, subject, path) in rows {
        if let Err(error) = recover_user(db, &name, &phase, &subject, Path::new(&path)) {
            tracing::warn!(identity=%name, %error, "Identity recovery failed; retaining journal for retry");
        }
    }
    Ok(())
}

fn check_managed_path(name: &str, path: &Path) -> Result<()> {
    let destination = IdentityProfile::try_from(path)
        .map_err(|_| Error::InvalidConfig("invalid managed identity path".into()))?;
    if !path.is_absolute() || destination.name() != name {
        return Err(Error::InvalidConfig(
            "managed identity path does not match name".into(),
        ));
    }
    Ok(())
}

fn remove_profile(path: &Path, subject: &str) -> Result<()> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(_) => check_profile(path, subject)?,
    }
    std::fs::remove_dir_all(path)?;
    sync_directory(path.parent().unwrap())
}

fn recover_user(
    db: &mut Connection,
    name: &str,
    phase: &str,
    subject: &str,
    path: &Path,
) -> Result<()> {
    if phase == "pending"
        && check_managed_path(name, path).is_ok()
        && check_profile(path, subject).is_ok()
    {
        db.execute(
            "UPDATE managed_user SET phase='active' WHERE name=?1",
            [name],
        )?;
        return Ok(());
    }
    if phase == "deleting" {
        check_managed_path(name, path)?;
        remove_profile(path, subject)?;
    }
    db.execute("DELETE FROM managed_user WHERE name=?1", [name])?;
    Ok(())
}

pub(super) async fn delete(home: &IdentityHome, db: &mut Connection, name: &str) -> Result<Value> {
    let name = canonical(name)?;
    let recorded = db
        .query_row(
            "SELECT subject_id,profile_path FROM managed_user WHERE name=?1",
            [&name],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    let (subject, path) = if let Some(recorded) = recorded {
        recorded
    } else {
        let Some(profile) = crate::server::local_profiles(home)?
            .into_iter()
            .find(|profile| profile.name() == name)
        else {
            return Ok(json!({"name":name,"deleted":false}));
        };
        let certs = profile
            .load_certificates()
            .await
            .map_err(|_| Error::InvalidIdentity("cannot inspect identity certificate".into()))?;
        let visitor = super::identity(profile.name(), &certs)?;
        (
            visitor.subject_id().as_str().to_owned(),
            profile.path().to_string_lossy().into_owned(),
        )
    };
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let path = Path::new(&path);
    check_managed_path(&name, path)?;
    remove_profile(path, &subject)?;
    tx.execute("DELETE FROM managed_user WHERE name=?1", [&name])?;
    tx.commit()?;
    Ok(json!({"name":name,"deleted":true}))
}
