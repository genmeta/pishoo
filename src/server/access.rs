use std::sync::Arc;

use access_control::{AccessService, SubjectId};
use rusqlite::OpenFlags;

use crate::{Error, Result, identity::IdentityProfile, setup::open_config};

pub(crate) async fn load_access(
    profile: &IdentityProfile,
    subject: &SubjectId,
) -> Result<Arc<AccessService>> {
    let conn = open_config(profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let subjects = {
        let mut statement =
            conn.prepare("SELECT name,subject_id FROM contact WHERE instr(name,'~#')=0")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.map(|row| {
            let (name, subject) = row?;
            let subject = SubjectId::try_from(subject)
                .map_err(|error| Error::InvalidConfig(error.to_string()))?;
            Ok((name, subject))
        })
        .collect::<Result<_>>()?
    };
    Ok(Arc::new(AccessService::from_connection(
        conn,
        profile.name(),
        subject.clone(),
        subjects,
    )?))
}
