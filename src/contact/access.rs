//! Owner identity and access to daccess contacts and ACL rules.
use access_control::AccessService;

use super::{Failure, fail};

pub(super) fn owner(endpoint: &dhttp::Endpoint) -> Result<access_control::Visitor, Failure> {
    let local = endpoint
        .local_authority()
        .map_err(|e| fail(500, e.to_string()))?;
    let ski = dhttp_home::certificate::extract_dhttp_subject_key_identifier(local.certificates())
        .map_err(|e| fail(500, e.to_string()))?;
    Ok(access_control::Visitor::new(
        endpoint.name(),
        access_control::SubjectId::new(ski.owner_hash().as_str().as_bytes())
            .map_err(|_| fail(500, "invalid local subject identity"))?,
    ))
}
pub(super) async fn shared_detail(
    access: &AccessService,
    visitor: &access_control::Visitor,
    segment: &str,
) -> Result<bool, Failure> {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    let path = format!("/std/contact/{segment}");
    let row=access.database().query_one_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
        "SELECT EXISTS(SELECT 1 FROM access_rules WHERE api=? AND method IN ('GET','*') AND grantee IN (?,'**','*?') AND (grantee_subject IS NULL OR grantee_subject=?) AND effect IN ('allow','review')) AS shared",
        [path.into(),visitor.name().into(),visitor.subject_id().as_bytes().to_vec().into()])).await.map_err(|e|fail(500,e.to_string()))?;
    Ok(row
        .and_then(|r| r.try_get::<bool>("", "shared").ok())
        .unwrap_or(false))
}
