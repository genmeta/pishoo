//! Persistent local directory projections. DHTTP authentication remains in daccess.
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement, TransactionTrait};

use super::*;

pub(super) fn group_name(raw: &str) -> Result<String, Failure> {
    let (host, suffix) = raw
        .split_once("~#")
        .ok_or_else(|| fail(400, "invalid group name"))?;
    let host = name(host)?;
    if suffix.is_empty()
        || matches!(suffix, "." | "..")
        || suffix.len() > 80
        || !suffix.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
        })
    {
        return Err(fail(400, "invalid group name"));
    }
    let canonical = format!("{}~#{suffix}", host.trim_end_matches(".dhttp.net"));
    if canonical != raw {
        return Err(fail(400, "invalid group name"));
    }
    Ok(canonical)
}
fn hash(raw: &str) -> Result<(), Failure> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(fail(400, "invalid owner hash"));
    }
    Ok(())
}
fn failure(error: sea_orm::DbErr) -> Failure {
    if matches!(
        error.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    ) {
        fail(409, "contact alias or name conflict")
    } else {
        fail(500, error.to_string())
    }
}

pub(super) fn is_group_provider(id: &str) -> bool {
    id.split_once('/').is_some_and(|(author, package)| {
        crate::package::is_standard_author(author) && package == "std/comm/group"
    })
}

pub(super) async fn entry(db: &impl ConnectionTrait, name: &str) -> Result<Value, Failure> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT name,CAST(subject_id AS TEXT) AS subject,alias,created_at,updated_at
         FROM contacts WHERE name=? AND status=2",
            [group_name(name)?.into()],
        ))
        .await
        .map_err(failure)?
        .ok_or_else(|| fail(404, "contact not found"))?;
    Ok(json!({"kind":"group","class":"Group","name":name,
        "bound_subject":row.try_get::<String>("","subject").map_err(failure)?,
        "alias":row.try_get::<Option<String>>("","alias").map_err(failure)?,
        "created_at":row.try_get::<i64>("","created_at").map_err(failure)?,
        "updated_at":row.try_get::<i64>("","updated_at").map_err(failure)?}))
}

pub(super) async fn put(
    access: &AccessService,
    name: &str,
    subject: &str,
    service: &str,
    time: i64,
) -> Result<Value, Failure> {
    if !is_group_provider(service) {
        return Err(fail(403, "local_group_required"));
    }
    let name = group_name(name)?;
    hash(subject)?;
    let tx = access.database().begin().await.map_err(failure)?;
    tx.execute_raw(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO contacts(name,subject_id,status,created_at,updated_at) VALUES(?,?,2,?,?)
         ON CONFLICT(name) DO UPDATE SET subject_id=excluded.subject_id,status=2,
         created_at=excluded.created_at,updated_at=max(contacts.updated_at+1,excluded.updated_at)
         WHERE contacts.status=6",
        [
            name.as_str().into(),
            subject.as_bytes().to_vec().into(),
            time.into(),
            time.into(),
        ],
    ))
    .await
    .map_err(failure)?;
    let value = entry(&tx, &name).await?;
    if value["bound_subject"] != subject {
        return Err(fail(409, "group_binding_conflict"));
    }
    tx.commit().await.map_err(failure)?;
    Ok(value)
}

pub(super) async fn patch(
    access: &AccessService,
    target: &str,
    doc: &Value,
    time: i64,
) -> Result<Value, Failure> {
    if doc
        .as_object()
        .is_none_or(|v| v.len() != 1 || !v.contains_key("alias"))
    {
        return Err(fail(400, "expected alias"));
    }
    let alias = match &doc["alias"] {
        Value::Null => None,
        Value::String(s) if s.chars().count() <= 80 && !s.chars().any(char::is_control) => {
            Some(s.clone()).filter(|v| !v.is_empty())
        }
        _ => return Err(fail(400, "invalid alias")),
    };
    let tx = access.database().begin().await.map_err(failure)?;
    tx.execute_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
        "UPDATE contacts SET alias=?1,updated_at=max(updated_at+1,?2) WHERE name=?3 AND status=2 AND alias IS NOT ?1",
        [alias.into(),time.into(),group_name(target)?.into()])).await.map_err(failure)?;
    let result = entry(&tx, target).await?;
    tx.commit().await.map_err(failure)?;
    Ok(result)
}

pub(super) fn etag(value: &Value) -> Option<String> {
    let subject = value["bound_subject"].as_str()?;
    hash(subject).ok()?;
    let name = value["name"].as_str()?;
    let updated = value["updated_at"].as_i64()?;
    Some(format!("\"{name}-{subject}-{updated}\""))
}

pub(super) async fn remove(
    access: &AccessService,
    name: &str,
    expected: Option<&str>,
) -> Result<(), Failure> {
    let expected = expected.ok_or_else(|| fail(428, "If-Match required"))?;
    let tx = access.database().begin().await.map_err(failure)?;
    let current = entry(&tx, name).await?;
    if etag(&current).as_deref() != Some(expected) {
        return Err(fail(412, "group contact changed"));
    }
    let rows = tx
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE contacts SET status=6,updated_at=max(unixepoch(),updated_at+1)
         WHERE name=? AND subject_id=? AND updated_at=? AND status=2",
            [
                name.into(),
                current["bound_subject"]
                    .as_str()
                    .unwrap()
                    .as_bytes()
                    .to_vec()
                    .into(),
                current["updated_at"].as_i64().unwrap().into(),
            ],
        ))
        .await
        .map_err(failure)?;
    if rows.rows_affected() != 1 {
        return Err(fail(412, "group contact changed"));
    }
    tx.commit().await.map_err(failure)
}
