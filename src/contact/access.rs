use http::StatusCode;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::Value;

use super::{Failure, Result};
use crate::{identity::IdentityProfile, setup::open_config};

pub(super) fn contact_name(raw: &str) -> Result<String> {
    if raw.contains("~#") {
        let path = crate::routes::canonical_communication_path(&format!(
            "/std/contact/{}",
            raw.replace('#', "%23")
        ))?;
        return Ok(path.trim_start_matches("/std/contact/").replace("%23", "#"));
    }
    let segment = crate::routes::identity_segment(raw, &[])?;
    Ok(format!("{segment}.dhttp.net"))
}

pub(crate) fn bound_subject(
    profile: &IdentityProfile,
    name: &str,
) -> crate::Result<Option<String>> {
    let db = open_config(profile, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    Ok(db
        .query_row(
            "SELECT subject_id FROM contact WHERE name=?1",
            [name],
            |row| row.get(0),
        )
        .optional()?)
}

pub(super) fn validate_rules(rules: &Value) -> Result<()> {
    let invalid = || {
        Failure(
            StatusCode::BAD_REQUEST,
            "invalid contact permission map".into(),
        )
    };
    let rules = rules.as_object().ok_or_else(invalid)?;
    for (path, methods) in rules {
        let methods = methods.as_array().ok_or_else(invalid)?;
        if !path.starts_with('/')
            || path.contains(['?', '#'])
            || path.contains("//")
            || path.split('/').any(|segment| matches!(segment, "." | ".."))
            || crate::routes::canonical_communication_path(path)? != *path
        {
            return Err(invalid());
        }
        for method in methods {
            let method = method.as_str().ok_or_else(invalid)?;
            method
                .parse::<access_control::Method>()
                .map_err(|_| invalid())?;
        }
    }
    Ok(())
}

pub(super) fn install_rules(db: &Connection, target: &str, rules: &Value) -> Result<()> {
    let mut insert = db.prepare(
        "INSERT INTO access_rule (grantee,method,api,effect,created_at,updated_at)
         VALUES (?1,?2,?3,'allow',unixepoch(),unixepoch())
         ON CONFLICT (grantee,method,api) DO UPDATE SET effect=excluded.effect,updated_at=excluded.updated_at",
    )?;
    for (path, methods) in rules.as_object().unwrap() {
        for method in methods.as_array().unwrap() {
            insert.execute(params![
                target,
                method.as_str().unwrap(),
                if path == "/" {
                    path.as_str()
                } else {
                    path.trim_end_matches('/')
                }
            ])?;
        }
    }
    Ok(())
}
