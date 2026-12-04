//! One-time conversion of the published Message 0.3.7 and Group 0.1.4 grants.
//! Each source contributes its own entry; an edit or revocation only changes that source.
use rusqlite::{Connection, OptionalExtension, params};

use crate::{Error, Result};

const GROUP: &str = "/std/comm/group";
const MESSAGE: &str = "/std/comm/message";
const AUTHOR: &str = "dev.genmeta.tech.dhttp.net";

// Old and current routes are relative to the service roots. The current path is
// absolute where an operation moved between services.
const MAP: &[(&str, &str, &str, &str, &str)] = &[
    (
        GROUP,
        "POST",
        "/{topic}/broadcast",
        "POST",
        "/std/comm/message/{own_group}",
    ),
    (
        GROUP,
        "GET",
        "/{topic}/member/list",
        "GET",
        "/std/comm/group/{own_group}/member",
    ),
    (
        GROUP,
        "GET",
        "/{topic}/avatar",
        "GET",
        "/std/comm/group/{own_group}/avatar",
    ),
    (
        GROUP,
        "GET",
        "/{topic}/member/{member}/avatar",
        "GET",
        "/std/comm/group/{own_group}/profile/{member}/avatar",
    ),
    (
        GROUP,
        "GET",
        "/{topic}/member/{member}/nickname",
        "GET",
        "/std/comm/group/{own_group}/profile/{member}/nickname",
    ),
    (
        GROUP,
        "GET",
        "/{topic}/member/{member}/introduction",
        "GET",
        "/std/comm/group/{own_group}/profile/{member}/introduction",
    ),
    (
        GROUP,
        "GET",
        "/{topic}/member",
        "GET",
        "/std/comm/group/{own_group}/membership/{caller}",
    ),
    (
        GROUP,
        "GET",
        "/{topic}/member/list",
        "GET",
        "/std/comm/group/{own_group}/member/{member}",
    ),
    (
        GROUP,
        "POST",
        "/{topic}/member",
        "PUT",
        "/std/comm/group/{own_group}/requests/{caller}",
    ),
    (
        GROUP,
        "POST",
        "/{topic}/member",
        "PUT",
        "/std/comm/group/{peer_group}/inbox/invitation",
    ),
    (
        GROUP,
        "POST",
        "/{topic}/member",
        "PATCH",
        "/std/comm/group/{own_group}/member/{caller}",
    ),
    (
        GROUP,
        "POST",
        "/{topic}/member",
        "PUT",
        "/std/comm/group/{own_group}/leaves/{caller}",
    ),
    (MESSAGE, "POST", "", "POST", "/std/comm/message/{caller}"),
    (
        MESSAGE,
        "POST",
        "",
        "GET",
        "/std/comm/message/{caller}/file/{file}",
    ),
    (
        MESSAGE,
        "POST",
        "",
        "HEAD",
        "/std/comm/message/{caller}/file/{file}",
    ),
    (
        MESSAGE,
        "POST",
        "",
        "GET",
        "/std/comm/message/{own_group}/history",
    ),
    (
        MESSAGE,
        "POST",
        "",
        "GET",
        "/std/comm/message/{own_group}/file/{file}",
    ),
    (
        MESSAGE,
        "POST",
        "",
        "HEAD",
        "/std/comm/message/{own_group}/file/{file}",
    ),
    (
        MESSAGE,
        "POST",
        "",
        "PATCH",
        "/std/comm/message/{own_group}/file/{file}",
    ),
];

/// Hash the ACL snapshot, including identity bindings used by the conversion.
pub(super) fn revision(db: &Connection) -> Result<String> {
    let mut digest = blake3::Hasher::new();
    for sql in [
        "SELECT json_array(id,method,api,effect,grantee_type,grantee) FROM acl.access_rules ORDER BY id",
        "SELECT json_array(name,hex(subject_id),status) FROM acl.contacts ORDER BY name",
    ] {
        let mut q = db.prepare(sql)?;
        for row in q.query_map([], |r| r.get::<_, String>(0))? {
            let row = row?;
            digest.update(row.as_bytes());
            digest.update(b"\n");
        }
    }
    Ok(digest.finalize().to_hex().to_string())
}

fn pattern(api: &str, template: &str, target: &str) -> Option<String> {
    let mut bound = target.to_owned();
    let mut parts = template.trim_start_matches('/').split('/');
    for raw in api.split('/').filter(|s| !s.is_empty()) {
        match parts.next()? {
            "{topic}" => {
                if !raw
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
                {
                    return None;
                }
                bound = bound
                    .replace("{own_group}", &format!("{{owner}}~%23{raw}"))
                    .replace("{peer_group}", &format!("{{peer}}~%23{raw}"));
            }
            "{member}" => {
                bound = bound.replace(
                    "{member}",
                    &crate::routes::identity_segment(raw, &["list"]).ok()?,
                )
            }
            literal if literal == raw => (),
            _ => return None,
        }
    }
    Some(bound)
}

pub(super) fn transition(
    db: &Connection,
    id: &str,
    from: &str,
    to: &str,
    planned: Option<&str>,
) -> Result<()> {
    let (_, package) = id.split_once('/').unwrap_or(("", id));
    if !id.starts_with(&format!("{AUTHOR}/")) {
        return Ok(());
    }
    let root = match (package, from, to) {
        ("std/comm/group", "0.1.4", "0.1.5") => GROUP,
        ("std/comm/message", "0.3.7", "0.3.8") => MESSAGE,
        _ => return Ok(()),
    };
    if db
        .query_row(
            "SELECT 1 FROM acl.sqlite_master WHERE name='access_rules'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_none()
    {
        return Ok(());
    }
    if let Some(planned) = planned
        && planned != revision(db)?
    {
        return Err(Error::PackagePolicy {
            code: "acl_revision_changed",
            status: http::StatusCode::CONFLICT,
        });
    }
    db.execute_batch(include_str!("../setup/sql/communication_grants.sql"))?;
    if db
        .query_row(
            "SELECT 1 FROM acl.communication_contract WHERE package=?",
            [package],
            |_| Ok(()),
        )
        .optional()?
        .is_some()
    {
        return Ok(());
    }
    let mut rules=db.prepare("SELECT r.id,r.method,r.api,r.effect,r.grantee,c.subject_id FROM acl.access_rules r LEFT JOIN acl.contacts c ON c.name=r.grantee ORDER BY r.id")?;
    let mut rows = rules.query([])?;
    while let Some(row) = rows.next()? {
        let (source, method, api, effect, grantee, subject) = (
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Option<Vec<u8>>>(5)?,
        );
        for &(service, old_method, old, new_method, target) in MAP {
            if service != root || (method != "*" && method != old_method) {
                continue;
            }
            let Some(pattern) = pattern(&api, &format!("{service}{old}"), target) else {
                continue;
            };
            let priority = (api.split('/').filter(|s| !s.is_empty()).count() * 2
                + usize::from(method != "*")) as i64;
            db.execute("INSERT INTO acl.communication_grant(source_id,operation,method,pattern,grantee,subject,effect,priority) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                 params![source,target,new_method,pattern,grantee,subject,effect,priority])?;
        }
    }
    db.execute(
        "INSERT INTO acl.communication_contract VALUES(?,?)",
        params![package, to],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/package/communication_migration.rs"]
mod tests;
