//! One-time conversion of the published Message 0.3.7 and Group 0.1.4 grants.
//! Rewrite the authority scopes into the same Access rules that the host evaluates.
use rusqlite::{Connection, OptionalExtension, params};

use crate::Result;

const GROUP: &str = "/std/comm/group";
const MESSAGE: &str = "/std/comm/message";
const AUTHOR: &str = "dev.genmeta.tech.dhttp.net";

// Paths are relative to their service roots. Group broadcast is the one
// operation whose authority moves to a different service.
const GROUP_READS: &[(&str, &str)] = &[
    ("/{topic}/member/list", "/{own_group}/member"),
    ("/{topic}/avatar", "/{own_group}/avatar"),
    (
        "/{topic}/member/{member}/avatar",
        "/{own_group}/profile/{member}/avatar",
    ),
    (
        "/{topic}/member/{member}/nickname",
        "/{own_group}/member/{member}",
    ),
    (
        "/{topic}/member/{member}/introduction",
        "/{own_group}/member/{member}",
    ),
    ("/{topic}/member", "/{own_group}/member/{caller}"),
    ("/{topic}/member/list", "/{own_group}/member/{member}"),
];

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

pub(super) fn transition(db: &Connection, id: &str, from: &str, to: &str) -> Result<()> {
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
    let mut rules = db.prepare("SELECT method,api,effect,grantee,grantee_subject,created_at,updated_at
        FROM acl.access_rules ORDER BY CASE effect WHEN 'deny' THEN 0 WHEN 'review' THEN 1 ELSE 2 END,
            length(api) DESC, (method<>'*') DESC, grantee, api")?;
    let rows = rules
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut mappings = Vec::new();
    if root == GROUP {
        mappings.push((
            "POST",
            format!("{GROUP}/{{topic}}/broadcast"),
            "POST",
            format!("{MESSAGE}/{{own_group}}"),
        ));
        for &(old, new) in GROUP_READS {
            mappings.push(("GET", format!("{GROUP}{old}"), "GET", format!("{GROUP}{new}")));
        }
        for &(verb, new) in crate::routes::grants::GROUP_RULES {
            if verb != "GET" && new.starts_with("/std/comm/group/") {
                mappings.push(("POST", format!("{GROUP}/{{topic}}/member"), verb, new.into()));
            }
        }
    } else {
        for &(verb, new) in crate::routes::grants::MESSAGE_RULES
            .iter()
            .chain(crate::routes::grants::GROUP_RULES)
        {
            if new.starts_with("/std/comm/message/")
                && !(verb == "POST" && new.contains("{own_group}"))
            {
                mappings.push(("POST", MESSAGE.into(), verb, new.into()));
            }
        }
    }
    for (method, api, effect, grantee, subject, created, updated) in rows {
        for (old_method, old, new_method, target) in &mappings {
            if method != "*" && method != *old_method {
                continue;
            }
            let Some(pattern) = pattern(&api, old, target) else {
                continue;
            };
            db.execute(
                "INSERT INTO acl.access_rules(grantee,method,api,effect,grantee_subject,created_at,updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(grantee,method,api) DO NOTHING",
                params![grantee,new_method,pattern,effect,subject,created,updated],
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/package/communication_migration.rs"]
mod tests;
