//! Resolve a current communication operation using its persisted authorization sources.
use access_control::{AccessService, Effect, Grantee, Visitor};
use http::Method;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement, TransactionTrait};

use crate::{Error, Result};

pub(super) struct Decision {
    pub(super) effect: Effect,
    pub(super) grantee: Grantee,
    pub(super) member_history: bool,
}

fn matches(pattern: &str, path: &str, owner: &str, peer: &str) -> bool {
    let mut parts = path.split('/');
    for segment in pattern.split('/') {
        let Some(value) = parts.next() else {
            return false;
        };
        let member = |anchor: &str| {
            value
                .split_once("~%23")
                .is_some_and(|(name, topic)| name == anchor && !topic.is_empty())
        };
        let matched = match segment {
            "{own_group}" => member(owner),
            "{peer_group}" => member(peer),
            "{caller}" => value == peer,
            "{member}" | "{file}" => !value.is_empty(),
            s if s.starts_with("{owner}~%23") => {
                value.strip_prefix(owner) == s.strip_prefix("{owner}")
            }
            s if s.starts_with("{peer}~%23") => {
                value.strip_prefix(peer) == s.strip_prefix("{peer}")
            }
            _ => segment == value,
        };
        if !matched {
            return false;
        }
    }
    parts.next().is_none()
}

pub(super) async fn decide(
    access: &AccessService,
    method: &Method,
    path: &str,
    visitor: Option<&Visitor>,
    local: Option<&str>,
) -> Result<Option<Decision>> {
    let (Some(visitor), Some(local)) = (visitor, local) else {
        return Ok(None);
    };
    if visitor.name() == local {
        return Ok(None);
    }
    let owner = super::identity_segment(local, &[])?;
    let peer = super::identity_segment(visitor.name(), &["list", "history"])?;
    let tx = access.database().begin().await?;
    let query = |sql: &str, values: Vec<sea_orm::Value>| {
        Statement::from_sql_and_values(DatabaseBackend::Sqlite, sql, values)
    };
    if tx
        .query_one_raw(query(
            "SELECT 1 FROM sqlite_master WHERE name='communication_contract'",
            vec![],
        ))
        .await?
        .is_none()
    {
        return Ok(None);
    }
    // A concrete current policy is adjudicated by daccess, including its implicit defaults.
    let configured=tx.query_one_raw(query(
        "SELECT 1 FROM access_rules WHERE method IN (?1,'*')
         AND (api=?2 OR instr(?2,api||'/')=1)
         AND (api LIKE '/std/comm/group/%' OR api LIKE '/std/comm/message/%' OR (grantee=?3 AND api=?2)) LIMIT 1",
        vec![method.as_str().into(),path.into(),visitor.name().into()],
    )).await?;
    if configured.is_some() {
        return Ok(None);
    }
    let rows=tx.query_all_raw(query(
        "SELECT operation,pattern,grantee,subject,effect,priority FROM communication_grant g
         WHERE method=?1 AND (pattern=?3 OR instr(pattern,'{')>0)
         AND (source_id NOT LIKE 'application:%' OR (grantee=?2 AND EXISTS(
             SELECT 1 FROM contacts WHERE name=g.grantee AND subject_id=g.subject AND status IN (0,2,3))))
         ORDER BY priority DESC, CASE WHEN grantee=?2 THEN 0 WHEN grantee='**' THEN 1 WHEN grantee='*?' THEN 2 ELSE 3 END,
         CASE effect WHEN 'deny' THEN 0 WHEN 'review' THEN 1 ELSE 2 END",
        vec![method.as_str().into(),visitor.name().into(),path.into()],
    )).await?;
    let mut level = None;
    for row in rows {
        let priority = row.try_get::<i64>("", "priority")?;
        if level.is_some_and(|previous| priority < previous) {
            break;
        }
        let pattern = row.try_get::<String>("", "pattern")?;
        if !matches(&pattern, path, &owner, &peer) {
            continue;
        }
        level = Some(priority);
        let grantee = row.try_get::<String>("", "grantee")?;
        if grantee != visitor.name() && grantee != "**" && grantee != "*?" {
            continue;
        }
        let bound = row.try_get::<Option<Vec<u8>>>("", "subject")?;
        let effect = if bound.is_some_and(|hash| hash != visitor.subject_id().as_bytes()) {
            Effect::Deny
        } else {
            row.try_get::<String>("", "effect")?
                .parse()
                .map_err(|_| Error::InvalidConfig("invalid stored communication grant".into()))?
        };
        return Ok(Some(Decision {
            effect,
            grantee: grantee
                .parse()
                .map_err(|_| Error::InvalidConfig("invalid grant principal".into()))?,
            member_history: row.try_get::<String>("", "operation")?
                == "/std/comm/message/{own_group}/history",
        }));
    }
    let group_resource = GROUP_RULES
        .iter()
        .any(|(verb, pattern)| method.as_str() == *verb && matches(pattern, path, &owner, &peer));
    let message_resource = MESSAGE_RULES
        .iter()
        .any(|(verb, pattern)| method.as_str() == *verb && matches(pattern, path, &owner, &peer));
    let original_package = if group_resource && path.starts_with("/std/comm/group/")
        || group_resource && *method == Method::POST
    {
        Some("std/comm/group")
    } else if message_resource || group_resource {
        Some("std/comm/message")
    } else {
        None
    };
    let migrated = if let Some(from) = original_package {
        tx.query_one_raw(query(
            "SELECT 1 FROM communication_contract WHERE package=?",
            vec![from.into()],
        ))
        .await?
        .is_some()
    } else {
        false
    };
    let restricted = level.is_some() || migrated;
    Ok(restricted.then_some(Decision {
        effect: Effect::Deny,
        grantee: Grantee::All,
        member_history: false,
    }))
}

/// Expand the approved, locally resolved capability to the actual resource scope
/// that the approving principal must be authorized to grant.
pub(crate) fn grant_rule_paths(
    capability: &serde_json::Value,
    grantee: &str,
) -> Result<Vec<(String, String)>> {
    let id = capability["id"]
        .as_str()
        .ok_or_else(|| Error::BadRequest("missing capability ID".into()))?;
    let ops = capability["endpoints"]
        .as_array()
        .ok_or_else(|| Error::BadRequest("missing capability operations".into()))?;
    let peer = super::identity_segment(grantee, &["list", "history"])?;
    let mut rules = std::collections::BTreeSet::new();
    let provider = id.split_once(" · ").map(|(name, _)| name);
    let group = provider == Some("dev.genmeta.tech.dhttp.net/std/comm/group")
        && ops.iter().any(|op| {
            op["method"] == "PUT" && op["path"] == "/std/comm/group/{topic}/inbox/invitation"
        });
    let message = provider == Some("dev.genmeta.tech.dhttp.net/std/comm/message")
        && ops
            .iter()
            .any(|op| op["method"] == "POST" && op["path"] == "/std/comm/message/{name}");
    if group || message {
        for &(verb, pattern) in if group { GROUP_RULES } else { MESSAGE_RULES } {
            rules.insert((verb.into(), pattern.replace("{caller}", &peer)));
        }
    } else {
        for op in ops {
            let method = op["method"]
                .as_str()
                .ok_or_else(|| Error::BadRequest("invalid capability method".into()))?;
            let path = op["path"]
                .as_str()
                .filter(|p| p.starts_with('/') && !p.contains(['{', '}']))
                .ok_or_else(|| Error::BadRequest("unbound capability resource".into()))?;
            rules.insert((
                method.to_owned(),
                super::canonical_communication_path(path)?,
            ));
        }
    }
    Ok(rules.into_iter().collect())
}

const MESSAGE_RULES: &[(&str, &str)] = &[
    ("POST", "/std/comm/message/{caller}"),
    ("GET", "/std/comm/message/{caller}/file/{file}"),
    ("HEAD", "/std/comm/message/{caller}/file/{file}"),
];
const GROUP_RULES: &[(&str, &str)] = &[
    ("PUT", "/std/comm/group/{own_group}/requests/{caller}"),
    ("PUT", "/std/comm/group/{peer_group}/inbox/invitation"),
    ("PUT", "/std/comm/group/{own_group}/leaves/{caller}"),
    ("PATCH", "/std/comm/group/{own_group}/member/{caller}"),
    ("GET", "/std/comm/group/{own_group}/membership/{caller}"),
    ("GET", "/std/comm/group/{own_group}/member"),
    ("GET", "/std/comm/group/{own_group}/member/{member}"),
    ("GET", "/std/comm/group/{own_group}/avatar"),
    ("GET", "/std/comm/group/{own_group}/profile/{member}/avatar"),
    (
        "GET",
        "/std/comm/group/{own_group}/profile/{member}/nickname",
    ),
    (
        "GET",
        "/std/comm/group/{own_group}/profile/{member}/introduction",
    ),
    ("POST", "/std/comm/message/{own_group}"),
    ("GET", "/std/comm/message/{own_group}/history"),
    ("GET", "/std/comm/message/{own_group}/file/{file}"),
    ("HEAD", "/std/comm/message/{own_group}/file/{file}"),
    ("PATCH", "/std/comm/message/{own_group}/file/{file}"),
];

pub(crate) async fn grant_capability(
    db: &impl ConnectionTrait,
    application_id: &str,
    grantee: &str,
    subject: &[u8],
    capability: &serde_json::Value,
) -> Result<()> {
    let paths = grant_rule_paths(capability, grantee)?;
    let source = format!(
        "application:{application_id}:{}",
        capability["id"].as_str().unwrap()
    );
    for (method, pattern) in paths {
        db.execute_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
            "INSERT INTO communication_grant(source_id,operation,method,pattern,grantee,subject,effect,priority) VALUES(?1,?2,?3,?2,?4,?5,'allow',8) ON CONFLICT(source_id,operation,method,pattern) DO NOTHING",
            [source.as_str().into(),pattern.as_str().into(),method.as_str().into(),grantee.into(),subject.to_vec().into()])).await?;
    }
    Ok(())
}

pub(crate) async fn capability_already_granted(
    db: &impl ConnectionTrait,
    application_id: &str,
    grantee: &str,
    subject: &[u8],
    capability: &serde_json::Value,
) -> Result<bool> {
    let paths = grant_rule_paths(capability, grantee)?;
    let source = format!(
        "application:{application_id}:{}",
        capability["id"].as_str().unwrap()
    );
    for (method, pattern) in paths {
        if db.query_one_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
            "SELECT 1 FROM communication_grant WHERE source_id=?1 AND method=?2 AND pattern=?3 AND grantee=?4 AND subject=?5 AND effect='allow'",
            [source.as_str().into(),method.into(),pattern.into(),grantee.into(),subject.to_vec().into()])).await?.is_none(){return Ok(false);}
    }
    Ok(true)
}

/// The old peer can recognize a root capability only if one complete approved
/// source still covers it. A partially revoked group never advertises that root.
pub(crate) async fn visible_capability_rules(
    db: &impl ConnectionTrait,
    grantee: &str,
    subject: &[u8],
    released: bool,
) -> Result<Vec<(String, String)>> {
    use std::collections::{BTreeMap, BTreeSet};
    let present = db
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT 1 FROM sqlite_master WHERE name='communication_grant'",
        ))
        .await?
        .is_some();
    if !present {
        return Ok(Vec::new());
    }
    let rows=db.query_all_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
        "SELECT source_id,method,pattern FROM communication_grant WHERE grantee=?1 AND subject=?2 AND effect='allow' AND source_id LIKE 'application:%'",
        [grantee.into(),subject.to_vec().into()])).await?;
    let mut by_source = BTreeMap::<String, BTreeSet<(String, String)>>::new();
    for row in rows {
        by_source
            .entry(row.try_get("", "source_id")?)
            .or_default()
            .insert((row.try_get("", "method")?, row.try_get("", "pattern")?));
    }
    let mut allowed = BTreeSet::new();
    let peer = super::identity_segment(grantee, &["list", "history"])?;
    for rules in by_source.values() {
        allowed.extend(
            rules
                .iter()
                .filter(|(_, path)| !path.contains('{'))
                .cloned(),
        );
        if released {
            for (set, root, methods) in [
                (GROUP_RULES, "/std/comm/group", &["GET", "POST"][..]),
                (MESSAGE_RULES, "/std/comm/message", &["POST"][..]),
            ] {
                if set.iter().all(|(method, p)| {
                    rules.contains(&(method.to_string(), p.replace("{caller}", &peer)))
                }) {
                    allowed.extend(methods.iter().map(|m| (m.to_string(), root.to_owned())));
                }
            }
        }
    }
    Ok(allowed.into_iter().collect())
}

#[cfg(test)]
#[path = "../../tests/unit/routes/grants.rs"]
mod tests;
