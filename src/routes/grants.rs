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
            "{owner}" => value == owner,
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
    // A concrete current policy is adjudicated by daccess, including its implicit defaults.
    let configured=tx.query_one_raw(query(
        "SELECT 1 FROM access_rules WHERE method IN (?1,'*')
         AND instr(api,'{')=0 AND (api=?2 OR instr(?2,api||'/')=1)
         AND (api LIKE '/std/comm/group/%' OR api LIKE '/std/comm/message/%' OR (grantee=?3 AND api=?2)) LIMIT 1",
        vec![method.as_str().into(),path.into(),visitor.name().into()],
    )).await?;
    if configured.is_some() {
        return Ok(None);
    }
    let rows=tx.query_all_raw(query(
        "SELECT api,grantee,grantee_subject,effect FROM access_rules
         WHERE method=?1 AND instr(api,'{')>0
         ORDER BY CASE WHEN grantee=?2 THEN 0 WHEN grantee='**' THEN 1 WHEN grantee='*?' THEN 2 ELSE 3 END,
                  CASE effect WHEN 'deny' THEN 0 WHEN 'review' THEN 1 ELSE 2 END",
        vec![method.as_str().into(),visitor.name().into()],
    )).await?;
    let mut matched = None;
    let mut specificity = 0;
    for row in rows {
        let pattern = row.try_get::<String>("", "api")?;
        if !matches(&pattern, path, &owner, &peer) {
            continue;
        }
        let grantee = row.try_get::<String>("", "grantee")?;
        if grantee != visitor.name() && grantee != "**" && grantee != "*?" {
            continue;
        }
        let score = pattern
            .split('/')
            .filter(|part| !part.starts_with('{') || part.contains("}~%23"))
            .count();
        if matched.is_some() && score <= specificity {
            continue;
        }
        let bound = row.try_get::<Option<Vec<u8>>>("", "grantee_subject")?;
        let effect = if bound.is_some_and(|subject| subject != visitor.subject_id().as_bytes()) {
            Effect::Deny
        } else {
            row.try_get::<String>("", "effect")?
                .parse()
                .map_err(|_| Error::InvalidConfig("invalid stored ACL effect".into()))?
        };
        matched = Some(Decision {
            effect,
            grantee: grantee
                .parse()
                .map_err(|_| Error::InvalidConfig("invalid ACL principal".into()))?,
            member_history: pattern == "/std/comm/message/{own_group}/history",
        });
        specificity = score;
    }
    if matched.is_some() {
        return Ok(matched);
    }
    let restricted = GROUP_RULES
        .iter()
        .chain(MESSAGE_RULES)
        .any(|(verb, pattern)| method.as_str() == *verb && matches(pattern, path, &owner, &peer));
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
            op["method"] == "PUT" && op["path"] == "/std/comm/group/{topic}/member/{name}"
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

pub(crate) const MESSAGE_RULES: &[(&str, &str)] = &[
    ("POST", "/std/comm/message/{caller}"),
    ("GET", "/std/comm/message/{caller}/file/{file}"),
    ("HEAD", "/std/comm/message/{caller}/file/{file}"),
];
pub(crate) const GROUP_RULES: &[(&str, &str)] = &[
    ("PUT", "/std/comm/group/{own_group}/member/{caller}"),
    ("PUT", "/std/comm/group/{peer_group}/member/{owner}"),
    ("DELETE", "/std/comm/group/{own_group}/member/{caller}"),
    ("PATCH", "/std/comm/group/{own_group}/member/{caller}"),
    ("GET", "/std/comm/group/{own_group}/member/{caller}"),
    ("GET", "/std/comm/group/{own_group}/member"),
    ("GET", "/std/comm/group/{own_group}/member/{member}"),
    ("GET", "/std/comm/group/{own_group}/avatar"),
    ("GET", "/std/comm/group/{own_group}/profile/{member}/avatar"),
    ("POST", "/std/comm/message/{own_group}"),
    ("GET", "/std/comm/message/{own_group}/history"),
    ("GET", "/std/comm/message/{own_group}/file/{file}"),
    ("HEAD", "/std/comm/message/{own_group}/file/{file}"),
    ("PATCH", "/std/comm/message/{own_group}/file/{file}"),
];
