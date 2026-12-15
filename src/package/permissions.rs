//! Read-only installation diagnostics. The published contract retains ACLs
//! independently of packages. Never call AccessService::auth here: it can
//! consume a grant or create a review.
use std::collections::{BTreeMap, BTreeSet};

use access_control::{Effect, Grantee, Method, Policies};
use rusqlite::Connection;

use crate::{Error, Result};

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Operation {
    method: String,
    path: String,
}

fn operations(id: &str, api: Option<&oas3::OpenApiV3Spec>, app: bool) -> BTreeSet<Operation> {
    let mut result = BTreeSet::new();
    if app {
        // The App root also authorizes asset reads and HEAD. Asset filenames
        // and translated titles are not separate permission changes.
        result.insert(Operation {
            method: "GET".into(),
            path: format!("/app/{}", super::app_name(id)),
        });
    }
    let prefix = super::api_prefix(id);
    for (path, item) in api.and_then(|api| api.paths.as_ref()).into_iter().flatten() {
        let path = path
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "{}"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        for (method, _) in item.methods() {
            result.insert(Operation {
                method: method.to_string(),
                path: format!("{prefix}{path}"),
            });
        }
    }
    result
}

#[derive(Default)]
pub(super) struct Changes(BTreeMap<String, BTreeSet<Operation>>);

impl Changes {
    pub(super) fn record(
        &mut self,
        id: &str,
        previous: Option<&oas3::OpenApiV3Spec>,
        registered: Option<&serde_json::Value>,
        candidate: Option<&oas3::OpenApiV3Spec>,
        has_app: bool,
    ) {
        if previous.is_none()
            && candidate.is_some()
            && registered.is_some_and(|entry| entry["has_lib"] == true)
        {
            tracing::warn!(package=%id,
                "Previous declarations unavailable, checking all candidate operations");
        }
        let had_app = registered.is_some_and(|entry| entry["has_app"] == true);
        let mut additions = operations(id, candidate, has_app);
        for prior in operations(id, previous, had_app) {
            additions.remove(&prior);
        }
        if !additions.is_empty() {
            self.0.insert(id.into(), additions);
        }
    }

    pub(super) fn inspect(self, db: &Connection, owner: &str) {
        if self.0.is_empty() {
            return;
        }
        let rules = match Rules::read(db, owner) {
            Ok(rules) => rules,
            Err(error) => {
                tracing::warn!(%error,"Could not verify existing ACL coverage for package changes");
                return;
            }
        };
        for (id, added) in self.0 {
            for operation in added {
                if let Some(coverage) = rules.coverage(&operation) {
                    // Keep concrete resources, contact names and subjects out
                    // of the log. A hit does not bypass the Lib's own checks.
                    tracing::warn!(package=%id, method=%operation.method, path=%operation.path, ?coverage,
                        "Existing ACL may cover a candidate operation");
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coverage {
    Rule(i64),
    Unbound(i64),
    Temporary(i64),
}

struct Allow {
    id: i64,
    selector: Grantee,
    method: Method,
    path: String,
    bound: bool,
}

struct Grant {
    id: i64,
    caller: Grantee,
    method: String,
    path: String,
    bound: bool,
}

struct Rules {
    policies: Policies,
    allows: Vec<Allow>,
    temporary: Vec<Grant>,
}

impl Rules {
    fn read(db: &Connection, owner: &str) -> Result<Self> {
        let mut policies = Policies::default();
        let mut allows = Vec::new();
        let mut temporary = Vec::new();
        let mut statement = db.prepare(
            "SELECT r.id,r.grantee,r.method,r.api,r.effect,c.subject_id IS NOT NULL
             FROM access_rule r LEFT JOIN contact c ON c.name=r.grantee AND instr(c.name,'~#')=0
             WHERE r.grantee<>?1 AND instr(r.grantee,'@')=0 ORDER BY r.id",
        )?;
        let mut rows = statement.query([owner])?;
        while let Some(row) = rows.next()? {
            let invalid = |_| Error::InvalidConfig("invalid stored ACL rule".into());
            let selector: Grantee = row.get::<_, String>(1)?.parse().map_err(invalid)?;
            let method: Method = row.get::<_, String>(2)?.parse().map_err(invalid)?;
            let path: String = row.get(3)?;
            let effect: Effect = row.get::<_, String>(4)?.parse().map_err(invalid)?;
            policies.modify(method.clone(), &path, effect, selector.clone());
            if effect == Effect::Allow {
                allows.push(Allow {
                    id: row.get(0)?,
                    selector,
                    method,
                    path,
                    bound: row.get(5)?,
                });
            }
        }
        let mut statement = db.prepare(
            "SELECT r.id,r.visitor,r.method,r.api,c.subject_id IS NOT NULL
             FROM access_review r LEFT JOIN contact c ON c.name=r.visitor AND instr(c.name,'~#')=0
             WHERE r.stage='allowed' AND r.remember=0 AND r.consumed_at IS NULL
             AND r.invalidated_at IS NULL AND r.grant_expires_at>unixepoch()
             AND r.visitor<>?1 AND (c.subject_id IS NULL OR c.subject_id=r.visitor_sid) ORDER BY r.id",
        )?;
        let mut rows = statement.query([owner])?;
        while let Some(row) = rows.next()? {
            temporary.push(Grant {
                id: row.get(0)?,
                caller: Grantee::One(row.get(1)?),
                method: row.get(2)?,
                path: row.get(3)?,
                bound: row.get(4)?,
            });
        }
        Ok(Self {
            policies,
            allows,
            temporary,
        })
    }

    fn coverage(&self, op: &Operation) -> Option<Coverage> {
        let method = op.method.parse::<http::Method>().ok()?;
        let mut unbound = None;
        for rule in &self.allows {
            if matches!(&rule.method,Method::Specified(m) if *m!=method) {
                continue;
            }
            let Some(path) = overlap(&op.path, &rule.path) else {
                continue;
            };
            let matches = |selectors: &[Grantee]| {
                let (effect, matched, resource, grantee) =
                    self.policies.evaluate(&method, &path, selectors);
                effect == Effect::Allow
                    && resource == rule.path
                    && matched == rule.method
                    && grantee == rule.selector
            };
            let hit = match &rule.selector {
                Grantee::One(_) => matches(&[rule.selector.clone(), Grantee::Named, Grantee::All]),
                Grantee::Anony => matches(&[Grantee::Anony, Grantee::All]),
                Grantee::Named => matches(&[Grantee::Named, Grantee::All]),
                Grantee::All => {
                    matches(&[Grantee::Named, Grantee::All])
                        || matches(&[Grantee::Anony, Grantee::All])
                }
            };
            if hit {
                if matches!(rule.selector, Grantee::One(_)) && !rule.bound {
                    unbound.get_or_insert(Coverage::Unbound(rule.id));
                } else {
                    return Some(Coverage::Rule(rule.id));
                }
            }
        }
        for grant in &self.temporary {
            if grant.method != op.method || !super::api_path_matches(&op.path, &grant.path) {
                continue;
            }
            let (effect, _, _, selector) = self.policies.evaluate(
                &method,
                &grant.path,
                &[grant.caller.clone(), Grantee::Named, Grantee::All],
            );
            if effect == Effect::Review
                || (effect == Effect::Allow && matches!(selector, Grantee::One(_)) && !grant.bound)
            {
                return Some(Coverage::Temporary(grant.id));
            }
        }
        unbound
    }
}

// Bind only the segments fixed by this stored rule. Any remaining template
// segments stay symbolic for the read-only evaluator; never write this path
// as an ACL or send it as a request.
fn overlap(template: &str, prefix: &str) -> Option<String> {
    let mut segments = template.trim_start_matches('/').split('/');
    let mut path = String::new();
    if prefix != "/" {
        for literal in prefix.trim_start_matches('/').split('/') {
            let segment = segments.next()?;
            if segment != literal && (segment != "{}" || literal.is_empty()) {
                return None;
            }
            path.push('/');
            path.push_str(literal);
        }
    }
    for segment in segments {
        path.push('/');
        path.push_str(segment);
    }
    Some(path)
}

#[cfg(test)]
#[path = "../../tests/unit/package/permissions.rs"]
mod tests;
