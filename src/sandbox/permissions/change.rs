//! Owner confirmation and policy validation belong to the management layer.
//! Keep them inside this transaction, under the same lock as installation.
use rusqlite::{Transaction, TransactionBehavior};

use super::*;
use crate::sandbox::{
    Sandbox,
    host::credentials::{self, Binding, Failure},
};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Action<'a> {
    Allow,
    Deny,
    Revoke,
    // From the authenticated local identity, never the request body.
    ReplacePolicies { subject: &'a str },
}

impl Sandbox {
    /// Only for the trusted management handler. The callback must check the
    /// signed confirmation against the locked state. For ReplacePolicies it
    /// also writes the validated replacement set, including its references.
    #[cfg(test)]
    pub(crate) fn change_network(
        &self,
        id: &str,
        version: &str,
        host: &Host,
        action: Action<'_>,
        confirm: impl FnOnce(&Transaction<'_>, Scope<'_>) -> Result<()>,
    ) -> Result<()> {
        let lib = self.lib_at(id, version).ok_or(Error::RouteNotFound)?;
        let source = lib.network_source.as_ref().ok_or(Error::Denied)?;
        self.apply_network(
            source,
            host,
            action,
            |tx, scope| {
                if let Host::Domain(d) = host
                    && matches!(action, Action::ReplacePolicies { .. })
                    && source.decision(tx, d, scope)? != Some(true)
                {
                    return Err(Error::Denied);
                }
                confirm(tx, scope)?;
                Ok(None)
            },
            |_| Ok(()),
        )
    }

    pub(super) fn apply_network<T>(
        &self,
        source: &Source,
        host: &Host,
        action: Action<'_>,
        confirm: impl FnOnce(&Transaction<'_>, Scope<'_>) -> Result<Option<management::Import>>,
        receipt: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let _lock = identity_lock(&source.profile, FlockOperation::LockExclusive)?;
        let mut db = open_config(&source.profile, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let scope = source.verify(&tx, host)?;
        let replacement = if let Action::ReplacePolicies { subject } = action {
            Some((subject, source.materials(&tx, host, scope, subject)?))
        } else {
            None
        };
        let import = confirm(&tx, scope)?;
        let changed = match host {
            Host::Domain(domain) => source.change_domain(&tx, domain, scope, action)?,
            Host::Ip(ip) => {
                let key = params![source.package, source.archive, ip.to_string()];
                match action {
                    Action::Revoke => {
                        tx.execute(
                            "DELETE FROM package_network_policy
                         WHERE package_name=?1 AND ip_build_sha256=?2 AND ip=?3",
                            key,
                        )? > 0
                    }
                    Action::ReplacePolicies { .. } => {
                        if !tx
                            .prepare(
                                "SELECT 1 FROM package_network_policy
                             WHERE package_name=?1 AND ip_build_sha256=?2 AND ip=?3",
                            )?
                            .exists(key)?
                        {
                            return Err(Error::BadRequest("empty direct IP policy".into()));
                        }
                        true
                    }
                    _ => return Err(Error::BadRequest("IP requires an exact policy".into())),
                }
            }
        };
        let rotated_policy = if let Some(import) = import {
            let Action::ReplacePolicies { subject } = action else {
                return Err(Error::Denied);
            };
            import.commit(tx, source, host, subject)?
        } else if let Some((subject, before)) = replacement {
            let after = source.materials(&tx, host, scope, subject)?;
            credentials::replacement::commit(&source.profile, tx, &before, &after)
                .map_err(material_error)?;
            None
        } else {
            tx.commit()?;
            None
        };
        // The lock remains held through notification. Only retire tokens
        // after successful COMMIT, never on stale confirmation or rollback.
        if changed {
            if let Some(id) = rotated_policy {
                self.runtime.network.retire_policy(source, id);
            }
            let package_wide =
                scope.kind == "publisher" && matches!(action, Action::Deny | Action::Revoke);
            for current in self
                .all_libs()
                .filter_map(|lib| lib.network_source.as_ref())
            {
                if current.id == source.id && (package_wide || current.scope(host) == scope) {
                    current.clear_prompt(host);
                    // Keep the original token registered through rotation so
                    // a later revoke still stops streams on the drained sender.
                    if rotated_policy.is_none()
                        && let Some(token) = current.targets.lock().unwrap().remove(host)
                    {
                        token.cancel();
                    }
                }
            }
            if action != Action::Allow {
                crate::setup::network_secrets::prune(&source.profile);
            }
        }
        receipt(&db)
    }
}

pub(super) fn material_error(failure: Failure) -> Error {
    use http::StatusCode;
    let (status, code) = match failure {
        Failure::Denied => (StatusCode::FORBIDDEN, "network_material_denied"),
        Failure::Stale => (StatusCode::CONFLICT, "network_confirmation_stale"),
        Failure::Invalid => (StatusCode::BAD_REQUEST, "network_material_invalid"),
        Failure::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "network_material_unavailable",
        ),
    };
    Error::PackagePolicy { code, status }
}

impl Source {
    // Read all retained references from the locked rows, not a list of IDs
    // supplied by the management client. A target can span multiple ports.
    fn materials(
        &self,
        tx: &Transaction<'_>,
        host: &Host,
        scope: Scope<'_>,
        subject: &str,
    ) -> Result<Vec<Binding>> {
        if !digest(subject) {
            return Err(Error::Denied);
        }
        let (domain, ip) = match host {
            Host::Domain(d) => (Some(d.as_str()), None),
            Host::Ip(ip) => (None, Some(ip.to_string())),
        };
        let mut stmt = tx.prepare(
            "SELECT id,port FROM package_network_policy
             WHERE package_name=?1 AND scope=?2 AND binding=?3 AND domain IS ?4 AND ip IS ?5
             AND id IN (SELECT policy_id FROM package_network_material)",
        )?;
        let mut rows = stmt.query(params![self.package, scope.kind, scope.binding, domain, ip])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            let origin = Origin {
                scheme: Scheme::HTTPS,
                host: host.clone(),
                port: row.get(1)?,
            };
            let selection = Selection {
                profile: &self.profile,
                subject,
                package: &self.package,
                version: &self.version,
                archive: &self.archive,
                publisher: self.publisher.as_deref(),
                policy_id: row.get(0)?,
                origin: &origin,
            };
            result.push(selection.read(tx).map_err(material_error)?);
        }
        Ok(result)
    }

    fn change_domain(
        &self,
        tx: &Transaction<'_>,
        domain: &str,
        scope: Scope<'_>,
        action: Action<'_>,
    ) -> Result<bool> {
        if matches!(action, Action::ReplacePolicies { .. }) {
            return Ok(true);
        }
        let mut changed = false;
        if matches!(action, Action::Revoke | Action::Deny) {
            // Deleting the rule cascades to its restrictions and references.
            // A package-wide revocation also removes supplemental grants,
            // including development grants. Independent build denies remain.
            changed = tx.execute(
                "DELETE FROM package_network_rule WHERE package_name=?1 AND domain=?2
                 AND ((scope=?3 AND binding=?4) OR (?3='publisher' AND scope='build' AND effect='allow'))",
                params![self.package,domain,scope.kind,scope.binding],
            )? != 0;
        }
        if action == Action::Revoke {
            return Ok(changed);
        }
        let effect = if action == Action::Deny {
            "deny"
        } else {
            "allow"
        };
        // Repeating allow must not remove a narrower existing policy.
        changed |= tx.execute(
            "INSERT INTO package_network_rule(package_name,scope,binding,domain,effect)
             VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(package_name,scope,binding,domain) DO UPDATE SET effect=excluded.effect
             WHERE effect<>excluded.effect",
            params![self.package, scope.kind, scope.binding, domain, effect],
        )? != 0;
        if action == Action::Allow && self.decision(tx, domain, scope)? != Some(true) {
            // Never report success or park a latent grant behind a wider deny.
            return Err(Error::Denied);
        }
        Ok(changed)
    }
}
