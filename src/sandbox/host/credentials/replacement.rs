//! Material side of an Owner-confirmed policy replacement. The management
//! layer validates the complete decision and writes the new policy set in
//! this transaction, including the exact references requested for retention.
use std::collections::HashMap;

use rusqlite::{Transaction, params};

use super::{Binding, Failure::*, Result, Store};
use crate::identity::IdentityProfile;

/// Both sets are read under the management writer lock, on opposite sides of
/// the validated edit. Hold all Pending guards until the *whole* set commits.
pub fn commit(
    profile: &IdentityProfile,
    tx: Transaction<'_>,
    before: &[Binding],
    after: &[Binding],
) -> Result<()> {
    let mut previous = HashMap::new();
    for expected in before {
        for reference in &expected.materials {
            if previous
                .insert(&reference.id, (expected, reference))
                .is_some()
            {
                return Err(Denied);
            }
        }
    }

    // Dropping a binding must work even if the removed file is unreadable.
    let store = std::cell::LazyCell::new(|| Store::open(profile, false));
    let mut pending = Vec::new();
    for next in after {
        for reference in &next.materials {
            let (old, original) = previous.remove(&reference.id).ok_or(Denied)?;
            if old.target != next.target || original != reference {
                return Err(Denied);
            }
            let dir = store.as_ref().map_err(|_| Unavailable)?;
            let purpose = &reference.purpose;
            let context = old.context(purpose, reference.revision)?;
            let bytes = dir.read(&reference.id, &context)?;
            if context == next.context(purpose, reference.revision)? {
                // Limits alone invalidate snapshots but do not change the file.
                continue;
            }
            let revision = reference.revision.checked_add(1).ok_or(Invalid)?;
            let file = dir.stage(&next.context(purpose, revision)?, &bytes)?;
            if tx.execute(
                "UPDATE package_network_material SET material_ref=?1, revision=?2
                 WHERE policy_id=?3 AND material_ref=?4 AND revision=?5",
                params![
                    file.id(),
                    revision,
                    next.policy_id,
                    reference.id,
                    reference.revision
                ],
            )? != 1
            {
                return Err(Stale);
            }
            pending.push(file);
        }
    }
    tx.commit()?;
    for file in pending {
        file.commit();
    }
    Ok(())
}
