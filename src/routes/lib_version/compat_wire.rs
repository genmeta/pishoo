//! Exact pin from the published single-release protocol. In a negotiated
//! build it can only narrow the caller's choices, never override them.
use super::{Choice, Requested, invalid};

pub(super) const PIN: &str = "pishoo-package-version";

pub(super) fn narrow(raw: &str, requested: &mut Requested) -> crate::Result<()> {
    let pin = crate::package::release(raw).ok_or_else(invalid)?;
    if !requested.matches(&pin) {
        return Err(crate::package::conflict("dependency_version_conflict"));
    }
    requested.0 = vec![Choice::Exact(pin)];
    Ok(())
}
