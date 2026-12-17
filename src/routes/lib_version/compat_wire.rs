//! The published exact pin can only narrow the caller's Accept-Versions choices.
use super::{Requested, VersionReq, invalid};

pub(super) const PIN: &str = "pishoo-package-version";

pub(super) fn narrow(raw: &str, requested: &mut Requested) -> crate::Result<()> {
    let pin = crate::package::release(raw).ok_or_else(invalid)?;
    if !requested.matches(&pin) {
        return Err(crate::package::conflict("dependency_version_conflict"));
    }
    requested.0 = Some(VersionReq::parse(&format!("={pin}")).map_err(|_| invalid())?);
    Ok(())
}
