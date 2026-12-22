use super::{Lib, Sandbox, package_unavailable};
use crate::sandbox::{PackageRuntime, ReleaseSlot};
use crate::{Result, routes::lib_version::Requested};
use jade_waz::version::Requirement;
use semver::Version;
use std::sync::Arc;

// Keep failed releases in the selection set so an explicit match still
// returns 503. Only advertise healthy releases on a negotiation miss.
pub(super) fn candidates<'a>(
    package: &'a PackageRuntime,
    bound: Option<&Requirement>,
) -> impl Iterator<Item = (Version, &'a ReleaseSlot)> {
    package.releases.iter().filter_map(move |(text, slot)| {
        if slot.lib.is_none() && !slot.errors.contains_key("lib") {
            return None;
        }
        let version = crate::package::release(text)?;
        bound
            .is_none_or(|req| req.accepts(&version))
            .then_some((version, slot))
    })
}

pub(super) fn supported(
    sandbox: &Sandbox,
    id: &str,
    bound: Option<&Requirement>,
    serves: impl Fn(&Lib) -> bool,
) -> impl Iterator<Item = Version> {
    sandbox
        .by_id
        .get(id)
        .filter(|_| !sandbox.tasks.is_closed())
        .into_iter()
        .flat_map(move |package| candidates(package, bound))
        .filter_map(move |(version, slot)| {
            let lib = slot.lib.as_ref()?;
            (!slot.errors.contains_key("lib") && !lib.database.is_paused() && serves(lib))
                .then_some(version)
        })
}

pub(super) fn select<'a>(
    sandbox: &'a Sandbox,
    requested: &Requested,
    id: &str,
    bound: Option<&Requirement>,
    own: Option<&'a Arc<Lib>>,
) -> Result<Option<&'a Arc<Lib>>> {
    if let Some(own) = own {
        return Ok(Some(own));
    }
    let Some(package) = sandbox.by_id.get(id) else {
        return Ok(None);
    };
    let slot = if requested.unconstrained() && bound.is_none() {
        package.releases.get(&package.default)
    } else {
        candidates(package, bound)
            .filter(|(version, _)| requested.matches(version))
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, slot)| slot)
    };
    if slot.is_some_and(|slot| slot.errors.contains_key("lib")) {
        return Err(package_unavailable());
    }
    Ok(slot.and_then(|slot| slot.lib.as_ref()))
}
