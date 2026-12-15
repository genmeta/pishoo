use super::{Lib, Sandbox, package_unavailable};
use crate::{Error, Result, routes::lib_version::Requested};
use std::sync::Arc;

pub(super) fn select<'a>(
    sandbox: &'a Sandbox,
    requested: &Requested,
    id: &str,
    bound: Option<&str>,
    own: Option<&'a Arc<Lib>>,
) -> Result<&'a Arc<Lib>> {
    let unavailable = || Error::PackagePolicy {
        code: "package_version_unavailable",
        status: http::StatusCode::NOT_ACCEPTABLE,
    };
    if let Some(req) = bound {
        requested.check_bound(req)?;
    }
    if let Some(own) = own {
        return Ok(own);
    }
    let package = sandbox.by_id.get(id).ok_or_else(unavailable)?;
    let slot = if requested.unconstrained() && bound.is_none() {
        package.releases.get(&package.default)
    } else {
        package
            .releases
            .iter()
            .filter(|(_, slot)| slot.lib.is_some() || slot.errors.contains_key("lib"))
            .filter_map(|(text, slot)| {
                let version = crate::package::release(text)?;
                (requested.matches(&version)
                    && bound.is_none_or(|req| crate::package::satisfies(text, req)))
                .then_some((version, slot))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, slot)| slot)
    }
    .ok_or_else(unavailable)?;
    if slot.errors.contains_key("lib") {
        return Err(package_unavailable());
    }
    slot.lib.as_ref().ok_or_else(unavailable)
}
