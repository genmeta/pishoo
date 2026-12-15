use super::{Lib, Sandbox, package_unavailable};
use crate::{Error, Result};
use semver::Version;
use std::sync::Arc;

// Short forms are only meaningful in the request header. WAZ requirements
// are still parsed by package::version.
#[derive(Debug)]
enum Choice {
    Series(u64, u64),
    Exact(Version),
}

impl Choice {
    fn parse(text: &str) -> Option<Self> {
        let text = text.trim_matches([' ', '\t']);
        if text.matches('.').count() == 1 {
            let v = Version::parse(&format!("{text}.0")).ok()?;
            if !v.pre.is_empty() || !v.build.is_empty() {
                return None;
            }
            Some(Self::Series(v.major, v.minor))
        } else if crate::package::release_version(text) {
            Some(Self::Exact(Version::parse(text).ok()?))
        } else {
            None
        }
    }

    fn matches(&self, actual: &Version) -> bool {
        match self {
            Self::Series(major, minor) => (actual.major, actual.minor) == (*major, *minor),
            Self::Exact(exact) => actual == exact,
        }
    }

    fn overlaps(&self, requirement: &str) -> bool {
        match self {
            Self::Exact(v) => crate::package::satisfies(&v.to_string(), requirement),
            Self::Series(major, minor) => {
                let Some(base) = requirement.strip_prefix('^') else {
                    return Version::parse(requirement.trim_start_matches('='))
                        .is_ok_and(|v| self.matches(&v));
                };
                Version::parse(base).is_ok_and(|v| self.matches(&v))
                    || crate::package::satisfies(&format!("{major}.{minor}.0"), requirement)
            }
        }
    }
}

fn error(code: &'static str, status: http::StatusCode) -> Error {
    Error::PackagePolicy { code, status }
}

fn choices(headers: &http::HeaderMap) -> Result<Option<Vec<Choice>>> {
    let invalid = || error("invalid_package_version", http::StatusCode::BAD_REQUEST);
    let mut values = headers.get_all("accept-version").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(invalid());
    }
    let choices = value
        .to_str()
        .map_err(|_| invalid())?
        .split(',')
        .map(Choice::parse)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    Ok(Some(choices))
}

pub(super) fn select<'a>(
    sandbox: &'a Sandbox,
    request: &'a http::Request<axum::body::Body>,
    id: &str,
    exact: Option<&str>,
    bound: Option<&str>,
    own: Option<&'a Arc<Lib>>,
) -> Result<&'a Arc<Lib>> {
    let accept = choices(request.headers())?;
    let conflict = || error("dependency_version_conflict", http::StatusCode::CONFLICT);
    let unavailable = || {
        error(
            "package_version_unavailable",
            http::StatusCode::NOT_ACCEPTABLE,
        )
    };
    if let Some(choices) = &accept {
        if let Some(pin) = exact {
            if !choices
                .iter()
                .any(|choice| choice.matches(&Version::parse(pin).unwrap()))
            {
                return Err(conflict());
            }
        } else if let Some(req) = bound
            && !choices.iter().any(|choice| choice.overlaps(req))
        {
            return Err(conflict());
        }
    }
    if let Some(own) = own {
        return Ok(own);
    }
    let active = sandbox.libs.get(id);
    let failure = sandbox.failures.libs.get(id);
    if accept.is_none() && exact.is_none() && bound.is_none() {
        if failure.is_some() {
            return Err(package_unavailable());
        }
        return active.ok_or_else(unavailable);
    }
    let default = active
        .map(|lib| (&lib.openapi.info.version, Some(lib)))
        .or_else(|| failure.map(|f| (&f.version, None)));
    let old = sandbox
        .retained
        .get(id)
        .into_iter()
        .flat_map(|versions| versions.iter())
        .filter(|(_, slot)| slot.lib.is_some() || slot.lib_failure.is_some())
        .map(|(v, slot)| (v.clone(), slot.lib.as_ref()));
    let (_, lib) = default
        .into_iter()
        .filter_map(|(text, lib)| Some((Version::parse(text).ok()?, lib)))
        .chain(old)
        .filter(|(v, _)| {
            let text = v.to_string();
            exact.is_none_or(|pin| pin == text)
                && bound.is_none_or(|req| crate::package::satisfies(&text, req))
                && accept
                    .as_ref()
                    .is_none_or(|items| items.iter().any(|c| c.matches(v)))
        })
        .max_by(|(a, _), (b, _)| a.cmp(b))
        .ok_or_else(unavailable)?;
    lib.ok_or_else(package_unavailable)
}
