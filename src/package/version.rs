//! Release identities stay concrete. Host requirements and dependency edges use distinct defaults.
use semver::{Version, VersionReq};

pub(super) fn release(raw: &str) -> Option<Version> {
    let version = Version::parse(raw).ok()?;
    (version.pre.is_empty() && version.build.is_empty()).then_some(version)
}

pub(crate) fn release_version(raw: &str) -> bool {
    release(raw).is_some()
}

// A bare host version is an inclusive minimum. Dependency pins follow a
// different grammar. Keep the original manifest text for signature checks.
pub(super) fn host_requirement(raw: &str) -> Option<(semver::Version, semver::VersionReq)> {
    fn stable(text: &str) -> Option<semver::Version> {
        let v = semver::Version::parse(text).ok()?;
        (v.pre.is_empty() && v.build.is_empty()).then_some(v)
    }
    let (base, expression) = if let Some(range) = raw.strip_prefix(">=") {
        if let Some((start, end)) = range.split_once(',') {
            let lo = stable(start.trim_matches(' '))?;
            let hi = stable(
                end.trim_start_matches(' ')
                    .strip_prefix('<')?
                    .trim_start_matches(' '),
            )?;
            if lo >= hi {
                return None;
            }
            let expr = format!(">={lo}, <{hi}");
            (lo, expr)
        } else {
            let lo = stable(range.trim_start_matches(' '))?;
            (lo.clone(), format!(">={lo}"))
        }
    } else if let Some(base) = raw.strip_prefix(['^', '=']) {
        (stable(base)?, raw.to_owned())
    } else {
        (stable(raw)?, format!(">={raw}"))
    };
    Some((base, semver::VersionReq::parse(&expression).ok()?))
}

pub(crate) fn satisfies(actual: &str, expected: &str) -> bool {
    Requirement::dependency(expected).is_some_and(|req| req.matches(actual))
}

pub(super) enum Requirement {
    Exact(Version),
    Range(VersionReq),
}

impl Requirement {
    pub(super) fn dependency(raw: &str) -> Option<Self> {
        // VersionReq treats a bare triple as a caret. Existing manifests pin it.
        match raw.strip_prefix('^') {
            Some(base) => {
                release(base)?;
                Some(Self::Range(VersionReq::parse(raw).ok()?))
            }
            None => release(raw.strip_prefix('=').unwrap_or(raw)).map(Self::Exact),
        }
    }

    pub(super) fn matches(&self, actual: &str) -> bool {
        release(actual).is_some_and(|version| self.accepts(&version))
    }

    fn accepts(&self, version: &Version) -> bool {
        match self {
            Self::Exact(expected) => version == expected,
            Self::Range(range) => range.matches(version),
        }
    }

    pub(super) fn select<'a>(
        &self,
        versions: impl DoubleEndedIterator<Item = &'a Version>,
    ) -> Option<&'a Version> {
        versions.rev().find(|version| self.accepts(version))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/package/version.rs"]
mod tests;
