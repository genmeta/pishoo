//! Wire protocol for Lib calls. Native management negotiates v1 independently.
use crate::{Error, Result};
use http::{HeaderMap, HeaderValue, StatusCode, header::VARY};
use semver::Version;

mod compat_wire;

// Single-release builds still speak the published protocol. Only negotiated
// builds can retire it without losing exact selection.
const ACCEPT: &str = "accept-version";
const VERSION: &str = "version";
use compat_wire::PIN;

// In signature order. A field is either supported everywhere or rejected.
const FIELDS: &[(&str, &str)] = if !cfg!(feature = "multi-version") {
    &[(PIN, PIN)]
} else if cfg!(feature = "compat-wire") {
    &[(ACCEPT, VERSION), (PIN, PIN)]
} else {
    &[(ACCEPT, VERSION)]
};

fn invalid() -> Error {
    Error::PackagePolicy {
        code: "invalid_package_version",
        status: StatusCode::BAD_REQUEST,
    }
}

// Never forward an unsigned constraint or silently execute the default Lib.
pub(super) fn signed_fields(headers: &HeaderMap) -> Result<impl Iterator<Item = &'static str>> {
    for name in [ACCEPT, PIN] {
        if headers.contains_key(name) && !FIELDS.iter().any(|(key, _)| *key == name) {
            return Err(invalid());
        }
    }
    Ok(FIELDS.iter().map(|&(key, _)| key))
}

pub(super) fn cors(headers: &mut HeaderMap, preflight: bool) {
    if preflight {
        let mut allowed =
            "Content-Type, Pishoo-As, If-Reviewed, Idempotency-Key, If-Match, Accept".to_owned();
        if cfg!(feature = "multi-version") {
            for &(key, _) in FIELDS {
                allowed.push_str(", ");
                allowed.push_str(key);
            }
        }
        headers.insert("access-control-allow-headers", allowed.parse().unwrap());
    } else if cfg!(feature = "multi-version") {
        let exposed = FIELDS
            .iter()
            .map(|&(_, echo)| echo)
            .collect::<Vec<_>>()
            .join(", ");
        headers.append("access-control-expose-headers", exposed.parse().unwrap());
    }
}

pub(crate) fn response(
    mut response: axum::response::Response,
    version: &str,
) -> axum::response::Response {
    let headers = response.headers_mut();
    // Guest-supplied version assertions cannot survive on a disabled protocol.
    headers.remove(PIN);
    headers.remove(VERSION);
    if let Ok(value) = HeaderValue::from_str(version) {
        for &(key, echo) in FIELDS {
            headers.insert(echo, value.clone());
            let varies = headers
                .get_all(VARY)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .any(|v| v.trim() == "*" || v.trim().eq_ignore_ascii_case(key));
            if !varies {
                headers.append(VARY, HeaderValue::from_static(key));
            }
        }
    }
    response
}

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
            let v = crate::package::release(&format!("{text}.0"))?;
            Some(Self::Series(v.major, v.minor))
        } else {
            crate::package::release(text).map(Self::Exact)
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

/// Empty only if no selection header was supplied.
#[derive(Default)]
pub(crate) struct Requested(Vec<Choice>);

impl Requested {
    pub(crate) fn parse(headers: &HeaderMap) -> Result<Self> {
        let mut result = Self::default();
        for key in signed_fields(headers)? {
            let Some(raw) = super::signatures::header(headers, key).map_err(|_| invalid())? else {
                continue;
            };
            if key == ACCEPT {
                result.0 = raw
                    .split(',')
                    .map(Choice::parse)
                    .collect::<Option<_>>()
                    .ok_or_else(invalid)?;
            } else {
                compat_wire::narrow(raw, &mut result)?;
            }
        }
        Ok(result)
    }

    pub(crate) fn unconstrained(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn matches(&self, version: &Version) -> bool {
        self.unconstrained() || self.0.iter().any(|choice| choice.matches(version))
    }

    pub(crate) fn check_bound(&self, bound: &str) -> Result<()> {
        if self.unconstrained() || self.0.iter().any(|choice| choice.overlaps(bound)) {
            Ok(())
        } else {
            Err(crate::package::conflict("dependency_version_conflict"))
        }
    }
}
