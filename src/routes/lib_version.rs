//! Lib calls and native management share the header names but parse different values.
use super::{ACCEPT_VERSION, SUPPORTED_VERSION};
use crate::{Error, Result};
use http::{HeaderMap, HeaderValue, StatusCode, header::VARY};
use jade_waz::version::Requirement;
use semver::{Version, VersionReq};

mod compat_wire;

const VERSION: &str = "version";
use compat_wire::PIN;

// In signature order. A field is either supported everywhere or rejected.
const FIELDS: &[(&str, &str)] = &[
    (ACCEPT_VERSION, VERSION),
    #[cfg(feature = "compat-wire")]
    (PIN, PIN),
];

fn invalid() -> Error {
    Error::PackagePolicy {
        code: "invalid_package_version",
        status: StatusCode::BAD_REQUEST,
    }
}

// Never forward an unsigned constraint or silently execute the default Lib.
pub(super) fn signed_fields(headers: &HeaderMap) -> Result<impl Iterator<Item = &'static str>> {
    if headers.contains_key(super::RETIRED_SELECTOR)
        || (!cfg!(feature = "compat-wire") && headers.contains_key(PIN))
    {
        return Err(invalid());
    }
    Ok(FIELDS.iter().map(|&(key, _)| key))
}

pub(super) fn cors(headers: &mut HeaderMap, preflight: bool) {
    if preflight {
        let mut allowed =
            "Content-Type, Pishoo-As, If-Reviewed, Idempotency-Key, If-Match, Accept".to_owned();
        for &(key, _) in FIELDS {
            allowed.push_str(", ");
            allowed.push_str(key);
        }
        headers.insert("access-control-allow-headers", allowed.parse().unwrap());
    } else {
        let exposed = FIELDS
            .iter()
            .map(|&(_, echo)| echo)
            .chain([
                SUPPORTED_VERSION,
                http::header::SERVER.as_str(),
                "pishoo-review-hops",
                "location",
                "retry-after",
            ])
            .collect::<Vec<_>>()
            .join(", ");
        headers.append("access-control-expose-headers", exposed.parse().unwrap());
    }
}

fn vary(headers: &mut HeaderMap) {
    for &(key, _) in FIELDS {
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

// Only the router can advertise alternatives, before any guest has run.
pub(crate) fn rejection(
    status: StatusCode,
    code: &'static str,
    mut versions: Vec<Version>,
) -> axum::response::Response {
    let mut response = crate::error::failure(status, code, code);
    let headers = response.headers_mut();
    headers.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    vary(headers);
    if !versions.is_empty() {
        versions.sort_unstable_by(|a, b| b.cmp(a));
        let list = versions
            .iter()
            .map(Version::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        headers.insert(SUPPORTED_VERSION, list.parse().unwrap());
    }
    response
}

pub(crate) fn response(
    mut response: axum::response::Response,
    version: &str,
) -> axum::response::Response {
    let headers = response.headers_mut();
    // The host owns both the server identity and Lib version assertions.
    headers.remove("pishoo-version");
    headers.remove(PIN);
    headers.remove(VERSION);
    headers.remove(SUPPORTED_VERSION);
    headers.remove("supported-versions");
    if let Ok(value) = HeaderValue::from_str(version) {
        for &(_, echo) in FIELDS {
            headers.insert(echo, value.clone());
        }
        vary(headers);
    }
    response
}

/// Absence selects the default for an unbound client. An explicit wildcard
/// participates in selection and therefore picks the highest matching release.
#[derive(Default)]
pub(crate) struct Requested(Option<VersionReq>);

impl Requested {
    pub(crate) fn parse(headers: &HeaderMap) -> Result<Self> {
        let mut result = Self::default();
        for key in signed_fields(headers)? {
            let Some(raw) = super::signatures::header(headers, key).map_err(|_| invalid())? else {
                continue;
            };
            if key == ACCEPT_VERSION {
                let raw = raw.trim_matches([' ', '\t']);
                result.0 = Some(VersionReq::parse(raw).map_err(|_| invalid())?);
            } else {
                compat_wire::narrow(raw, &mut result)?;
            }
        }
        Ok(result)
    }

    pub(crate) fn unconstrained(&self) -> bool {
        self.0.is_none()
    }

    pub(crate) fn matches(&self, version: &Version) -> bool {
        self.0.as_ref().is_none_or(|req| req.matches(version))
    }

    pub(crate) fn overlaps(&self, bound: &Requirement) -> bool {
        self.0.as_ref().is_none_or(|req| bound.overlaps(req))
    }
}
