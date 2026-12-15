//! Route one request against a single snapshot. An explicit version or a
//! caller's pinned edge never falls back to a different installed version.
use std::{collections::BTreeMap, sync::Arc};

use super::{AuthorizedProvider, Lib, Sandbox, package_name, package_unavailable, standard_author};
use crate::{Error, Result};

mod negotiation;

pub(crate) struct SelectedLibrary {
    pub(crate) lib: Arc<Lib>,
    pub(super) path: String,
    pub(super) allow: Option<String>,
}

struct Provider<'a> {
    lib: &'a Arc<Lib>,
    // Ordinary Libs and released wire adapters dispatch their own methods.
    operation: Option<&'a oas3::spec::PathItem>,
}

fn declared_path<'a>(lib: &'a Lib, path: &str) -> Option<&'a oas3::spec::PathItem> {
    let paths = lib.openapi.paths.as_ref()?;
    paths.get(path).or_else(|| {
        paths
            .iter()
            .filter(|(pattern, _)| crate::package::api_path_matches(pattern, path))
            .min_by_key(|(pattern, _)| pattern.bytes().filter(|b| *b == b'{').count())
            .map(|(_, item)| item)
    })
}

impl Sandbox {
    pub(crate) fn declares_standard_get(&self, source: &Lib, path: &str) -> bool {
        let Some(path) = path.strip_prefix("/std") else {
            return false;
        };
        self.all_libs().any(|lib| {
            standard_author(&lib.id)
                && package_name(&lib.id).starts_with("std/")
                && source
                    .dependencies
                    .get(package_name(&lib.id))
                    .is_some_and(|(id, _)| id == &lib.id)
                && declared_path(lib, path).is_some_and(|operation| {
                    operation
                        .methods()
                        .into_iter()
                        .any(|(method, _)| method == http::Method::GET)
                })
        })
    }
}

fn changed() -> Error {
    Error::PackagePolicy {
        code: "package_changed_during_authorization",
        status: http::StatusCode::CONFLICT,
    }
}

fn package_prefix(tail: &str, prefix: &str) -> bool {
    tail.strip_prefix(prefix)
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
}

fn requested_version(request: &http::Request<axum::body::Body>) -> Result<Option<&str>> {
    let mut values = request.headers().get_all("pishoo-package-version").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let version = value.to_str().map_err(|_| Error::PackagePolicy {
        code: "invalid_package_version",
        status: http::StatusCode::BAD_REQUEST,
    })?;
    if values.next().is_some() || !crate::package::release_version(version) {
        return Err(Error::PackagePolicy {
            code: "invalid_package_version",
            status: http::StatusCode::BAD_REQUEST,
        });
    }
    Ok(Some(version))
}

pub(crate) fn select_library(
    sandbox: &Sandbox,
    request: &http::Request<axum::body::Body>,
) -> Result<SelectedLibrary> {
    let path = request.uri().path();
    let standard = path.starts_with("/std/");
    let standard_path = path.strip_prefix("/std").unwrap_or(path);
    let legacy_provider: Option<&str> = None;
    #[cfg(feature = "compat-wire")]
    let legacy_provider =
        crate::compat::provider(request.method(), standard_path).or(legacy_provider);
    let tail = path.trim_start_matches('/');
    let source = request.extensions().get::<Arc<Lib>>();
    let candidates = sandbox
        .libs
        .iter()
        .map(|(id, lib)| (id.as_str(), lib))
        .chain(sandbox.retained.iter().flat_map(|(id, versions)| {
            versions
                .values()
                .filter_map(move |slot| Some((id.as_str(), slot.lib.as_ref()?)))
        }))
        .chain(source.into_iter().map(|lib| (lib.id.as_str(), lib)));
    let mut providers = BTreeMap::new();
    for (id, lib) in candidates {
        let operation = if standard {
            if !standard_author(id) {
                continue;
            }
            if legacy_provider == Some(package_name(id)) {
                None
            } else if let Some(item) = declared_path(lib, standard_path) {
                Some(item)
            } else {
                continue;
            }
        } else if !standard_author(id) && package_prefix(tail, package_name(id)) {
            None
        } else {
            continue;
        };
        // A self call must retain the instance that made it, including its
        // own declarations if a newer instance is already published.
        providers.insert(id, Some(Provider { lib, operation }));
    }
    if standard
        && providers.is_empty()
        && !crate::routes::reserved_standard_path(standard_path)
        && sandbox.failures.libs.iter().any(|(id, failure)| {
            standard_author(id)
                && (legacy_provider == Some(package_name(id))
                    || failure
                        .standard_paths
                        .iter()
                        .any(|pattern| crate::package::api_path_matches(pattern, standard_path))
                    || package_prefix(tail, package_name(id)))
        })
    {
        return Err(package_unavailable());
    }
    if !standard && !crate::routes::reserved(path) {
        for id in sandbox
            .failures
            .libs
            .keys()
            .filter(|id| !standard_author(id))
        {
            if package_prefix(tail, package_name(id)) {
                providers.entry(id.as_str()).or_insert(None);
            }
        }
    }
    for (id, versions) in &sandbox.retained {
        if versions.values().any(|slot| {
            slot.lib_failure.as_ref().is_some_and(|f| {
                if standard {
                    standard_author(id)
                        && f.standard_paths
                            .iter()
                            .any(|pattern| crate::package::api_path_matches(pattern, standard_path))
                } else {
                    !standard_author(id) && package_prefix(tail, package_name(id))
                }
            })
        }) {
            providers.entry(id.as_str()).or_insert(None);
        }
    }
    let requested = if standard || !providers.is_empty() {
        requested_version(request)?
    } else {
        None
    };
    let authorized = request.extensions().get::<AuthorizedProvider>();
    let missing = || {
        // An access decision bound to a Lib can never authorize the fallback.
        if authorized.is_some() {
            changed()
        } else {
            Error::RouteNotFound
        }
    };
    let (id, provider) = if standard {
        if providers.len() > 1 {
            return Err(Error::PackagePolicy {
                code: "route_conflict",
                status: http::StatusCode::CONFLICT,
            });
        }
        providers.into_iter().next()
    } else {
        providers
            .into_iter()
            .max_by_key(|(id, _)| package_name(id).len())
    }
    .ok_or_else(missing)?;
    let dependency = source.and_then(|lib| lib.dependencies.get(package_name(id)));
    let self_call = source.filter(|lib| lib.id == id);
    if !cfg!(feature = "multi-version")
        && self_call.is_none()
        && sandbox.failures.libs.contains_key(id)
    {
        return Err(package_unavailable());
    }
    let bound_version = self_call
        .map(|lib| lib.openapi.info.version.as_str())
        .or_else(|| dependency.map(|(_, version)| version.as_str()));
    if dependency.is_some_and(|(provider, _)| provider != id) && self_call.is_none() {
        return Err(Error::PackagePolicy {
            code: "package_version_unavailable",
            status: http::StatusCode::NOT_ACCEPTABLE,
        });
    }
    if requested
        .zip(bound_version)
        .is_some_and(|(request, bound)| !crate::package::satisfies(request, bound))
    {
        return Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            status: http::StatusCode::CONFLICT,
        });
    }
    let Provider { lib, operation } = if cfg!(feature = "multi-version") {
        let lib = negotiation::select(sandbox, request, id, requested, bound_version, self_call)?;
        let operation = if standard && legacy_provider != Some(package_name(id)) {
            Some(declared_path(lib, standard_path).ok_or_else(missing)?)
        } else {
            None
        };
        Provider { lib, operation }
    } else {
        provider.ok_or_else(package_unavailable)?
    };
    if self_call.is_some_and(|caller| !Arc::ptr_eq(caller, lib)) {
        // Only the replacement has this path, not the calling instance.
        return Err(missing());
    }
    let actual = &lib.openapi.info.version;
    if self_call.is_none()
        && (requested.is_some_and(|pin| pin != actual)
            || bound_version.is_some_and(|bound| !crate::package::satisfies(actual, bound)))
    {
        return Err(Error::PackagePolicy {
            code: "package_version_unavailable",
            status: http::StatusCode::NOT_ACCEPTABLE,
        });
    }
    if authorized.is_some_and(|checked| !Arc::ptr_eq(&checked.0, lib)) {
        return Err(changed());
    }
    let path = if standard {
        standard_path
    } else {
        match tail.strip_prefix(package_name(id)).ok_or_else(missing)? {
            "" => "/",
            suffix => suffix,
        }
    };
    let allow = operation.and_then(|item| {
        let mut allowed = String::new();
        for (method, _) in item.methods() {
            if method.as_str() == request.method().as_str() {
                return None;
            }
            if !allowed.is_empty() {
                allowed.push_str(", ");
            }
            allowed.push_str(method.as_str());
        }
        Some(allowed)
    });
    Ok(SelectedLibrary {
        lib: lib.clone(),
        path: path.to_owned(),
        allow,
    })
}

pub(super) fn version_response(
    mut response: axum::response::Response,
    version: &str,
) -> axum::response::Response {
    if let Ok(value) = http::HeaderValue::from_str(version) {
        if cfg!(feature = "multi-version") {
            response.headers_mut().insert("version", value.clone());
        }
        response
            .headers_mut()
            .insert("pishoo-package-version", value);
    }
    if cfg!(feature = "multi-version")
        && !response
            .headers()
            .get_all(http::header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| v.trim() == "*" || v.trim().eq_ignore_ascii_case("accept-version"))
    {
        response.headers_mut().append(
            http::header::VARY,
            http::HeaderValue::from_static("Accept-Version"),
        );
    }
    let varies = response
        .headers()
        .get_all(http::header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value.split(',').any(|name| {
                name.trim().eq_ignore_ascii_case("pishoo-package-version") || name.trim() == "*"
            })
        });
    if !varies {
        response.headers_mut().append(
            http::header::VARY,
            http::HeaderValue::from_static("Pishoo-Package-Version"),
        );
    }
    response
}
