//! Route one request against a single snapshot. An explicit version or a
//! caller's pinned edge never falls back to a different installed version.
use std::{
    collections::BTreeSet,
    sync::{Arc, Weak},
};

use super::{Lib, RuntimePackages, Sandbox, package_name, package_unavailable, standard_author};
use crate::{
    Error,
    package::conflict,
    routes::lib_version::{self, Requested},
};

mod negotiation;

#[derive(Debug)]
pub(crate) enum Rejection {
    Unavailable(Vec<semver::Version>),
    DependencyConflict(Vec<semver::Version>),
    Other(Error),
}

impl From<Error> for Rejection {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

impl Rejection {
    pub(crate) fn into_response(self) -> axum::response::Response {
        match self {
            Self::Unavailable(versions) => lib_version::rejection(
                http::StatusCode::NOT_ACCEPTABLE,
                "package_version_unavailable",
                versions,
            ),
            Self::DependencyConflict(versions) => lib_version::rejection(
                http::StatusCode::CONFLICT,
                "dependency_version_conflict",
                versions,
            ),
            Self::Other(error) => crate::error::respond(error),
        }
    }
}

/// Kept on the original request after authorization. A weak reference lets
/// unrelated releases retire while a live review waits.
#[derive(Clone)]
pub(crate) struct SelectedLibrary {
    packages: Weak<RuntimePackages>,
    pub(crate) lib: Arc<Lib>,
    pub(super) path: String,
    pub(super) allow: Option<String>,
    template: Option<String>,
}

// Match the path before looking at the method. A static path always wins
// over a parameter, even if only the parameter declares the requested method.
fn declared_entry<'a>(lib: &'a Lib, path: &'a str) -> Option<(&'a str, &'a oas3::spec::PathItem)> {
    let paths = lib.openapi.paths.as_ref()?;
    paths.get(path).map(|item| (path, item)).or_else(|| {
        paths
            .iter()
            .filter(|(pattern, _)| crate::package::api_path_matches(pattern, path))
            .min_by_key(|(pattern, _)| pattern.bytes().filter(|b| *b == b'{').count())
            .map(|(pattern, item)| (pattern.as_str(), item))
    })
}

impl SelectedLibrary {
    /// Standard routing has already matched this declaration. A translated
    /// operation or an ordinary Lib needs its own exact OpenAPI lookup.
    pub(crate) fn review_template(
        &mut self,
        request: &http::Request<axum::body::Body>,
        method: &str,
        api: &str,
    ) -> Option<String> {
        if request.method() == method && request.uri().path() == api && self.template.is_some() {
            if self.allow.is_some() || self.lib.database.is_paused() {
                return None;
            }
            return self.template.take();
        }
        self.lib.declared_template(method, api)
    }
}

impl Lib {
    pub(crate) fn declared_template(&self, method: &str, api: &str) -> Option<String> {
        let prefix = crate::package::api_prefix(&self.id);
        let path = api.strip_prefix(&prefix)?;
        let path = if path.is_empty() { "/" } else { path };
        if self.database.is_paused() || !path.starts_with('/') {
            return None;
        }
        let (pattern, item) = declared_entry(self, path)?;
        item.methods()
            .into_iter()
            .any(|(m, _)| m.as_str() == method)
            .then(|| format!("{prefix}{pattern}"))
    }
}

impl Sandbox {
    // Return only the concrete Libs declared by this mounted App. A visitor
    // does not need permission to enumerate or inspect installed packages.
    pub(super) fn app_versions(&self, id: &str) -> Option<http::HeaderValue> {
        let dependencies = &self.active(id)?.app_dependencies;
        let mut pins = std::collections::BTreeMap::new();
        for (name, (provider, raw)) in dependencies {
            let Some(bound) = crate::package::version::Requirement::dependency(raw) else {
                continue;
            };
            let Some(package) = self.by_id.get(provider) else {
                continue;
            };
            // A tab pins the selected release, even during a temporary pause.
            // The actual request then reports any load or availability failure.
            if let Some(version) = negotiation::candidates(package, Some(&bound))
                .map(|(version, _)| version)
                .max()
            {
                pins.insert(name, version.to_string());
            }
        }
        if pins.is_empty() {
            return None;
        }
        http::HeaderValue::from_str(&serde_json::to_string(&pins).ok()?).ok()
    }

    pub(crate) fn declares_standard_operation(
        &self,
        source: &Lib,
        method: &http::Method,
        standard_path: &str,
    ) -> bool {
        self.all_libs().any(|lib| {
            lib.is_standard_service()
                && source
                    .dependencies
                    .get(package_name(&lib.id))
                    .is_some_and(|(id, _)| id == &lib.id)
                && declared_entry(lib, standard_path).is_some_and(|(_, operation)| {
                    operation
                        .methods()
                        .into_iter()
                        .any(|(declared, _)| declared == *method)
                })
        })
    }
}

fn package_prefix(tail: &str, prefix: &str) -> bool {
    tail.strip_prefix(prefix)
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
}

pub(crate) fn select_library(
    sandbox: &Sandbox,
    request: &http::Request<axum::body::Body>,
) -> Result<SelectedLibrary, Rejection> {
    let authorized = request.extensions().get::<SelectedLibrary>();
    if let Some(selected) = authorized
        && selected.packages.ptr_eq(&Arc::downgrade(&sandbox.packages))
    {
        return Ok(selected.clone());
    }
    let path = request.uri().path();
    let standard = path.starts_with("/std/");
    let standard_path = path.strip_prefix("/std").unwrap_or(path);
    let legacy_provider: Option<&str> = None;
    #[cfg(feature = "compat-wire")]
    let legacy_provider =
        crate::compat::provider(request.method(), standard_path).or(legacy_provider);
    let tail = path.trim_start_matches('/');
    let source = request.extensions().get::<Arc<Lib>>();
    let mut providers = BTreeSet::new();
    let mut failed_standard = false;
    let serves = |id: &str, lib: &Lib| {
        if !standard {
            return !standard_author(id) && package_prefix(tail, package_name(id));
        }
        standard_author(id)
            && (legacy_provider == Some(package_name(id))
                || declared_entry(lib, standard_path).is_some())
    };
    for (id, package) in &sandbox.by_id {
        if standard_author(id) != standard {
            continue;
        }
        let prefix = package_prefix(tail, package_name(id));
        for slot in package.releases.values() {
            if slot.lib.as_ref().is_some_and(|lib| serves(id, lib)) {
                providers.insert(id.as_str());
                break;
            }
            if !slot.errors.contains_key("lib") {
                continue;
            }
            if standard && !crate::routes::reserved_standard_path(standard_path) {
                let declared = slot
                    .standard_paths
                    .iter()
                    .any(|p| crate::package::api_path_matches(p, standard_path));
                if declared || legacy_provider == Some(package_name(id)) {
                    providers.insert(id.as_str());
                } else if slot.standard_paths.is_empty() && prefix {
                    failed_standard = true;
                }
            } else if !standard && !crate::routes::reserved(path) && prefix {
                providers.insert(id.as_str());
            }
        }
    }
    if let Some(lib) = source.filter(|lib| serves(&lib.id, lib)) {
        providers.insert(lib.id.as_str());
    }
    if failed_standard && providers.is_empty() {
        return Err(package_unavailable().into());
    }
    let changed = || conflict("package_changed_during_authorization");
    let missing = || {
        if authorized.is_some() {
            changed()
        } else {
            Error::RouteNotFound
        }
    };
    if standard && providers.len() > 1 {
        return Err(conflict("route_conflict").into());
    }
    let id = providers
        .into_iter()
        .max_by_key(|id| package_name(id).len())
        .ok_or_else(missing)?;
    let requested = Requested::parse(request.headers())?;
    let dependency = source.and_then(|lib| lib.dependencies.get(package_name(id)));
    let self_call = source.filter(|lib| lib.id == id);
    let bound = if let Some(lib) = self_call {
        let version = crate::package::release(&lib.openapi.info.version)
            .ok_or_else(|| conflict("dependency_version_conflict"))?;
        Some(jade_waz::version::Requirement::Exact(version))
    } else if let Some((_, requirement)) = dependency {
        Some(
            jade_waz::version::Requirement::dependency(requirement)
                .ok_or_else(|| conflict("dependency_version_conflict"))?,
        )
    } else {
        None
    };
    let bound_version = bound.as_ref();
    if dependency.is_some_and(|(provider, _)| provider != id) && self_call.is_none() {
        return Err(Rejection::Unavailable(Vec::new()));
    }
    let check_operation = standard && legacy_provider != Some(package_name(id));
    let supported = || {
        // Use the same snapshot and dependency edge. An authorization tied to
        // one instance never grants visibility into its replacements.
        if authorized.is_none() {
            negotiation::supported(sandbox, id, bound_version, |lib| {
                !check_operation
                    || declared_entry(lib, standard_path).is_some_and(|(_, item)| {
                        item.methods()
                            .into_iter()
                            .any(|(method, _)| method == *request.method())
                    })
            })
            .collect()
        } else {
            Vec::new()
        }
    };
    if bound_version.is_some_and(|bound| !requested.overlaps(bound)) {
        return Err(Rejection::DependencyConflict(supported()));
    }
    let lib = negotiation::select(sandbox, &requested, id, bound_version, self_call)?
        .ok_or_else(|| Rejection::Unavailable(supported()))?;
    let operation = if check_operation {
        Some(declared_entry(lib, standard_path).ok_or_else(missing)?)
    } else {
        None
    };
    if authorized.is_some_and(|checked| !Arc::ptr_eq(&checked.lib, lib)) {
        return Err(changed().into());
    }
    let path = if standard {
        standard_path
    } else {
        match tail.strip_prefix(package_name(id)).ok_or_else(missing)? {
            "" => "/",
            suffix => suffix,
        }
    };
    let allow = operation.and_then(|(_, item)| {
        let mut allowed = Vec::new();
        for (method, _) in item.methods() {
            if method == *request.method() {
                return None;
            }
            allowed.push(method.to_string());
        }
        Some(allowed.join(", "))
    });
    Ok(SelectedLibrary {
        packages: Arc::downgrade(&sandbox.packages),
        lib: lib.clone(),
        path: path.to_owned(),
        allow,
        template: operation.map(|(pattern, _)| format!("/std{pattern}")),
    })
}
