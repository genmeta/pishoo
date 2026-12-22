//! Release facts shared by verified inputs, the identity database and the runtime.
use semver::Version;
use serde::{Deserialize, Serialize};

use super::version::{self, Requirement};

/// Keep the exact text for storage, paths and diagnostics. A malformed legacy
/// version remains addressable for inspection/removal but can never be selected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReleaseVersion {
    raw: String,
    parsed: Option<Version>,
}

impl ReleaseVersion {
    pub(super) fn new(raw: String) -> Self {
        Self {
            parsed: version::release(&raw),
            raw,
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.raw
    }

    pub(super) fn parsed(&self) -> Option<&Version> {
        self.parsed.as_ref()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct DependencyEdge {
    pub(super) name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) author: Option<String>,
    version: String,
    #[serde(skip)]
    requirement: Option<Requirement>,
}

impl DependencyEdge {
    pub(super) fn new(name: String, author: Option<String>, version: String) -> Self {
        Self {
            name,
            author,
            requirement: Requirement::dependency(&version),
            version,
        }
    }

    pub(super) fn from_archive(
        name: String,
        author: Option<String>,
        version: String,
        format: jade_waz::signing::Format,
    ) -> Self {
        // Keep the signed spelling for receipt comparisons. Persist the effective
        // selector so later opens never have to infer the original WAZ format.
        let requirement = Requirement::dependency(&format.dependency_selector(&version));
        Self {
            name,
            author,
            version,
            requirement,
        }
    }

    // Preserve the signed spelling. selector() persists the narrowed constraint
    // so subsequent opens need neither the original WAZ nor the wire adapter.
    #[cfg(feature = "compat-wire")]
    pub(super) fn bind_client_pins(edges: &mut [Self], digest: &str) {
        for edge in edges {
            if crate::compat::sends_exact_pin(digest, &edge.name)
                && let Some(pin) = version::release(&edge.version)
            {
                edge.requirement = Some(Requirement::Exact(pin));
            }
        }
    }

    pub(super) fn selector(&self) -> std::borrow::Cow<'_, str> {
        if matches!(self.requirement, Some(Requirement::Exact(_)))
            && version::release_version(&self.version)
        {
            return format!("={}", self.version).into();
        }
        self.version.as_str().into()
    }

    pub(super) fn version(&self) -> &str {
        &self.version
    }

    pub(super) fn requirement(&self) -> Option<&Requirement> {
        self.requirement.as_ref()
    }

    pub(super) fn id(&self) -> String {
        full_id(self.author.as_deref(), &self.name)
    }
}

fn full_id(author: Option<&str>, name: &str) -> String {
    author.map_or_else(|| name.to_owned(), |a| format!("{a}/{name}"))
}

/// Only the fields stored in meta_json. Identity and signing facts come
/// exclusively from their dedicated columns.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DisplayMetadata {
    pub(super) title: Option<String>,
    pub(crate) description: Option<String>,
    pub(super) license: Option<String>,
    pub(super) repository: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pishoo_version: Option<String>,
    /// Signed restriction on other releases sharing this Lib's volume.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) db_lib_versions: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Registration {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(super) author: Option<String>,
    pub(crate) version: ReleaseVersion,
    pub(crate) has_lib: bool,
    pub(crate) has_app: bool,
    pub(crate) author_owner_hash: Option<String>,
    pub(super) package_sha256: Option<String>,
    pub(super) signer_leaf_fingerprint_sha256: Option<String>,
    pub(super) dependencies: Vec<DependencyEdge>,
    pub(crate) display: DisplayMetadata,
}

impl Registration {
    pub(super) fn new(
        name: String,
        author: Option<String>,
        version: String,
        has_lib: bool,
        has_app: bool,
    ) -> Self {
        Self {
            id: full_id(author.as_deref(), &name),
            name,
            author,
            version: ReleaseVersion::new(version),
            has_lib,
            has_app,
            author_owner_hash: None,
            package_sha256: None,
            signer_leaf_fingerprint_sha256: None,
            dependencies: Vec::new(),
            display: DisplayMetadata::default(),
        }
    }

    pub(super) fn is_development(&self) -> bool {
        self.author_owner_hash.is_none() && self.signer_leaf_fingerprint_sha256.is_none()
    }

    // Earlier, standalone development installs have no digest. They can be
    // rebuilt in place, but do not establish publisher continuity for a store install.
    pub(super) fn is_deployed_waz(&self) -> bool {
        self.is_development() && self.package_sha256.is_some()
    }

    pub(crate) fn has_bound_publisher(&self) -> bool {
        self.author
            .as_deref()
            .is_some_and(|author| !author.is_empty())
            && self.author_owner_hash.as_deref().is_some_and(|hash| {
                hash.len() == 64 && hash.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
            })
    }

    pub(super) fn resources(&self) -> impl Iterator<Item = &'static str> {
        self.has_lib
            .then_some("lib")
            .into_iter()
            .chain(self.has_app.then_some("app"))
    }

    pub(crate) fn runtime_dependencies(
        &self,
    ) -> std::collections::HashMap<String, (String, String)> {
        self.dependencies
            .iter()
            .map(|edge| (edge.name.clone(), (edge.id(), edge.selector().into_owned())))
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InstalledRelease {
    pub(crate) release: Registration,
    pub(super) is_root: bool,
    pub(super) installed_at: i64,
    pub(super) upgraded_at: i64,
}
