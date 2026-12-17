//! WAZ version syntax and matching are shared with the publisher and store.
pub(crate) use jade_waz::version::{
    Requirement, host_requirement, release, release_version, satisfies,
};

#[cfg(test)]
#[path = "../../tests/unit/package/version.rs"]
mod tests;
