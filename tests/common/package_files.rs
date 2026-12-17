use std::{fs::File, sync::Arc};

use super::*;

pub(crate) fn lib_root(profile: &IdentityProfile) -> Result<File> {
    let root = identity_lock(profile, rustix::fs::FlockOperation::LockShared)?;
    resource_directory(&root, "lib", false)
}

pub(crate) fn disk_bytes(profile: &IdentityProfile, root: &File, id: &str) -> Result<Vec<u8>> {
    let package = test_installed(profile, id)?;
    read_runtime_wasm(registered_wasm_file(
        root,
        package["id"].as_str().unwrap(),
        package["version"].as_str().unwrap(),
    )?)
}

pub(crate) fn installed_packages(
    profile: &IdentityProfile,
    id: Option<&str>,
) -> Result<serde_json::Value> {
    let doc = installed_catalog(profile, id.map(package_name), None)?;
    if id.is_some_and(|id| doc["id"] != id) {
        return Err(Error::RouteNotFound);
    }
    Ok(doc)
}

pub(crate) fn installed_libs(
    profile: &IdentityProfile,
    id: Option<&str>,
) -> Result<serde_json::Value> {
    if let Some(id) = id {
        return test_installed(profile, id);
    }
    let packages = installed_packages(profile, None)?;
    Ok(packages
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["has_lib"] == true)
        .cloned()
        .collect::<Vec<_>>()
        .into())
}

pub(crate) fn install_package(
    profile: &IdentityProfile,
    id: &str,
    bytes: &[u8],
    _runtime: &crate::WasmRuntime,
) -> Result<serde_json::Value> {
    crate::setup::initialize_config(profile)?;
    let mut sandbox = Sandbox::new(Arc::new(crate::WasmRuntime::new()?));
    sandbox.load_libs(profile)?;

    let package = read_package(bytes)?;
    let id = if id == package_name(id) {
        format!(
            "{}/{}",
            package_metadata(&package)?["author"].as_str().unwrap(),
            id
        )
    } else {
        id.to_owned()
    };
    let fixture = tests::packages::with_proof((id.clone(), bytes.to_vec()));
    install::install_packages(profile, &[fixture], &mut sandbox)?;
    release_response(
        package_metadata(&package)?,
        sandbox.lib(&id).map(|lib| &lib.openapi),
    )
}

pub(crate) fn install_lib(
    profile: &IdentityProfile,
    id: &str,
    bytes: &[u8],
    runtime: &crate::WasmRuntime,
) -> Result<serde_json::Value> {
    install_package(profile, id, bytes, runtime)
}

pub(crate) fn install_app(
    profile: &IdentityProfile,
    id: &str,
    bytes: &[u8],
) -> Result<serde_json::Value> {
    install_package(profile, id, bytes, &crate::WasmRuntime::new()?)
}

pub(crate) fn remove_lib(profile: &IdentityProfile, id: &str) -> Result<()> {
    let package = match test_installed(profile, id) {
        Ok(package) => package,
        Err(Error::RouteNotFound) => return Ok(()),
        Err(error) => return Err(error),
    };
    remove_package(profile, package["id"].as_str().unwrap())
}

pub(crate) fn remove_app(profile: &IdentityProfile, id: &str) -> Result<()> {
    remove_package(profile, id)
}

fn test_installed(profile: &IdentityProfile, id: &str) -> Result<serde_json::Value> {
    if id == package_name(id) {
        let db = crate::setup::open_config(profile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(registry::active_release(&db, id)?.document())
    } else {
        installed_packages(profile, Some(id))
    }
}

pub(crate) fn remove_package(
    profile: &crate::identity::IdentityProfile,
    id: &str,
) -> crate::Result<()> {
    let target = super::releases::Target {
        id: id.into(),
        version: None,
    };
    let mut sandbox = crate::sandbox::Sandbox::new(std::sync::Arc::new(crate::WasmRuntime::new()?));
    super::install::remove_targets(
        profile,
        super::releases::Removal::Whole(vec![target]),
        &mut sandbox,
    )
}
