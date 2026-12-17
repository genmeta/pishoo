use super::*;

pub(crate) use jade_waz::archive::waz_write;

// Runtime fixtures extract the same raw component as installed packages.
pub(crate) fn runtime_fixture(bytes: &[u8]) -> Vec<u8> {
    waz_read(bytes).unwrap().remove("backend.wasm").unwrap()
}
