//! Resolve published pre-identity runtime layouts during the database import.
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

use super::migration::open_optional;
use crate::{Error, Result, package};

pub(super) fn package_moves(
    root: &Path,
    sys: &Path,
    archive: &Path,
) -> Result<Vec<(PathBuf, PathBuf)>> {
    let Some(db) = open_optional(&sys.join("pkg/database"))? else {
        return Ok(Vec::new());
    };
    let mut rows = db.prepare(
        "SELECT name,author,version,has_lib,has_app,
             EXISTS(SELECT 1 FROM package_active a WHERE a.name=p.name AND a.version=p.version)
         FROM package p ORDER BY name,version",
    )?;
    let mut rows = rows.query([])?;
    let mut moves = Vec::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let author: Option<String> = row.get(1)?;
        let id = author
            .as_ref()
            .map_or_else(|| name.clone(), |author| format!("{author}/{name}"));
        package::valid_id(&id)?;
        let version: String = row.get(2)?;
        if !package::release_version(&version) {
            return Err(Error::InvalidConfig(format!(
                "invalid legacy package version {version:?}"
            )));
        }
        let active: bool = row.get(5)?;
        if row.get::<_, bool>(3)? {
            let base = if author.as_deref().is_some_and(package::is_standard_author)
                && !name.starts_with("std/")
            {
                "lib/std"
            } else {
                "lib"
            };
            let current = format!("{base}/{name}.wasm.{version}");
            let previous = format!("{base}/{name}_{version}.wasm");
            let candidates = [current.as_str(), previous.as_str()].into_iter();
            plan(
                root, archive, &current, candidates, active, false, &mut moves,
            )?;
        }
        if row.get::<_, bool>(4)? {
            let mount = package::app_name(&id);
            let current = format!("app/{mount}.{version}");
            let previous = format!("app/{name}.{version}");
            let candidates = [current.as_str(), previous.as_str()].into_iter();
            plan(
                root, archive, &current, candidates, active, true, &mut moves,
            )?;
        }
    }
    Ok(moves)
}

fn plan<'a>(
    root: &Path,
    archive: &Path,
    current: &str,
    candidates: impl Iterator<Item = &'a str>,
    active: bool,
    directory: bool,
    moves: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    let mut found = false;
    for relative in candidates {
        let source = root.join(relative);
        let metadata = match source.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        check_parents(root, relative)?;
        // The released App active entry can be a symlink. It never supplies
        // executable or static bytes to the new registry.
        if metadata.is_symlink()
            || metadata.is_dir() != directory
            || (!directory && !metadata.is_file())
        {
            continue;
        }
        if active && relative == current {
            found = true;
            continue;
        }
        let target = if active && !found {
            root.join(current)
        } else {
            archive.join("runtime").join(relative)
        };
        found = true;
        if moves.iter().all(|(queued, _)| *queued != source) {
            moves.push((source, target));
        }
    }
    Ok(())
}

fn check_parents(root: &Path, relative: &str) -> Result<()> {
    let mut path = root.to_path_buf();
    if let Some((parent, _)) = relative.rsplit_once('/') {
        for component in parent.split('/') {
            path.push(component);
            super::real_directory(&path)?;
        }
    }
    Ok(())
}
