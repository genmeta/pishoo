use super::*;
use crate::package::model::{DependencyEdge, InstalledRelease};

const AUTHOR: &str = "alice.dhttp.net";
fn lib(name: &str, version: &str, dependencies: &[(&str, &str)]) -> Registration {
    let mut release = Registration::new(
        name.into(),
        Some(AUTHOR.into()),
        version.into(),
        true,
        false,
    );
    release.author_owner_hash = Some("a".repeat(64));
    release.dependencies = dependencies
        .iter()
        .map(|(dep, requirement)| DependencyEdge::new((*dep).into(), None, (*requirement).into()))
        .collect();
    release
}

fn installed(mut releases: Vec<Registration>) -> Catalog {
    let defaults = releases
        .iter()
        .map(|r| (r.name.clone(), r.version.as_str().to_string()))
        .collect();
    releases.sort_by(|a, b| (&a.name, a.version.as_str()).cmp(&(&b.name, b.version.as_str())));
    Catalog {
        overridden: BTreeMap::new(),
        defaults,
        releases: releases
            .into_iter()
            .map(|release| InstalledRelease {
                release,
                is_root: true,
                installed_at: 1,
                upgraded_at: 1,
            })
            .collect(),
    }
}

fn plan(installed: &Catalog, targets: &[&Registration]) -> Result<BTreeSet<(String, String)>> {
    let graph = package::plan::validate(installed.registrations(), targets.iter().copied())?;
    providers(&graph, targets)
}

#[test]
fn a_bridge_release_unlocks_both_callers_without_changing_them() {
    let message = lib("message", "0.3.8", &[("group", "^0.1.5")]);
    let group = lib("group", "0.1.5", &[("message", "^0.3.8")]);
    let workspace = lib(
        "workspace",
        "0.4.3",
        &[("message", "^0.3.8"), ("group", "^0.1.5")],
    );
    let first = installed(vec![message, group.clone(), workspace.clone()]);
    let bridge = lib("message", "0.3.9", &[("group", "^0.1.5")]);
    let next = lib("message", "0.3.10", &[("group", "^0.1.6")]);
    let g = lib("group", "0.1.6", &[("message", "^0.3.9")]);
    let w = lib(
        "workspace",
        "0.4.4",
        &[("message", "^0.3.9"), ("group", "^0.1.5")],
    );
    for row in [&next, &g, &w] {
        assert!(plan(&first, &[row]).is_err());
    }
    assert_eq!(
        plan(&first, &[&bridge]).unwrap(),
        BTreeSet::from([("group".to_owned(), "0.1.5".to_owned())])
    );
    let second = installed(vec![bridge, group, workspace]);
    assert!(plan(&second, &[&g]).is_ok());
    assert!(plan(&second, &[&w]).is_ok());
    assert!(plan(&second, &[&next]).is_err());
    assert_eq!(second.defaults["group"], "0.1.5");
}

#[test]
fn exact_cycles_are_blocked_individually_even_if_a_pair_would_resolve() {
    let first = installed(vec![
        lib("a", "1.0.0", &[("b", "=1.0.0")]),
        lib("b", "1.0.0", &[("a", "=1.0.0")]),
    ]);
    let a = lib("a", "2.0.0", &[("b", "=2.0.0")]);
    let b = lib("b", "2.0.0", &[("a", "=2.0.0")]);
    assert!(plan(&first, &[&a]).is_err());
    assert!(plan(&first, &[&b]).is_err());
    assert!(plan(&first, &[&a, &b]).unwrap().is_empty());
}

#[test]
fn rejects_stale_or_unbound_targets_and_downgrades() {
    let catalog = installed(vec![lib("notes", "1.0.0", &[]), lib("notes", "1.0.1", &[])]);
    assert!(check_target(&catalog, AUTHOR, "notes", "1.0.2", Some("1.0.1")).is_ok());
    assert!(check_target(&catalog, AUTHOR, "notes", "1.0.2", Some("1.0.0")).is_err());
    assert!(check_target(&catalog, AUTHOR, "notes", "1.0.0", None).is_err());
    assert!(check_target(&catalog, AUTHOR, "missing", "2.0.0", None).is_err());
    assert!(matches!(
        check_target(&catalog, "other.dhttp.net", "notes", "1.0.2", None),
        Err(Error::PackagePolicy {
            code: "publisher_ownership_conflict",
            ..
        })
    ));
    assert!(!blocked(&conflict("publisher_ownership_conflict")));
    assert!(!blocked(&Error::SigningStatusUnavailable));
    assert!(!blocked(&conflict("package_signature_invalid")));
}

#[test]
fn a_non_default_release_can_block_the_new_database_even_if_no_caller_pins_it() {
    let mut legacy = lib("message", "0.3.7", &[]);
    legacy.display.db_lib_versions = Some("<0.3.10".into());
    let catalog = installed(vec![legacy, lib("message", "0.3.8", &[])]);
    let next = lib("message", "0.3.10", &[]);
    let older = lib("message", "0.3.9", &[]);
    assert!(matches!(
        plan(&catalog, &[&next]),
        Err(Error::DatabaseLibConflict(_))
    ));
    plan(&catalog, &[&older]).unwrap();
}
