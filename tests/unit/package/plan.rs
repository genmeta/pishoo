use super::*;

fn package(name: &str, version: &str, dependencies: &[(&str, &str)]) -> Registration {
    let mut row = Registration::new(
        name.into(),
        Some("alice.dhttp.net".into()),
        version.into(),
        true,
        false,
    );
    row.author_owner_hash = Some("a".repeat(64));
    row.dependencies = dependencies
        .iter()
        .map(|(name, version)| DependencyEdge::new((*name).into(), None, (*version).into()))
        .collect();
    row
}

fn installed(release: Registration) -> InstalledRelease {
    InstalledRelease {
        release,
        is_root: false,
        installed_at: 1,
        upgraded_at: 1,
    }
}

#[test]
fn database_requirements_apply_to_retained_libs_in_both_directions() {
    let mut middle = package("notes", "0.3.10", &[]);
    middle.display.db_lib_versions = Some(">=0.3.9, <0.4".into());
    let oldest = package("notes", "0.3.9", &[]);
    let too_old = package("notes", "0.3.8", &[]);
    let too_new = package("notes", "0.4.0", &[]);
    let mut app = package("notes", "0.2.0", &[]);
    app.has_app = true;
    app.has_lib = false;
    let unrelated = package("calendar", "0.1.0", &[]);
    check_set([&middle, &app, &oldest, &unrelated]).unwrap();
    let pinned = package("pinned", "1.0.0", &[("notes", "=0.3.8")]);
    let flexible = package("flexible", "1.0.0", &[("notes", "^0.3.8")]);
    let detail = validate([&too_old, &pinned, &flexible], [&middle])
        .unwrap_err()
        .to_string();
    assert!(detail.contains("pinned 1.0.0 (=0.3.8)"));
    assert!(!detail.contains("flexible"));
    for other in [&too_old, &too_new] {
        for result in [
            validate([other, &oldest], [&middle]),
            validate([&middle], [other]),
        ] {
            let err = result.unwrap_err();
            assert_eq!(err.status(), http::StatusCode::CONFLICT);
            assert!(matches!(err, Error::DatabaseLibConflict(_)));
            assert!(err.to_string().contains(other.version.as_str()));
        }
    }
}

#[test]
fn retained_callers_keep_distinct_edges_when_an_upgrade_stops_halfway() {
    let mut set = vec![
        package("a", "0.7.0", &[("b", "0.3.0")]),
        package("b", "0.3.0", &[("c", "0.4.0")]),
        package("c", "0.4.0", &[]),
        package("a", "0.8.0", &[("b", "0.4.0")]),
        package("b", "0.4.0", &[("c", "0.5.0")]),
        package("c", "0.5.0", &[]),
        package("c", "0.6.0", &[]),
    ];
    check_set(&set).unwrap();
    let next = package("a", "0.9.0", &[("b", "^0.5.0")]);
    assert!(check_set(set.iter().chain([&next])).is_err());
    set.push(package("b", "0.5.0", &[("c", "0.6.0")]));
    set.push(next);
    set.reverse();
    check_set(&set).unwrap();
    set.retain(|p| p.name != "c" || p.version.as_str() != "0.4.0");
    assert!(check_set(&set).is_err());
}

#[test]
fn published_graph_preserves_exact_edges_and_checks_all_unchanged_callers() {
    let provider = package("service", "0.4.10", &[]);
    let mut installed = (0..130)
        .map(|i| package(&format!("client{i}"), "1.0.0", &[("service", "0.4.10")]))
        .collect::<Vec<_>>();
    installed.push(provider.clone());
    validate(&installed, []).unwrap();
    for expression in ["0.4", "^0.4.9", "=0.4.10", "*"] {
        let client = package("client", "1.0.0", &[("service", expression)]);
        let range = Requirement::Range(semver::VersionReq::parse(expression).unwrap());
        assert!(
            ReleaseGraph::installed([&provider])
                .matching("service", &range)
                .is_some()
        );
        assert!(validate(&installed, [&client]).is_ok());
    }
    installed[129].dependencies[0] = DependencyEdge::new("service".into(), None, "=0.4.9".into());
    assert!(validate(&installed, [&provider]).is_err());
    assert!(validate([], [&provider, &provider]).is_err());
}

#[test]
fn simultaneous_versions_require_one_verified_publisher_and_unique_release_keys() {
    let old = package("service", "0.3.9", &[]);
    let mut other_author = package("service", "0.3.10", &[]);
    other_author.author = Some("other.dhttp.net".into());
    let mut other_owner = package("service", "0.3.10", &[]);
    other_owner.author_owner_hash = Some("other".into());
    for next in [other_author, other_owner] {
        assert!(matches!(
            check_set([&old, &next]),
            Err(Error::PackagePolicy {
                code: "publisher_ownership_conflict",
                ..
            })
        ));
    }
    assert!(matches!(
        check_set([&old, &old]),
        Err(Error::PackagePolicy {
            code: "package_version_conflict",
            ..
        })
    ));
}

#[test]
fn recheck_distinguishes_rebound_publishers_and_dependencies_from_root_promotion() {
    let catalog = |mut releases: Vec<InstalledRelease>| {
        releases.sort_by(|a, b| a.release.name.cmp(&b.release.name));
        Catalog {
            releases,
            defaults: BTreeMap::from([("provider".into(), ("0.3.9".into(), None))]),
        }
    };
    let original = installed(package("provider", "0.3.9", &[]));
    let mut baseline = Baseline {
        retired: BTreeSet::new(),
        installed: catalog(vec![original.clone()]),
        reused: BTreeSet::from([("provider".into(), "0.3.9".into())]),
    };
    let mut now = original.clone();
    now.is_root = true;
    baseline
        .recheck(
            &catalog(vec![
                now.clone(),
                installed(package("unrelated", "1.0.0", &[])),
            ]),
            ["new"].into_iter(),
        )
        .unwrap();
    now.release.author_owner_hash = Some("b".repeat(64));
    assert!(matches!(
        baseline.recheck(&catalog(vec![now]), ["new"].into_iter()),
        Err(Error::PackagePolicy {
            code: "publisher_ownership_conflict",
            ..
        })
    ));
    baseline.installed.releases[0].release.package_sha256 = Some("a".repeat(64));
    assert!(matches!(
        baseline.recheck(&catalog(vec![original]), ["new"].into_iter()),
        Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            ..
        })
    ));
}

#[test]
fn recheck_detects_a_default_change_even_without_any_row_change() {
    let entries = [package("b", "0.3.10", &[]), package("b", "0.3.9", &[])];
    let snapshot = |v: &str| Catalog {
        defaults: BTreeMap::from([("b".into(), (v.into(), None))]),
        releases: entries.iter().cloned().map(installed).collect(),
    };
    let baseline = Baseline {
        retired: BTreeSet::new(),
        installed: snapshot("0.3.9"),
        reused: BTreeSet::new(),
    };
    baseline
        .recheck(&snapshot("0.3.9"), ["b"].into_iter())
        .unwrap();
    assert!(matches!(
        baseline.recheck(&snapshot("0.3.10"), ["b"].into_iter()),
        Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            ..
        })
    ));
}

#[test]
fn numeric_selection_is_independent_of_storage_order_and_publisher_bound() {
    let rows = vec![
        package("b", "0.3.10", &[]),
        package("b", "0.3.9", &[]),
        package("b", "0.4.0", &[]),
    ];
    let graph = ReleaseGraph::installed(&rows);
    let edge = DependencyEdge::new("b".into(), rows[0].author.clone(), "^0.3.8".into());
    assert_eq!(graph.provider(&edge).unwrap().version.as_str(), "0.3.10");
    let mut edge = DependencyEdge::new("b".into(), rows[0].author.clone(), "=0.3.9".into());
    assert_eq!(graph.provider(&edge).unwrap().version.as_str(), "0.3.9");
    edge.author = Some("other.dhttp.net".into());
    assert!(graph.provider(&edge).is_none());
}

#[test]
fn upgrading_a_provider_preserves_the_pinned_release() {
    let installed = [
        package("client", "1.0.0", &[("provider", "=0.3.9")]),
        package("provider", "0.3.9", &[]),
    ];
    let mut target = package("provider", "0.3.10", &[]);
    validate(&installed, [&target]).unwrap();
    target.author_owner_hash = Some("b".repeat(64));
    assert!(matches!(
        validate(&installed, [&target]),
        Err(Error::PackagePolicy {
            code: "publisher_ownership_conflict",
            ..
        })
    ));
}

#[test]
fn recheck_ignores_root_promotion_but_detects_registration_changes() {
    let original = installed(package("notes", "1.0.0", &[]));
    let mut next = original.clone();
    next.is_root = true;
    assert!(same_registration(&original, &next));
    next.release.display.title = Some("New title".into());
    assert!(!same_registration(&original, &next));
    next = original.clone();
    next.upgraded_at += 1;
    assert!(!same_registration(&original, &next));
    next = original.clone();
    next.release.display.pishoo_version = Some("0.9.0".into());
    assert!(!same_registration(&original, &next));
}

#[test]
fn coexist_runtime_ranges_can_pick_development_but_store_validation_requires_its_own_provider() {
    let stable = package("service", "1.0.0", &[]);
    let mut dev = package("service", "1.2.0", &[]);
    dev.author_owner_hash = None;
    dev.package_sha256 = Some("c".repeat(64));
    let edge = DependencyEdge::new("service".into(), stable.author.clone(), "^1".into());
    let exact = DependencyEdge::new("service".into(), stable.author.clone(), "=1.0.0".into());
    let graph = check_set([&stable, &dev]).unwrap();
    assert_eq!(graph.provider(&edge), Some(&dev));
    assert_eq!(graph.provider(&exact), Some(&stable));
    assert_eq!(graph.without_deployments().provider(&edge), Some(&stable));
    let mut other = dev.clone();
    other.version = super::super::model::ReleaseVersion::new("1.3.0".into());
    assert!(check_set([&dev, &other, &stable]).is_err());
    let mut forged = package("service", "1.4.0", &[]);
    forged.author_owner_hash = Some("b".repeat(64));
    assert!(check_set([&dev, &stable, &forged]).is_err());
}
