use super::*;
use serde_json::json;

fn constraints(raw: &str) -> Option<Requirement> {
    Requirement::dependency(raw)
        .or_else(|| semver::VersionReq::parse(raw).ok().map(Requirement::Range))
}

fn package(name: &str, version: &str, dependencies: &[(&str, &str)]) -> Value {
    let dependencies = dependencies
        .iter()
        .map(|(name, version)| json!({"name":name,"version":version}))
        .collect::<Vec<_>>();
    json!({"name":name,"version":version,"author":"alice.dhttp.net","author_owner_hash":"a".repeat(64),"dependencies":dependencies})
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
    check_set(&set, constraints).unwrap();
    let next = package("a", "0.9.0", &[("b", ">=0.5.0, <0.9.0")]);
    assert!(check_set(set.iter().chain([&next]), constraints).is_err());
    set.push(package("b", "0.5.0", &[("c", "0.6.0")]));
    set.push(next);
    set.reverse();
    check_set(&set, constraints).unwrap();
    set.retain(|p| p["name"] != "c" || p["version"] != "0.4.0");
    assert!(check_set(&set, constraints).is_err());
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
        check_set([&provider, &client], constraints).unwrap();
        assert_eq!(
            validate(&installed, [&client]).is_ok(),
            matches!(expression, "^0.4.9" | "=0.4.10")
        );
    }
    installed[129]["dependencies"][0]["version"] = "0.4.9".into();
    assert!(validate(&installed, [&provider]).is_err());
    assert!(validate(&[], [&provider, &provider]).is_err());
}

#[test]
fn simultaneous_versions_require_one_verified_publisher_and_unique_release_keys() {
    let old = package("service", "0.3.9", &[]);
    for key in ["author", "author_owner_hash"] {
        let mut next = package("service", "0.3.10", &[]);
        next[key] = "other".into();
        assert!(matches!(
            check_set([&old, &next], constraints),
            Err(Error::PackagePolicy {
                code: "publisher_ownership_conflict",
                ..
            })
        ));
    }
    assert!(matches!(
        check_set([&old, &old], constraints),
        Err(Error::PackagePolicy {
            code: "package_version_conflict",
            ..
        })
    ));
}

#[test]
fn recheck_distinguishes_rebound_publishers_and_dependencies_from_root_promotion() {
    let original = package("provider", "0.3.9", &[]);
    let mut baseline = Baseline {
        multi: false,
        reused_versions: BTreeSet::new(),
        installed: vec![original.clone()],
        reused: BTreeSet::from(["provider".into()]),
    };
    let mut now = original.clone();
    now["is_root"] = true.into();
    baseline
        .recheck(
            &[now.clone(), package("unrelated", "1.0.0", &[])],
            ["new"].into_iter(),
        )
        .unwrap();
    now["author_owner_hash"] = "b".repeat(64).into();
    assert!(matches!(
        baseline.recheck(&[now], ["new"].into_iter()),
        Err(Error::PackagePolicy {
            code: "publisher_ownership_conflict",
            ..
        })
    ));
    baseline.installed[0]["package_sha256"] = "a".repeat(64).into();
    assert!(matches!(
        baseline.recheck(&[original], ["new"].into_iter()),
        Err(Error::PackagePolicy {
            code: "dependency_version_conflict",
            ..
        })
    ));
}
