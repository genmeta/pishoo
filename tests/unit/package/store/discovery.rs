use super::*;
use serde_json::json;

const AUTHOR: &str = "dev.genmeta.tech.dhttp.net";

fn edge(name: &str, version: &str) -> DependencyEdge {
    DependencyEdge::new(name.to_owned(), None, version.to_owned())
}

fn release(version: &str, dependencies: Vec<DependencyEdge>) -> Candidate {
    Candidate {
        author: AUTHOR.into(),
        version: package::release(version).unwrap(),
        digest: "a".repeat(64),
        format: None,
        dependencies,
    }
}

fn solver<'a>(installed: &'a ReleaseGraph<'a>) -> Solver<'a> {
    Solver {
        installed,
        fixed: BTreeMap::new(),
        histories: BTreeMap::from([
            (
                "message".into(),
                vec![
                    release("0.4.0", vec![]),
                    release("0.3.10", vec![edge("group", "^0.1.5")]),
                    release("0.3.9", vec![edge("group", "^0.1.5")]),
                    release("0.3.8", vec![]),
                ],
            ),
            (
                "group".into(),
                vec![release("0.1.6", vec![edge("message", "^0.3.8")])],
            ),
        ]),
    }
}

#[test]
fn selects_one_compatible_patch_and_handles_mutual_dependencies() {
    let installed = ReleaseGraph::default();
    let solver = solver(&installed);
    for (req, expected, count) in [("^0.3.8", "0.3.10", 2), ("=0.3.8", "0.3.8", 1)] {
        let mut choices = Choices::new();
        assert!(matches!(
            solver
                .search([edge("message", req)].into(), &mut choices, &mut 100)
                .unwrap(),
            Search::Complete
        ));
        assert_eq!(choices.len(), count);
        assert_eq!(choices["message"].version.to_string(), expected);
    }
}

#[test]
fn reuses_installed_matches_and_keeps_other_series() {
    let old = Registration::new(
        "message".into(),
        Some(AUTHOR.into()),
        "0.3.8".into(),
        true,
        false,
    );
    let other = Registration::new(
        "message".into(),
        Some(AUTHOR.into()),
        "0.4.0".into(),
        true,
        false,
    );
    for (rows, count) in [(vec![&old, &other], 0), (vec![&other], 2)] {
        let installed = ReleaseGraph::installed(rows);
        let mut choices = Choices::new();
        assert!(matches!(
            solver(&installed)
                .search([edge("message", "^0.3.8")].into(), &mut choices, &mut 100)
                .unwrap(),
            Search::Complete
        ));
        assert_eq!(choices.len(), count);
    }
}

#[test]
fn planning_respects_transitive_limits_before_committing_a_choice() {
    let installed = ReleaseGraph::default();
    let mut solver = solver(&installed);
    solver.histories.get_mut("group").unwrap()[0].dependencies = vec![edge("message", "<0.3.10")];
    let mut chosen = Choices::new();
    let roots = [edge("message", "^0.3.8"), edge("group", "0.1.5")];
    assert!(matches!(
        solver.search(roots.into(), &mut chosen, &mut 100).unwrap(),
        Search::Complete
    ));
    assert_eq!(chosen["message"].version.to_string(), "0.3.9");
    let mut none = Choices::new();
    assert!(matches!(
        solver
            .search([edge("message", "=0.3.10")].into(), &mut none, &mut 100)
            .unwrap(),
        Search::Unsatisfied("dependency_version_conflict")
    ));
    assert!(none.is_empty());
}

#[test]
fn rejects_changed_or_wrong_identity_and_filters_withdrawn_or_unsupported_releases() {
    let mut row = json!({"id": format!("{AUTHOR}/message"), "author": AUTHOR, "name":"message","version":"0.3.10","status":"published","package_sha256":"a".repeat(64),"dependencies":[]});
    let read = |row: &Value| Candidate::read(row, "message", AUTHOR);
    let candidate = read(&row).unwrap().unwrap();
    let mut actual = Registration::new(
        "message".into(),
        Some(AUTHOR.into()),
        "0.3.10".into(),
        true,
        false,
    );
    actual.package_sha256 = Some(candidate.digest.clone());
    row["dependencies"] = json!([{"name":"group","version":"0.1.5"}]);
    for (format, matches_patch) in [("waz/1", false), ("waz/2", true)] {
        row["waz_format"] = format.into();
        let candidate = read(&row).unwrap().unwrap();
        let requirement = candidate.dependencies[0].requirement().unwrap();
        assert_eq!(requirement.matches("0.1.6"), matches_patch);
    }
    candidate.verify(&actual, Format::V2).unwrap();
    actual.package_sha256 = Some("b".repeat(64));
    assert!(candidate.verify(&actual, Format::V2).is_err());
    row["status"] = "yanked".into();
    assert!(read(&row).unwrap().is_none());
    row["status"] = "published".into();
    row["pishoo_version"] = ">=999.0.0".into();
    assert!(read(&row).unwrap().is_none());
    row["author"] = "other.dhttp.net".into();
    assert!(read(&row).is_err());
}

#[cfg(feature = "compat-wire")]
#[test]
fn only_the_released_browser_archive_narrows_a_bare_v2_requirement() {
    let mut row = json!({
        "id":format!("{AUTHOR}/introduction"),"name":"introduction","author":AUTHOR,
        "version":"0.1.7","status":"published","waz_format":"waz/2",
        "package_sha256":"e5731c71780ee9b91ccc574ff55013c43240053297bf2bfe26df84a5ef53c4ae",
        "dependencies":[{"name":"std/profile","version":"0.3.4"}],
    });
    let read = |row: &Value| {
        Candidate::read(row, "introduction", AUTHOR)
            .unwrap()
            .unwrap()
    };
    let signed = read(&row);
    assert_eq!(signed.dependencies[0].version(), "0.3.4");
    assert_eq!(signed.dependencies[0].selector(), "=0.3.4");
    assert!(
        !signed.dependencies[0]
            .requirement()
            .unwrap()
            .matches("0.3.5")
    );
    row["package_sha256"] = "d".repeat(64).into();
    assert!(
        read(&row).dependencies[0]
            .requirement()
            .unwrap()
            .matches("0.3.5")
    );
    row["signature"] = Value::Null;
    assert!(
        Candidate::read(&row, "introduction", AUTHOR)
            .unwrap()
            .is_none()
    );
}
