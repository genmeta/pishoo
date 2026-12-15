use super::*;
use std::collections::BTreeSet;

#[test]
fn published_versions_are_only_canonical_stable_triples() {
    for text in [
        "",
        "1",
        "1.2",
        "01.0.0",
        "1.2.03",
        "1.2.3-alpha",
        "1.2.3+build",
        "1.2.3 ",
        "v1.2.3",
        "=1.2.3",
        "*",
        "^1.2.3",
        "18446744073709551616.0.0",
    ] {
        assert!(!release_version(text), "{text}");
        assert!(!satisfies(text, text), "{text}");
    }
    assert!(satisfies("0.0.0", "0.0.0"));
    assert!(release_version("18446744073709551615.0.0"));
    assert!(!satisfies("0.3.9", "0.3.10"));
}

#[test]
fn internal_requirements_keep_pins_and_choose_highest_by_semver() {
    let parse = |raw: &str| {
        Requirement::dependency(raw).or_else(|| VersionReq::parse(raw).ok().map(Requirement::Range))
    };
    let versions = ["0.3.9", "0.3.10", "0.4.9", "0.4.10", "0.5.0"]
        .map(|s| release(s).unwrap())
        .into_iter()
        .collect::<BTreeSet<_>>();
    for (raw, expected) in [
        ("0.3.9", "0.3.9"),
        ("=0.3.9", "0.3.9"),
        ("= 0.3.9", "0.3.9"),
        ("^0.3.9", "0.3.10"),
        ("~0.4.1", "0.4.10"),
        ("0.4", "0.4.10"),
        (">=0.3.0, <0.5.0", "0.4.10"),
        ("*", "0.5.0"),
    ] {
        assert_eq!(
            parse(raw).unwrap().select(versions.iter()),
            release(expected).as_ref(),
            "{raw}"
        );
    }
    assert!(parse("0.3.8").unwrap().select(versions.iter()).is_none());
    for invalid in ["", " ", "01.2.3", "1.0 || 2.0", "0.3.9,", "<broken"] {
        assert!(parse(invalid).is_none(), "{invalid}");
    }
}

#[test]
fn external_dependency_vectors() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../fixtures/package/dependency-versions.json"
    ))
    .unwrap();
    for vector in cases["matches"].as_array().unwrap() {
        let raw = vector[0].as_str().unwrap();
        assert!(Requirement::dependency(raw).is_some());
        assert_eq!(
            satisfies(vector[1].as_str().unwrap(), raw),
            vector[2],
            "{vector}"
        );
    }
    for raw in cases["invalid"].as_array().unwrap() {
        assert!(
            Requirement::dependency(raw.as_str().unwrap()).is_none(),
            "{raw}"
        );
    }
}

#[test]
fn host_requirement_vectors_match_stable_versions() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/package/host-versions.json")).unwrap();
    for row in vectors["matches"].as_array().unwrap() {
        let (_, rule) = host_requirement(row[0].as_str().unwrap()).unwrap();
        let running = release(row[1].as_str().unwrap()).unwrap();
        assert_eq!(rule.matches(&running), row[2].as_bool().unwrap(), "{row}");
    }
    for raw in vectors["invalid"].as_array().unwrap() {
        assert!(host_requirement(raw.as_str().unwrap()).is_none(), "{raw}");
    }
}
