use super::*;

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
