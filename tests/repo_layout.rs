//! Mechanical enforcement of repository test-source and SQL layout conventions.
use std::{fs, path::Path};

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn is_lower_snake(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[test]
fn production_src_contains_no_inline_tests() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    let mut violations = Vec::new();
    for path in files {
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let body = fs::read_to_string(&path).unwrap();
        let has_test_attr = body.contains("#[test]") || body.contains("#[tokio::test");
        let has_inline_mod = body
            .lines()
            .any(|line| line.trim_start().starts_with("mod tests {"));
        if has_test_attr || has_inline_mod {
            violations.push(path.display().to_string());
        }
    }
    assert!(
        violations.is_empty(),
        "inline tests found under src/ (move to tests/unit/ with #[path]): {violations:?}"
    );
}

#[test]
fn production_sql_files_follow_naming_convention() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    let mut violations = Vec::new();
    for path in files {
        if path.extension().and_then(|e| e.to_str()) != Some("sql") {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if !is_lower_snake(stem) {
            violations.push(format!("not lowercase snake_case: {}", path.display()));
            continue;
        }
        let in_migrations = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            == Some("migrations");
        if in_migrations {
            let Some(rest) = stem.strip_prefix('v') else {
                violations.push(format!(
                    "migration missing v<N>_ prefix: {}",
                    path.display()
                ));
                continue;
            };
            let Some((ver, change)) = rest.split_once('_') else {
                violations.push(format!("migration missing _<change>: {}", path.display()));
                continue;
            };
            let valid_ver =
                !ver.is_empty() && !ver.starts_with('0') && ver.bytes().all(|b| b.is_ascii_digit());
            if !valid_ver || change.is_empty() {
                violations.push(format!("invalid migration version: {}", path.display()));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "SQL layout violations: {violations:#?}"
    );
}
