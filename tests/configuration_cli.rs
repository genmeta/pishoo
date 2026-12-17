use std::process::Command;

#[test]
fn local_cli_initializes_current_schema_and_preserves_unknown_data() {
    let root = tempfile::Builder::new()
        .prefix("configuration space ")
        .tempdir()
        .unwrap();
    let profile = root.path().join("alice");
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_pishoo"))
            .args(["configure", "--profile"])
            .arg(&profile)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(!invoke(&[]).status.success());
    assert!(!invoke(&["--listen", "invalid"]).status.success());
    assert!(!profile.exists());
    for (args, expected) in [
        (vec!["--init"], "off"),
        (vec!["--listen", "all"], "all"),
        (vec!["--init"], "all"),
        (vec![], "all"),
        (vec!["--listen", "off"], "off"),
    ] {
        let result = invoke(&args);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap(),
            serde_json::json!({"listen":expected})
        );
    }
    let mut names = std::fs::read_dir(profile.join(".volume/sys"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["database"]);
    let path = profile.join(".volume/sys/database");
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        5
    );
    db.pragma_update(None, "user_version", 99).unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    for args in [vec![], vec!["--init"], vec!["--listen", "all"]] {
        let result = invoke(&args);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("unsupported identity database"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    for obsolete in [
        ".volume/sys/identity.db",
        ".volume/sys/lib",
        ".volume/sys/app",
        "repo",
        "trust",
        "settings.toml",
        "lib/example.preview",
    ] {
        assert!(!profile.join(obsolete).exists(), "{obsolete}");
    }
}

#[test]
fn dev_install_publishes_and_replaces_unsigned_registered_resources() {
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("alice");
    let app = root.path().join("web");
    let wasm = root.path().join("probe.wasm");
    std::fs::create_dir(&app).unwrap();
    std::fs::write(app.join("index.html"), b"first").unwrap();
    let cli = || Command::new(env!("CARGO_BIN_EXE_pishoo"));
    let dev = |name: &str, version: &str| {
        let mut cmd = cli();
        cmd.args(["dev-install", "--profile"])
            .arg(&profile)
            .args([
                "--name",
                name,
                "--author",
                "alice.dhttp.net",
                "--version",
                version,
                "--app",
            ])
            .arg(&app);
        cmd
    };
    assert!(!dev("probe", "1.0.0").output().unwrap().status.success());
    assert!(
        cli()
            .args(["configure", "--profile"])
            .arg(&profile)
            .arg("--init")
            .status()
            .unwrap()
            .success()
    );
    assert!(
        dev("dependency", "1.0.0")
            .output()
            .unwrap()
            .status
            .success()
    );

    let build = |version: &str, title: &str| {
        let document = format!(
            r#"{{"openapi":"3.1.0","info":{{"title":"{title}","version":"{version}"}},"paths":{{}}}}"#
        );
        let name = b"pishoo:openapi";
        let mut component =
            include_bytes!("fixtures/wasi-http-read-request-then-respond.wasm").to_vec();
        component.extend([0, (1 + name.len() + document.len()) as u8, name.len() as u8]);
        component.extend(name);
        component.extend(document.as_bytes());
        std::fs::write(&wasm, &component).unwrap();
        component
    };
    let publish = |version: &str, dependency: &str| {
        dev("probe", version)
            .arg("--wasm")
            .arg(&wasm)
            .args(["--dep", dependency])
            .output()
            .unwrap()
    };
    for (version, title, web) in [
        ("1.0.0", "First", "first"),
        ("1.0.0", "Second", "edited"),
        ("1.1.0", "Third", "third"),
    ] {
        let component = build(version, title);
        std::fs::write(app.join("index.html"), web).unwrap();
        let result = publish(version, "dependency=1.0.0");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            std::fs::read(profile.join(format!("lib/probe.wasm.{version}"))).unwrap(),
            component
        );
        assert_eq!(
            std::fs::read_to_string(profile.join(format!("app/probe.{version}/index.html")))
                .unwrap(),
            web
        );
    }
    let result = publish("1.1.0", "dependency=2.0.0");
    assert!(!result.status.success());
    assert!(!publish("2.0.0", "dependency=1.0.0").status.success());
    for path in [
        "lib/probe.preview",
        "lib/probe.wasm.1.0.0",
        "app/probe.1.0.0",
        ".volume/probe",
    ] {
        assert!(!profile.join(path).exists(), "{path}");
    }
    let db = rusqlite::Connection::open(profile.join(".volume/sys/database")).unwrap();
    let (version, unsigned): (String, bool) = db
        .query_row(
            "SELECT p.default_version, r.package_sha256 IS NULL AND r.signer_fp IS NULL
             FROM package p JOIN package_release r
               ON r.name=p.name AND r.version=p.default_version
             WHERE p.name='probe'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((version.as_str(), unsigned), ("1.1.0", true));
    let dependency: String = db
        .query_row(
            "SELECT dependency_name||'='||version FROM package_dependency
             WHERE package_name='probe' AND package_version=?1",
            [version],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(dependency, "dependency=1.0.0");
}

#[test]
fn dev_install_manifest_registers_cycles_and_rolls_back_partial_resource_moves() {
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("alice");
    let app = root.path().join("web");
    let manifest = root.path().join("manifest.json");
    std::fs::create_dir(&app).unwrap();
    std::fs::write(app.join("index.html"), "first").unwrap();
    let cli = || Command::new(env!("CARGO_BIN_EXE_pishoo"));
    assert!(
        cli()
            .args(["configure", "--profile"])
            .arg(&profile)
            .arg("--init")
            .output()
            .unwrap()
            .status
            .success()
    );
    let package = |name: &str, version: &str, dependency: &str| {
        json!({
            "name":name, "author":"alice.dhttp.net", "version":version, "wasm":null, "app":app,
            "dependencies":[{"name":dependency,"version":version}]
        })
    };
    let apply = |items: serde_json::Value| {
        std::fs::write(&manifest, items.to_string()).unwrap();
        cli()
            .args(["dev-install", "--profile"])
            .arg(&profile)
            .arg("--manifest")
            .arg(&manifest)
            .output()
            .unwrap()
    };
    let result = apply(json!([
        package("front", "1.0.0", "dependent"),
        package("dependent", "1.0.0", "front")
    ]));
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for name in ["front", "dependent"] {
        assert_eq!(
            std::fs::read_to_string(profile.join(format!("app/{name}.1.0.0/index.html"))).unwrap(),
            "first"
        );
    }
    let db = rusqlite::Connection::open(profile.join(".volume/sys/database")).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM package_dependency", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    std::fs::write(profile.join("app/blocked"), "occupied").unwrap();
    std::fs::write(app.join("index.html"), "second").unwrap();
    let next = json!([
        package("front", "2.0.0", "dependent"),
        package("dependent", "2.0.0", "front"),
        package("blocked/asset", "2.0.0", "front")
    ]);
    assert!(!apply(next).status.success());
    assert!(!profile.join("app/front.2.0.0").exists());
    assert!(!profile.join("app/dependent.2.0.0").exists());
    assert_eq!(
        std::fs::read_to_string(profile.join("app/front.1.0.0/index.html")).unwrap(),
        "first"
    );
    assert_eq!(
        db.query_row(
            "SELECT default_version FROM package WHERE name='front'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "1.0.0"
    );
    assert!(!profile.join("lib/front.preview").exists());
}
