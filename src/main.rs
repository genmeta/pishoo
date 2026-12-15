use tracing_subscriber::util::SubscriberInitExt;

#[tokio::main]
async fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if !args.is_empty() {
        if let Err(error) = run_command(args) {
            eprintln!("pishoo: error: {error}");
            std::process::exit(match error {
                pishoo::Error::BadRequest(_) | pishoo::Error::InvalidComponent(_) => 2,
                _ => 1,
            });
        }
        return;
    }
    let subscriber = pishoo::identity::IdentityHome::load(pishoo::identity::service_home_scope())
        .map_err(std::io::Error::other)
        .and_then(|home| logging(&home));
    match subscriber {
        Ok(subscriber) => subscriber.init(),
        Err(error) => {
            eprintln!("pishoo: cannot initialize error.log: {error}");
            std::process::exit(1);
        }
    }
    tracing::trace!(pid = std::process::id(), "Pishoo tracing initialized");
    if let Err(error) = pishoo::run().await {
        tracing::error!(%error, "Pishoo stopped");
        std::process::exit(1);
    }
}

fn logging(
    home: &pishoo::identity::IdentityHome,
) -> std::io::Result<impl tracing::Subscriber + Send + Sync + use<>> {
    pishoo::log::error_subscriber(home)
}

fn run_command(args: Vec<std::ffi::OsString>) -> Result<(), pishoo::Error> {
    if args.first().is_some_and(|arg| arg == "configure") {
        let (path, mode, initialize) = match &args[1..] {
            [flag, path] if flag == "--profile" => (path, None, false),
            [flag, path, init] if flag == "--profile" && init == "--init" => (path, None, true),
            [flag, path, listen, mode] if flag == "--profile" && listen == "--listen" => {
                let mode = mode.to_str().filter(|mode| matches!(*mode, "internal" | "external" | "all" | "off"))
                    .ok_or_else(|| pishoo::Error::BadRequest("invalid listen mode".into()))?;
                (path, Some(mode), false)
            }
            _ => return Err(pishoo::Error::BadRequest("usage: pishoo configure --profile PATH [--init | --listen internal|external|all|off]".into())),
        };
        let path = std::path::PathBuf::from(path);
        if !path.is_absolute() {
            return Err(pishoo::Error::BadRequest(
                "profile path must be absolute".into(),
            ));
        }
        let profile = pishoo::identity::IdentityProfile::try_from(path)
            .map_err(|error| pishoo::Error::BadRequest(format!("invalid profile: {error}")))?;
        println!("{}", pishoo::configure(&profile, mode, initialize)?);
        return Ok(());
    }
    if args.first().is_some_and(|arg| arg == "dev-install") {
        return dev_install(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == "reload") {
        return reload(&args[1..]);
    }
    if args.len() == 1 {
        if args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
            println!(
                "Usage: pishoo [configure --profile PATH [--init | --listen MODE] | reload [--pid PID] | --help | --version]\n       pishoo dev-install --profile PATH --name NAME --author AUTHOR --version VERSION [--wasm PATH] [--app DIR] [--dep NAME=VERSION]...\n       pishoo dev-install --profile PATH --manifest JSON_PATH\n\nRun configured identities in the foreground. Identities without host configuration are skipped.\n\nReload sends SIGHUP to the running service; use --pid for a foreground process. System services are managed with systemctl or brew services.\n\nManagement commands are provided by gmutils:\n  genmeta listen --id NAME [internal|external|all|off]\n  genmeta install --list --id NAME\n  genmeta install --info PACKAGE --id NAME\n  genmeta mount --id NAME [PATH URL]\n  genmeta unmount --id NAME PATH URL\n  genmeta --help"
            );
            return Ok(());
        }
        if args[0] == "--version" || args[0] == "-V" {
            println!("pishoo {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
    }
    Err(pishoo::Error::BadRequest(
        "Pishoo management commands have moved to genmeta; use pishoo --help".into(),
    ))
}

fn dev_install(args: &[std::ffi::OsString]) -> Result<(), pishoo::Error> {
    use std::path::Path;

    let bad = |message: &str| pishoo::Error::BadRequest(message.into());
    let mut pairs = args.chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return Err(bad("dev-install requires a value for each option"));
    }
    let mut fields = std::collections::HashMap::new();
    let mut dependencies = Vec::new();
    for pair in &mut pairs {
        let flag = pair[0].to_str().unwrap_or_default();
        let value = pair[1].as_os_str();
        match flag {
            "--dep" => {
                let (name, version) = value
                    .to_str()
                    .and_then(|dep| dep.split_once('='))
                    .ok_or_else(|| bad("--dep must be NAME=VERSION"))?;
                dependencies.push((name.to_owned(), version.to_owned()));
            }
            "--profile" | "--name" | "--author" | "--version" | "--wasm" | "--app"
            | "--manifest" => {
                if fields.insert(flag, value).is_some() {
                    return Err(bad(&format!("duplicate dev-install option {flag}")));
                }
            }
            _ => return Err(bad("unknown dev-install option")),
        }
    }
    let field = |flag| {
        fields
            .get(flag)
            .and_then(|value| value.to_str())
            .ok_or_else(|| bad(&format!("missing or invalid {flag}")))
    };
    let path = fields
        .get("--profile")
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| bad("--profile must be an absolute path"))?;
    let profile = pishoo::identity::IdentityProfile::try_from(path)
        .map_err(|error| bad(&format!("invalid profile: {error}")))?;
    if let Some(manifest) = fields.get("--manifest") {
        if fields.len() != 2 || !dependencies.is_empty() {
            return Err(bad(
                "--manifest cannot be combined with single-package options",
            ));
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Dependency {
            name: String,
            version: String,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Package {
            name: String,
            author: String,
            version: String,
            #[serde(default, deserialize_with = "minimum_version")]
            pishoo_version: Option<String>,
            wasm: Option<std::path::PathBuf>,
            app: Option<std::path::PathBuf>,
            dependencies: Vec<Dependency>,
        }
        fn minimum_version<'de, D: serde::Deserializer<'de>>(
            input: D,
        ) -> Result<Option<String>, D::Error> {
            <String as serde::Deserialize>::deserialize(input).map(Some)
        }
        let packages: Vec<Package> =
            serde_json::from_slice(&std::fs::read(Path::new(manifest))?)
                .map_err(|error| bad(&format!("invalid dev-install manifest: {error}")))?;
        if packages
            .iter()
            .flat_map(|item| [&item.wasm, &item.app])
            .flatten()
            .any(|path| !path.is_absolute())
        {
            return Err(bad("manifest resource paths must be absolute"));
        }
        let dependencies: Vec<Vec<_>> = packages
            .iter()
            .map(|item| {
                item.dependencies
                    .iter()
                    .map(|dep| (dep.name.clone(), dep.version.clone()))
                    .collect()
            })
            .collect();
        let options: Vec<_> = packages
            .iter()
            .zip(&dependencies)
            .map(|(item, dependencies)| pishoo::DevInstall {
                profile: &profile,
                name: &item.name,
                author: &item.author,
                version: &item.version,
                pishoo_version: item.pishoo_version.as_deref(),
                wasm: item.wasm.as_deref(),
                app: item.app.as_deref(),
                dependencies,
            })
            .collect();
        return pishoo::dev_install_packages(&profile, &options);
    }
    pishoo::dev_install(pishoo::DevInstall {
        profile: &profile,
        name: field("--name")?,
        author: field("--author")?,
        version: field("--version")?,
        pishoo_version: None,
        wasm: fields.get("--wasm").map(Path::new),
        app: fields.get("--app").map(Path::new),
        dependencies: &dependencies,
    })
}

fn reload(args: &[std::ffi::OsString]) -> Result<(), pishoo::Error> {
    use std::process::Command;
    let pid = match args {
        [flag, pid] if flag == "--pid" => pid.to_string_lossy().into_owned(),
        [] => {
            #[cfg(target_os = "linux")]
            {
                let output = Command::new("systemctl")
                    .args(["show", "--property=MainPID", "--value", "pishoo.service"])
                    .output()?;
                if !output.status.success() {
                    return Err(pishoo::Error::BadRequest("cannot query pishoo.service; use reload --pid PID for a foreground process".into()));
                }
                String::from_utf8_lossy(&output.stdout).trim().to_owned()
            }
            #[cfg(target_os = "macos")]
            {
                let domain = if rustix::process::getuid().is_root() {
                    "system".to_owned()
                } else {
                    format!("gui/{}", rustix::process::getuid().as_raw())
                };
                let output = Command::new("launchctl")
                    .args(["print", &format!("{domain}/homebrew.mxcl.pishoo")])
                    .output()?;
                if !output.status.success() {
                    return Err(pishoo::Error::BadRequest("cannot query Homebrew pishoo service; use reload --pid PID for a foreground process".into()));
                }
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .find_map(|line| line.trim().strip_prefix("pid = ").map(str::to_owned))
                    .ok_or_else(|| {
                        pishoo::Error::BadRequest("Pishoo service is not running".into())
                    })?
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                return Err(pishoo::Error::BadRequest(
                    "reload requires a Unix process with SIGHUP support".into(),
                ));
            }
        }
        _ => {
            return Err(pishoo::Error::BadRequest(
                "usage: pishoo reload [--pid PID]".into(),
            ));
        }
    };
    let pid = pid
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 1 && *pid <= i32::MAX as u32)
        .ok_or_else(|| {
            pishoo::Error::BadRequest("Pishoo is not running or PID is invalid".into())
        })?;
    let status = Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()?;
    if !status.success() {
        return Err(pishoo::Error::Io(std::io::Error::other(format!(
            "reload signal failed ({status})"
        ))));
    }
    eprintln!("Reload requested for PID {pid}; check the Pishoo log for configuration errors.");
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/cli.rs"]
mod tests;
