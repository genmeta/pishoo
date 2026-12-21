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
    if args.first().is_some_and(|arg| arg == "reload") {
        return reload(&args[1..]);
    }
    if args.len() == 1 {
        if args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
            println!(
                "Usage: pishoo [configure --profile PATH [--init | --listen MODE] | reload [--pid PID] | --help | --version]\n\nRun configured identities in the foreground. Identities without host configuration are skipped.\n\nReload sends SIGHUP to the running service; use --pid for a foreground process. System services are managed with systemctl or brew services.\n\nManagement commands are provided by gmutils:\n  genmeta listen --id NAME [internal|external|all|off]\n  genmeta install --list --id NAME\n  genmeta install --info PACKAGE --id NAME\n  genmeta mount --id NAME [PATH URL]\n  genmeta unmount --id NAME PATH URL\n  genmeta --help"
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
