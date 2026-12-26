use std::{io::Read, path::PathBuf, process::ExitCode};

use crate::{
    Result, daemon,
    files::{self, Root},
    lifecycle,
    manager::{self, Action, Manager},
    protocol::{self, Request},
    recovery_guard, runtime,
};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about = "Run or manage the per-user Tix listener daemon")]
struct Cli {
    #[arg(long)]
    root: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the listener in the foreground.
    Run {
        #[arg(long, hide = true)]
        managed_launchd: bool,
    },
    /// Report the running listener's revision and agents.
    Status,
    /// Accept an updated config.json.
    Reload,
    /// Send a pilot event to one listener task.
    Notify { id: String },
    /// Initialize an offline lifecycle ledger using lifecycle-policy.json.
    LifecycleInit,
    /// Read lifecycle status for a configured listener.
    LifecycleStatus { id: String },
    /// Evaluate a signed lifecycle report supplied as JSON on stdin.
    LifecycleReport,
    /// Apply an operator-signed lifecycle command supplied as JSON on stdin.
    LifecycleControl,
    /// Apply a host CI listener operation supplied as JSON on stdin.
    CiListener { id: String },
    /// Execute one reserved review using private JSON input on stdin.
    ReviewRun,
    /// Print sanitized Fleet Orchestrator status and queue metrics.
    FleetStatus,
    /// Request a graceful drain of the Fleet Orchestrator.
    FleetDrain {
        #[arg(long, default_value = "operator requested drain")]
        reason: String,
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Resume Fleet Orchestrator admission after a drain.
    FleetResume,
    /// Reconcile the Fleet Orchestrator ledger against a BIP-340 signed snapshot envelope on stdin.
    /// Verified against `fleet_trusted_signer` pinned in the daemon's `config.json`.
    FleetReconcile {
        #[arg(long = "fallback-preset")]
        fallback_presets: Vec<String>,
        #[arg(long, default_value_t = 3)]
        max_recovery_attempts: u32,
    },
    /// Print sanitized Agent Doctor status and active findings.
    DoctorStatus,
    /// Run one read-first Agent Doctor diagnostic tick (optional JSON input on stdin).
    DoctorTick {
        #[arg(long, default_value = "hourly", value_parser = ["hourly", "stuck"])]
        trigger: String,
    },
    /// Render a dedicated launchd or systemd hourly timer unit for Agent Doctor without touching crontab.
    RenderDoctorTimer {
        #[arg(long)]
        manager: Manager,
        #[arg(long, default_value_t = 3600)]
        interval_seconds: u64,
    },
    /// Stop an unmanaged foreground listener. Use service-stop for a managed listener.
    Stop,
    /// Print a service definition without changing OS manager state.
    Render {
        #[arg(long)]
        manager: Manager,
    },
    /// Install the service definition for the current user.
    Install,
    /// Enable the service at user-manager startup.
    Enable,
    /// Start the service through the user manager.
    Start,
    /// Stop the managed service without a restart.
    ServiceStop,
    /// Stop and disable the managed service.
    Disable,
    /// Query the user manager about the service.
    ServiceStatus,
    /// Stop and remove this application's service definition.
    Uninstall,
}

fn execute(cli: Cli) -> Result<()> {
    let root = Root::open(&cli.root)?;
    let request = match cli.command {
        Command::Install => return normal_manager(Action::Install, &root),
        Command::Enable => return normal_manager(Action::Enable, &root),
        Command::Start => return normal_manager(Action::Start, &root),
        Command::ServiceStop => return normal_manager(Action::Stop, &root),
        Command::Disable => return normal_manager(Action::Disable, &root),
        Command::ServiceStatus => return normal_manager(Action::Status, &root),
        Command::Uninstall => return normal_manager(Action::Uninstall, &root),
        Command::Render { manager } => {
            print!(
                "{}",
                manager::render(manager, root.path(), &manager::checked_executable()?)?
            );
            return Ok(());
        }
        Command::Run { .. } => return runtime()?.block_on(daemon::run(&root)),
        Command::Status => Request::Status,
        Command::Notify { id } => Request::Notify { id },
        Command::LifecycleInit => {
            let _gate = recovery_guard::write_gate(&root)?;
            println!("{}", serde_json::to_string(&lifecycle::initialize(&root)?)?);
            return Ok(());
        }
        Command::LifecycleStatus { id } => Request::LifecycleStatus { id },
        Command::LifecycleReport => Request::LifecycleReport {
            signed: read_signed_stdin()?,
        },
        Command::LifecycleControl => Request::LifecycleControl {
            signed: read_signed_stdin()?,
        },
        Command::CiListener { id } => Request::CiListener {
            id,
            operation: read_signed_stdin()?,
        },
        Command::ReviewRun => return crate::ci_review::supervise::entry(&root),
        Command::FleetStatus => Request::FleetStatus,
        Command::FleetDrain {
            reason,
            timeout_secs,
        } => Request::FleetDrain {
            reason,
            timeout_secs,
        },
        Command::FleetResume => Request::FleetResume,
        Command::FleetReconcile {
            fallback_presets,
            max_recovery_attempts,
        } => Request::FleetReconcile {
            envelope: read_signed_stdin()?,
            fallback_presets,
            max_recovery_attempts,
        },
        Command::DoctorStatus => Request::DoctorStatus,
        Command::DoctorTick { trigger } => {
            let now = crate::lifecycle::now()? / 1000;
            let hourly = trigger == "hourly";
            let input = if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                crate::agent_doctor::collect_local_observations(root.path(), now, true, hourly)
            } else {
                let mut buf = Vec::new();
                std::io::stdin()
                    .lock()
                    .take((protocol::MAX_SIGNED_INPUT + 1) as u64)
                    .read_to_end(&mut buf)?;
                if buf.len() > protocol::MAX_SIGNED_INPUT {
                    return Err("doctor input exceeds size limit".into());
                }
                if buf.iter().all(|b| b.is_ascii_whitespace()) {
                    // B1: Collect real host observations instead of falling back
                    // to broken defaults.
                    crate::agent_doctor::collect_local_observations(root.path(), now, true, hourly)
                } else {
                    let mut parsed: crate::agent_doctor::DoctorDiagnosisInput =
                        serde_json::from_slice(&buf)?;
                    if hourly {
                        parsed.hourly_due = true;
                    }
                    if parsed.observed_at == 0 {
                        parsed.observed_at = now;
                    }
                    parsed
                }
            };
            // B3 / V2-B4: Backstop must diagnose daemon-down AND daemon-wedged
            // (SIGSTOP / IPC timeout) states locally instead of crashing.
            match runtime()?.block_on(protocol::client(
                &root,
                Request::DoctorTick {
                    input: Box::new(input.clone()),
                },
            )) {
                Ok(status) => {
                    if let crate::protocol::Reply::Doctor { ref doctor } = status {
                        crate::agent_doctor::maybe_execute_configured_filing(
                            root.path(),
                            &doctor["report"],
                            if hourly { "hourly" } else { "stuck" },
                        );
                    }
                    println!("{}", serde_json::to_string(&status)?);
                    return Ok(());
                }
                Err(err) => {
                    let is_unreachable_or_wedged =
                        err.downcast_ref::<std::io::Error>().is_some_and(|ioe| {
                            matches!(
                                ioe.kind(),
                                std::io::ErrorKind::NotFound
                                    | std::io::ErrorKind::ConnectionRefused
                                    | std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::WouldBlock
                            )
                        }) || err.is::<tokio::time::error::Elapsed>()
                            || {
                                let msg = err.to_string();
                                msg.contains("No such file or directory")
                                    || msg.contains("Connection refused")
                                    || msg.contains("deadline has elapsed")
                                    || msg.contains("timed out")
                            };
                    if !is_unreachable_or_wedged {
                        return Err(err);
                    }
                    let doctor = crate::agent_doctor::run_doctor_tick_for_root(
                        root.path(),
                        input,
                        now,
                        false,
                    )?;
                    crate::agent_doctor::maybe_execute_configured_filing(
                        root.path(),
                        &doctor["report"],
                        if hourly { "hourly" } else { "stuck" },
                    );
                    println!(
                        "{}",
                        serde_json::to_string(&serde_json::json!({
                            "doctor": doctor,
                        }))?
                    );
                    return Ok(());
                }
            }
        }
        Command::RenderDoctorTimer {
            manager,
            interval_seconds,
        } => {
            print!(
                "{}",
                manager::render_doctor_timer(
                    manager,
                    root.path(),
                    &manager::checked_executable()?,
                    interval_seconds,
                )?
            );
            return Ok(());
        }
        Command::Reload => Request::Reload,
        Command::Stop => Request::Stop,
    };
    let status = runtime()?.block_on(protocol::client(&root, request))?;
    println!("{}", serde_json::to_string(&status)?);
    Ok(())
}

fn read_signed_stdin<T: serde::de::DeserializeOwned>() -> Result<T> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take((protocol::MAX_SIGNED_INPUT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > protocol::MAX_SIGNED_INPUT {
        return Err("signed input exceeds its size limit".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn normal_manager(action: Action, root: &Root) -> Result<()> {
    if matches!(action, Action::Status) {
        return manager::local_action(action, root);
    }
    let _gate = recovery_guard::write_gate(root)?;
    let executable = manager::checked_executable()?;
    let _running = recovery_guard::running_executable(&executable)?;
    manager::local_action_at(action, root, &executable)
}

fn exit_status(cli: Cli) -> ExitCode {
    let managed_launchd = matches!(
        cli.command,
        Command::Run {
            managed_launchd: true
        }
    );
    match execute(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tix-agentd: {error}");
            // launchd restarts failed jobs. Leave malformed persisted or initial
            // configuration stopped until the operator fixes it and starts again.
            if managed_launchd && error.is::<files::InvalidConfiguration>() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

pub fn main() -> ExitCode {
    let args = std::env::args_os();
    if args.len() == 2
        && args
            .into_iter()
            .nth(1)
            .is_some_and(|arg| arg == "--recovery-format")
    {
        println!("{}", crate::ci_listener::RECOVERY_FORMAT);
        return ExitCode::SUCCESS;
    }
    // Apply a private default before configuring sockets or starting Tokio.
    unsafe { libc::umask(0o077) };
    exit_status(Cli::parse())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::OsStr,
        fs,
        os::unix::fs::PermissionsExt,
        process::{Command as Process, Output},
    };

    const LAUNCHD_COMPLETED: &str = "launchd startup assertions completed";

    fn run_launchd_fixture(name: &str) -> Output {
        Process::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                name,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .unwrap()
    }

    fn launchd_fixture_completed(output: &Output) -> bool {
        output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line.ends_with(LAUNCHD_COMPLETED))
    }

    #[test]
    fn launchd_fixture_rejects_a_filter_that_runs_no_test() {
        let output = run_launchd_fixture("daemon_cli::tests::absent_launchd_fixture");
        assert!(output.status.success());
        assert!(!launchd_fixture_completed(&output));
    }

    fn run_command(path: &std::path::Path, managed: bool) -> Cli {
        let mut args = vec![
            OsStr::new("tix-agentd"),
            OsStr::new("--root"),
            path.as_os_str(),
            OsStr::new("run"),
        ];
        if managed {
            args.push(OsStr::new("--managed-launchd"));
        }
        Cli::try_parse_from(args).unwrap()
    }

    #[test]
    fn launchd_stops_on_invalid_configuration_but_retries_other_startup_errors() {
        // A sibling test's fork can retain flock's open file description until exec.
        let output = run_launchd_fixture("daemon_cli::tests::launchd_startup_assertions");
        assert!(
            launchd_fixture_completed(&output),
            "isolated launchd assertions did not complete ({}), stdout={:?}, stderr={:?}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    #[ignore = "run alone by the launchd startup test"]
    fn launchd_startup_assertions() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("config.json");
        fs::write(&path, b"malformed config").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(exit_status(run_command(root, false)), ExitCode::FAILURE);
        assert_eq!(exit_status(run_command(root, true)), ExitCode::SUCCESS);

        let protected = Root::open(root).unwrap();
        let lock_path = root.join("daemon.lock");
        fs::set_permissions(lock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let _lock = protected.lock().unwrap();
        assert_eq!(exit_status(run_command(root, true)), ExitCode::FAILURE);
        println!("{LAUNCHD_COMPLETED}");
    }
}
