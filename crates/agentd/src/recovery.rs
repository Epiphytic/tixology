use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use serde::Serialize;

use crate::{
    Result,
    files::{Root, existing},
    protocol::{self, Reply, Request},
    recovery_guard, runtime,
};

#[derive(Parser)]
#[command(version, about = "Inspect and control local Tix daemon recovery")]
struct Cli {
    #[arg(long)]
    root: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Doctor,
    Pause,
    Resume,
    Inspect,
    Reconcile,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum DaemonState {
    Running,
    Stopped,
    StaleSocket,
    Unreachable,
    ConflictingSocket,
}

#[derive(Serialize)]
struct Doctor {
    paused: bool,
    daemon: DaemonState,
}

fn diagnose(root: &Root) -> Result<Doctor> {
    let socket = existing(&root.socket())?;
    let paused = recovery_guard::paused(root)?;
    let locked = recovery_guard::daemon_held(root)?;
    let daemon = match socket {
        Some(metadata) if crate::files::verify_socket(&metadata).is_err() => {
            DaemonState::ConflictingSocket
        }
        Some(_) if locked => match runtime()?.block_on(protocol::client(root, Request::Status)) {
            Ok(Reply::Success(_)) => DaemonState::Running,
            _ => DaemonState::Unreachable,
        },
        Some(_) => DaemonState::StaleSocket,
        None if locked => DaemonState::Unreachable,
        None => DaemonState::Stopped,
    };
    Ok(Doctor { paused, daemon })
}

fn execute(cli: Cli) -> Result<()> {
    let root = Root::open(&cli.root)?;
    match cli.command {
        Command::Doctor | Command::Inspect | Command::Reconcile => {
            let _lock = recovery_guard::inspect_lock(&root)?;
            println!("{}", serde_json::to_string(&diagnose(&root)?)?);
        }
        Command::Pause | Command::Resume => {
            let _lock = recovery_guard::exclusive(&root)?;
            let paused = matches!(cli.command, Command::Pause);
            recovery_guard::set_paused(&root, paused)?;
            println!("{}", serde_json::json!({"paused": paused}));
        }
    }
    Ok(())
}

pub fn main() -> ExitCode {
    // Create only private files, as in the daemon.
    unsafe { libc::umask(0o077) };
    match execute(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tix-agent-recover: {error}");
            ExitCode::FAILURE
        }
    }
}
