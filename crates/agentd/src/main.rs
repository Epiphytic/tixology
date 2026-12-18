mod daemon;
mod files;
mod manager;
mod protocol;

use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use files::Root;
use manager::{Action, Manager};
use protocol::Request;

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;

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
    Run,
    /// Report the running listener's revision and agents.
    Status,
    /// Accept an updated config.json.
    Reload,
    /// Send a pilot event to one listener task.
    Notify { id: String },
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
        Command::Install => return manager::local_action(Action::Install, &root),
        Command::Enable => return manager::local_action(Action::Enable, &root),
        Command::Start => return manager::local_action(Action::Start, &root),
        Command::ServiceStop => return manager::local_action(Action::Stop, &root),
        Command::Disable => return manager::local_action(Action::Disable, &root),
        Command::ServiceStatus => return manager::local_action(Action::Status, &root),
        Command::Uninstall => return manager::local_action(Action::Uninstall, &root),
        Command::Render { manager } => {
            print!(
                "{}",
                manager::render(manager, root.path(), &manager::checked_executable()?)?
            );
            return Ok(());
        }
        Command::Run => return runtime()?.block_on(daemon::run(&root)),
        Command::Status => Request::Status,
        Command::Notify { id } => Request::Notify { id },
        Command::Reload => Request::Reload,
        Command::Stop => Request::Stop,
    };
    let status = runtime()?.block_on(protocol::client(&root, request))?;
    println!("{}", serde_json::to_string(&status)?);
    Ok(())
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

fn main() -> ExitCode {
    // Apply a private default before configuring sockets or starting Tokio.
    unsafe { libc::umask(0o077) };
    match execute(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tix-agentd: {error}");
            ExitCode::FAILURE
        }
    }
}
