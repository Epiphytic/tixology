use std::{
    io::{self, BufRead, Read},
    path::PathBuf,
    process::ExitCode,
};

use clap::{Parser, ValueEnum};
use tixology_agent_supervisor::{Broker, Dispatch};
use tixology_agent_supervisor_broker::CommandBroker;

#[derive(Parser)]
struct Cli {
    #[arg(long)]
    executable: PathBuf,
    #[arg(long)]
    policy: PathBuf,
    action: Action,
}

#[derive(Clone, Copy, ValueEnum)]
enum Action {
    Send,
    Result,
}

fn main() -> ExitCode {
    if execute().is_ok() {
        ExitCode::SUCCESS
    } else {
        eprintln!("tix-agent-supervisor-broker: operation unconfirmed");
        ExitCode::FAILURE
    }
}

fn execute() -> Result<(), ()> {
    let cli = Cli::parse();
    let mut line = Vec::new();
    io::stdin()
        .lock()
        .take(32 * 1024)
        .read_until(b'\n', &mut line)
        .map_err(|_| ())?;
    if line.last() != Some(&b'\n') {
        return Err(());
    }
    let dispatch: Dispatch = serde_json::from_slice(&line).map_err(|_| ())?;
    let mut broker = CommandBroker::open(&cli.executable, &cli.policy).map_err(|_| ())?;
    let receipt = match cli.action {
        Action::Send => broker.submit(&dispatch),
        Action::Result => broker.result(&dispatch),
    }
    .map_err(|_| ())?;
    println!("{}", serde_json::to_string(&receipt).map_err(|_| ())?);
    Ok(())
}
