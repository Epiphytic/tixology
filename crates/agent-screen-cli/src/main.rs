use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::{Parser, Subcommand};
use tixology_agent_capture::MAX_SCREEN_LINES;
use tixology_agent_screen_cli::{Error, read_screen};

#[derive(Parser)]
#[command(version, about = "Read a scoped, redacted terminal screen")]
struct Cli {
    /// Absolute path to the private screen client policy.
    #[arg(long)]
    policy: PathBuf,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Read the latest rendered rows using the signed proof on stdin.
    Screen {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_SCREEN_LINES)))]
        lines: u32,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let Action::Screen { lines } = cli.action;
    match read_screen(&cli.policy, lines, io::stdin().lock()) {
        Ok(screen) => {
            let mut output = io::stdout().lock();
            if serde_json::to_writer(&mut output, &screen).is_err()
                || writeln!(output).and_then(|_| output.flush()).is_err()
            {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("tix-agent-screen: {error}");
            if error == Error::Unsupported {
                ExitCode::from(3)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
