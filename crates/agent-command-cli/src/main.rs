mod bridge;
mod checks;
mod policy;
mod transport;

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;

use checks::{MAX_TEXT, Pending, Record, State, digest};
use policy::{Actor, Policy, hex_digest, identifier, open_regular};
use transport::{Broker, OutcomeUnknown};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(version, about = "Send and inspect brokered Tix task commands")]
struct Cli {
    /// Absolute path to the private command policy
    #[arg(long)]
    policy: PathBuf,
    /// Time limit per Tix request
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(100..=10000))]
    timeout_ms: u64,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Submit a command and return its broker record
    Send {
        #[arg(value_parser = operation_id)]
        operation: String,
        #[arg(long)]
        payload_file: PathBuf,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
        expires_at: u64,
        /// Wait for a terminal broker record
        #[arg(long, visible_alias = "sync")]
        follow: bool,
    },
    /// Read the retained record for an operation
    Result {
        #[arg(value_parser = operation_id)]
        operation: String,
    },
    /// Read until the operation reaches a terminal state or the budget expires
    Follow {
        #[arg(value_parser = operation_id)]
        operation: String,
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..=30))]
        attempts: u32,
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(250..=10000))]
        interval_ms: u64,
    },
    /// List active commands that match the target policy
    Pending,
    /// Accept a submitted command
    Accept(Transition),
    /// Record the reason for rejecting a command
    Reject {
        #[command(flatten)]
        transition: Transition,
        #[arg(long)]
        result_file: PathBuf,
    },
    /// Record that an accepted command is running
    Run(Transition),
    /// Record the outcome of a running command
    Finish {
        #[command(flatten)]
        transition: Transition,
        #[arg(long)]
        outcome: Finish,
        #[arg(long)]
        result_file: PathBuf,
    },
    /// Cancel a submitted or accepted command, or request cancellation of a running command
    Cancel(Transition),
    /// Record an unknown outcome after loss of the execution fence
    Unknown {
        #[command(flatten)]
        transition: Transition,
        #[arg(long)]
        result_file: PathBuf,
    },
    /// Execute an eligible command through the local executor
    Execute(bridge::Options),
}

impl Action {
    fn actor(&self) -> Option<Actor> {
        match self {
            Self::Send { .. } | Self::Cancel(_) => Some(Actor::Issuer),
            Self::Pending
            | Self::Accept(_)
            | Self::Reject { .. }
            | Self::Run(_)
            | Self::Finish { .. }
            | Self::Unknown { .. }
            | Self::Execute(_) => Some(Actor::Target),
            Self::Result { .. } | Self::Follow { .. } => None,
        }
    }
}

#[derive(Args)]
struct Transition {
    #[arg(value_parser = operation_id)]
    operation: String,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..i64::MAX as u64))]
    version: u64,
    #[arg(long, value_parser = digest_value)]
    digest: String,
}

#[derive(Clone, Copy, ValueEnum)]
enum Finish {
    Succeeded,
    Failed,
}

fn main() -> ExitCode {
    match execute(Cli::parse()) {
        Ok(terminal_or_single) => {
            if terminal_or_single {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            }
        }
        Err(error) => {
            eprintln!("tix-agent-command: {error}");
            if error.is::<OutcomeUnknown>() {
                ExitCode::from(4)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn execute(cli: Cli) -> Result<bool> {
    let (policy, directory) = Policy::load(&cli.policy)?;
    if cli
        .action
        .actor()
        .is_some_and(|actor| actor != policy.actor)
    {
        return Err(invalid("command action is outside the pinned actor role"));
    }
    let timeout = Duration::from_millis(cli.timeout_ms);
    let action = match cli.action {
        Action::Execute(options) => {
            bridge::execute(policy, directory, timeout, options)?;
            return Ok(true);
        }
        action => action,
    };
    let broker = Broker::new(policy, directory, timeout)?;
    let record = match action {
        Action::Send {
            operation,
            payload_file,
            expires_at,
            follow,
        } => {
            let payload = read_text(&payload_file)?;
            let policy = &broker.policy;
            let body = json!({
                "grant": policy.grant,
                "issuer": policy.issuer,
                "target": policy.target,
                "audience": policy.audience,
                "command": policy.command,
                "generation": policy.generation,
                "operation": operation,
                "expires_at": expires_at,
                "payload": payload,
                "digest": digest(&payload),
            });
            let record = broker.post(&policy.route(), &operation, &body, |record| {
                record.check_submit(expires_at, &payload)
            })?;
            if follow {
                return wait_for_result(
                    &broker,
                    &operation,
                    Some(record),
                    10,
                    Duration::from_secs(1),
                );
            }
            record
        }
        Action::Result { operation } => read_result(&broker, &operation)?,
        Action::Follow {
            operation,
            attempts,
            interval_ms,
        } => {
            return wait_for_result(
                &broker,
                &operation,
                None,
                attempts,
                Duration::from_millis(interval_ms),
            );
        }
        Action::Pending => {
            let reply = broker.get(&broker.policy.route())?;
            print(&Pending::parse(&reply, &broker.policy)?)?;
            return Ok(true);
        }
        Action::Execute(_) => unreachable!("execution is handled before broker initialization"),
        Action::Accept(spec) => {
            transition(&broker, spec, "accept", &[State::Accepted], None, None)?
        }
        Action::Run(spec) => transition(&broker, spec, "run", &[State::Running], None, None)?,
        Action::Cancel(spec) => transition(
            &broker,
            spec,
            "cancel",
            &[State::Cancelled, State::CancelRequested],
            None,
            None,
        )?,
        Action::Reject {
            transition: spec,
            result_file,
        } => transition(
            &broker,
            spec,
            "reject",
            &[State::Rejected],
            Some(read_text(&result_file)?),
            None,
        )?,
        Action::Unknown {
            transition: spec,
            result_file,
        } => transition(
            &broker,
            spec,
            "unknown",
            &[State::OutcomeUnknown],
            Some(read_text(&result_file)?),
            None,
        )?,
        Action::Finish {
            transition: spec,
            outcome,
            result_file,
        } => {
            let (expected, success) = match outcome {
                Finish::Succeeded => (State::Succeeded, true),
                Finish::Failed => (State::Failed, false),
            };
            transition(
                &broker,
                spec,
                "finish",
                &[expected],
                Some(read_text(&result_file)?),
                Some(success),
            )?
        }
    };
    print(&record)?;
    Ok(true)
}

fn transition(
    broker: &Broker,
    spec: Transition,
    action: &str,
    states: &[State],
    result: Option<String>,
    success: Option<bool>,
) -> Result<Record> {
    post_transition(
        broker,
        spec,
        action,
        states,
        result.as_deref(),
        success,
        None,
    )
}

fn post_transition(
    broker: &Broker,
    spec: Transition,
    action: &str,
    states: &[State],
    result: Option<&str>,
    success: Option<bool>,
    previous: Option<&Record>,
) -> Result<Record> {
    let policy = &broker.policy;
    let route = format!("{}/{}/{}", policy.route(), spec.operation, action);
    let mut body = json!({
        "grant": policy.grant,
        "generation": policy.generation,
        "digest": spec.digest,
        "version": spec.version,
    });
    if let Some(text) = result {
        body["result"] = json!(text);
    }
    if let Some(success) = success {
        body["success"] = json!(success);
    }
    broker.post(&route, &spec.operation, &body, |record| {
        record.check_transition(spec.version, &spec.digest, states, result)?;
        if let Some(previous) = previous {
            record.check_snapshot(previous)?;
        }
        Ok(())
    })
}

fn read_result(broker: &Broker, operation: &str) -> Result<Record> {
    let route = format!("{}/{operation}", broker.policy.route());
    Record::parse(&broker.get(&route)?, &broker.policy, operation)
}

fn wait_for_result(
    broker: &Broker,
    operation: &str,
    mut latest: Option<Record>,
    attempts: u32,
    interval: Duration,
) -> Result<bool> {
    let deadline = Instant::now() + Duration::from_secs(120);
    for _ in 0..attempts {
        if latest.is_some() {
            if Instant::now() + interval >= deadline {
                break;
            }
            thread::sleep(interval);
        }
        let record = read_result(broker, operation)?;
        if let Some(prior) = &latest {
            record.check_follow(prior)?;
        }
        if record.state.terminal() {
            print(&record)?;
            return Ok(true);
        }
        latest = Some(record);
    }
    print(&latest.ok_or_else(|| invalid("no verified command record"))?)?;
    Ok(false)
}

fn read_text(path: &Path) -> Result<String> {
    let mut bytes = Vec::new();
    open_regular(path)?
        .take(MAX_TEXT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TEXT {
        return Err(invalid("command text exceeds 2048 UTF-8 bytes"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("command text must be UTF-8"))
}

fn operation_id(value: &str) -> std::result::Result<String, &'static str> {
    if identifier(value, 64) {
        Ok(value.to_owned())
    } else {
        Err("invalid operation ID")
    }
}

fn digest_value(value: &str) -> std::result::Result<String, &'static str> {
    if hex_digest(value) {
        Ok(value.to_owned())
    } else {
        Err("expected a lowercase SHA-256 digest")
    }
}

fn print(value: &impl Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn invalid(message: &'static str) -> Box<dyn std::error::Error> {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}
