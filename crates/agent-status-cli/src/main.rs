mod policy;
mod protocol;
mod report;
mod transport;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::json;

use policy::{Actor, Policy};
use protocol::{
    CLOCK_LEAD_MS, HostList, Projection, Refresh, Reported, Requests, Status, TTL_MS, decode,
    nonce, timestamp, validate_nonces,
};
use transport::{Broker, OutcomeUnknown};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(version, about = "Read or report scoped Tix host status")]
struct Cli {
    /// Absolute path to the private host status policy
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Time limit per Tix request
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(100..=10000))]
    timeout_ms: u64,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Read local provider placement metrics without writing ledger state.
    Placement {
        /// Absolute path to the private provider SQLite ledger.
        #[arg(long)]
        ledger: PathBuf,
        /// Absolute path to a private JSON file containing the pinned provider policy.
        #[arg(long)]
        provider_policy: PathBuf,
    },
    /// List status records matching the pinned host and reader
    List,
    /// Read the latest broker status
    Get,
    /// Request a fresh status snapshot
    Refresh {
        /// Wait for a snapshot answering the new nonce
        #[arg(long)]
        follow: bool,
    },
    /// Wait for a snapshot answering an existing refresh nonce
    Follow {
        #[arg(value_parser = parse_nonce)]
        nonce: String,
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..=30))]
        attempts: u32,
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(250..=10000))]
        interval_ms: u64,
    },
    /// Publish one local daemon snapshot when a refresh is pending
    Report,
}

fn main() -> ExitCode {
    match execute(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(3),
        Err(error) => {
            eprintln!("tix-agent-status: {error}");
            if error.is::<OutcomeUnknown>() {
                ExitCode::from(4)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn execute(cli: Cli) -> Result<bool> {
    if let Action::Placement {
        ledger,
        provider_policy,
    } = &cli.action
    {
        if cli.policy.is_some() {
            return Err(invalid(
                "placement uses --provider-policy instead of --policy",
            ));
        }
        return placement(ledger, provider_policy);
    }
    let path = cli
        .policy
        .as_deref()
        .ok_or_else(|| invalid("missing --policy"))?;
    let (policy, directory) = Policy::load(path)?;
    let actor = match &cli.action {
        Action::Report => Actor::Reporter,
        _ => Actor::Reader,
    };
    if actor != policy.actor {
        return Err(invalid("status action is outside the pinned actor role"));
    }
    let broker = Broker::new(policy, directory, Duration::from_millis(cli.timeout_ms))?;
    let policy = &broker.policy;
    let route = policy.host_route();
    match cli.action {
        Action::Placement { .. } => unreachable!("placement uses local provider state"),
        Action::List => print(&HostList::parse(&broker.get(&policy.route())?, policy)?)?,
        Action::Get => print(&Projection::parse(&broker.get(&route)?, policy, None)?)?,
        Action::Refresh { follow } => {
            let mut entropy = [0; 16];
            getrandom::fill(&mut entropy)
                .map_err(|_| invalid("could not generate a refresh nonce"))?;
            let nonce = hex::encode(entropy);
            let request = Refresh {
                nonce: nonce.clone(),
            };
            let receipt = broker.post(
                &format!("{route}/refresh"),
                &request,
                &format!("Check the original refresh with `follow {nonce}` before another write."),
                |bytes| {
                    let receipt: Refresh = decode(bytes)?;
                    if receipt.nonce != nonce {
                        return Err(invalid("broker returned a different refresh nonce"));
                    }
                    Ok(receipt)
                },
            )?;
            if follow {
                return wait_for(&broker, &nonce, 10, Duration::from_secs(1));
            }
            print(&receipt)?;
        }
        Action::Follow {
            nonce,
            attempts,
            interval_ms,
        } => {
            return wait_for(
                &broker,
                &nonce,
                attempts,
                Duration::from_millis(interval_ms),
            );
        }
        Action::Report => {
            let requests: Requests = decode(&broker.get(&format!("{route}/requests"))?)?;
            validate_nonces(&requests.nonces)?;
            if requests.nonces.is_empty() {
                print(&json!({"reported": false}))?;
                return Ok(true);
            }
            let snapshot = report::capture(policy, &broker.directory, requests.nonces)?;
            let receipt = broker.post(
                &format!("{route}/snapshot"),
                &snapshot,
                "Check the reader's latest status before another write.",
                |bytes| {
                    let receipt: Reported = decode(bytes)?;
                    if receipt.host != policy.host
                        || !timestamp(receipt.received_at)
                        || snapshot.observed_at < receipt.received_at.saturating_sub(TTL_MS)
                        || snapshot.observed_at > receipt.received_at.saturating_add(CLOCK_LEAD_MS)
                    {
                        return Err(invalid("broker did not confirm the pinned status snapshot"));
                    }
                    Ok(receipt)
                },
            )?;
            print(&receipt)?;
        }
    }
    Ok(true)
}

fn placement(ledger: &std::path::Path, provider_policy: &std::path::Path) -> Result<bool> {
    let (policy, _) = policy::load_private(provider_policy, 64 * 1024)?;
    let ledger = tixology_agent_provider::Ledger::open(ledger, &policy)
        .map_err(|_| invalid("could not read the provider ledger with its pinned policy"))?;
    let status = ledger
        .placement_status(now_ms()?)
        .map_err(|_| invalid("could not read local placement status"))?;
    print(&status)?;
    Ok(true)
}

fn wait_for(broker: &Broker, nonce: &str, attempts: u32, interval: Duration) -> Result<bool> {
    let route = format!("{}/follow/{nonce}", broker.policy.host_route());
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut latest = None;
    for attempt in 0..attempts {
        if attempt > 0 {
            if Instant::now() + interval >= deadline {
                break;
            }
            thread::sleep(interval);
        }
        let report = Projection::parse(&broker.get(&route)?, &broker.policy, Some(nonce))?;
        if report.status == Status::Current {
            print(&report)?;
            return Ok(true);
        }
        latest = Some(report);
    }
    print(&latest.ok_or_else(|| invalid("no verified status projection"))?)?;
    eprintln!("tix-agent-status: follow budget reached. Continue with `follow {nonce}`.");
    Ok(false)
}

fn parse_nonce(value: &str) -> std::result::Result<String, &'static str> {
    if nonce(value) {
        Ok(value.to_owned())
    } else {
        Err("expected a 32-character lowercase hexadecimal nonce")
    }
}

pub(crate) fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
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
