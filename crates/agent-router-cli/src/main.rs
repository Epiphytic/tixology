mod local;
mod transport;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use tixology_agent_router::{Error, HoldReason, ReplayPage, Router};
use url::form_urlencoded;

use local::{Policy, State};
use transport::{Failure, Tix};

const PAGE_PAUSE: Duration = Duration::from_millis(100);
const RATE_LIMIT_BACKOFF_MS: u64 = 5_000;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(
    version,
    about = "Reconcile verified Tix task stream events into a local inbox"
)]
struct Cli {
    /// Absolute path to the private router state directory
    #[arg(long)]
    state: PathBuf,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Pin the routing policy and create the inbox
    Init {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Reconcile one bounded batch
    Poll(PollOptions),
    /// Reconcile bounded batches at a configured interval
    Run {
        #[command(flatten)]
        poll: PollOptions,
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1000..=60000))]
        period_ms: u64,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u32).range(1..=120))]
        cycles: u32,
    },
    /// Show the committed cursor, hold reason and wake
    Status,
    /// Show pending verified references
    Pending {
        #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u32).range(1..=64))]
        limit: u32,
    },
    /// Acknowledge one inbox reference
    Ack { id: u64 },
    /// Read the current wake intent
    Wake,
    /// Acknowledge a wake after consuming its references
    AckWake { id: u64 },
    /// Clear a recoverable hold and retry from the retained cursor
    Resume {
        #[arg(long)]
        context: PathBuf,
    },
}

#[derive(Args)]
struct PollOptions {
    /// Absolute path to the current trusted local routing context
    #[arg(long)]
    context: PathBuf,
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u32).range(1..=8))]
    pages: u32,
    #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u32).range(1..=64))]
    page_size: u32,
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(100..=10000))]
    timeout_ms: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Idle,
    Synced,
    Held,
    Backoff,
    Retry,
}

#[derive(Serialize)]
struct PollReport {
    result: Outcome,
    pages: u32,
    wake: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_ms: Option<u64>,
}

fn main() -> ExitCode {
    match execute(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tix-agent-router: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute(cli: Cli) -> Result<()> {
    let state = State::open(&cli.state, matches!(cli.command, Action::Init { .. }))?;
    match cli.command {
        Action::Init { policy } => {
            let _lock = state.poll_lock()?;
            print(&state.init(&policy)?.status()?)
        }
        Action::Poll(options) => {
            let _lock = state.poll_lock()?;
            print(&poll(&state, &options)?)
        }
        Action::Run {
            poll: options,
            period_ms,
            cycles,
        } => {
            let _lock = state.poll_lock()?;
            let deadline = Instant::now() + Duration::from_secs(3600);
            let batch_budget = Duration::from_millis(
                (options.timeout_ms + PAGE_PAUSE.as_millis() as u64) * u64::from(options.pages + 1),
            );
            for cycle in 0..cycles {
                let report = poll(&state, &options)?;
                print(&report)?;
                if report.result == Outcome::Held || cycle + 1 == cycles {
                    break;
                }
                let delay =
                    Duration::from_millis(period_ms.max(report.retry_after_ms.unwrap_or(0)));
                if Instant::now() + delay + batch_budget >= deadline {
                    break;
                }
                thread::sleep(delay);
            }
            Ok(())
        }
        action => {
            let (policy, mut router) = state.router()?;
            match action {
                Action::Status => print(&router.status()?),
                Action::Pending { limit } => print(&router.pending(limit)?),
                Action::Wake => print(&serde_json::json!({ "wake": router.status()?.wake })),
                Action::Ack { id } => {
                    router.ack(id)?;
                    print(&router.status()?)
                }
                Action::AckWake { id } => {
                    router.ack_wake(id)?;
                    print(&router.status()?)
                }
                Action::Resume { context } => {
                    if local::context(&context)? != policy.pin.selector {
                        return Err(invalid(
                            "local routing context does not match its pinned selector",
                        ));
                    }
                    router.resume()?;
                    print(&router.status()?)
                }
                _ => unreachable!("offline actions handled above"),
            }
        }
    }
}

fn poll(state: &State<'_>, options: &PollOptions) -> Result<PollReport> {
    let (policy, mut router) = state.router()?;
    let initial = router.status()?;
    let (mut outcome, pages, delay) = if initial.held.is_some() {
        (Outcome::Held, 0, None)
    } else if !same_context(&policy, &options.context) {
        router.hold(HoldReason::Context)?;
        (Outcome::Held, 0, None)
    } else {
        let cooldown = state.backoff_until()?.saturating_sub(now_ms()?);
        if cooldown > 0 {
            (
                Outcome::Backoff,
                0,
                Some(cooldown.min(RATE_LIMIT_BACKOFF_MS)),
            )
        } else {
            policy.check_executable()?;
            let tix = Tix {
                executable: &policy.tix,
                directory: state.directory,
                origin: &policy.origin,
                project: &policy.pin.project,
                profile: &policy.profile,
                reader: &policy.pin.reader,
                timeout: Duration::from_millis(options.timeout_ms),
            };
            match tix.check_reader() {
                Ok(()) => reconcile(state, &mut router, &policy, options, &tix)?,
                Err(failure) => {
                    let (outcome, delay) = failed_request(state, &mut router, failure)?;
                    (outcome, 0, delay)
                }
            }
        }
    };
    let current = router.status()?;
    if outcome == Outcome::Idle && current.sequence > initial.sequence {
        outcome = Outcome::Synced;
    }
    Ok(PollReport {
        result: outcome,
        pages,
        wake: current.wake.filter(|wake| Some(*wake) != initial.wake),
        retry_after_ms: delay,
    })
}

fn reconcile(
    state: &State<'_>,
    router: &mut Router,
    policy: &Policy,
    options: &PollOptions,
    tix: &Tix<'_>,
) -> Result<(Outcome, u32, Option<u64>)> {
    for pages in 0..options.pages {
        if pages > 0 {
            thread::sleep(PAGE_PAUSE);
        }
        if !same_context(policy, &options.context) {
            router.hold(HoldReason::Context)?;
            return Ok((Outcome::Held, pages, None));
        }
        let previous = router.status()?;
        let path = route(policy, options.page_size, previous.cursor.as_deref());
        let payload = match tix.get(&path) {
            Ok(payload) => payload,
            Err(failure) => {
                let (outcome, delay) = failed_request(state, router, failure)?;
                return Ok((outcome, pages, delay));
            }
        };
        let page: ReplayPage = match serde_json::from_slice(&payload) {
            Ok(page) => page,
            Err(_) => {
                router.hold(HoldReason::InvalidPage)?;
                return Ok((Outcome::Held, pages, None));
            }
        };
        let (cursor, count, more) = match &page {
            ReplayPage::Replay {
                cursor,
                events,
                more,
            }
            | ReplayPage::ResyncRequired {
                cursor,
                events,
                more,
                ..
            } => (cursor, events.len(), *more),
        };
        if count > options.page_size as usize || (more && previous.cursor.as_ref() == Some(cursor))
        {
            router.hold(HoldReason::InvalidPage)?;
            return Ok((Outcome::Held, pages, None));
        }
        let context = match local::context(&options.context) {
            Ok(context) => context,
            Err(_) => {
                router.hold(HoldReason::Context)?;
                return Ok((Outcome::Held, pages, None));
            }
        };
        match router.apply_page(&page, &context, now_ms()?) {
            Ok(()) if !more => return Ok((Outcome::Idle, pages + 1, None)),
            Ok(()) => {}
            Err(Error::Held(_)) => return Ok((Outcome::Held, pages, None)),
            Err(error) => return Err(error.into()),
        }
    }
    Ok((Outcome::Idle, options.pages, None))
}

fn same_context(policy: &Policy, path: &Path) -> bool {
    local::context(path).is_ok_and(|context| context == policy.pin.selector)
}

fn failed_request(
    state: &State<'_>,
    router: &mut Router,
    failure: Failure,
) -> Result<(Outcome, Option<u64>)> {
    let reason = match failure {
        Failure::Unauthorized => HoldReason::Unauthorized,
        Failure::InvalidPage => HoldReason::InvalidPage,
        Failure::Scope => HoldReason::Scope,
        Failure::Conflict => HoldReason::Conflict,
        Failure::RateLimited => {
            state.backoff(now_ms()?.saturating_add(RATE_LIMIT_BACKOFF_MS))?;
            return Ok((Outcome::Backoff, Some(RATE_LIMIT_BACKOFF_MS)));
        }
        Failure::Unavailable => return Ok((Outcome::Retry, None)),
    };
    router.hold(reason)?;
    Ok((Outcome::Held, None))
}

fn route(policy: &Policy, page_size: u32, cursor: Option<&str>) -> String {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("publisher", &policy.pin.publisher)
        .append_pair("generation", &policy.pin.generation.to_string())
        .append_pair("limit", &page_size.to_string());
    if let Some(cursor) = cursor {
        query.append_pair("after", cursor);
    }
    format!(
        "/tasks/{}/managed-events?{}",
        policy.pin.task,
        query.finish()
    )
}

fn print(value: &impl Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn invalid(message: &'static str) -> Box<dyn std::error::Error> {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}
