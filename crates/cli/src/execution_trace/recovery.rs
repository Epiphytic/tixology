use super::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use trace_store::ReportSnapshot;

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
#[value(rename_all = "snake_case")]
enum Operation {
    #[value(alias = "request", alias = "http_request")]
    Http,
    #[value(alias = "websocket", alias = "watch_reconnect")]
    Watch,
    Other,
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
#[value(rename_all = "snake_case")]
enum Reason {
    #[value(alias = "timed_out")]
    Timeout,
    #[value(alias = "connection", alias = "connect_error")]
    Connect,
    #[value(alias = "connection_reset", alias = "disconnected", alias = "eof")]
    Disconnect,
    #[value(alias = "transport_error", alias = "io")]
    Transport,
    #[value(alias = "http_429")]
    RateLimited,
    #[value(
        alias = "http_502",
        alias = "http_503",
        alias = "http_504",
        alias = "http_5xx"
    )]
    ServerUnavailable,
    #[value(alias = "unexpected_message")]
    Protocol,
    Closed,
    Handshake,
    #[value(alias = "authorization", alias = "auth")]
    AuthorityEnded,
    Other,
}

#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    #[value(alias = "retrying")]
    Retry,
    #[value(alias = "success", alias = "reconnected")]
    Recovered,
    #[value(
        alias = "failure",
        alias = "failed",
        alias = "exhausted",
        alias = "unknown_outcome"
    )]
    Unresolved,
    #[default]
    Other,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(crate) struct RecoveryAttempt {
    operation: Operation,
    reason: Reason,
    outcome: Outcome,
    episode: u64,
    attempt: u64,
}

struct Invocation {
    origin: String,
    project: String,
    debug: bool,
    id: Option<String>,
    run_key: Option<String>,
    store: Option<TraceStore>,
    attempts: BTreeMap<Operation, (u64, u64)>,
}

thread_local! {
    static INVOCATION: RefCell<Option<Invocation>> = const { RefCell::new(None) };
}

pub(crate) fn begin(origin: &str, project: &str, debug: bool) {
    INVOCATION.with_borrow_mut(|slot| {
        *slot = Some(Invocation {
            origin: origin.into(),
            project: project.into(),
            debug,
            id: None,
            run_key: None,
            store: None,
            attempts: BTreeMap::new(),
        });
    });
}

fn run_key(run_id: &str) -> String {
    hex::encode(Sha256::digest(run_id))
}

fn store(
    checkout: Option<&scope_config::Checkout>,
    origin: &str,
    project: &str,
) -> std::result::Result<TraceStore, CliError> {
    validate_id(project).map_err(input_error)?;
    let (origin, _) = canonical_origin(origin).map_err(input_error)?;
    let checkout_id = match checkout {
        Some(checkout) => checkout.trace_ids()?.0,
        None => "standalone".into(),
    };
    TraceStore::recovery(&format!("{checkout_id}\0{origin}\0{project}")).map_err(failure)
}

/// Record one attempt in the current operation's recovery episode. Call with
/// "retry" when continuing and "recovered" or "unresolved" when settling it.
/// Pass fixed labels. The journal stores only recognized categories.
pub(super) fn recovery_event(operation: &str, reason: &str, elapsed: Duration, outcome: &str) {
    let finished_ms = unix_millis();
    INVOCATION.with_borrow_mut(|slot| {
        let Some(invocation) = slot else { return };
        let operation = Operation::from_str(operation, false).unwrap_or(Operation::Other);
        let reason = Reason::from_str(reason, false).unwrap_or(Reason::Other);
        let outcome = Outcome::from_str(outcome, false).unwrap_or(Outcome::Other);
        if invocation.id.is_none() {
            let mut nonce = [0; 16];
            if getrandom::fill(&mut nonce).is_err() {
                return;
            }
            invocation.id = Some(hex::encode(nonce));
            invocation.run_key = env::var("TIXOLOGY_RECOVERY_RUN_ID")
                .ok()
                .and_then(|id| hex_id::<32>(&id).ok())
                .as_deref()
                .map(run_key);
            invocation.store = checkout()
                .and_then(|checkout| {
                    store(checkout.as_ref(), &invocation.origin, &invocation.project)
                })
                .ok();
        }
        let (episode, attempt) = invocation.attempts.entry(operation).or_insert((1, 0));
        *attempt = attempt.saturating_add(1);
        let event = TraceEvent {
            kind: TraceKind::Recovery,
            invocation_id: invocation.id.clone(),
            run_id: invocation.run_key.clone(),
            finished_ms: Some(finished_ms),
            elapsed_us: Some(elapsed.as_micros().try_into().unwrap_or(u64::MAX)),
            recovery: Some(RecoveryAttempt {
                operation,
                reason,
                outcome,
                episode: *episode,
                attempt: *attempt,
            }),
            ..TraceEvent::default()
        };
        if matches!(outcome, Outcome::Recovered | Outcome::Unresolved) {
            *episode = episode.saturating_add(1);
            *attempt = 0;
        }

        if invocation.debug
            && let Ok(line) = serde_json::to_string(&event)
        {
            let _ = writeln!(io::stderr().lock(), "{line}");
        }
        if let Some(store) = &invocation.store
            && let Err(error) = store.append(event, None)
            && invocation.debug
        {
            let _ = writeln!(
                io::stderr().lock(),
                "recovery journal could not record an event ({:?})",
                error.kind()
            );
        }
    });
}

pub(super) fn report(
    checkout: Option<&scope_config::Checkout>,
    origin: &str,
    project: &str,
    since_ms: Option<u64>,
    run_id: Option<&str>,
) -> std::result::Result<Value, CliError> {
    let snapshot = store(checkout, origin, project)?
        .report_snapshot()
        .map_err(failure)?;
    let scope = if checkout.is_some() {
        "checkout_project"
    } else {
        "standalone_project"
    };
    Ok(summarize(snapshot, scope, since_ms, run_id))
}

#[derive(Default)]
struct Episode {
    reasons: BTreeSet<Reason>,
    outcome: Outcome,
}

#[derive(Default)]
struct Issue {
    recovered: usize,
    unresolved: usize,
}

pub(super) fn summarize(
    snapshot: ReportSnapshot,
    scope: &str,
    since_ms: Option<u64>,
    run_id: Option<&str>,
) -> Value {
    let run_key = run_id.map(run_key);
    let mut events = Vec::new();
    let mut episodes = BTreeMap::<_, Episode>::new();
    for event in &snapshot.events {
        let (Some(attempt), Some(id), Some(time), Some(elapsed)) = (
            event.recovery,
            event
                .invocation_id
                .as_deref()
                .and_then(|id| hex_id::<32>(id).ok()),
            event.finished_ms,
            event.elapsed_us,
        ) else {
            continue;
        };
        if since_ms.is_some_and(|since| time < since)
            || run_key
                .as_ref()
                .is_some_and(|key| event.run_id.as_ref() != Some(key))
        {
            continue;
        }
        let episode = episodes
            .entry((id.clone(), attempt.operation, attempt.episode))
            .or_default();
        if attempt.outcome != Outcome::Recovered || episode.reasons.is_empty() {
            episode.reasons.insert(attempt.reason);
        }
        episode.outcome = attempt.outcome;
        events.push(json!({
            "invocation_id": id,
            "operation": attempt.operation,
            "reason": attempt.reason,
            "episode": attempt.episode,
            "attempt": attempt.attempt,
            "outcome": attempt.outcome,
            "finished_ms": time,
            "elapsed_us": elapsed,
        }));
    }
    let mut issues = BTreeMap::<_, Issue>::new();
    for ((_, operation, _), episode) in episodes {
        for reason in episode.reasons {
            let issue = issues.entry((operation, reason)).or_default();
            if episode.outcome == Outcome::Recovered {
                issue.recovered += 1;
            } else {
                issue.unresolved += 1;
            }
        }
    }
    let issues: Vec<_> = issues
        .into_iter()
        .map(|((operation, reason), issue)| {
            json!({
                "operation": operation,
                "reason": reason,
                "recovered": issue.recovered,
                "unresolved": issue.unresolved,
                "repeated_recovered": issue.recovered > 1,
            })
        })
        .collect();
    json!({
        "format": 1,
        "scope": {"kind": scope, "since_ms": since_ms, "run_filtered": run_key.is_some()},
        "coverage": {
            "known_dropped_events": snapshot.dropped,
            "known_evicted_events": snapshot.evicted,
        },
        "events": events,
        "issues": issues,
    })
}
