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
    SigningSocket,
    WorkerSocket,
    OidcDiscovery,
    OidcJwks,
    OidcTokenExchange,
    FederatedProfileLock,
    SpiffeJwt,
    SpiffeX509,
    Inventory,
    Command,
    #[serde(other)]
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
        alias = "http_500",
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
    ApprovalUnconfirmed,
    RetryBackoff,
    ConnectionRefused,
    Deadline,
    LockBusy,
    DeploymentPending,
    ProviderConfig,
    ProviderRejected,
    Refresh,
    RefreshPending,
    RetainedWork,
    SocketBusy,
    SocketExchangeFailed,
    SocketInvalid,
    SocketMissing,
    SocketPeerMismatch,
    SocketPermissions,
    InvalidArguments,
    #[value(alias = "input_error")]
    ActionRequired,
    CommandFailed,
    CommandOutcomeUnknown,
    ChildFailed,
    #[serde(other)]
    Other,
}

#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    #[value(alias = "retrying")]
    Retry,
    #[value(alias = "reconnected")]
    Recovered,
    #[value(alias = "failure", alias = "failed")]
    Unresolved,
    Exhausted,
    Permanent,
    #[value(alias = "unknown_outcome")]
    Uncertain,
    #[default]
    #[serde(other)]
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
    target: Option<(String, String)>,
    command: Vec<String>,
    debug: bool,
    id: Option<String>,
    run_key: Option<String>,
    store: Option<TraceStore>,
    attempts: BTreeMap<Operation, (u64, u64)>,
}

thread_local! {
    static INVOCATION: RefCell<Option<Invocation>> = const { RefCell::new(None) };
}

pub(crate) fn begin(command: Vec<String>, debug: bool) {
    INVOCATION.with_borrow_mut(|slot| {
        *slot = Some(Invocation {
            target: None,
            command,
            debug,
            id: None,
            run_key: None,
            store: None,
            attempts: BTreeMap::new(),
        });
    });
}

pub(crate) fn bind(origin: Option<&str>, project: Option<&str>) {
    let Some((origin, project)) = origin.zip(project) else {
        return;
    };
    INVOCATION.with_borrow_mut(|slot| {
        if let Some(invocation) = slot {
            let target = (origin.to_owned(), project.to_owned());
            if invocation.target.as_ref() != Some(&target) {
                invocation.target = Some(target);
                invocation.store = None;
            }
        }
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

fn local_store(
    checkout: Option<&scope_config::Checkout>,
) -> std::result::Result<TraceStore, CliError> {
    let scope = match checkout {
        Some(checkout) => format!("checkout_local\0{}", checkout.trace_ids()?.0),
        None => {
            let directory = env::current_dir().map_err(failure)?;
            let digest = Sha256::digest(directory.as_os_str().as_encoded_bytes());
            format!("standalone_local\0{}", hex::encode(digest))
        }
    };
    TraceStore::recovery(&scope).map_err(failure)
}

/// Record an attempt observation using fixed labels supplied by recovery callers.
pub(super) fn recovery_event(operation: &str, reason: &str, elapsed: Duration, outcome: &str) {
    record(
        Operation::from_str(operation, false).unwrap_or(Operation::Other),
        Reason::from_str(reason, false).unwrap_or(Reason::Other),
        elapsed,
        Outcome::from_str(outcome, false).unwrap_or(Outcome::Other),
        None,
    );
}

pub(crate) fn finish(elapsed: Duration, code: u8, parse_error: bool) {
    let (reason, outcome) = match code {
        0 => return,
        _ if parse_error => (Reason::InvalidArguments, Outcome::Permanent),
        1 => (Reason::CommandFailed, Outcome::Permanent),
        2 => (Reason::ActionRequired, Outcome::Permanent),
        3 => (Reason::CommandOutcomeUnknown, Outcome::Uncertain),
        _ => (Reason::ChildFailed, Outcome::Permanent),
    };
    record(Operation::Command, reason, elapsed, outcome, Some(code));
}

fn record(
    operation: Operation,
    reason: Reason,
    elapsed: Duration,
    outcome: Outcome,
    code: Option<u8>,
) {
    let finished_ms = unix_millis();
    INVOCATION.with_borrow_mut(|slot| {
        let Some(invocation) = slot else { return };
        if invocation.id.is_none() {
            let mut nonce = [0; 16];
            if getrandom::fill(&mut nonce).is_err() {
                return;
            }
            invocation.id = Some(hex::encode(nonce));
            invocation.run_key = env::var("TIXOLOGY_RECOVERY_RUN_ID")
                .ok()
                .and_then(|id| recovery_run_id(&id).ok())
                .as_deref()
                .map(run_key);
        }
        if invocation.store.is_none() {
            invocation.store = checkout()
                .and_then(|checkout| {
                    if let Some((origin, project)) = &invocation.target
                        && validate_id(project).is_ok()
                        && canonical_origin(origin).is_ok()
                    {
                        return store(checkout.as_ref(), origin, project);
                    }
                    local_store(checkout.as_ref())
                })
                .or_else(|_| local_store(None))
                .ok();
        }
        let (episode, attempt) = invocation.attempts.entry(operation).or_insert((1, 0));
        *attempt = attempt.saturating_add(1);
        let event = TraceEvent {
            kind: TraceKind::Recovery,
            command: invocation.command.clone(),
            exit_status: code,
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
        if matches!(
            outcome,
            Outcome::Recovered
                | Outcome::Unresolved
                | Outcome::Exhausted
                | Outcome::Permanent
                | Outcome::Uncertain
        ) {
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
    target: Option<(&str, &str)>,
    since_ms: Option<u64>,
    run_id: Option<&str>,
) -> std::result::Result<Value, CliError> {
    let (store, scope) = match (target, checkout) {
        (Some((origin, project)), Some(checkout)) => {
            (store(Some(checkout), origin, project)?, "checkout_project")
        }
        (Some((origin, project)), None) => (store(None, origin, project)?, "standalone_project"),
        (None, Some(checkout)) => (local_store(Some(checkout))?, "checkout_local"),
        (None, None) => (local_store(None)?, "standalone_local"),
    };
    let snapshot = store.report_snapshot().map_err(failure)?;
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

fn normalized_command<'a>(tree: &clap::Command, path: &'a [String]) -> &'a [String] {
    if path.len() == 1 && path[0] == "parse" {
        return path;
    }
    let mut command = tree;
    for part in path {
        let Some(next) = command.find_subcommand(part) else {
            return &[];
        };
        if next.get_name() != part {
            return &[];
        }
        command = next;
    }
    path
}

pub(super) fn summarize(
    snapshot: ReportSnapshot,
    scope: &str,
    since_ms: Option<u64>,
    run_id: Option<&str>,
) -> Value {
    let run_key = run_id.map(run_key);
    let commands = Options::command();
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
            "command": normalized_command(&commands, &event.command),
            "exit_status": event.exit_status,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_journal_label_variants_survive_deserialization() {
        let record = json!({
            "operation": "future_socket",
            "reason": "future_condition",
            "outcome": "future_outcome",
            "episode": 2,
            "attempt": 1,
        });
        let retained: RecoveryAttempt = serde_json::from_value(record).unwrap();
        let summarized = serde_json::to_value(retained).unwrap();
        assert_eq!(summarized["operation"], "other");
        assert_eq!(summarized["reason"], "other");
        assert_eq!(summarized["outcome"], "other");
        assert_eq!(summarized["episode"], 2);
    }

    #[test]
    fn only_actual_recovery_is_normalized_as_recovered() {
        assert!(Outcome::from_str("success", false).is_err());
        assert!(matches!(
            Outcome::from_str("unknown_outcome", false),
            Ok(Outcome::Uncertain)
        ));
    }

    #[test]
    fn recovery_caller_categories_are_allowlisted() {
        for label in [
            "http",
            "watch",
            "signing_socket",
            "worker_socket",
            "oidc_discovery",
            "oidc_jwks",
            "oidc_token_exchange",
            "federated_profile_lock",
            "spiffe_jwt",
            "spiffe_x509",
            "inventory",
        ] {
            assert!(Operation::from_str(label, false).is_ok(), "{label}");
        }
        for label in [
            "http_429",
            "http_5xx",
            "timeout",
            "connect",
            "disconnect",
            "retained_work",
            "handshake",
            "refresh",
            "lock_busy",
            "deadline",
            "socket_busy",
            "connection_refused",
            "socket_missing",
            "socket_invalid",
            "socket_permissions",
            "socket_peer_mismatch",
            "socket_exchange_failed",
            "provider_config",
            "provider_rejected",
            "refresh_pending",
            "protocol",
            "transport",
            "authority_ended",
            "approval_unconfirmed",
            "deployment_pending",
        ] {
            assert!(Reason::from_str(label, false).is_ok(), "{label}");
        }
        for label in [
            "retry",
            "retrying",
            "recovered",
            "exhausted",
            "permanent",
            "uncertain",
            "unresolved",
        ] {
            assert!(Outcome::from_str(label, false).is_ok(), "{label}");
        }
    }
}
