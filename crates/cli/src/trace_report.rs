//! Public aggregates from one checkout/project's retained event metadata.
use super::trace_store::{TraceEvent, TraceKind};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const HOUR_MS: u64 = 3_600_000;
type Counts = BTreeMap<&'static str, usize>;
type InvocationKey<'a> = (Option<&'a str>, &'a str);

/// Summarize one store snapshot using UTC hour buckets and nearest-rank quantiles.
///
/// The counts describe retained evidence. Missing activity, drops, queue time and
/// agent active time cannot be reconstructed from this event stream.
pub fn summarize(events: &[TraceEvent]) -> Value {
    let scope = report_scope(events);
    let hosts = RunHosts::new(events);
    let mut observation = Observation::default();
    let mut invocations = BTreeMap::<InvocationKey<'_>, Invocation<'_>>::new();
    let mut unlinked_finishes = Vec::new();
    let mut unlinked_starts = 0;
    let mut retries = Counts::new();
    let mut requests = Requests::default();
    let mut waits = BTreeMap::<_, Waits>::new();
    let mut attempts = BTreeMap::<_, Attempt<'_>>::new();
    let mut unlinked_task_events = Counts::new();

    for event in events {
        let host = hosts.of(event);
        observation.record(event, host);
        let invocation = invocation_key(event);
        match event.kind {
            TraceKind::InvocationStart | TraceKind::Invocation => {
                let is_start = matches!(event.kind, TraceKind::InvocationStart);
                if let Some(key) = invocation {
                    let span = invocations.entry(key).or_default();
                    if is_start {
                        remember(&mut span.start, event, earlier);
                    } else {
                        remember(&mut span.finish, event, later_finish);
                    }
                } else if is_start {
                    unlinked_starts += 1;
                } else {
                    unlinked_finishes.push(event);
                }
            }
            TraceKind::Request => requests.record(event),
            TraceKind::Retry => {
                // A retry of an HTTP request emits both a Request and a Retry.
                // Count only the Request toward attempts and HTTP outcomes.
                let is_request = event.request_method.is_some()
                    || event.request_route.is_some()
                    || event.http_status.is_some();
                let retry = match (is_request, event.outcome.as_deref()) {
                    (true, _) => {
                        requests.retry_attempts += 1;
                        "request"
                    }
                    (_, Some("retry_backoff")) => "retry_backoff",
                    (_, Some("retry")) => "marker",
                    _ => "unknown",
                };
                increment(&mut retries, retry);
                if let Some(key) = invocation {
                    invocations.entry(key).or_default().retried = true;
                }
            }
            TraceKind::Wait => {
                let reason = match event.outcome.as_deref() {
                    Some("notification") => "notification",
                    Some("disconnected") => "disconnected",
                    Some("closed") => "closed",
                    Some("unexpected_message") => "unexpected_message",
                    Some("retry_backoff") => "retry_backoff",
                    Some("wait") => "marker",
                    _ => "unknown",
                };
                let waits = waits.entry(reason).or_default();
                waits.events += 1;
                // Plugin wait markers time their recording, rather than a wait.
                if matches!(
                    reason,
                    "notification"
                        | "disconnected"
                        | "closed"
                        | "unexpected_message"
                        | "retry_backoff"
                ) && let Some(elapsed) = event.elapsed_us
                {
                    waits.elapsed.push(elapsed);
                }
            }
            TraceKind::Claim | TraceKind::Resume | TraceKind::Completion => {
                if let Some(kind) = task_event(event) {
                    if let (Some(ticket), Some(claim)) =
                        (id(&event.ticket_id), id(&event.claim_generation))
                    {
                        let attempt = attempts.entry((ticket, claim)).or_default();
                        match kind {
                            "claim" => remember(&mut attempt.claim, event, earlier),
                            "resume" => remember(&mut attempt.resume, event, earlier),
                            _ => {
                                attempt.confirmations += 1;
                                remember(&mut attempt.confirmation, event, earlier);
                            }
                        }
                    } else {
                        increment(&mut unlinked_task_events, kind);
                    }
                }
            }
            _ => {}
        }
    }

    let mut calls = Calls::default();
    let unlinked_finish_count = unlinked_finishes.len();
    let mut retry_without_invocation = 0;
    for span in invocations
        .into_values()
        .chain(unlinked_finishes.into_iter().map(|finish| Invocation {
            finish: Some(finish),
            ..Invocation::default()
        }))
    {
        if let Some(event) = span.finish.or(span.start) {
            calls.record(&span, event, &hosts, &scope);
        } else {
            retry_without_invocation += 1;
        }
    }

    let mut totals = Tasks::default();
    let mut task_groups = BTreeMap::<_, Tasks>::new();
    let mut ticket_lifecycles = BTreeMap::<_, TicketLifecycle>::new();
    for ((ticket, _), attempt) in attempts {
        ticket_lifecycles
            .entry(ticket)
            .or_default()
            .record(&attempt);
        let anchor = attempt
            .claim
            .or(attempt.resume)
            .or(attempt.confirmation)
            .expect("every attempt has an observed endpoint");
        let group = (
            scoped_id(&scope, "phase", id(&anchor.phase)),
            hosts.of(anchor),
            command(anchor),
        );
        task_groups.entry(group).or_default().record(&attempt);
        totals.record(&attempt);
    }

    let mut invocation_report = calls.summary();
    invocation_report["unlinked_starts"] = json!(unlinked_starts);
    invocation_report["unlinked_finishes"] = json!(unlinked_finish_count);
    invocation_report["retry_without_invocation"] = json!(retry_without_invocation);

    let mut task_report = totals.summary();
    task_report["ticket_lifecycle"] = summarize_tickets(ticket_lifecycles.into_values());
    task_report["unlinked_claims"] = json!(unlinked_task_events.get("claim").copied().unwrap_or(0));
    task_report["unlinked_resumes"] =
        json!(unlinked_task_events.get("resume").copied().unwrap_or(0));
    task_report["unlinked_confirmations"] =
        json!(unlinked_task_events.get("completion").copied().unwrap_or(0));
    for key in ["queue_ms", "active_ms", "unobserved_attempts"] {
        task_report[key] = Value::Null;
    }
    task_report["groups"] = json!(
        task_groups
            .into_iter()
            .map(|((phase, host, workflow), mut group)| {
                let mut row = group.summary();
                row["phase"] = json!(phase);
                row["host"] = json!(host);
                row["workflow"] = json!(workflow);
                row
            })
            .collect::<Vec<_>>()
    );

    let waits: BTreeMap<_, _> = waits
        .into_iter()
        .map(|(reason, mut waits)| {
            let observed_total_us = (!waits.elapsed.is_empty())
                .then(|| {
                    waits
                        .elapsed
                        .iter()
                        .copied()
                        .try_fold(0u64, u64::checked_add)
                })
                .flatten();
            let summary = json!({
                "events": waits.events,
                "without_duration": waits.events - waits.elapsed.len(),
                "observed_total_us": observed_total_us,
                "elapsed_us": quantiles(&mut waits.elapsed),
            });
            (reason, summary)
        })
        .collect();

    json!({
        "format": 1,
        "invocations": invocation_report,
        "tasks": task_report,
        "requests": requests,
        "retries": retries,
        "waits": waits,
        "coverage": {
            "events": events.len(),
            "first_observed_ms": observation.first_ms,
            "last_observed_ms": observation.last_ms,
            "dropped_events": null,
            "hosts": observation.hosts,
        },
    })
}

fn id(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|value| !value.is_empty())
}

fn increment(counts: &mut Counts, key: &'static str) {
    *counts.entry(key).or_default() += 1;
}

// A report has no separate project identifier or secret. Domain-separate each
// field and scope pseudonyms to the set of worktrees present in this snapshot.
fn report_scope(events: &[TraceEvent]) -> [u8; 32] {
    let worktrees: BTreeSet<_> = events.iter().filter_map(|e| id(&e.worktree_id)).collect();
    let mut hash = Sha256::new();
    hash.update(b"tixology trace report v1 scope");
    for worktree in worktrees {
        hash.update((worktree.len() as u64).to_be_bytes());
        hash.update(worktree.as_bytes());
    }
    hash.finalize().into()
}

fn scoped_id(scope: &[u8; 32], field: &str, value: Option<&str>) -> Option<String> {
    let mut hash = Sha256::new();
    hash.update(b"tixology trace report v1 identifier");
    hash.update(scope);
    hash.update(field.as_bytes());
    hash.update([0]);
    hash.update(value?.as_bytes());
    Some(hex::encode(hash.finalize()))
}

#[derive(Default)]
struct RunHosts<'a>(BTreeMap<&'a str, &'static str>);

impl<'a> RunHosts<'a> {
    fn new(events: &'a [TraceEvent]) -> Self {
        let mut hosts = Self::default();
        for event in events {
            if let (Some(run), Some(host)) = (id(&event.run_id), known_host(event)) {
                hosts
                    .0
                    .entry(run)
                    .and_modify(|prior| {
                        if *prior != host {
                            *prior = "unknown";
                        }
                    })
                    .or_insert(host);
            }
        }
        hosts
    }

    fn of(&self, event: &TraceEvent) -> &'static str {
        known_host(event)
            .or_else(|| {
                if event.host.is_some() {
                    return None;
                }
                self.0.get(id(&event.run_id)?).copied()
            })
            .unwrap_or("unknown")
    }
}

fn known_host(event: &TraceEvent) -> Option<&'static str> {
    match event.host.as_deref() {
        Some("codex") => Some("codex"),
        Some("claude") => Some("claude"),
        _ => None,
    }
}

#[derive(Default)]
struct Observation {
    first_ms: Option<u64>,
    last_ms: Option<u64>,
    hosts: BTreeMap<&'static str, HostCoverage>,
}

#[derive(Default, Serialize)]
struct HostCoverage {
    events: usize,
    gap_events: usize,
    prompt_events: usize,
    handoff_events: usize,
    coverage: Counts,
}

impl Observation {
    fn record(&mut self, event: &TraceEvent, host: &'static str) {
        for time in [event.started_ms, event.finished_ms].into_iter().flatten() {
            self.first_ms = Some(self.first_ms.map_or(time, |first| first.min(time)));
            self.last_ms = Some(self.last_ms.map_or(time, |last| last.max(time)));
        }
        let coverage = self.hosts.entry(host).or_default();
        coverage.events += 1;
        match event.kind {
            TraceKind::Prompt => coverage.prompt_events += 1,
            TraceKind::Gap => coverage.gap_events += 1,
            TraceKind::Handoff => coverage.handoff_events += 1,
            _ => {}
        }
        if let Some(kind) = match (event.coverage.as_deref(), event.kind) {
            (Some("complete"), _) => Some("complete"),
            (Some("partial"), _) => Some("partial"),
            (Some("unavailable"), _) => Some("unavailable"),
            (Some(_), _) | (None, TraceKind::Prompt | TraceKind::Gap) => Some("unknown"),
            _ => None,
        } {
            increment(&mut coverage.coverage, kind);
        }
    }
}

fn timestamp(event: &TraceEvent) -> Option<u64> {
    event.started_ms.or(event.finished_ms)
}

fn earlier(new: &TraceEvent, old: &TraceEvent) -> bool {
    // A missing timestamp sorts after all measured timestamps, including u64::MAX.
    timestamp(old).is_none_or(|old| timestamp(new).is_some_and(|new| new < old))
}

fn later_finish(new: &TraceEvent, old: &TraceEvent) -> bool {
    new.finished_ms.or(new.started_ms) > old.finished_ms.or(old.started_ms)
}

fn remember<'a>(
    slot: &mut Option<&'a TraceEvent>,
    event: &'a TraceEvent,
    preferred: fn(&TraceEvent, &TraceEvent) -> bool,
) {
    if slot.is_none_or(|old| preferred(event, old)) {
        *slot = Some(event);
    }
}

fn invocation_key(event: &TraceEvent) -> Option<InvocationKey<'_>> {
    Some((id(&event.worktree_id), id(&event.invocation_id)?))
}

#[derive(Default)]
struct Invocation<'a> {
    start: Option<&'a TraceEvent>,
    finish: Option<&'a TraceEvent>,
    retried: bool,
}

#[derive(Default)]
struct Calls {
    groups: BTreeMap<CallGroup, CallCounts>,
    totals: CallCounts,
    missing_start: usize,
    missing_finish: usize,
    missing_timestamp: usize,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct CallGroup {
    command: &'static str,
    worktree: Option<String>,
    agent: Option<String>,
    ticket: Option<String>,
    phase: Option<String>,
    host: &'static str,
    bucket_start_ms: Option<u64>,
}

#[derive(Default)]
struct CallCounts {
    count: usize,
    retried: usize,
    outcomes: Counts,
}

impl CallCounts {
    fn record(&mut self, outcome: &'static str, retried: bool) {
        self.count += 1;
        self.retried += usize::from(retried);
        increment(&mut self.outcomes, outcome);
    }

    fn retry_rate(&self) -> Option<f64> {
        (self.count != 0).then(|| self.retried as f64 / self.count as f64)
    }
}

impl Calls {
    fn record(
        &mut self,
        span: &Invocation<'_>,
        event: &TraceEvent,
        hosts: &RunHosts<'_>,
        scope: &[u8; 32],
    ) {
        let start = span.start.unwrap_or(event);
        let bucket_start_ms = start
            .started_ms
            .or(event.started_ms)
            .or(start.finished_ms)
            .or(event.finished_ms)
            .map(|ms| ms / HOUR_MS * HOUR_MS);
        let group = CallGroup {
            command: if event.command.is_empty() {
                command(start)
            } else {
                command(event)
            },
            worktree: scoped_id(scope, "worktree", id(&event.worktree_id)),
            agent: scoped_id(
                scope,
                "agent",
                id(&event.agent_id).or_else(|| id(&start.agent_id)),
            ),
            ticket: scoped_id(
                scope,
                "ticket",
                id(&event.ticket_id).or_else(|| id(&start.ticket_id)),
            ),
            phase: scoped_id(
                scope,
                "phase",
                id(&event.phase).or_else(|| id(&start.phase)),
            ),
            host: hosts.of(event),
            bucket_start_ms,
        };
        let outcome = span.finish.map_or("incomplete", invocation_outcome);
        self.groups
            .entry(group)
            .or_default()
            .record(outcome, span.retried);
        self.totals.record(outcome, span.retried);
        self.missing_start += usize::from(span.start.is_none());
        self.missing_finish += usize::from(span.finish.is_none());
        self.missing_timestamp += usize::from(bucket_start_ms.is_none());
    }

    fn summary(&self) -> Value {
        let groups: Vec<_> = self
            .groups
            .iter()
            .map(|(group, counts)| {
                json!({
                    "command": group.command,
                    "worktree": group.worktree,
                    "agent": group.agent,
                    "ticket": group.ticket,
                    "phase": group.phase,
                    "host": group.host,
                    "bucket_start_ms": group.bucket_start_ms,
                    "count": counts.count,
                    "retried": counts.retried,
                    "retry_rate": counts.retry_rate(),
                    "outcomes": counts.outcomes,
                })
            })
            .collect();
        json!({
            "bucket_width_ms": HOUR_MS,
            "total": self.totals.count,
            "retried": self.totals.retried,
            "retry_rate": self.totals.retry_rate(),
            "outcomes": self.totals.outcomes,
            "missing_start": self.missing_start,
            "missing_finish": self.missing_finish,
            "missing_timestamp": self.missing_timestamp,
            "groups": groups,
        })
    }
}

fn outcome(event: &TraceEvent) -> &'static str {
    match event.outcome.as_deref() {
        Some("success") => "success",
        Some("failure") => "failure",
        Some("input_error") => "input_error",
        Some("unknown_outcome") => "unknown_outcome",
        _ => "unknown",
    }
}

fn invocation_outcome(event: &TraceEvent) -> &'static str {
    match event.exit_status {
        Some(0) => "success",
        Some(2) => "input_error",
        Some(3) => "unknown_outcome",
        Some(_) => "failure",
        None => outcome(event),
    }
}

#[derive(Default, Serialize)]
struct Requests {
    attempts: usize,
    retry_attempts: usize,
    outcomes: Counts,
    http_classes: Counts,
    failure_classes: Counts,
}

impl Requests {
    fn record(&mut self, event: &TraceEvent) {
        self.attempts += 1;
        let outcome = outcome(event);
        increment(&mut self.outcomes, outcome);
        let status = match event.http_status {
            Some(100..=199) => "1xx",
            Some(200..=299) => "2xx",
            Some(300..=399) => "3xx",
            Some(400..=499) => "4xx",
            Some(500..=599) => "5xx",
            Some(_) => "invalid_status",
            None => "no_response_status",
        };
        increment(&mut self.http_classes, status);
        let failure = match (outcome, event.http_status) {
            ("success", _) => None,
            (_, Some(401)) => Some("unauthorized"),
            (_, Some(403)) => Some("forbidden"),
            (_, Some(404)) => Some("not_found"),
            (_, Some(409)) => Some("conflict"),
            (_, Some(429)) => Some("rate_limited"),
            (_, Some(400..=499)) => Some("client_error"),
            (_, Some(500..=599)) => Some("server_error"),
            ("failure" | "unknown_outcome" | "input_error", _) => Some(status),
            _ => None,
        };
        if let Some(failure) = failure {
            increment(&mut self.failure_classes, failure);
        }
    }
}

#[derive(Default)]
struct Waits {
    events: usize,
    elapsed: Vec<u64>,
}

#[derive(Default)]
struct Attempt<'a> {
    claim: Option<&'a TraceEvent>,
    resume: Option<&'a TraceEvent>,
    confirmation: Option<&'a TraceEvent>,
    confirmations: usize,
}

fn task_event(event: &TraceEvent) -> Option<&'static str> {
    match (event.kind, event.outcome.as_deref()) {
        (TraceKind::Claim, Some("accepted")) => Some("claim"),
        (TraceKind::Resume, Some("accepted" | "resume")) => Some("resume"),
        (TraceKind::Completion, Some("accepted" | "acknowledged")) => Some("completion"),
        _ => None,
    }
}

#[derive(Default)]
struct Tasks {
    attempts: usize,
    confirmed: usize,
    incomplete: usize,
    missing_claim: usize,
    resumed: usize,
    replayed_confirmations: usize,
    missing_timestamp: usize,
    invalid_clock: usize,
    elapsed: Vec<u64>,
}

impl Tasks {
    fn record(&mut self, attempt: &Attempt<'_>) {
        self.attempts += 1;
        self.resumed += usize::from(attempt.resume.is_some());
        self.missing_claim += usize::from(attempt.claim.is_none());
        let Some(finish) = attempt.confirmation else {
            self.incomplete += 1;
            return;
        };
        self.confirmed += 1;
        self.replayed_confirmations += attempt.confirmations - 1;
        if let Some(start) = attempt.claim {
            match (timestamp(start), timestamp(finish)) {
                (Some(start), Some(finish)) if finish >= start => self.elapsed.push(finish - start),
                (Some(_), Some(_)) => self.invalid_clock += 1,
                _ => self.missing_timestamp += 1,
            }
        }
    }

    fn summary(&mut self) -> Value {
        json!({
            "observed_attempts": self.attempts,
            "confirmed": self.confirmed,
            "incomplete": self.incomplete,
            "missing_claim": self.missing_claim,
            "resumed": self.resumed,
            "replayed_confirmations": self.replayed_confirmations,
            "missing_timestamp": self.missing_timestamp,
            "invalid_clock": self.invalid_clock,
            "claim_to_completion_ms": quantiles(&mut self.elapsed),
        })
    }
}

/// Join each observed ticket's first accepted claim to the latest distinct
/// completion. A replay retains the first observed confirmation for its claim.
#[derive(Default)]
struct TicketLifecycle {
    has_missing_claim: bool,
    has_completion: bool,
    has_untimed_event: bool,
    first_claim_ms: Option<u64>,
    last_completion_ms: Option<u64>,
}

impl TicketLifecycle {
    fn record(&mut self, attempt: &Attempt<'_>) {
        self.has_missing_claim |= attempt.claim.is_none();
        if let Some(claim) = attempt.claim {
            self.has_untimed_event |= timestamp(claim).is_none();
            if let Some(time) = timestamp(claim) {
                self.first_claim_ms =
                    Some(self.first_claim_ms.map_or(time, |first| first.min(time)));
            }
        }
        if let Some(completion) = attempt.confirmation {
            self.has_completion = true;
            self.has_untimed_event |= timestamp(completion).is_none();
            if let Some(time) = timestamp(completion) {
                self.last_completion_ms =
                    Some(self.last_completion_ms.map_or(time, |last| last.max(time)));
            }
        }
    }
}

fn summarize_tickets(tickets: impl Iterator<Item = TicketLifecycle>) -> Value {
    let mut observed = 0;
    let mut confirmed = 0;
    let mut missing_claim = 0;
    let mut missing_timestamp = 0;
    let mut invalid_clock = 0;
    let mut elapsed = Vec::new();

    for ticket in tickets {
        observed += 1;
        missing_claim += usize::from(ticket.has_missing_claim);
        if ticket.has_completion {
            confirmed += 1;
            if !ticket.has_missing_claim {
                if ticket.has_untimed_event {
                    missing_timestamp += 1;
                    continue;
                }
                match (ticket.first_claim_ms, ticket.last_completion_ms) {
                    (Some(start), Some(finish)) if finish >= start => elapsed.push(finish - start),
                    (Some(_), Some(_)) => invalid_clock += 1,
                    _ => missing_timestamp += 1,
                }
            }
        }
    }
    json!({
        "observed_tickets": observed,
        "confirmed_tickets": confirmed,
        "incomplete_tickets": observed - confirmed,
        "missing_first_claim": missing_claim,
        "missing_timestamp": missing_timestamp,
        "invalid_clock": invalid_clock,
        "first_claim_to_last_completion_ms": quantiles(&mut elapsed),
    })
}

fn quantiles(values: &mut [u64]) -> Value {
    values.sort_unstable();
    let nearest_rank = |percentile: usize| {
        let rank = (values.len() as u128 * percentile as u128).div_ceil(100) as usize;
        rank.checked_sub(1).map(|index| values[index])
    };
    json!({"samples": values.len(), "p50": nearest_rank(50), "p95": nearest_rank(95)})
}

fn command(event: &TraceEvent) -> &'static str {
    // Match the complete path from Clap. An argument, custom path or future
    // command cannot turn into a public label without an explicit allowlist entry.
    let mut path = event.command.iter().map(String::as_str);
    match (path.next(), path.next(), path.next(), path.next()) {
        (None, _, _, _) => "unknown",
        (Some(root), None, _, _) => match root {
            "init" => "init",
            "parse-error" => "parse-error",
            "help" => "help",
            "version" => "version",
            "setup" => "setup",
            "pubkey" => "pubkey",
            "login" => "login",
            "logout" => "logout",
            "jwt-principal" => "jwt-principal",
            "spiffe-principal" => "spiffe-principal",
            "bootstrap" => "bootstrap",
            "request" => "request",
            "import" => "import",
            "export" => "export",
            "read" => "read",
            "delegate" => "delegate",
            "handoff" => "handoff",
            "ready" => "ready",
            "status" => "status",
            "watch" => "watch",
            "claim-next" => "claim-next",
            "revise" => "revise",
            "ack" => "ack",
            "withdraw" => "withdraw",
            "revision" => "revision",
            "comment" => "comment",
            "comments" => "comments",
            "claim" => "claim",
            "heartbeat" => "heartbeat",
            "complete" => "complete",
            "suggest" => "suggest",
            "approvals" => "approvals",
            "approve" => "approve",
            "reject" => "reject",
            "turn-update" => "turn-update",
            "reassign" => "reassign",
            _ => "other",
        },
        (Some("init"), Some("local"), None, _) => "init local",
        (Some("init"), Some("deploy"), None, _) => "init deploy",
        (Some("key"), Some("generate"), None, _) => "key generate",
        (Some("key"), Some("import"), None, _) => "key import",
        (Some("credentials"), Some("gc"), None, _) => "credentials gc",
        (Some("credentials"), Some("workspace"), None, _) => "credentials workspace",
        (Some("credentials"), Some("attach"), None, _) => "credentials attach",
        (Some("authority"), Some("status"), None, _) => "authority status",
        (Some("authority"), Some("epoch"), None, _) => "authority epoch",
        (Some("authority"), Some("grant"), None, _) => "authority grant",
        (Some("authority"), Some("revoke"), None, _) => "authority revoke",
        (Some("approvals"), Some("advance"), None, _) => "approvals advance",
        (Some("approvals"), Some("list"), None, _) => "approvals list",
        (Some("approvals"), Some("show"), None, _) => "approvals show",
        (Some("subagent"), Some("new"), None, _) => "subagent new",
        (Some("subagent"), Some("revoke"), None, _) => "subagent revoke",
        (Some("secrets"), Some(subcommand), None, _) => match subcommand {
            "catalog" => "secrets catalog",
            "serve" => "secrets serve",
            "session" => "secrets session",
            "fetch" => "secrets fetch",
            "exec" => "secrets exec",
            "evict" => "secrets evict",
            "designate" => "secrets designate",
            "withdraw" => "secrets withdraw",
            "block" => "secrets block",
            "unblock" => "secrets unblock",
            "checkout" => "secrets checkout",
            "renew" => "secrets renew",
            "release" => "secrets release",
            _ => "other",
        },
        (Some("authority"), Some("secrets"), Some(subcommand), None) => match subcommand {
            "designate" => "authority secrets designate",
            "withdraw" => "authority secrets withdraw",
            "block" => "authority secrets block",
            "unblock" => "authority secrets unblock",
            "checkout" => "authority secrets checkout",
            "renew" => "authority secrets renew",
            "release" => "authority secrets release",
            _ => "other",
        },
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace_store::TraceKind;
    use serde_json::json;

    #[test]
    fn schema_recheck_command_label() {
        let mut start = event(TraceKind::InvocationStart, 1, "success");
        start.command = vec!["approvals".into(), "advance".into()];
        assert_eq!(command(&start), "approvals advance");
    }

    fn event(kind: TraceKind, time: u64, outcome: &str) -> TraceEvent {
        TraceEvent {
            kind,
            started_ms: Some(time),
            finished_ms: Some(time),
            outcome: Some(outcome.into()),
            ..TraceEvent::default()
        }
    }

    fn invocation(kind: TraceKind, time: u64, id: &str) -> TraceEvent {
        TraceEvent {
            invocation_id: Some(id.into()),
            command: vec!["claim-next".into()],
            worktree_id: Some("checkout-worker".into()),
            ..event(kind, time, "success")
        }
    }

    fn task(kind: TraceKind, time: u64, generation: &str, outcome: &str) -> TraceEvent {
        TraceEvent {
            ticket_id: Some("ticket".into()),
            claim_generation: Some(generation.into()),
            phase: Some("phase".into()),
            host: Some("codex".into()),
            command: vec!["claim-next".into()],
            ..event(kind, time, outcome)
        }
    }

    #[test]
    fn invocation_counts_use_start_windows_and_final_attribution() {
        use TraceKind::*;
        let mut ending = invocation(Invocation, 3_600_000, "a");
        ending.agent_id = Some("worker".into());
        ending.ticket_id = Some("task".into());
        ending.phase = Some("stage".into());
        let mut duplicate = ending.clone();
        duplicate.finished_ms = Some(3_600_100);
        let mut distinct_tree = invocation(Invocation, 3_600_000, "a");
        distinct_tree.worktree_id = Some("another-checkout".into());
        let mut untimed = invocation(Invocation, 0, "untimed");
        untimed.started_ms = None;
        untimed.finished_ms = None;
        let events = [
            ending,
            invocation(InvocationStart, 3_599_999, "a"),
            duplicate,
            invocation(InvocationStart, 3_600_000, "b"),
            distinct_tree,
            untimed,
            invocation(Request, 3_600_000, "a"),
        ];
        let report = summarize(&events);
        assert_eq!(report["invocations"]["total"], 4);
        assert_eq!(report["invocations"]["missing_finish"], 1);
        assert_eq!(report["invocations"]["missing_start"], 2);
        assert_eq!(report["invocations"]["missing_timestamp"], 1);
        let groups = report["invocations"]["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 4);
        let first_hour = groups
            .iter()
            .find(|row| row["bucket_start_ms"] == 0)
            .unwrap();
        assert_eq!(first_hour["command"], "claim-next");
        assert_eq!(first_hour["count"], 1);
        for field in ["worktree", "agent", "ticket", "phase"] {
            assert!(first_hour[field].is_string(), "{field}");
        }
        let next_hour: Vec<_> = groups
            .iter()
            .filter(|row| row["bucket_start_ms"] == 3_600_000)
            .collect();
        assert_eq!(next_hour.len(), 2);
        assert_ne!(next_hour[0]["worktree"], next_hour[1]["worktree"]);
        assert!(next_hour.iter().all(|row| row["ticket"].is_null()));
        assert!(groups.iter().any(|row| row["bucket_start_ms"].is_null()));
    }

    #[test]
    fn concurrent_attempts_pair_by_ticket_and_generation_and_deduplicate_replays() {
        use TraceKind::*;
        let mut other_ticket_claim = task(Claim, 104, "a", "accepted");
        other_ticket_claim.ticket_id = Some("other ticket".into());
        let mut other_ticket_completion = task(Completion, 106, "a", "accepted");
        other_ticket_completion.ticket_id = other_ticket_claim.ticket_id.clone();
        let events = [
            task(Completion, 112, "b", "acknowledged"),
            task(Claim, 100, "a", "accepted"),
            task(Claim, 103, "b", "accepted"),
            task(Resume, 108, "a", "accepted"),
            task(Completion, 110, "a", "accepted"),
            task(Completion, 115, "a", "acknowledged"),
            task(PluginDelivery, 103, "a", "completion"),
            other_ticket_claim,
            other_ticket_completion,
        ];
        let report = summarize(&events);
        assert_eq!(report["tasks"]["confirmed"], 3);
        assert_eq!(report["tasks"]["replayed_confirmations"], 1);
        assert_eq!(
            report["tasks"]["claim_to_completion_ms"],
            json!({"samples":3,"p50":9,"p95":10})
        );
        assert_eq!(
            report["tasks"]["groups"][0]["claim_to_completion_ms"]["samples"],
            3
        );
        assert_eq!(report["tasks"]["groups"][0]["host"], "codex");
        let reversed = events.into_iter().rev().collect::<Vec<_>>();
        assert_eq!(report, summarize(&reversed));
    }

    #[test]
    fn missing_lifecycle_evidence_leaves_timing_unknown() {
        use TraceKind::*;
        let mut unidentified = task(Completion, 900, "a", "accepted");
        unidentified.claim_generation = None;
        let mut untimed = task(Completion, 0, "untimed", "accepted");
        untimed.started_ms = None;
        untimed.finished_ms = None;
        let mut idless_start = event(InvocationStart, 33, "success");
        idless_start.command = vec!["ready".into()];
        let report = summarize(&[
            task(Claim, 100, "a", "accepted"),
            task(Completion, 200, "b", "acknowledged"),
            task(Resume, 50, "c", "accepted"),
            task(Claim, 300, "reversed", "accepted"),
            task(Completion, 299, "reversed", "accepted"),
            task(Claim, 400, "untimed", "accepted"),
            task(PluginDelivery, 101, "a", "completion"),
            unidentified,
            untimed,
            idless_start,
            event(Invocation, 80, "success"),
        ]);
        let tasks = &report["tasks"];
        assert_eq!(tasks["incomplete"], 2);
        assert_eq!(tasks["missing_claim"], 2);
        assert_eq!(tasks["unlinked_confirmations"], 1);
        assert_eq!(tasks["invalid_clock"], 1);
        assert_eq!(tasks["missing_timestamp"], 1);
        assert_eq!(
            tasks["claim_to_completion_ms"],
            json!({"samples":0,"p50":null,"p95":null})
        );
        for field in ["queue_ms", "active_ms", "unobserved_attempts"] {
            assert_eq!(tasks.get(field), Some(&Value::Null));
        }
        assert_eq!(report["invocations"]["total"], 1);
        assert_eq!(report["invocations"]["unlinked_starts"], 1);
        assert_eq!(report["invocations"]["unlinked_finishes"], 1);
    }

    #[test]
    fn failure_classes_and_wait_spans_keep_retry_markers_separate() {
        use TraceKind::*;
        let mut bad_input = invocation(Invocation, 0, "input");
        bad_input.exit_status = Some(2);
        let mut uncertain = invocation(Invocation, 1, "retried");
        uncertain.exit_status = Some(3);
        let mut failed = invocation(Request, 1, "retried").with_outcome("failure");
        failed.request_method = Some("GET".into());
        failed.http_status = Some(401);
        let mut retry = invocation(Retry, 2, "retried");
        retry.request_method = Some("GET".into());
        retry.http_status = Some(200);
        let request_retry = TraceEvent {
            kind: Request,
            ..retry.clone()
        };
        let mut backoff = invocation(Wait, 2, "retried");
        backoff.outcome = Some("retry_backoff".into());
        backoff.elapsed_us = Some(1000);
        let mut notification = event(Wait, 3, "notification");
        notification.elapsed_us = Some(0);
        let mut marker = event(Wait, 4, "wait");
        marker.elapsed_us = Some(1);
        let report = summarize(&[
            bad_input,
            uncertain,
            failed,
            request_retry,
            retry,
            backoff,
            notification,
            marker,
            invocation(Retry, 2, "retried").with_outcome("retry_backoff"),
        ]);
        assert_eq!(
            report["invocations"]["outcomes"],
            json!({"input_error":1,"unknown_outcome":1})
        );
        assert_eq!(report["invocations"]["retried"], 1);
        assert_eq!(report["requests"]["attempts"], 2);
        assert_eq!(report["requests"]["retry_attempts"], 1);
        assert_eq!(report["requests"]["http_classes"], json!({"4xx":1,"2xx":1}));
        assert_eq!(
            report["requests"]["failure_classes"],
            json!({"unauthorized":1})
        );
        assert_eq!(report["retries"], json!({"request":1,"retry_backoff":1}));
        assert_eq!(report["waits"]["retry_backoff"]["elapsed_us"]["p50"], 1000);
        assert_eq!(report["waits"]["notification"]["elapsed_us"]["p50"], 0);
        assert_eq!(report["waits"]["marker"]["without_duration"], 1);
        assert_eq!(report["waits"]["retry_backoff"]["observed_total_us"], 1000);
        assert_eq!(report["waits"]["notification"]["observed_total_us"], 0);
        assert_eq!(
            report["waits"]["marker"].get("observed_total_us"),
            Some(&Value::Null)
        );
    }

    #[test]
    fn completed_and_unexpected_socket_frames_keep_the_measured_waits() {
        let events = [
            TraceEvent {
                elapsed_us: Some(6_000_000),
                ..event(TraceKind::Wait, 10, "closed")
            },
            TraceEvent {
                elapsed_us: Some(500_000),
                ..event(TraceKind::Wait, 20, "unexpected_message")
            },
        ];
        let report = summarize(&events);
        assert_eq!(report["waits"]["closed"]["observed_total_us"], 6_000_000);
        assert_eq!(
            report["waits"]["unexpected_message"]["observed_total_us"],
            500_000
        );
        assert_eq!(report["waits"]["closed"]["without_duration"], 0);
    }

    #[test]
    fn report_keeps_static_init_subcommand_labels() {
        let events = ["local", "deploy"].map(|subcommand| TraceEvent {
            command: vec!["init".into(), subcommand.into()],
            ..invocation(TraceKind::Invocation, 10, subcommand)
        });
        let report = summarize(&events);
        let groups = report["invocations"]["groups"].as_array().unwrap();
        assert_eq!(groups[0]["command"], "init deploy");
        assert_eq!(groups[1]["command"], "init local");
    }

    #[test]
    fn ticket_timing_spans_abandoned_claims_and_ignores_confirmation_replays() {
        use TraceKind::*;
        let mut no_claim = task(Completion, 1150, "a", "acknowledged");
        no_claim.ticket_id = Some("no observed claim".into());
        let mut incomplete = task(Claim, 1100, "a", "accepted");
        incomplete.ticket_id = Some("incomplete ticket".into());

        let events = [
            task(Claim, 1000, "first", "accepted"),
            task(Claim, 1100, "second", "accepted"),
            task(Completion, 1200, "second", "acknowledged"),
            task(Claim, 1210, "third", "accepted"),
            task(Completion, 1300, "third", "acknowledged"),
            task(Completion, 1400, "third", "acknowledged"),
            task(Completion, 1600, "second", "acknowledged"),
            no_claim,
            incomplete,
        ];
        let report = summarize(&events);
        let tasks = &report["tasks"];
        assert_eq!(
            tasks["claim_to_completion_ms"],
            json!({"samples":2,"p50":90,"p95":100})
        );
        let tickets = &tasks["ticket_lifecycle"];
        assert_eq!(tickets["observed_tickets"], 3);
        assert_eq!(tickets["confirmed_tickets"], 2);
        assert_eq!(tickets["incomplete_tickets"], 1);
        assert_eq!(tickets["missing_first_claim"], 1);
        assert_eq!(
            tickets["first_claim_to_last_completion_ms"],
            json!({"samples":1,"p50":300,"p95":300})
        );
    }

    #[test]
    fn ticket_timing_counts_missing_claims_missing_times_and_invalid_clocks() {
        use TraceKind::*;
        let mut missing_time = task(Claim, 0, "a", "accepted");
        missing_time.started_ms = None;
        missing_time.finished_ms = None;
        missing_time.ticket_id = Some("missing time".into());
        let mut missing_time_completion = task(Completion, 21, "a", "acknowledged");
        missing_time_completion.ticket_id = missing_time.ticket_id.clone();

        let mut invalid_claim = task(Claim, 45, "a", "accepted");
        invalid_claim.ticket_id = Some("invalid clock".into());
        let mut invalid_completion = task(Completion, 40, "a", "acknowledged");
        invalid_completion.ticket_id = invalid_claim.ticket_id.clone();

        let report = summarize(&[
            task(Resume, 1, "unobserved first", "accepted"),
            task(Claim, 15, "later", "accepted"),
            task(Completion, 20, "later", "acknowledged"),
            missing_time,
            missing_time_completion,
            invalid_claim,
            invalid_completion,
        ]);
        let tickets = &report["tasks"]["ticket_lifecycle"];
        assert_eq!(tickets["missing_first_claim"], 1);
        assert_eq!(tickets["missing_timestamp"], 1);
        assert_eq!(tickets["invalid_clock"], 1);
        assert_eq!(tickets["first_claim_to_last_completion_ms"]["samples"], 0);
    }

    #[test]
    fn host_coverage_counts_gaps_and_attributes_cli_calls_by_run() {
        use TraceKind::*;
        let gap = TraceEvent {
            host: Some("codex".into()),
            coverage: Some("unavailable".into()),
            run_id: Some("same-run".into()),
            ..event(Gap, 1, "gap")
        };
        let prompt = TraceEvent {
            host: Some("claude".into()),
            coverage: Some("partial".into()),
            ..event(Prompt, 2, "prompt")
        };
        let call = TraceEvent {
            run_id: gap.run_id.clone(),
            ..invocation(Invocation, 3, "one")
        };
        let collision = TraceEvent {
            host: Some("claude".into()),
            ..gap.clone()
        };
        let unknown = TraceEvent {
            host: Some("private-host".into()),
            ..event(Gap, 4, "gap")
        };
        let first = summarize(&[gap.clone(), prompt.clone(), call.clone(), unknown.clone()]);
        assert_eq!(first["invocations"]["groups"][0]["host"], "codex");
        assert_eq!(first["coverage"]["hosts"]["codex"]["gap_events"], 1);
        assert_eq!(
            first["coverage"]["hosts"]["claude"]["coverage"]["partial"],
            1
        );
        assert_eq!(first["coverage"]["hosts"]["unknown"]["gap_events"], 1);
        assert_eq!(first["coverage"]["dropped_events"], Value::Null);
        assert_eq!(first["coverage"]["first_observed_ms"], 1);
        assert_eq!(first["coverage"]["last_observed_ms"], 4);
        let ambiguous = summarize(&[gap, prompt, call, collision, unknown]);
        assert_eq!(ambiguous["invocations"]["groups"][0]["host"], "unknown");
    }

    #[test]
    fn arbitrary_metadata_never_becomes_report_text() {
        let secret = "private-sentinel-keep-out";
        let with_secret = TraceEvent {
            command: vec!["secrets".into(), secret.into()],
            request_method: Some(secret.into()),
            request_route: Some(secret.into()),
            invocation_id: Some(secret.into()),
            worktree_id: Some(secret.into()),
            agent_id: Some(secret.into()),
            ticket_id: Some(secret.into()),
            session_id: Some(secret.into()),
            turn_id: Some(secret.into()),
            run_id: Some(secret.into()),
            parent_id: Some(secret.into()),
            phase: Some(secret.into()),
            outcome: Some(secret.into()),
            claim_generation: Some(secret.into()),
            ticket_revision: Some(secret.into()),
            host: Some(secret.into()),
            role: Some(secret.into()),
            coverage: Some(secret.into()),
            context_digest: Some(secret.into()),
            ..event(TraceKind::Invocation, 1, secret)
        };
        let report = summarize(std::slice::from_ref(&with_secret));
        assert!(!report.to_string().contains(secret));
        let row = &report["invocations"]["groups"][0];
        assert_eq!(row["command"], "other");
        assert_eq!(row["host"], "unknown");
        for field in ["worktree", "agent", "ticket", "phase"] {
            let hash = row[field].as_str().unwrap();
            assert_eq!(hash.len(), 64);
            assert!(hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
        }
        assert_ne!(row["agent"], row["ticket"]);
        let other_scope = summarize(&[TraceEvent {
            worktree_id: Some("different-worktree".into()),
            ..with_secret
        }]);
        assert_ne!(
            row["agent"],
            other_scope["invocations"]["groups"][0]["agent"]
        );
    }

    #[test]
    fn nearest_rank_quantiles_and_zero_latency() {
        let mut events = Vec::new();
        for index in 0..=19 {
            let generation = index.to_string();
            events.push(task(TraceKind::Claim, 100, &generation, "accepted"));
            events.push(task(
                TraceKind::Completion,
                100 + index,
                &generation,
                "accepted",
            ));
        }
        let report = summarize(&events);
        assert_eq!(
            report["tasks"]["claim_to_completion_ms"],
            json!({"samples":20,"p50":9,"p95":18})
        );
    }

    #[test]
    fn missing_start_timestamp_uses_the_finish_records_start_before_its_own_end() {
        use TraceKind::*;
        let mut start = invocation(InvocationStart, 3_600_001, "a");
        start.started_ms = None;
        let mut finish = invocation(Invocation, 3_599_999, "a");
        finish.finished_ms = Some(3_600_100);
        let report = summarize(&[start, finish]);
        assert_eq!(report["invocations"]["groups"][0]["bucket_start_ms"], 0);
    }

    #[test]
    fn empty_input_reports_zero_observations_with_unknown_coverage_and_rates() {
        let report = summarize(&[]);
        assert_eq!(report["coverage"]["hosts"], json!({}));
        assert_eq!(report["coverage"]["events"], 0);
        assert_eq!(report["coverage"].get("dropped_events"), Some(&Value::Null));
        assert_eq!(report["invocations"]["total"], 0);
        assert_eq!(report["invocations"].get("retry_rate"), Some(&Value::Null));
        assert_eq!(report["tasks"]["observed_attempts"], 0);
        assert_eq!(
            report["tasks"].get("unobserved_attempts"),
            Some(&Value::Null)
        );
    }

    trait WithOutcome {
        fn with_outcome(self, outcome: &str) -> Self;
    }

    impl WithOutcome for TraceEvent {
        fn with_outcome(mut self, outcome: &str) -> Self {
            self.outcome = Some(outcome.into());
            self
        }
    }
}
