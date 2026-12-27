//! Checkout-scoped execution metadata. Request inputs and error text never enter spans.
use super::*;
use clap::{Args, ValueEnum};
use std::{
    cell::RefCell,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use trace_store::{TraceEvent, TraceKind, TraceStore};

mod recovery;
pub(crate) use recovery::{RecoveryAttempt, begin as begin_recovery, bind as bind_recovery};

pub(crate) fn finish_recovery(clock: Clock, code: u8, parse_error: bool) {
    recovery::finish(clock.instant.elapsed(), code, parse_error);
}

/// Record an HTTP or watch recovery attempt using fixed operation, reason, and outcome labels.
#[allow(dead_code, reason = "called by HTTP and watch recovery paths")]
pub(crate) fn recovery_event(
    operation: &str,
    reason: &str,
    elapsed: std::time::Duration,
    outcome: &str,
) {
    recovery::recovery_event(operation, reason, elapsed, outcome);
}

#[derive(Subcommand)]
pub(crate) enum Control {
    /// Enable collection for this project and Git checkout, including linked worktrees
    Enable,
    /// Stop collection while retaining recorded data
    Disable,
    /// Inspect collection status, retention limits and event counts
    Inspect,
    /// Print aggregate metrics, or explicitly include local private evidence
    Export {
        #[arg(long)]
        include_private: bool,
    },
    /// Read a bounded batch of private records for a local archive
    ArchiveBatch {
        #[arg(long, value_parser = hex_id::<32>)]
        after: Option<String>,
    },
    /// Summarize invocation counts and task timing from structured evidence
    Report,
    /// Report retained recovery events and unresolved or recurring issues as JSON
    RecoveryReport {
        /// Read failures with no resolved project in the current checkout or directory
        #[arg(long)]
        local: bool,
        /// Only include events at or after this Unix timestamp in milliseconds
        #[arg(long)]
        since_ms: Option<u64>,
        /// Filter by a recorded 32-digit lowercase hex TIXOLOGY_RECOVERY_RUN_ID
        #[arg(long, value_parser = recovery_run_id,
            long_help = "Filter by the recorded TIXOLOGY_RECOVERY_RUN_ID. Generate a 32-digit lowercase hexadecimal ID with openssl rand -hex 16, then set it in the environment of the command you want to trace.")]
        run_id: Option<String>,
    },
    /// Delete this checkout's retained trace evidence for the selected project
    Purge,
    /// Record typed agent host evidence with optional prompt input
    #[command(
        long_about = "Record typed agent host evidence. When capture is enabled, the prompt kind reads stdin to EOF, retaining at most 128 KiB and marking truncation. When disabled it returns without reading stdin. Check trace inspect before starting a prompt producer."
    )]
    Record(Record),
}

#[derive(Args)]
pub(crate) struct Record {
    kind: PluginKind,
    #[arg(long)]
    host: PluginHost,
    #[arg(long)]
    role: Option<Role>,
    #[arg(long)]
    revision: Option<u64>,
    #[arg(long, value_parser = hex_id::<64>)]
    context_digest: Option<String>,
    #[arg(long, value_parser = hex_id::<64>)]
    claim_generation: Option<String>,
    #[arg(long)]
    coverage: Option<Coverage>,
}

#[derive(Clone, Copy, ValueEnum)]
enum PluginKind {
    Prompt,
    Launch,
    Handoff,
    Resume,
    Wait,
    Retry,
    Completion,
    Gap,
}

#[derive(Clone, Copy, ValueEnum)]
enum PluginHost {
    Codex,
    Claude,
    Unknown,
}

#[derive(Clone, Copy, ValueEnum)]
enum Role {
    User,
    System,
    Developer,
    Assistant,
    Tool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Coverage {
    Complete,
    Partial,
    Unavailable,
}

fn value_name<T: ValueEnum>(value: T) -> String {
    value
        .to_possible_value()
        .expect("all variants are visible")
        .get_name()
        .into()
}

pub(crate) fn hex_id<const N: usize>(value: &str) -> std::result::Result<String, &'static str> {
    if value.len() == N
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        Ok(value.into())
    } else {
        Err("expected a lowercase hexadecimal identifier")
    }
}

fn recovery_run_id(value: &str) -> std::result::Result<String, &'static str> {
    hex_id::<32>(value).map_err(
        |_| "expected 32 lowercase hexadecimal digits (generate with openssl rand -hex 16)",
    )
}

fn opaque_id(name: &str) -> Option<String> {
    let value = env::var(name).ok()?.replace('-', "");
    hex_id::<32>(&value).or_else(|_| hex_id::<64>(&value)).ok()
}

fn id(value: &str) -> Option<String> {
    validate_id(value).ok().map(|_| value.to_owned())
}

fn opaque(value: &str) -> Option<String> {
    hex_id::<64>(value).ok()
}

fn metadata() -> TraceEvent {
    TraceEvent {
        run_id: opaque_id("TIXOLOGY_TRACE_RUN_ID"),
        parent_id: opaque_id("TIXOLOGY_TRACE_PARENT_ID"),
        session_id: opaque_id("TIXOLOGY_TRACE_SESSION_ID"),
        turn_id: opaque_id("TIXOLOGY_TRACE_TURN_ID"),
        claim_generation: opaque_id("TIXOLOGY_TRACE_CLAIM_ID"),
        ticket_id: env::var("TIXOLOGY_TRACE_TICKET_ID")
            .ok()
            .as_deref()
            .and_then(id),
        phase: env::var("TIXOLOGY_TRACE_PHASE")
            .ok()
            .as_deref()
            .and_then(id),
        ticket_revision: env::var("TIXOLOGY_TRACE_REVISION")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(|value| value.to_string()),
        ..TraceEvent::default()
    }
}

fn checkout_store(
    checkout: &scope_config::Checkout,
    origin: &str,
    project: &str,
) -> std::result::Result<(TraceStore, String), CliError> {
    validate_id(project).map_err(input_error)?;
    let (origin, _) = canonical_origin(origin).map_err(input_error)?;
    let (checkout_id, worktree_id) = checkout.trace_ids()?;
    let store =
        TraceStore::open(&format!("{checkout_id}\0{origin}\0{project}")).map_err(failure)?;
    Ok((store, worktree_id))
}

fn checkout() -> std::result::Result<Option<scope_config::Checkout>, CliError> {
    scope_config::Checkout::discover(&env::current_dir().map_err(failure)?)
}

pub(crate) fn control(
    command: Control,
    checkout: scope_config::Checkout,
    origin: &str,
    project: &str,
    pointer: Option<&Path>,
    profile: Option<&str>,
) -> std::result::Result<(), CliError> {
    let (store, worktree_id) = checkout_store(&checkout, origin, project)?;
    let value = match command {
        Control::Enable => {
            store.enable().map_err(failure)?;
            store.inspect().map_err(failure)?
        }
        Control::Disable => {
            store.disable().map_err(failure)?;
            store.inspect().map_err(failure)?
        }
        Control::Inspect => store.inspect().map_err(failure)?,
        Control::ArchiveBatch { after } => match store.archive_batch(after.as_deref()) {
            Ok(batch) => batch,
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                json!({"format": 1, "busy": true})
            }
            Err(err) => return Err(failure(err)),
        },
        Control::Report => {
            let snapshot = store.report_snapshot().map_err(failure)?;
            let mut report = trace_report::summarize(&snapshot.events);
            report["coverage"]["known_dropped_events"] = json!(snapshot.dropped);
            report["coverage"]["known_evicted_events"] = json!(snapshot.evicted);
            report
        }
        Control::RecoveryReport { .. } => unreachable!("handled before selecting trace store"),
        Control::Purge => {
            store.purge().map_err(failure)?;
            store.inspect().map_err(failure)?
        }
        Control::Export { include_private } => store.export(include_private).map_err(failure)?,
        Control::Record(record) => {
            if !store.enabled().map_err(failure)? {
                json!({"recorded":false})
            } else {
                record_plugin(&store, record, worktree_id, pointer, profile, project)?
            }
        }
    };
    writeln!(io::stdout().lock(), "{value}").map_err(failure)
}

fn record_plugin(
    store: &TraceStore,
    record: Record,
    worktree_id: String,
    pointer: Option<&Path>,
    profile: Option<&str>,
    project: &str,
) -> std::result::Result<Value, CliError> {
    if matches!(record.host, PluginHost::Unknown) && !matches!(record.kind, PluginKind::Gap) {
        return Err(input_error(
            "an unknown host can only record a coverage gap",
        ));
    }
    let timestamp = Clock::start();
    let mut event = metadata();
    event.kind = match record.kind {
        PluginKind::Prompt => TraceKind::Prompt,
        PluginKind::Launch | PluginKind::Completion => TraceKind::PluginDelivery,
        PluginKind::Handoff => TraceKind::Handoff,
        PluginKind::Resume => TraceKind::Resume,
        PluginKind::Wait => TraceKind::Wait,
        PluginKind::Retry => TraceKind::Retry,
        PluginKind::Gap => TraceKind::Gap,
    };
    event.outcome = Some(value_name(record.kind));
    event.host = Some(value_name(record.host));
    event.role = record.role.map(value_name);
    event.coverage = record.coverage.map(value_name);
    event.context_digest = record.context_digest;
    event.claim_generation = record.claim_generation.or(event.claim_generation);
    event.ticket_revision = record
        .revision
        .map(|revision| revision.to_string())
        .or(event.ticket_revision);
    event.worktree_id = Some(worktree_id);
    event.agent_id = if let Some(path) = pointer {
        (path != Path::new("-"))
            .then(|| agent::read_pointer(path).ok())
            .flatten()
            .and_then(|pointer| {
                agent::verify_pointer(&pointer).ok()?;
                Some(pointer.public_key)
            })
    } else {
        Credentials::from_env(profile)
            .ok()
            .and_then(|creds| creds.working_principal(project).ok())
    };
    let prompt = if matches!(record.kind, PluginKind::Prompt) {
        const MAX_PROMPT: u64 = 128 * 1024;
        let mut bytes = Zeroizing::new(Vec::new());
        let mut input = io::stdin().lock();
        (&mut input)
            .take(MAX_PROMPT + 1)
            .read_to_end(&mut bytes)
            .map_err(failure)?;
        if bytes.len() > MAX_PROMPT as usize {
            event.coverage = Some(value_name(Coverage::Partial));
            let last_line = bytes[..MAX_PROMPT as usize]
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(0, |index| index + 1);
            bytes.truncate(last_line);
            io::copy(&mut input, &mut io::sink()).map_err(failure)?;
        }
        let mut text = Zeroizing::new(match std::str::from_utf8(&bytes) {
            Ok(text) => text.to_owned(),
            Err(_) => {
                event.coverage = Some(value_name(Coverage::Partial));
                String::from_utf8_lossy(&bytes).into_owned()
            }
        });
        for name in [
            "TIXOLOGY_SECRET_KEY",
            "TIXOLOGY_ACCESS_TOKEN",
            "TIXOLOGY_DPOP_SECRET_KEY",
            "TIXOLOGY_LEASE_TOKEN",
        ] {
            if let Ok(value) = env::var(name)
                && !value.is_empty()
                && text.contains(&value)
            {
                text = Zeroizing::new(text.replace(&value, "[REDACTED]"));
            }
        }
        Some(text)
    } else {
        None
    };
    timestamp.apply(&mut event);
    let saved = store
        .append(event, prompt.as_ref().map(|text| text.as_str()))
        .map_err(failure)?;
    Ok(json!({"recorded":saved}))
}

#[derive(Clone, Copy)]
pub(crate) struct Clock {
    instant: Instant,
    wall: u64,
}

impl Clock {
    pub(crate) fn start() -> Self {
        Self {
            instant: Instant::now(),
            wall: unix_millis(),
        }
    }

    fn apply(self, event: &mut TraceEvent) {
        event.started_ms = Some(self.wall);
        event.finished_ms = Some(unix_millis());
        event.elapsed_us = Some(
            self.instant
                .elapsed()
                .as_micros()
                .try_into()
                .unwrap_or(u64::MAX),
        );
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

struct Recorder {
    scope: Option<TraceStore>,
    debug: bool,
    context: TraceEvent,
    dropped: usize,
}

thread_local! {
    static RECORDER: RefCell<Option<Recorder>> = const { RefCell::new(None) };
}

fn with_recorder<T>(run: impl FnOnce(&mut Recorder) -> T) -> Option<T> {
    RECORDER.with_borrow_mut(|recorder| recorder.as_mut().map(run))
}

impl Recorder {
    fn emit(&mut self, kind: TraceKind, time: Clock, configure: impl FnOnce(&mut TraceEvent)) {
        let mut event = self.context.clone();
        event.kind = kind;
        time.apply(&mut event);
        configure(&mut event);
        if self.debug {
            // Explicit debugging is a separate, ephemeral stderr stream.
            if let Ok(serialized) = serde_json::to_string(&event) {
                let _ = writeln!(io::stderr().lock(), "{serialized}");
            }
        }
        if let Some(store) = &self.scope
            && !matches!(store.append(event, None), Ok(true))
        {
            self.dropped += 1;
        }
    }
}

pub(crate) fn begin(clock: Clock, options: &Options, command: Vec<String>) {
    if !options.debug && !TraceStore::might_be_enabled() {
        return;
    }
    let mut context = metadata();
    context.command = command;
    match &options.command {
        Command::Claim(args) => {
            context.ticket_id = id(&args.id);
        }
        Command::Status { id: ticket }
        | Command::Heartbeat { id: ticket, .. }
        | Command::Complete { id: ticket, .. }
        | Command::Reassign { id: ticket, .. } => {
            context.ticket_id = id(ticket);
        }
        _ => {}
    }
    let scope = (|| {
        if !TraceStore::might_be_enabled() {
            return None;
        }
        let checkout = checkout().ok()??;
        let (origin, project) = target(options, Some(&checkout)).ok()??;
        checkout_store(&checkout, &origin, &project).ok()
    })();
    let (scope, dropped) = match scope {
        Some((store, id)) => match store.enabled() {
            Ok(true) => {
                context.worktree_id = Some(id);
                (Some(store), 0)
            }
            Ok(false) => (None, 0),
            Err(_) => (None, 1),
        },
        None => (None, 0),
    };
    if !options.debug && scope.is_none() && dropped == 0 {
        return;
    }
    let mut nonce = [0; 16];
    if getrandom::fill(&mut nonce).is_err() {
        let _ = writeln!(
            io::stderr().lock(),
            "trace dropped: random source unavailable"
        );
        return;
    }
    context.invocation_id = Some(hex::encode(nonce));
    RECORDER.with_borrow_mut(|recorder| {
        *recorder = Some(Recorder {
            scope,
            debug: options.debug,
            context,
            dropped,
        });
    });
    emit(TraceKind::InvocationStart, clock, |_| {});
}

pub(crate) fn target(
    options: &Options,
    checkout: Option<&scope_config::Checkout>,
) -> std::result::Result<Option<(String, String)>, CliError> {
    let site = options
        .site
        .as_deref()
        .map(setup::SiteConfig::load)
        .transpose()?;
    let origin = match (&site, options.origin.as_deref()) {
        (Some(site), Some(origin)) if site.origin != origin.trim_end_matches('/') => {
            return Ok(None);
        }
        (Some(site), _) => Some(site.origin.as_str()),
        (None, origin) => origin,
    };
    if let (Some(origin), Some(project)) = (origin, &options.project) {
        return Ok(Some((origin.to_owned(), project.clone())));
    }
    let pointer = options
        .identity_file
        .as_deref()
        .filter(|path| *path != Path::new("-"))
        .map(agent::read_pointer)
        .transpose()?;
    let profile = pointer
        .as_ref()
        .map(|pointer| pointer.profile.as_str())
        .or(options.profile.as_deref());
    if options.site.is_none()
        && let Some(profile) = profile
        && let Some((managed_origin, managed_project)) = lifecycle::project_target(profile)?
    {
        return Ok(Some((
            origin.map(str::to_owned).unwrap_or(managed_origin),
            options.project.clone().unwrap_or(managed_project),
        )));
    }
    if let Some(checkout) = checkout
        && let Some(binding) = checkout.trace_binding()?
        && options.site.is_none()
    {
        if origin.is_some_and(|origin| {
            canonical_origin(origin).ok().map(|value| value.0) != Some(binding.origin.as_str())
        }) || options
            .project
            .as_ref()
            .is_some_and(|project| *project != binding.project)
        {
            return Ok(None);
        }
        return Ok(Some((binding.origin, binding.project)));
    }
    let defaults = init::trace_target()?;
    let mut origin = origin.map(str::to_owned).or(defaults.0);
    let project = options.project.clone().or(defaults.1);
    if origin.is_none()
        && project.is_some()
        && options.identity_file.is_none()
        && !session::active()
        && let Some(name) = profile
        && let Some(federated) = federation::Profile::load(name)?
    {
        origin = Some(federated.origin().to_owned());
    }
    Ok(origin.zip(project))
}

pub(crate) fn run_control(mut options: Options) -> std::result::Result<(), CliError> {
    if let Command::Trace(Control::RecoveryReport {
        local,
        since_ms,
        ref run_id,
    }) = options.command
    {
        let checkout = match checkout() {
            Err(_) if local => None,
            result => result?,
        };
        let target = if local {
            None
        } else {
            target(&options, checkout.as_ref())?
        };
        let value = recovery::report(
            checkout.as_ref(),
            target
                .as_ref()
                .map(|(origin, project)| (origin.as_str(), project.as_str())),
            since_ms,
            run_id.as_deref(),
        )?;
        return writeln!(io::stdout().lock(), "{value}").map_err(failure);
    }
    let checkout =
        checkout()?.ok_or_else(|| input_error("trace control requires a Git checkout"))?;
    let (origin, project) = target(&options, Some(&checkout))?
        .ok_or_else(|| input_error("trace control requires a project and origin"))?;
    if options.profile.is_none() && options.identity_file.is_none() && !init::has_env_credentials()
    {
        options.profile = checkout.trace_binding()?.and_then(|binding| {
            (binding.origin == origin && binding.project == project && !checkout.is_linked())
                .then_some(binding.profile)
        });
    }
    let Command::Trace(command) = options.command else {
        unreachable!()
    };
    control(
        command,
        checkout,
        &origin,
        &project,
        options.identity_file.as_deref(),
        options.profile.as_deref(),
    )
}

pub(crate) fn finish(clock: Clock, code: u8) {
    emit(TraceKind::Invocation, clock, |event| {
        event.exit_status = Some(code);
        event.outcome = Some(outcome(code).into());
    });
    if let Some(count) = RECORDER.with_borrow_mut(|recorder| recorder.take().map(|r| r.dropped))
        && count != 0
    {
        let _ = writeln!(io::stderr().lock(), "trace dropped {count} event(s)");
    }
}

fn outcome(code: u8) -> &'static str {
    match code {
        0 => "success",
        2 => "input_error",
        3 => "unknown_outcome",
        _ => "failure",
    }
}

pub(crate) fn emit(kind: TraceKind, time: Clock, configure: impl FnOnce(&mut TraceEvent)) {
    with_recorder(|r| r.emit(kind, time, configure));
}

pub(crate) fn identity(
    clock: Clock,
    selected: &std::result::Result<Credentials, CliError>,
    project: Option<&str>,
) {
    with_recorder(|r| {
        if let Ok(credentials) = selected {
            r.context.agent_id = match project {
                Some(project) => credentials.working_principal(project).ok(),
                None => credentials.public_key().ok(),
            };
        }
        r.emit(TraceKind::Identity, clock, |event| {
            event.outcome = Some(
                if selected.is_ok() {
                    "success"
                } else {
                    "failure"
                }
                .into(),
            );
        });
    });
}

pub(crate) fn request(request: &Request, clock: Clock, status: Option<u16>, code: u8, retry: bool) {
    with_recorder(|r| {
        let method = match request.method {
            Method::GET => "GET",
            Method::POST => "POST",
            Method::PATCH => "PATCH",
            Method::DELETE => "DELETE",
            Method::PUT => "PUT",
            Method::HEAD => "HEAD",
            _ => "<custom>",
        };
        let route = if r
            .context
            .command
            .first()
            .is_some_and(|name| name == "request")
        {
            "<custom>"
        } else {
            route_template(&request.route)
        };
        let details = |event: &mut TraceEvent| {
            event.request_method = Some(method.into());
            event.request_route = Some(route.into());
            event.http_status = status;
            event.outcome = Some(outcome(code).into());
        };
        r.emit(TraceKind::Request, clock, details);
        if retry {
            r.emit(TraceKind::Retry, clock, details);
        }
    });
}

fn route_template(route: &str) -> &'static str {
    let path = route.split('?').next().unwrap_or_default();
    let mut segments = path.trim_start_matches('/').split('/');
    match (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) {
        (Some("tasks"), Some("claim-next"), None, None) => "/tasks/claim-next",
        (Some("tasks"), Some("ready"), None, None) => "/tasks/ready",
        (Some("tasks"), Some("handoff"), None, None) => "/tasks/handoff",
        (Some("tasks"), Some("provision"), None, None) => "/tasks/provision",
        (Some("tasks"), Some("provision"), Some(_), Some("revoke")) => {
            "/tasks/provision/{agent}/revoke"
        }
        (Some("tasks"), Some(_), Some("claim"), None) => "/tasks/{ticket}/claim",
        (Some("tasks"), Some(_), Some("workflow"), Some("migrate"))
            if segments.next().is_none() =>
        {
            "/tasks/{ticket}/workflow/migrate"
        }
        (Some("tasks"), Some(_), Some("accept"), None) => "/tasks/{ticket}/accept",
        (Some("tasks"), Some(_), Some("force"), None) => "/tasks/{ticket}/force",
        (Some("tasks"), Some(_), Some("context"), None) => "/tasks/{ticket}/context",
        (Some("tasks"), Some(_), Some("status"), None) => "/tasks/{ticket}/status",
        (Some("tasks"), Some(_), Some("ready"), None) => "/tasks/{ticket}/ready",
        (Some("tasks"), Some(_), Some("heartbeat"), None) => "/tasks/{ticket}/heartbeat",
        (Some("tasks"), Some(_), Some("complete"), None) => "/tasks/{ticket}/complete",
        (Some("tasks"), Some(_), Some("turn"), None) => "/tasks/{ticket}/turn",
        (Some("tasks"), Some(_), Some("ack"), None) => "/tasks/{ticket}/ack",
        (Some("tasks"), Some(_), Some("reassign"), None) => "/tasks/{ticket}/reassign",
        (Some("tasks"), Some(_), Some("withdraw"), None) => "/tasks/{ticket}/withdraw",
        (Some("tasks"), Some(_), Some("comments"), None) => "/tasks/{ticket}/comments",
        (Some("tasks"), Some(_), Some("revisions"), _) => "/tasks/{ticket}/revisions/{revision}",
        (Some("watch"), None, None, None) => "/watch",
        (Some("workflow"), Some("activations"), None, None) => "/workflow/activations",
        (Some("workflow"), Some("packages"), None, None) => "/workflow/packages",
        (Some("bootstrap"), None, None, None) => "/bootstrap",
        (Some("exports"), Some(_), None, None) => "/exports/{format}",
        (Some("imports"), None, None, None) => "/imports",
        (Some("grants"), None, None, None) => "/grants",
        (Some("nodes"), Some(_), None, None) => "/nodes/{id}",
        (Some("proposals"), None, None, None) => "/proposals",
        (Some("proposals"), Some(_), None, None) => "/proposals/{id}",
        (Some("proposals"), Some(_), Some("advance"), None) => "/proposals/{id}/advance",
        (Some("proposals"), Some(_), Some("approve"), None) => "/proposals/{id}/approve",
        (Some("proposals"), Some(_), Some("reject"), None) => "/proposals/{id}/reject",
        (Some("secrets"), _, _, _) => "/secrets/{operation}",
        _ => "<other>",
    }
}

pub(crate) fn claim(value: &Value) {
    with_recorder(|r| {
        let Some(ticket) = value["task"]["id"].as_str().and_then(id) else {
            return;
        };
        r.context.ticket_id = Some(ticket);
        r.context.claim_generation = value["claim_id"].as_str().and_then(opaque);
        r.context.ticket_revision = value["revision"]
            .as_u64()
            .or_else(|| value["task"]["revision"].as_u64())
            .map(|revision| revision.to_string());
        let kind = if value["resumed"].as_bool() == Some(true) {
            TraceKind::Resume
        } else {
            TraceKind::Claim
        };
        r.emit(kind, Clock::start(), |event| {
            event.outcome = Some("accepted".into())
        });
    });
}

pub(crate) fn task_context(ticket: &str, claim: Option<&str>, revision: Option<u64>) {
    with_recorder(|r| {
        r.context.ticket_id = id(ticket);
        if let Some(claim) = claim.and_then(opaque) {
            r.context.claim_generation = Some(claim);
        }
        if let Some(revision) = revision {
            r.context.ticket_revision = Some(revision.to_string());
        }
    });
}

pub(crate) fn task_response_kind(request: &Request) -> Option<TraceKind> {
    with_recorder(|recorder| {
        let command = recorder.context.command.first()?.as_str();
        match (command, route_template(&request.route)) {
            ("claim", "/tasks/{ticket}/claim" | "/tasks/{ticket}/force") => Some(TraceKind::Claim),
            ("complete", "/tasks/{ticket}/complete") => Some(TraceKind::Completion),
            ("handoff", "/tasks/handoff") => Some(TraceKind::Handoff),
            _ => None,
        }
    })
    .flatten()
}

pub(crate) fn task_response(kind: TraceKind, value: &Value) {
    match kind {
        TraceKind::Claim => claim(value),
        TraceKind::Completion => completion(value, false),
        TraceKind::Handoff => {
            emit(kind, Clock::start(), |event| {
                event.ticket_id = value["task"]["id"]
                    .as_str()
                    .and_then(id)
                    .or_else(|| event.ticket_id.take());
                event.outcome = Some("accepted".into());
            });
        }
        _ => unreachable!("unsupported task response event"),
    }
}

pub(crate) fn completion(value: &Value, replayable: bool) {
    with_recorder(|r| {
        let outcome = if replayable && value["state"] == "completed" {
            "acknowledged"
        } else if !replayable && value["status"] == "completed" {
            "accepted"
        } else {
            return;
        };
        r.emit(TraceKind::Completion, Clock::start(), |event| {
            event.outcome = Some(outcome.into())
        });
    });
}

pub(crate) fn wait_message(
    clock: Clock,
    message: &std::result::Result<Message, tungstenite::Error>,
) {
    let outcome = match message {
        Ok(Message::Text(_)) => "notification",
        Ok(Message::Close(_)) => "closed",
        Ok(Message::Binary(_)) => "unexpected_message",
        Ok(_) => return,
        Err(_) => "disconnected",
    };
    socket_wait_outcome(clock, outcome);
}

pub(crate) fn socket_wait_outcome(clock: Clock, outcome: &'static str) {
    emit(TraceKind::Wait, clock, |event| {
        event.outcome = Some(outcome.into())
    });
}

pub(crate) fn wait_backoff(duration: Duration) {
    let clock = Clock::start();
    std::thread::sleep(duration);
    emit(TraceKind::Wait, clock, |event| {
        event.outcome = Some("retry_backoff".into())
    });
    emit(TraceKind::Retry, clock, |event| {
        event.outcome = Some("retry_backoff".into())
    });
}

pub(crate) fn parse_exit(clock: Clock, error: &clap::Error) {
    use clap::error::ErrorKind;

    let command = match error.kind() {
        ErrorKind::DisplayHelp => "help",
        ErrorKind::DisplayVersion => "version",
        _ if error.exit_code() != 0 => "parse-error",
        _ => return,
    };
    let mut parser = Options::command().ignore_errors(true);
    if command != "parse-error" {
        // Clap always returns display requests as errors, even in partial
        // parsing mode. With the built-ins disabled, the same token stops
        // parsing as an unknown argument and leaves the preceding selectors.
        parser = parser
            .disable_help_flag(true)
            .disable_help_subcommand(true)
            .disable_version_flag(true);
    }
    let Ok(matches) = parser.try_get_matches() else {
        return;
    };
    let options = Options {
        origin: matches.get_one::<String>("origin").cloned(),
        site: matches.get_one::<String>("site").cloned(),
        project: matches.get_one::<String>("project").cloned(),
        profile: matches.get_one::<String>("profile").cloned(),
        identity_file: matches
            .get_one::<std::path::PathBuf>("identity_file")
            .cloned(),
        debug: false,
        command: Command::Pubkey,
    };
    begin(clock, &options, vec![command.into()]);
    finish(clock, error.exit_code() as u8);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_recheck_route_redacts_proposal() {
        assert_eq!(
            route_template("/proposals/sensitive/advance"),
            "/proposals/{id}/advance"
        );
    }

    #[test]
    fn workflow_migration_trace_redacts_ticket_on_exact_route() {
        assert_eq!(
            route_template("/tasks/sensitive-ticket/workflow/migrate"),
            "/tasks/{ticket}/workflow/migrate"
        );
        assert_eq!(
            route_template("/tasks/sensitive-ticket/workflow/migrate/extra"),
            "<other>"
        );
    }

    #[test]
    fn x509_watch_connection_and_handshake_failures_record_request_spans() {
        const CHILD: &str = "TIXOLOGY_TEST_X509_WATCH_CHILD";
        if let Ok(mode) = env::var(CHILD) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = Url::parse(&format!(
                "https://{}/projects/test/watch",
                listener.local_addr().unwrap()
            ))
            .unwrap();
            let server = if mode == "handshake" {
                Some(std::thread::spawn(move || {
                    // Let the client configure TCP and send its first TLS record,
                    // then end the handshake without a server TLS response.
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut header = [0; 5];
                    stream.read_exact(&mut header).unwrap();
                    assert_eq!(header[0], 22);
                    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
                    stream.read_exact(&mut vec![0; length]).unwrap();
                    stream.shutdown(std::net::Shutdown::Write).unwrap();
                }))
            } else {
                // Refuse the TCP connection before TLS starts.
                drop(listener);
                None
            };
            RECORDER.with_borrow_mut(|recorder| {
                *recorder = Some(Recorder {
                    scope: None,
                    debug: true,
                    context: TraceEvent::default(),
                    dropped: 0,
                });
            });
            let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
            let creds = Credentials::X509(Box::new(workload_tls::Transport {
                origin: url.origin().ascii_serialization(),
                id: "spiffe://fixture.test/worker".into(),
                http: ureq::tls::TlsConfig::builder().build(),
                socket: std::sync::Arc::new(tls),
            }));
            let request = Request::new(Method::GET, "/watch", None);
            assert!(matches!(connect_watch(request, url, &creds), Err((3, _))));
            if let Some(server) = server {
                server.join().unwrap();
            }
            return;
        }

        for mode in ["connect", "handshake"] {
            let output = std::process::Command::new(env::current_exe().unwrap())
                .env(CHILD, mode)
                .args([
                    "--exact",
                    "execution_trace::tests::x509_watch_connection_and_handshake_failures_record_request_spans",
                    "--nocapture",
                ])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            let event = stderr
                .lines()
                .find_map(|line| {
                    serde_json::from_str::<Value>(line)
                        .ok()
                        .filter(|event| event["kind"] == "request")
                })
                .unwrap_or_else(|| panic!("missing X.509 request span for {mode} failure"));
            assert_eq!(event["request_route"], "/watch");
            assert_eq!(event["request_method"], "GET");
            assert_eq!(event["outcome"], "unknown_outcome");
            assert!(event["http_status"].is_null());
        }
    }
}

#[cfg(test)]
mod recovery_tests;
