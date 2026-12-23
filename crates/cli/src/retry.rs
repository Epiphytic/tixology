mod approval;

use std::{
    cell::Cell,
    io, thread,
    time::{Duration, Instant, SystemTime},
};

use serde_json::Value;
use ureq::http::{self, HeaderMap, Method, StatusCode, header::RETRY_AFTER};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    CliError, Credentials, Request, execution_trace::recovery_event, failure, recovery_budget,
    unknown_outcome, validate_id,
};

#[derive(Clone, Copy)]
enum Replay {
    ReadOnly,
    Idempotent,
    PreSendOnly,
}

impl Replay {
    fn for_request(request: &Request) -> Self {
        let path = request.route.split('?').next().unwrap_or_default();
        if matches!(request.method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Self::ReadOnly;
        }
        if request.method != Method::POST {
            return Self::PreSendOnly;
        }
        let fields = path.strip_prefix('/').unwrap_or_default();
        match fields.split('/').collect::<Vec<_>>().as_slice() {
            ["exports", "jsonld" | "yaml" | "turtle"]
            | ["history", "query"]
            | ["knowledge", "current"]
            | ["memory-permissions"]
            | ["search"]
            | ["tasks", "list"]
            | ["secrets", "check" | "status"] => Self::ReadOnly,
            ["graph", "check"]
            | ["memory-eligibility"]
            | ["tasks", "add", "preview"]
            | ["secrets", "authoring-preview"]
            | ["eligibility-policy", "validate"]
            | ["imports", "rdf-stage", "version" | "read"]
            | ["imports", "rdf-mirror", "status"]
            | ["registry", "read" | "payload" | "discover" | "receipt"]
            | ["registry", "mirror", "read" | "export" | "receipt"]
            | ["registry", "mirror", "checkpoint", "export" | "status"]
                if path == request.route =>
            {
                Self::ReadOnly
            }
            // These endpoints compare a stored request digest for replay.
            ["tasks", "add"] | ["tasks", _, "resolve" | "defer" | "undefer"]
                if path == request.route =>
            {
                Self::Idempotent
            }
            ["tasks", "handoff" | "provision"] | ["tasks", _, "turn"] => Self::Idempotent,
            // Begin rediscovers the manifest-bound upload. Advance continues
            // durable validation, and the part and commit routes replay receipts.
            ["imports", "rdf-stage"]
            | ["imports", "rdf-stage", _, "advance" | "commit"]
            | ["imports", "rdf-stage", _, "parts", _]
                if path == request.route =>
            {
                Self::Idempotent
            }
            _ => Self::PreSendOnly,
        }
    }
}

pub(super) fn exact_rdf_event(request: &Request) -> bool {
    request.method == Method::POST
        && !request.route.contains('?')
        && matches!(
            request.route.split('/').collect::<Vec<_>>().as_slice(),
            ["", "imports", "rdf-stage", _, "parts", _] | ["", "imports", "rdf-stage", _, "commit"]
        )
}

pub(crate) struct Transient {
    pub(crate) reason: &'static str,
    pub(crate) retry_after: Duration,
    pub(crate) not_sent: bool,
    pub(crate) error: CliError,
}

impl Transient {
    pub(crate) fn status(status: StatusCode, headers: &HeaderMap) -> Option<Self> {
        let reason = match status.as_u16() {
            408 => "timeout",
            429 => "http_429",
            501 | 505 => return None,
            500..=599 => "http_5xx",
            _ => return None,
        };
        let retry_after = headers
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| parse_retry_after(value, SystemTime::now()))
            .unwrap_or_default();
        Some(Self {
            reason,
            retry_after,
            // Infrastructure may emit 408 or 429 after forwarding the request.
            not_sent: false,
            error: unknown_outcome(format!("HTTP {status}")),
        })
    }

    pub(crate) fn expired() -> Self {
        Self {
            reason: "timeout",
            retry_after: Duration::ZERO,
            not_sent: true,
            error: unknown_outcome("HTTP recovery window expired"),
        }
    }

    pub(crate) fn transport(error: ureq::Error, body: bool) -> Result<Self, CliError> {
        use io::ErrorKind::*;
        use ureq::Error;

        let (reason, not_sent) = match &error {
            Error::Timeout(ureq::Timeout::Connect | ureq::Timeout::Resolve) => ("timeout", true),
            Error::Timeout(_) => ("timeout", false),
            Error::ConnectionFailed => ("connect", true),
            Error::Protocol(_) | Error::LargeResponseHeader(_, _) => {
                return Err(unknown_outcome(error));
            }
            Error::BodyStalled if body => ("disconnect", false),
            Error::Io(error) => match error.kind() {
                ConnectionRefused | HostUnreachable | NetworkUnreachable | NetworkDown => {
                    ("connect", !body)
                }
                ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof | TimedOut
                | Interrupted | WouldBlock | NotConnected => ("disconnect", false),
                _ => {
                    return Err(if body {
                        unknown_outcome(error)
                    } else {
                        failure(error.to_string())
                    });
                }
            },
            _ => {
                return Err(if body {
                    unknown_outcome(error)
                } else {
                    failure(error)
                });
            }
        };
        Ok(Self {
            reason,
            retry_after: Duration::ZERO,
            not_sent: !body && not_sent,
            error: unknown_outcome(error),
        })
    }
}

fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    Some(
        httpdate::parse_http_date(value)
            .ok()?
            .duration_since(now)
            .unwrap_or_default(),
    )
}

pub(crate) struct Recovery {
    started: Instant,
    deadline: Instant,
    consecutive: u32,
    terminal_recorded: Cell<bool>,
}

impl Recovery {
    pub(crate) fn start() -> Self {
        let started = Instant::now();
        Self {
            started,
            deadline: recovery_budget::deadline(started),
            consecutive: 0,
            terminal_recorded: Cell::new(false),
        }
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    pub(crate) fn event(&self, reason: &'static str, outcome: &'static str) {
        if self.terminal_recorded.get() {
            return;
        }
        if matches!(outcome, "recovered" | "unresolved") {
            self.terminal_recorded.set(true);
        }
        recovery_event("http", reason, self.started.elapsed(), outcome);
    }

    pub(crate) fn pause(&mut self, interruption: &Transient) -> bool {
        self.pause_with(interruption, thread::sleep)
    }

    fn pause_with(&mut self, interruption: &Transient, wait: impl FnOnce(Duration)) -> bool {
        self.pause_before_exhaustion(interruption, wait, || {})
    }

    fn pause_before_exhaustion(
        &mut self,
        interruption: &Transient,
        wait: impl FnOnce(Duration),
        final_attempt: impl FnOnce(),
    ) -> bool {
        let ceiling = 100_u64 << self.consecutive.min(5);
        self.consecutive += 1;
        let mut entropy = [0u8; 2];
        let _ = getrandom::fill(&mut entropy);
        let offset = u64::from(u16::from_ne_bytes(entropy)) % (ceiling / 2);
        let backoff = Duration::from_millis(ceiling / 2 + offset);
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            final_attempt();
            self.event(interruption.reason, "unresolved");
            return false;
        }
        let delay = interruption.retry_after.max(backoff).min(remaining);
        if delay == remaining {
            final_attempt();
            wait(self.deadline.saturating_duration_since(Instant::now()));
            self.event(interruption.reason, "unresolved");
            return false;
        }
        self.event(interruption.reason, "retry");
        wait(delay.min(self.deadline.saturating_duration_since(Instant::now())));
        if Instant::now() < self.deadline {
            true
        } else {
            final_attempt();
            self.event(interruption.reason, "unresolved");
            false
        }
    }
}

pub(super) type HttpResponse = http::Response<ureq::Body>;

pub(super) enum AttemptFailure {
    Terminal {
        error: CliError,
        retained_revision: Option<u64>,
    },
    Transient(Transient),
}

impl From<CliError> for AttemptFailure {
    fn from(error: CliError) -> Self {
        Self::Terminal {
            error,
            retained_revision: None,
        }
    }
}

pub(super) fn http_transport_error(error: ureq::Error, body: bool) -> AttemptFailure {
    match Transient::transport(error, body) {
        Ok(failure) => AttemptFailure::Transient(failure),
        Err(error) => error.into(),
    }
}

// Preserve the discriminator separately from the redacted human-readable error.
#[derive(Debug)]
pub(super) struct SchemaRecheck {
    pub(super) upload_source: Option<String>,
    pub(super) diagnostic: String,
}

impl std::fmt::Display for SchemaRecheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.diagnostic)
    }
}

impl std::error::Error for SchemaRecheck {}

#[derive(Debug)]
pub(super) struct HttpFailure {
    pub(super) status: StatusCode,
    pub(super) worker_ineligible: bool,
    diagnostic: String,
}

impl std::fmt::Display for HttpFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.diagnostic)
    }
}

impl std::error::Error for HttpFailure {}

#[derive(Debug)]
pub(super) struct LegacyTurnTail;

impl std::fmt::Display for LegacyTurnTail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the host accepts only a forward turn-history cursor")
    }
}

impl std::error::Error for LegacyTurnTail {}

fn legacy_turn_tail_error(bytes: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyReply<'a> {
        error: &'a str,
    }
    bytes.len() <= 256
        && serde_json::from_slice::<LegacyReply<'_>>(bytes)
            .is_ok_and(|reply| reply.error == "turns accepts a numeric after cursor")
}

fn upload_recheck(body: &Value) -> Option<&str> {
    let [item] = body["conflicts"].as_array()?.as_slice() else {
        return None;
    };
    let source = item["id"].as_str()?;
    (body
        == &serde_json::json!({"error":"import conflict","conflicts":[{"id":source,
        "reason":"schema changed; advance the upload again"}]}))
        .then_some(source)
}

fn rdf_quota_diagnostic(request: &Request, response: &mut HttpResponse) -> Option<CliError> {
    const LIMIT: u64 = 256;
    if response.status() != StatusCode::TOO_MANY_REQUESTS
        || request.method != Method::POST
        || request.route.contains('?')
        || !matches!(
            request.route.split('/').collect::<Vec<_>>().as_slice(),
            ["", "imports", "rdf-stage"]
                | ["", "imports", "rdf-stage", _, "advance" | "commit"]
                | ["", "imports", "rdf-stage", _, "parts", _]
        )
        || response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            != Some("application/json")
        || response
            .body()
            .content_length()
            .is_some_and(|length| length > LIMIT)
    {
        return None;
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Quota<'a> {
        error: &'a str,
        code: Option<&'a str>,
    }
    let bytes = Zeroizing::new(
        response
            .body_mut()
            .with_config()
            .limit(LIMIT)
            .read_to_vec()
            .ok()?,
    );
    let quota = serde_json::from_slice::<Quota>(&bytes).ok()?;
    let code = match (quota.error, quota.code) {
        ("RDF staging quota exhausted", None) => "rdf_staging_quota",
        ("RDF staging quota exhausted", Some("rdf_staging_receipt_capacity")) => {
            "rdf_staging_receipt_capacity"
        }
        ("RDF staging quota exhausted", Some("rdf_staging_project_open_capacity")) => {
            "rdf_staging_project_open_capacity"
        }
        ("RDF staging quota exhausted", Some("rdf_staging_principal_open_capacity")) => {
            "rdf_staging_principal_open_capacity"
        }
        ("RDF staging quota exhausted", Some("rdf_staging_reserved_byte_capacity")) => {
            "rdf_staging_reserved_byte_capacity"
        }
        ("RDF revision storage quota exhausted", None) => "rdf_revision_storage_quota",
        ("RDF proposal quota exhausted", None) => "rdf_proposal_quota",
        (
            "RDF proposal requires index capacity" | "schema validation requires index capacity",
            None,
        ) => "rdf_index_capacity",
        _ => return None,
    };
    Some(unknown_outcome(format!(
        "HTTP {} ({code})",
        StatusCode::TOO_MANY_REQUESTS
    )))
}

fn unavailable_revision(response: &mut HttpResponse) -> Option<u64> {
    const LIMIT: u64 = 512;
    if response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        != Some("application/json")
        || response
            .body()
            .content_length()
            .is_some_and(|len| len > LIMIT)
    {
        return None;
    }
    #[derive(serde::Deserialize)]
    struct Revision {
        current_revision: u64,
    }
    let bytes = Zeroizing::new(
        response
            .body_mut()
            .with_config()
            .limit(LIMIT)
            .read_to_vec()
            .ok()?,
    );
    let revision = serde_json::from_slice::<Revision>(&bytes)
        .ok()?
        .current_revision;
    (revision <= 9_007_199_254_740_991).then_some(revision)
}

fn operator_hint(
    request: &Request,
    status: StatusCode,
    response: Option<&Value>,
) -> Option<&'static str> {
    let route = request.route.split('?').next().unwrap_or_default();
    let phase_plan =
        request.method == Method::POST && matches!(route, "/phases/plan/preview" | "/phases/plan");
    let task_route = route.strip_prefix("/tasks/");
    let body = || {
        request
            .body
            .as_ref()
            .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
    };
    match status {
        StatusCode::FORBIDDEN if phase_plan => Some(
            "Phase plans require a profile authorized for phase plan review or apply. Check the current binding with tix credentials binding and use the designated approver profile.",
        ),
        StatusCode::FORBIDDEN
            if request.method == Method::POST
                && task_route
                    .and_then(|route| route.strip_suffix("/accept"))
                    .is_some_and(|id| validate_id(id).is_ok()) =>
        {
            if body().is_some_and(|body| body["workflow_digest"].is_string()) {
                Some(
                    "For pinned workflow acceptance, use the designated workflow approver profile. See tix workflow accept --help.",
                )
            } else {
                Some(
                    "For task acceptance, use a profile authorized to accept the task. Check the current binding with tix credentials binding.",
                )
            }
        }
        StatusCode::CONFLICT
            if response.is_some_and(|body| body["error"] == "lease is no longer current") =>
        {
            Some(
                "Run tix context and compare .environment.principal with .claimant from tix status ID. Check the current lease generation and expiry, then retry from the originating enrolled checkout with its current lease.",
            )
        }
        StatusCode::CONFLICT
            if route == "/proposals"
                && body().is_some_and(|body| body["kind"] == "dependency_edit") =>
        {
            Some(
                "Check the ticket status and refresh the graph preview. Graph suggest requires an eligible unclaimed ordinary task. For an authorized claimed dependency edit, use POST /edges with revision. The lease holder supplies token. A delegation-chain writer omits token.",
            )
        }
        StatusCode::CONFLICT
            if request.method == Method::PATCH
                && route.starts_with("/nodes/")
                && body().is_some_and(|body| body["revision"].is_u64()) =>
        {
            Some(
                "Reread the ticket revision and status. For a claimed ticket, the lease holder uses the originating enrolled checkout and current lease. An authorized delegation-chain writer omits the lease token.",
            )
        }
        StatusCode::CONFLICT
            if phase_plan
                && response.is_some_and(|body| {
                    body["error"] == "phase plan destination is unavailable"
                }) =>
        {
            Some(
                "Use tix phase list to find registered phase IDs. If the destination is an existing phase, use tix phase append --help to add a task there. For a new phase, choose an available destination.",
            )
        }
        StatusCode::NOT_FOUND
            if request.method == Method::GET
                && matches!(
                    route,
                    "/workflow/dispatch"
                        | "/workflow/dispatch/explain"
                        | "/workflow/dispatch/blocked"
                        | "/workflow/dispatch/why"
                )
                && response.is_some_and(|body| {
                    *body == serde_json::json!({"error":"route not found"})
                }) =>
        {
            Some(
                "The selected stage route requires a server built with workflow-role-preview. On a standard server, inspect the phase with tix phase status ID or list its readable tickets with tix list --phase ID --json.",
            )
        }
        StatusCode::NOT_FOUND if route == "/graph/dependencies" => match body() {
            Some(body) if body["task"].is_string() && body["include_completed"] == false => Some(
                "Pass the native task ID to --task. If the task is completed, retry with --include-completed.",
            ),
            Some(body) if body["phase"].is_string() => {
                Some("Pass a registered phase ID to --phase. Run tix phase list to find phase IDs.")
            }
            _ => None,
        },
        StatusCode::NOT_FOUND
            if request.method == Method::GET
                && route
                    .strip_prefix("/phases/")
                    .and_then(|path| path.strip_suffix("/status"))
                    .is_some_and(|id| validate_id(id).is_ok()) =>
        {
            Some(
                "The phase ID may be unknown or outside the signer's readable scope. Check the active binding with tix credentials binding. Run tix phase list --json and compare the readable .items[].path entries with the canonical path from tix read TASK. Pass the registered .items[].id to phase status. Check phase membership with tix list --phase PHASE --json --include-completed and pass .next_cursor to --cursor for more results. For tickets outside a phase, use tix graph dependencies --task TASK.",
            )
        }
        StatusCode::NOT_FOUND if route.starts_with("/phases/") && !phase_plan => {
            Some("Pass a registered phase ID. Run tix phase list to find phase IDs.")
        }
        StatusCode::NOT_FOUND
            if route.starts_with("/nodes/")
                || task_route.is_some_and(|route| route.contains('/')) =>
        {
            Some(
                "Check the task's native ID and project. To look up a canonical task path, use tix read with the full path.",
            )
        }
        _ => None,
    }
}

fn http_result(
    request: &Request,
    mut response: HttpResponse,
    credentials: &Credentials,
) -> std::result::Result<HttpResponse, AttemptFailure> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    if let Some(error) = Transient::status(status, response.headers()) {
        // The status already identifies the interruption. An error body can
        // stall and must not consume time before recovery starts.
        return Err(AttemptFailure::Transient(error));
    }
    let body = response.body_mut().read_to_vec().map(Zeroizing::new);
    if request.legacy_turn_tail_probe
        && status == StatusCode::BAD_REQUEST
        && body
            .as_ref()
            .is_ok_and(|bytes| legacy_turn_tail_error(bytes))
    {
        return Err(failure(LegacyTurnTail).into());
    }
    let parsed = body
        .as_ref()
        .ok()
        .filter(|_| matches!(status.as_u16(), 403 | 404 | 409 | 428))
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
    let retained_revision = if status == http::StatusCode::CONFLICT {
        parsed
            .as_ref()
            .filter(|body| {
                body["error"] == "task has retained work; use an explicit ticket revision"
            })
            .and_then(|value| value["revision"].as_u64())
            .filter(|revision| *revision > 0)
    } else {
        None
    };
    let details = match body {
        Ok(body) if !body.is_empty() => format!(
            "\n{}",
            credentials.redact_error(&String::from_utf8_lossy(&body))
        ),
        Ok(_) => String::new(),
        Err(error) => format!(" (could not read error response: {error})"),
    };
    let mut diagnostic = format!("HTTP {status}{details}");
    if let Some(hint) = operator_hint(request, status, parsed.as_ref()) {
        diagnostic.push('\n');
        diagnostic.push_str(hint);
    }
    let error = if status == StatusCode::CONFLICT
        && let Some(source) = parsed.as_ref().and_then(upload_recheck)
    {
        failure(SchemaRecheck {
            upload_source: Some(source.to_owned()),
            diagnostic,
        })
    } else if status == StatusCode::PRECONDITION_REQUIRED
        && request.method == Method::POST
        && let Some(id) = request
            .route
            .strip_prefix("/proposals/")
            .and_then(|rest| rest.strip_suffix("/approve"))
        && validate_id(id).is_ok()
        && parsed
            == Some(serde_json::json!({"error":"schema recheck required; advance the proposal"}))
    {
        failure(SchemaRecheck {
            upload_source: None,
            diagnostic: format!(
                "{diagnostic}\nRun tix approvals advance {id} for one scan step. Review the proposal before approving separately."
            ),
        })
    } else {
        failure(HttpFailure {
            status,
            worker_ineligible: status == StatusCode::FORBIDDEN
                && parsed.as_ref().is_some_and(|body| {
                    body["code"] == tixology::secret_authorization::WORKER_INELIGIBLE
                }),
            diagnostic,
        })
    };
    Err(AttemptFailure::Terminal {
        error,
        retained_revision,
    })
}

pub(super) fn http_bytes(
    response: &mut HttpResponse,
) -> std::result::Result<Vec<u8>, AttemptFailure> {
    response
        .body_mut()
        .read_to_vec()
        .map_err(|error| http_transport_error(error, true))
}

pub(super) fn buffered_http(
    response: &mut HttpResponse,
) -> std::result::Result<HttpResponse, AttemptFailure> {
    let body = ureq::Body::builder().data(http_bytes(response)?);
    Ok(std::mem::replace(
        response,
        http::Response::new(ureq::Body::builder().data(Vec::new())),
    )
    .map(|_| body))
}

fn observe_http(
    request: &Request,
    original_url: &Url,
    route: &str,
    credentials: &Credentials,
    recovery: &mut Recovery,
    exchange: &mut HttpExchange<'_>,
) -> Option<Value> {
    let project_prefix = original_url
        .path()
        .strip_suffix(request.route.split('?').next()?)?;
    let mut url = original_url.clone();
    url.set_path(&format!("{project_prefix}{route}"));
    url.set_query(None);
    let observation = Request::new(Method::GET, route, None);
    while Instant::now() < recovery.deadline() {
        let result = exchange(&observation, &url, Some(recovery.deadline()), true)
            .and_then(|response| http_result(&observation, response, credentials))
            .and_then(|mut response| http_bytes(&mut response));
        match result {
            Ok(body) => return serde_json::from_slice(&Zeroizing::new(body)).ok(),
            Err(AttemptFailure::Transient(error)) if recovery.pause(&error) => {}
            Err(_) => return None,
        }
    }
    None
}

fn observation_route(request: &Request) -> Option<String> {
    let path = request.route.split('?').next()?.strip_prefix('/')?;
    let route = match (
        request.method.as_str(),
        path.split('/').collect::<Vec<_>>().as_slice(),
    ) {
        (
            "POST",
            [
                "tasks",
                id,
                "claim" | "force" | "complete" | "reassign" | "ack" | "withdraw" | "comment",
            ],
        ) => {
            format!("/tasks/{}/status", validate_id(id).ok().map(|()| id)?)
        }
        ("POST", ["proposals", id, "approve" | "reject"]) => {
            format!("/proposals/{}", validate_id(id).ok().map(|()| id)?)
        }
        ("PUT" | "PATCH", ["nodes", id]) => {
            format!("/nodes/{}", validate_id(id).ok().map(|()| id)?)
        }
        ("POST", ["nodes" | "edges"]) => {
            let body: Value = serde_json::from_slice(request.body.as_ref()?.as_slice()).ok()?;
            let id = body[if path == "nodes" { "id" } else { "from_id" }].as_str()?;
            validate_id(id).ok()?;
            format!("/nodes/{id}")
        }
        _ => return None,
    };
    Some(route)
}

type HttpExchange<'a> = dyn FnMut(
        &Request,
        &Url,
        Option<Instant>,
        bool,
    ) -> std::result::Result<HttpResponse, AttemptFailure>
    + 'a;

pub(super) fn recover_http<T>(
    request: &Request,
    url: &Url,
    credentials: &Credentials,
    mut consume: impl FnMut(&mut HttpResponse) -> std::result::Result<T, AttemptFailure>,
    exchange: &mut HttpExchange<'_>,
) -> std::result::Result<T, CliError> {
    let replay = Replay::for_request(request);
    let mut recovering: Option<Recovery> = None;
    let mut first_ambiguity = None;
    let mut first_ambiguity_is_429 = false;
    let mut last_reason = None;
    loop {
        let started = Instant::now();
        let mut rdf_quota = None;
        let mut unavailable = None;
        let result = exchange(
            request,
            url,
            recovering.as_ref().map(Recovery::deadline),
            recovering.is_some(),
        )
        .and_then(|mut response| {
            // Only read a bounded diagnostic body on a retry. Its HTTP
            // transport already has the existing recovery deadline.
            if first_ambiguity_is_429 {
                rdf_quota = rdf_quota_diagnostic(request, &mut response);
            }
            if recovering.is_some()
                && response.status() == StatusCode::SERVICE_UNAVAILABLE
                && let Some(interruption) = Transient::status(response.status(), response.headers())
            {
                // Hold the final retry's response without consuming the body
                // on attempts that will be retried. Its existing deadline applies.
                unavailable = Some(response);
                return Err(AttemptFailure::Transient(interruption));
            }
            http_result(request, response, credentials)
        })
        .and_then(|mut response| consume(&mut response));
        match result {
            Ok(value) => {
                if let Some((recovery, reason)) = recovering.as_ref().zip(last_reason) {
                    recovery.event(reason, "recovered");
                }
                return Ok(value);
            }
            Err(AttemptFailure::Terminal {
                error,
                retained_revision,
            }) => {
                if retained_revision.is_some() {
                    let recovery = recovering.get_or_insert_with(Recovery::start);
                    if let Some(result) = approval::recover(
                        request,
                        url,
                        credentials,
                        recovery,
                        exchange,
                        approval::Cause::RetainedWork,
                    ) {
                        return consume_observation(result?, &mut consume);
                    }
                }
                let legacy_tail = error.1.is::<LegacyTurnTail>();
                if let Some((recovery, reason)) = recovering.as_ref().zip(last_reason) {
                    recovery.event(
                        reason,
                        if legacy_tail {
                            "recovered"
                        } else {
                            "unresolved"
                        },
                    );
                } else if error.0 != 2 && !legacy_tail {
                    // Code 2 is rejected locally before a wire attempt.
                    let outcome = if error.0 == 3 {
                        "unresolved"
                    } else {
                        "permanent"
                    };
                    recovery_event("http", "protocol", started.elapsed(), outcome);
                }
                return Err(match first_ambiguity {
                    Some((code, first)) if error.1.is::<crate::session::Unavailable>() => {
                        (code, format!("{first}\n{}", error.1).into())
                    }
                    Some(first) => first,
                    None => error,
                });
            }
            Err(AttemptFailure::Transient(error)) => {
                let recovery = recovering.get_or_insert_with(Recovery::start);
                last_reason = Some(error.reason);
                if !error.not_sent && matches!(replay, Replay::PreSendOnly) {
                    if let Some(result) = approval::recover(
                        request,
                        url,
                        credentials,
                        recovery,
                        exchange,
                        approval::Cause::LostReply(error.reason),
                    ) {
                        return consume_observation(result?, &mut consume);
                    }
                    if let Some(route) = observation_route(request) {
                        if !recovery.pause(&error) {
                            return Err(first_ambiguity.unwrap_or(error.error));
                        }
                        let _ = observe_http(request, url, &route, credentials, recovery, exchange);
                    }
                    recovery.event(error.reason, "unresolved");
                    return Err(first_ambiguity.unwrap_or(error.error));
                }
                let mut revision = None;
                let retry = recovery.pause_before_exhaustion(&error, thread::sleep, || {
                    revision = unavailable.as_mut().and_then(unavailable_revision);
                });
                let saved_error = if !matches!(replay, Replay::ReadOnly) && !error.not_sent {
                    if first_ambiguity.is_none() {
                        first_ambiguity_is_429 = error.reason == "http_429";
                    }
                    first_ambiguity.get_or_insert(error.error);
                    None
                } else {
                    Some(error.error)
                };
                if !retry {
                    let (code, diagnostic) = rdf_quota
                        .or(first_ambiguity)
                        .or(saved_error)
                        .expect("interruption has an error");
                    return Err(match revision {
                        Some(revision) => (
                            code,
                            format!(
                                "{diagnostic}\n{}",
                                serde_json::json!({"current_revision":revision})
                            )
                            .into(),
                        ),
                        None => (code, diagnostic),
                    });
                }
            }
        }
    }
}

fn consume_observation<T>(
    value: Value,
    consume: &mut impl FnMut(&mut HttpResponse) -> Result<T, AttemptFailure>,
) -> Result<T, CliError> {
    let mut response = http::Response::new(ureq::Body::builder().data(value.to_string()));
    consume(&mut response).map_err(|error| match error {
        AttemptFailure::Terminal { error, .. } => error,
        AttemptFailure::Transient(error) => error.error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_accepts_delta_seconds_dates_and_saturates() {
        let now = httpdate::parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
        assert_eq!(parse_retry_after(" 3 ", now), Some(Duration::from_secs(3)));
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:42 GMT", now),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            parse_retry_after("999999999999999999999999", now),
            Some(Duration::from_secs(u64::MAX))
        );
        assert_eq!(parse_retry_after("NaN", now), None);
    }
}

#[cfg(test)]
#[path = "retry/scenarios.rs"]
mod scenarios;

#[test]
fn request_hints_distinguish_approval_routes_and_conflict() {
    let preview = Request::new(Method::POST, "/phases/plan/preview", None);
    let conflict = serde_json::json!({"error":"phase plan destination is unavailable"});
    assert!(
        operator_hint(&preview, StatusCode::FORBIDDEN, None)
            .unwrap()
            .contains("phase plan")
    );
    assert!(
        operator_hint(&preview, StatusCode::CONFLICT, Some(&conflict))
            .unwrap()
            .contains("phase append")
    );
    assert!(operator_hint(&preview, StatusCode::CONFLICT, None).is_none());
    let accept = Request::new(
        Method::POST,
        "/tasks/task-fixture/accept",
        Some(br#"{"workflow_digest":"fixture"}"#.to_vec()),
    );
    assert!(
        operator_hint(&accept, StatusCode::FORBIDDEN, None)
            .unwrap()
            .contains("workflow")
    );
    let graph = Request::new(
        Method::POST,
        "/graph/dependencies",
        Some(br#"{"task":"task-fixture","include_completed":false}"#.to_vec()),
    );
    assert!(
        operator_hint(&graph, StatusCode::NOT_FOUND, None)
            .unwrap()
            .contains("--include-completed")
    );
}

#[test]
fn phase_status_not_found_explains_readable_scope_and_task_membership() {
    let status = Request::new(Method::GET, "/phases/release/status", None);
    let hint = operator_hint(&status, StatusCode::NOT_FOUND, None).unwrap();
    for guide in [
        "outside the signer's readable scope",
        "tix credentials binding",
        "tix phase list --json",
        ".items[].id",
        ".items[].path",
        "tix list --phase PHASE --json",
    ] {
        assert!(hint.contains(guide), "{hint}");
    }
    assert!(operator_hint(&status, StatusCode::FORBIDDEN, None).is_none());
}

#[test]
fn dispatch_route_diagnostic_requires_exact_missing_route_and_read() {
    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    let diagnostic = |method, route: &str, message: &str| {
        let request = Request::new(method, route, None);
        let response = http::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(
                ureq::Body::builder().data(
                    serde_json::json!({"error":message})
                        .to_string()
                        .into_bytes(),
                ),
            )
            .unwrap();
        let Some(AttemptFailure::Terminal { error, .. }) =
            http_result(&request, response, &credentials).err()
        else {
            panic!("expected terminal HTTP error");
        };
        error.1.to_string()
    };
    for path in [
        "/workflow/dispatch",
        "/workflow/dispatch/explain",
        "/workflow/dispatch/blocked",
        "/workflow/dispatch/why",
    ] {
        let route = format!("{path}?phase=release&stage=build");
        let missing = diagnostic(Method::GET, &route, "route not found");
        assert!(missing.contains("workflow-role-preview"), "{missing}");
        assert!(missing.contains("tix phase status ID"), "{missing}");
        assert!(
            !diagnostic(Method::GET, &route, "phase not found").contains("workflow-role-preview")
        );
        assert!(
            !diagnostic(Method::POST, &route, "route not found").contains("workflow-role-preview")
        );
    }
    assert!(
        !diagnostic(Method::GET, "/workflow/dispatch/other", "route not found")
            .contains("workflow-role-preview")
    );
}

#[test]
fn conflict_hints_respect_the_command_and_lease_failure() {
    let graph = Request::post("/proposals", serde_json::json!({"kind":"dependency_edit"}));
    let revise = Request::new(
        Method::PATCH,
        "/nodes/demo",
        Some(br#"{"revision":1,"title":"new"}"#.to_vec()),
    );
    let other = Request::post("/proposals", serde_json::json!({"kind":"finding"}));
    assert!(
        operator_hint(&graph, StatusCode::CONFLICT, None)
            .unwrap()
            .contains("Graph suggest")
    );
    assert!(
        operator_hint(&revise, StatusCode::CONFLICT, None)
            .unwrap()
            .contains("Reread the ticket revision")
    );
    assert!(operator_hint(&other, StatusCode::CONFLICT, None).is_none());
    let stale = serde_json::json!({"error":"lease is no longer current"});
    assert!(
        operator_hint(&revise, StatusCode::CONFLICT, Some(&stale))
            .unwrap()
            .contains(".claimant")
    );
}
