use std::{
    io, thread,
    time::{Duration, Instant, SystemTime},
};

use serde_json::Value;
use ureq::http::{self, HeaderMap, Method, StatusCode, header::RETRY_AFTER};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    CliError, Credentials, Request, execution_trace::recovery_event, failure, unknown_outcome,
    validate_id,
};

const WINDOW: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
enum Replay {
    ReadOnly,
    Idempotent,
    // Claim-next resumes a caller's live lease. Stop replaying before a lease
    // possibly granted by the first ambiguous attempt could expire.
    WhileLeaseLives(Duration),
    RejectedOnly,
}

impl Replay {
    fn for_request(request: &Request) -> Self {
        let path = request.route.split('?').next().unwrap_or_default();
        if matches!(request.method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Self::ReadOnly;
        }
        if request.method != Method::POST {
            return Self::RejectedOnly;
        }
        let fields = path.strip_prefix('/').unwrap_or_default();
        match fields.split('/').collect::<Vec<_>>().as_slice() {
            ["exports", "jsonld" | "yaml" | "turtle"]
            | ["history", "query"]
            | ["search"]
            | ["secrets", "check" | "status"] => Self::ReadOnly,
            // These endpoints either compare a stored request digest, or
            // renew the same token under the original owner's authority.
            ["tasks", "handoff" | "provision"] | ["tasks", _, "turn" | "heartbeat"] => {
                Self::Idempotent
            }
            ["tasks", "claim-next"] => {
                let seconds = request
                    .body
                    .as_deref()
                    .and_then(|body| serde_json::from_slice::<Value>(body).ok())
                    .and_then(|body| body["lease_seconds"].as_u64())
                    .unwrap_or(60);
                Self::WhileLeaseLives(Duration::from_secs(seconds.min(3600)))
            }
            _ => Self::RejectedOnly,
        }
    }
}

pub(crate) struct Transient {
    pub(crate) reason: &'static str,
    pub(crate) retry_after: Duration,
    pub(crate) rejected: bool,
    pub(crate) error: CliError,
}

impl Transient {
    pub(crate) fn status(status: StatusCode, headers: &HeaderMap) -> Option<Self> {
        let (reason, rejected) = match status.as_u16() {
            408 => ("timeout", true),
            429 => ("http_429", true),
            501 | 505 => return None,
            500..=599 => ("http_5xx", false),
            _ => return None,
        };
        let retry_after = headers
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| parse_retry_after(value, SystemTime::now()))
            .unwrap_or_default();
        let message = format!("HTTP {status}");
        Some(Self {
            reason,
            retry_after,
            rejected,
            error: if status == StatusCode::REQUEST_TIMEOUT {
                failure(message)
            } else {
                unknown_outcome(message)
            },
        })
    }

    pub(crate) fn expired() -> Self {
        Self {
            reason: "timeout",
            retry_after: Duration::ZERO,
            rejected: true,
            error: unknown_outcome("HTTP recovery window expired"),
        }
    }

    pub(crate) fn transport(error: ureq::Error, body: bool) -> Result<Self, CliError> {
        use io::ErrorKind::*;
        use ureq::Error;

        let (reason, rejected) = match &error {
            Error::Timeout(ureq::Timeout::Connect | ureq::Timeout::Resolve) => ("timeout", true),
            Error::Timeout(_) => ("timeout", false),
            Error::ConnectionFailed => ("connect", true),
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
            rejected: !body && rejected,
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
}

impl Recovery {
    pub(crate) fn start() -> Self {
        let started = Instant::now();
        Self {
            started,
            deadline: started + WINDOW,
            consecutive: 0,
        }
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    pub(crate) fn limit(&mut self, deadline: Instant) {
        self.deadline = self.deadline.min(deadline);
    }

    pub(crate) fn event(&self, reason: &'static str, outcome: &'static str) {
        recovery_event("http", reason, self.started.elapsed(), outcome);
    }

    pub(crate) fn pause(&mut self, interruption: &Transient) -> bool {
        let ceiling = 100_u64 << self.consecutive.min(5);
        self.consecutive += 1;
        let mut entropy = [0u8; 2];
        let _ = getrandom::fill(&mut entropy);
        let offset = u64::from(u16::from_ne_bytes(entropy)) % (ceiling / 2);
        let backoff = Duration::from_millis(ceiling / 2 + offset);
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        let latest_delay = remaining.saturating_sub(Duration::from_millis(250));
        if latest_delay.is_zero() || interruption.retry_after > latest_delay {
            self.event(interruption.reason, "unresolved");
            return false;
        }
        let delay = interruption.retry_after.max(backoff.min(latest_delay));
        self.event(interruption.reason, "retry");
        thread::sleep(delay);
        if Instant::now() < self.deadline {
            true
        } else {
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

fn http_result(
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
    let retained_revision = if status == http::StatusCode::CONFLICT {
        body.as_ref()
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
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
    Err(AttemptFailure::Terminal {
        error: failure(format!("HTTP {status}{details}")),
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
            .and_then(|response| http_result(response, credentials))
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

fn retained_update(
    request: &Request,
    url: &Url,
    credentials: &Credentials,
    revision: u64,
    recovery: &mut Recovery,
    exchange: &mut HttpExchange<'_>,
) -> Option<Value> {
    let id = request.route.strip_prefix("/nodes/")?;
    validate_id(id).ok()?;
    if !matches!(request.method, Method::PUT | Method::PATCH) {
        return None;
    }
    let body: Value = serde_json::from_slice(request.body.as_ref()?.as_slice()).ok()?;
    // Only reconcile a complete, un-attributed edit with an exact successor
    // version. An omitted field or a lease/attribution field makes the
    // request's intended result impossible to establish from the snapshot.
    let fields = body.as_object()?;
    let expected = body["expected_version"].as_u64()?.checked_add(1)?;
    let title = body["title"].as_str()?;
    let document = fields.get("document")?;
    if expected <= 1 || fields.len() != 3 {
        return None;
    }
    let project = url.path().strip_prefix("/projects/")?.split('/').next()?;
    let principal = credentials.working_principal(project).ok()?;
    let recorded = observe_http(
        request,
        url,
        &format!("/tasks/{id}/revision/{revision}"),
        credentials,
        recovery,
        exchange,
    )?;
    let archived = &recorded["task"];
    if recorded["revision"] != revision
        || recorded["author"] != principal
        || archived["id"] != id
        || archived["version"] != expected
        || archived["title"] != title
        || &archived["document"] != document
    {
        return None;
    }

    let current = observe_http(
        request,
        url,
        &format!("/nodes/{id}"),
        credentials,
        recovery,
        exchange,
    )?;
    // The revision may be pending, superseded, or filtered. Require the
    // same version and content in the live node; never promote a pending edit.
    if current["id"] != id
        || !current["path"]
            .as_str()
            .is_some_and(|path| path.starts_with("/task/"))
        || current["path"] != archived["path"]
        || current["version"] != expected
        || current["title"] != title
        || &current["document"] != document
    {
        return None;
    }
    Some(current)
}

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
    let mut last_reason = None;
    loop {
        let started = Instant::now();
        let result = exchange(
            request,
            url,
            recovering.as_ref().map(Recovery::deadline),
            recovering.is_some(),
        )
        .and_then(|response| http_result(response, credentials))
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
                if let Some(revision) = retained_revision
                    && matches!(request.method, Method::PUT | Method::PATCH)
                    && request.route.starts_with("/nodes/")
                {
                    let recovery = recovering.get_or_insert_with(Recovery::start);
                    recovery.event("retained_work", "retry");
                    if let Some(value) =
                        retained_update(request, url, credentials, revision, recovery, exchange)
                    {
                        recovery.event("retained_work", "recovered");
                        let mut response =
                            http::Response::new(ureq::Body::builder().data(value.to_string()));
                        return consume(&mut response).map_err(|error| match error {
                            AttemptFailure::Terminal { error, .. } => error,
                            AttemptFailure::Transient(error) => error.error,
                        });
                    }
                    recovery.event("retained_work", "unresolved");
                }
                if let Some((recovery, reason)) = recovering.as_ref().zip(last_reason) {
                    recovery.event(reason, "unresolved");
                }
                return Err(first_ambiguity.unwrap_or(error));
            }
            Err(AttemptFailure::Transient(error)) => {
                let recovery = recovering.get_or_insert_with(Recovery::start);
                last_reason = Some(error.reason);
                if !error.rejected {
                    match replay {
                        Replay::WhileLeaseLives(lease) => {
                            // Leave a second for clock granularity at lease creation.
                            recovery.limit(started + lease.saturating_sub(Duration::from_secs(1)));
                        }
                        Replay::RejectedOnly => {
                            if let Some(route) = observation_route(request) {
                                if !recovery.pause(&error) {
                                    return Err(error.error);
                                }
                                let _ = observe_http(
                                    request,
                                    url,
                                    &route,
                                    credentials,
                                    recovery,
                                    exchange,
                                );
                            }
                            recovery.event(error.reason, "unresolved");
                            return Err(error.error);
                        }
                        Replay::ReadOnly | Replay::Idempotent => {}
                    }
                }
                let retry = recovery.pause(&error);
                let saved_error = if !matches!(replay, Replay::ReadOnly) && !error.rejected {
                    first_ambiguity.get_or_insert(error.error);
                    None
                } else {
                    Some(error.error)
                };
                if !retry {
                    return Err(first_ambiguity
                        .or(saved_error)
                        .expect("interruption has an error"));
                }
            }
        }
    }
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
