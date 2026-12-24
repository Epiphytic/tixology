//! Authenticated project operations for ticket CI.
use std::{
    fs::File,
    io::{self, Read, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use tixology_identity::evidence::checks::{self, Devcontainer, Statement};

use crate::{CliError, Credentials, Method, Request, failure, input_error, response};

type Output<T> = Result<T, CliError>;

#[derive(clap::Subcommand)]
pub(crate) enum Action {
    /// List requests for a ticket or verified run receipts for one request
    List {
        ticket: String,
        request: Option<String>,
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long, default_value_t = 25, value_parser = clap::value_parser!(u64).range(1..=100))]
        limit: u64,
        /// Read every page starting at the supplied cursor
        #[arg(long)]
        all: bool,
    },
    /// Freeze the selected checks for a ticket revision and approved plan
    Request {
        ticket: String,
        #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
        revision: i32,
        #[arg(long)]
        plan_sha256: String,
        #[arg(long = "check", required = true)]
        checks: Vec<String>,
        #[arg(long)]
        operation_key: Option<String>,
    },
    /// Watch a request's listener and check status
    Watch {
        ticket: String,
        request: String,
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout_seconds: u64,
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=60))]
        interval_seconds: u64,
    },
    /// Show project CI queue depth, active leases and listener capacity
    Queue,
    /// Supersede the latest profiled request
    Supersede { ticket: String, request: String },
    /// Cancel an active run
    Cancel {
        ticket: String,
        request: String,
        run: String,
    },
    /// Authorize another attempt after a verified failed run
    Rerun {
        ticket: String,
        request: String,
        run: String,
    },
    /// Show the request or verified run metadata
    Inspect {
        ticket: String,
        request: String,
        run: Option<String>,
    },
    /// Write the stored signed receipt envelope as JSON
    Export {
        ticket: String,
        request: String,
        run: String,
    },
    /// Independently authenticate a receipt against a trusted assignment record
    Verify {
        ticket: String,
        request: String,
        run: String,
        /// Operator-provided assignment metadata, acquired independently of the receipt
        #[arg(long)]
        trust: PathBuf,
    },
    /// Read the server-verified archived output as ordered JSON lines
    Logs {
        ticket: String,
        request: String,
        run: String,
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u64).range(1..=4))]
        limit: u64,
        /// Emit exact chunk bytes without boundaries; redirect to a file
        #[arg(long)]
        raw: bool,
    },
}

struct Connection<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
}

impl Connection<'_> {
    fn exchange(&self, method: Method, path: String, body: Option<Value>) -> Output<Value> {
        let body = body
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(failure)?;
        let request = Request::new(method, path, body);
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let bytes = response(request, url, self.credentials)?
            .body_mut()
            .with_config()
            .limit(2 * 1024 * 1024)
            .read_to_vec()
            .map_err(failure)?;
        serde_json::from_slice(&bytes).map_err(failure)
    }

    fn get(&self, path: String) -> Output<Value> {
        self.exchange(Method::GET, path, None)
    }

    fn post(&self, path: String, body: Value) -> Output<Value> {
        self.exchange(Method::POST, path, Some(body))
    }
}

fn invalid_reply() -> CliError {
    failure("invalid CI response")
}

fn requests(ticket: &str) -> Output<String> {
    crate::validate_id(ticket).map_err(input_error)?;
    Ok(format!("/tasks/{ticket}/ci/requests"))
}

fn request(ticket: &str, request: &str) -> Output<String> {
    crate::validate_id(request).map_err(input_error)?;
    Ok(format!("{}/{request}", requests(ticket)?))
}

fn run(ticket: &str, id: &str, run: &str) -> Output<String> {
    crate::validate_id(run).map_err(input_error)?;
    Ok(format!("{}/runs/{run}", request(ticket, id)?))
}

fn next_cursor(page: &Value, after: u64) -> Output<Option<u64>> {
    match page.get("next_cursor") {
        Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|next| *next > after)
            .map(Some)
            .ok_or_else(invalid_reply),
        None => Err(invalid_reply()),
    }
}

fn pages(
    mut after: u64,
    all: bool,
    mut get: impl FnMut(u64) -> Output<Value>,
    mut consume: impl FnMut(&Value, u64, Option<u64>) -> Output<()>,
) -> Output<()> {
    loop {
        let page = get(after)?;
        let next = next_cursor(&page, after)?;
        consume(&page, after, next)?;
        match next {
            Some(next) if all => after = next,
            _ => return Ok(()),
        }
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Output<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(invalid_reply)
}

fn print(value: &Value) -> Output<()> {
    writeln!(io::stdout().lock(), "{value}").map_err(failure)
}

fn envelope(receipt: &Value) -> Output<&Value> {
    receipt
        .get("envelope")
        .filter(|value| value.is_object())
        .ok_or_else(invalid_reply)
}

fn inspect_run(receipt: Value, status: Value) -> Output<Value> {
    let payload = STANDARD
        .decode(text(envelope(&receipt)?, "payload")?)
        .map_err(|_| invalid_reply())?;
    let statement: Statement = serde_json::from_slice(&payload).map_err(|_| invalid_reply())?;
    let predicate = &statement.predicate;
    if predicate.run_id != text(&receipt, "run_id")?
        || predicate.check.id() != text(&receipt, "check_id")?
        || receipt["attempt"] != predicate.attempt
    {
        return Err(invalid_reply());
    }
    Ok(json!({
        "request_state":text(&status,"state")?,
        "verification":"server_verified",
        "verified_outcome":receipt["verified_outcome"],
        "archive_key_version":receipt["archive_key_version"],
        "run":predicate
    }))
}

fn list(
    connection: &Connection<'_>,
    ticket: &str,
    id: Option<&str>,
    after: u64,
    limit: u64,
    all: bool,
) -> Output<()> {
    let (route, collection) = if let Some(id) = id {
        (format!("{}/runs", request(ticket, id)?), "runs")
    } else {
        (requests(ticket)?, "requests")
    };
    pages(
        after,
        all,
        |offset| connection.get(format!("{route}?after={offset}&limit={limit}")),
        |page, _, _| {
            let mut page = page.clone();
            let entries = page
                .get_mut(collection)
                .and_then(Value::as_array_mut)
                .ok_or_else(invalid_reply)?;
            if let Some(id) = id {
                let dispatch = connection.get(format!("{}/dispatch", request(ticket, id)?))?;
                page["request_state"] = json!(text(&dispatch, "state")?);
            } else {
                for entry in entries {
                    let status = connection.get(format!(
                        "{}/dispatch",
                        request(ticket, text(entry, "request_id")?)?
                    ))?;
                    entry["request_state"] = json!(text(&status, "state")?);
                }
            }
            print(&page)
        },
    )
}

fn watch(connection: &Connection<'_>, route: &str, timeout: u64, interval: u64) -> Output<()> {
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let mut previous = Value::Null;
    loop {
        let current = connection.get(format!("{route}/dispatch"))?;
        if current != previous {
            print(&current)?;
        }
        let state = text(&current, "state")?;
        if matches!(state, "passed" | "superseded") {
            return Ok(());
        }
        let required_failed = current["checks"].as_array().is_some_and(|checks| {
            checks.iter().any(|check| {
                (check["required"] == true || check["required"] == 1)
                    && (check["retry_exhausted"] == true
                        || (matches!(check["state"].as_str(), Some("failed" | "cancelled"))
                            && check["retry_authorized"] != true
                            && check["retry_authorized"] != 1))
            })
        });
        if state == "cancelled" || required_failed {
            return Err(failure("a required CI check did not pass"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(failure("CI watch timed out"));
        }
        previous = current;
        std::thread::sleep(remaining.min(Duration::from_secs(interval)));
    }
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Trust {
    pub(crate) check_id: String,
    request_sha256: String,
    pub(crate) attempt: i32,
    listener_key: String,
    generation: i32,
    image: String,
    devcontainer: Devcontainer,
    issued_at_ms: u64,
    expires_at_ms: u64,
    pub(crate) admitted_at_ms: u64,
    pub(crate) independent_reviewer: bool,
    pub(crate) error_tail_limit: usize,
}

impl Trust {
    pub(crate) fn authenticate<'a>(
        &self,
        request: &checks::Request,
        run_id: &str,
        bytes: &'a [u8],
    ) -> Output<checks::VerifiedRun<'a>> {
        let expected = checks::Assignment {
            request,
            check_id: &self.check_id,
            request_sha256: &self.request_sha256,
            run_id,
            attempt: self.attempt,
            listener_key: &self.listener_key,
            generation: self.generation,
            image: &self.image,
            devcontainer: &self.devcontainer,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            independent_reviewer: self.independent_reviewer,
            error_tail_limit: self.error_tail_limit,
        };
        checks::authenticate_run(bytes, &expected, self.admitted_at_ms)
            .map_err(|_| failure("CI receipt could not be independently authenticated"))
    }
}

fn verify(
    connection: &Connection<'_>,
    ticket: &str,
    id: &str,
    run_id: &str,
    trust: &PathBuf,
) -> Output<()> {
    let trust: Trust = serde_json::from_reader(File::open(trust).map_err(failure)?.take(64 * 1024))
        .map_err(|_| input_error("invalid trusted CI assignment metadata"))?;
    let request: checks::Request = serde_json::from_value(connection.get(request(ticket, id)?)?)
        .map_err(|_| invalid_reply())?;
    if request.ticket != ticket || request.request_id != id || request.project != connection.project
    {
        return Err(invalid_reply());
    }
    let receipt = connection.get(run(ticket, id, run_id)?)?;
    let bytes = serde_json::to_vec(envelope(&receipt)?).map_err(failure)?;
    let verified = trust.authenticate(&request, run_id, &bytes)?;
    print(&json!({"verification":"signature_and_assignment","run":verified.run()}))
}

fn logs(connection: &Connection<'_>, route: &str, after: u64, limit: u64, raw: bool) -> Output<()> {
    pages(
        after,
        true,
        |offset| connection.get(format!("{route}/logs?after={offset}&limit={limit}")),
        |page, offset, next| {
            let chunks = page["chunks"].as_array().ok_or_else(invalid_reply)?;
            let complete = page["complete"].as_bool().ok_or_else(invalid_reply)?;
            if chunks.len() as u64 > limit
                || next.is_some_and(|next| next != offset.saturating_add(chunks.len() as u64))
            {
                return Err(invalid_reply());
            }
            let decoded: Vec<_> = chunks
                .iter()
                .enumerate()
                .map(|(index, chunk)| {
                    if chunk["position"].as_u64() != offset.checked_add(index as u64) {
                        return Err(invalid_reply());
                    }
                    text(chunk, "stream")?;
                    STANDARD
                        .decode(text(chunk, "data")?)
                        .map_err(|_| invalid_reply())
                })
                .collect::<Output<_>>()?;
            for (chunk, bytes) in chunks.iter().zip(decoded) {
                if raw {
                    io::stdout().lock().write_all(&bytes).map_err(failure)?;
                } else {
                    print(chunk)?;
                }
            }
            if !complete && next.is_none() {
                writeln!(
                    io::stderr().lock(),
                    "CI archive is incomplete. Retrieved the available chunks."
                )
                .map_err(failure)?;
            }
            Ok(())
        },
    )
}

impl Action {
    pub(crate) fn run(self, origin: &str, project: &str, credentials: &Credentials) -> Output<()> {
        let connection = Connection {
            origin,
            project,
            credentials,
        };
        match self {
            Self::List {
                ticket,
                request,
                after,
                limit,
                all,
            } => list(&connection, &ticket, request.as_deref(), after, limit, all),
            Self::Request {
                ticket,
                revision,
                plan_sha256,
                checks,
                operation_key,
            } => {
                let mut body =
                    json!({"revision":revision,"plan_sha256":plan_sha256,"check_ids":checks});
                if let Some(key) = operation_key {
                    body["operation_key"] = json!(key);
                }
                print(&connection.post(requests(&ticket)?, body)?)
            }
            Self::Watch {
                ticket,
                request: id,
                timeout_seconds,
                interval_seconds,
            } => watch(
                &connection,
                &request(&ticket, &id)?,
                timeout_seconds,
                interval_seconds,
            ),
            Self::Queue => print(&connection.get("/ci/queue".into())?),
            Self::Supersede {
                ticket,
                request: id,
            } => {
                print(&connection.post(format!("{}/supersede", request(&ticket, &id)?), json!({}))?)
            }
            Self::Cancel {
                ticket,
                request: id,
                run: id_run,
            } => {
                crate::validate_id(&id_run).map_err(input_error)?;
                let path = format!("{}/attempts/{id_run}", request(&ticket, &id)?);
                let current = connection.get(path.clone())?;
                let generation = current["generation"].as_u64().ok_or_else(invalid_reply)?;
                print(&connection.post(path, json!({"generation":generation,"state":"cancelled"}))?)
            }
            Self::Rerun {
                ticket,
                request: id,
                run: id_run,
            } => {
                crate::validate_id(&id_run).map_err(input_error)?;
                print(&connection.post(
                    format!("{}/reruns", request(&ticket, &id)?),
                    json!({"run_id":id_run}),
                )?)
            }
            Self::Inspect {
                ticket,
                request: id,
                run: maybe_run,
            } => {
                let path = request(&ticket, &id)?;
                let status = connection.get(format!("{path}/dispatch"))?;
                if let Some(run_id) = maybe_run {
                    print(&inspect_run(
                        connection.get(run(&ticket, &id, &run_id)?)?,
                        status,
                    )?)
                } else {
                    print(&json!({"request":connection.get(path)?,"dispatch":status}))
                }
            }
            Self::Export {
                ticket,
                request: id,
                run: id_run,
            } => print(envelope(&connection.get(run(&ticket, &id, &id_run)?)?)?),
            Self::Verify {
                ticket,
                request: id,
                run: id_run,
                trust,
            } => verify(&connection, &ticket, &id, &id_run, &trust),
            Self::Logs {
                ticket,
                request: id,
                run: id_run,
                after,
                limit,
                raw,
            } => logs(&connection, &run(&ticket, &id, &id_run)?, after, limit, raw),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ci_pagination_walks_all_pages_and_stops_after_a_requested_single_page() {
        for (all, expected) in [(false, vec![3]), (true, vec![3, 8, 19])] {
            let mut visited = vec![];
            pages(
                3,
                all,
                |cursor| {
                    Ok(json!({"next_cursor": match cursor {
                        3 => Some(8), 8 => Some(19), 19 => None, _ => panic!("unexpected cursor"),
                    }}))
                },
                |_, cursor, _| {
                    visited.push(cursor);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(visited, expected);
        }
    }

    #[test]
    fn ci_pagination_advances_only_on_a_valid_monotonic_cursor() {
        assert_eq!(next_cursor(&json!({"next_cursor":4}), 0).unwrap(), Some(4));
        assert_eq!(next_cursor(&json!({"next_cursor":null}), 4).unwrap(), None);
        for value in [json!(4), json!(3), json!(-1), json!("5")] {
            assert!(next_cursor(&json!({"next_cursor":value}), 4).is_err());
        }
        assert!(next_cursor(&json!({}), 4).is_err());
    }
}
