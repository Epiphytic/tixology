use std::{collections::VecDeque, time::Instant};

use clap::Args;

use super::*;

type Output<T> = std::result::Result<T, CliError>;
type Exchange<'a> = dyn FnMut(Request) -> std::result::Result<Vec<u8>, ReplyError> + 'a;

const LIST_LIMIT: usize = 100;
const LIST_PAGES: usize = 32;
const COMMENT_PAGES: usize = 64;
const COMMENT_PAGE_SIZE: usize = 20;
const COMMENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_SEQUENCE: u64 = 9_007_199_254_740_991;

#[derive(Args)]
pub(crate) struct Comments {
    /// Exact tix ID
    id: String,
    /// Print JSON with .updates, .cursor, and .next_cursor (the default)
    #[arg(long)]
    json: bool,
    /// Start after this numeric sequence, from 0 to 9007199254740991
    #[arg(long, visible_alias = "cursor", default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=MAX_SEQUENCE))]
    after: u64,
    /// Return the newest N updates in sequence order (default N is 1)
    #[arg(long, num_args = 0..=1, default_missing_value = "1", value_name = "N", value_parser = clap::value_parser!(u32).range(1..=100), conflicts_with = "all")]
    latest: Option<u32>,
    /// Select recorded turn updates and skip ordinary comments
    #[arg(long, requires = "latest")]
    turns_only: bool,
    /// Return all updates within the scan bound, or report an error
    #[arg(long)]
    all: bool,
}

impl Comments {
    pub(crate) fn collect(&self) -> bool {
        self.all || self.latest.is_some()
    }

    pub(crate) fn request(&self) -> Result<Request> {
        validate_id(&self.id)?;
        Ok(turns_request(&self.id, self.after))
    }
}

struct ReplyError {
    diagnostic: CliError,
    status: Option<http::StatusCode>,
}

impl From<CliError> for ReplyError {
    fn from(diagnostic: CliError) -> Self {
        let status = diagnostic
            .1
            .downcast_ref::<retry::HttpFailure>()
            .map(|error| error.status);
        Self { diagnostic, status }
    }
}

pub(crate) struct Connection<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
}

impl<'a> Connection<'a> {
    pub(crate) fn new(origin: &'a str, project: &'a str, credentials: &'a Credentials) -> Self {
        Self {
            origin,
            project,
            credentials,
        }
    }

    pub(crate) fn read(self, target: &str, record_access: bool) -> Output<()> {
        self.run(|exchange| read_node(target, record_access, exchange))
    }

    pub(crate) fn phase_status(self, id: &str) -> Output<()> {
        self.run(|exchange| phase_status(id, exchange))
    }

    pub(crate) fn comments(self, args: &Comments) -> Output<()> {
        self.run(|exchange| {
            let output = comment_history(args, exchange)?;
            serde_json::to_vec(&output).map_err(failure)
        })
    }

    fn run(self, operation: impl FnOnce(&mut Exchange<'_>) -> Output<Vec<u8>>) -> Output<()> {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut exchange = |request: Request| {
            if Instant::now() >= deadline {
                return Err(failure("signed page scan timed out").into());
            }
            let url = request
                .url(self.origin, self.project)
                .map_err(input_error)?;
            recover_http(
                &request,
                &url,
                self.credentials,
                http_bytes,
                &mut |request, url, limit, retrying| {
                    let limit = limit.map_or(deadline, |limit| limit.min(deadline));
                    http_exchange(request, url, self.credentials, Some(limit), retrying)
                },
            )
            .map_err(ReplyError::from)
        };
        let bytes = Zeroizing::new(recovery_budget::with_attempt(Some(deadline), |_| {
            operation(&mut exchange)
        })?);
        let mut stdout = io::stdout().lock();
        stdout.write_all(&bytes).map_err(unknown_outcome)?;
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            stdout.write_all(b"\n").map_err(unknown_outcome)?;
        }
        stdout.flush().map_err(unknown_outcome)
    }
}

pub(crate) fn node_request(id: &str) -> Request {
    detail_request(id, false)
}

pub(crate) fn detail_request(id: &str, record_access: bool) -> Request {
    let query = if record_access {
        "?access=foreground"
    } else {
        ""
    };
    Request::new(Method::GET, format!("/nodes/{id}{query}"), None)
}

fn json_reply(bytes: &[u8]) -> Output<Value> {
    serde_json::from_slice(bytes).map_err(|_| failure("invalid signed JSON response"))
}

fn task_path(path: &str) -> bool {
    path.starts_with("/task/") && validate_path(path).is_ok()
}

fn matches_node(record: &Value, id: &str, path: Option<&str>) -> bool {
    record["id"] == id
        && record["tree"] == "task"
        && record["path"].as_str().is_some_and(|actual| {
            task_path(actual) && path.is_none_or(|expected| actual == expected)
        })
}

fn read_node(target: &str, record_access: bool, exchange: &mut Exchange<'_>) -> Output<Vec<u8>> {
    let path = target.starts_with('/').then_some(target);
    let missing = if path.is_some_and(task_path) {
        None
    } else if validate_id(target).is_ok() {
        match exchange(detail_request(target, record_access)) {
            Ok(bytes) => return Ok(bytes),
            Err(error) if error.status == Some(http::StatusCode::NOT_FOUND) => {
                Some(error.diagnostic)
            }
            Err(error) => return Err(error.diagnostic),
        }
    } else if target.len() <= 1017
        && !target.contains('/')
        && task_path(&format!("/task/{target}/"))
    {
        None
    } else {
        return Err(input_error(
            "read requires an exact ID, canonical /task/ path, or task path leaf",
        ));
    };
    let resolved = (|| {
        let Some((id, path)) = find_task(target, path, exchange)? else {
            return Ok(None);
        };
        let body =
            exchange(detail_request(&id, record_access)).map_err(|error| error.diagnostic)?;
        if !matches_node(&json_reply(&body)?, &id, Some(&path)) {
            return Err(failure("tix changed during lookup; retry with an exact ID"));
        }
        Ok(Some(body))
    })();
    match (resolved, missing) {
        (Ok(Some(body)), _) => Ok(body),
        (Ok(None), missing) => Err(missing
            .unwrap_or_else(|| failure("no readable tix matches the task path or leaf"))),
        (Err((code, diagnostic)), Some((_, exact))) => Err((
            code,
            format!("{exact}\nTask path lookup failed. {diagnostic}\nUse an exact tix ID or canonical path.").into(),
        )),
        (Err(error), None) => Err(error),
    }
}

fn find_task(
    target: &str,
    prefix: Option<&str>,
    exchange: &mut Exchange<'_>,
) -> Output<Option<(String, String)>> {
    let incomplete = || failure("task lookup is incomplete; use an exact tix ID");
    let mut cursor = None::<String>;
    let mut total = None;
    let mut seen = 0;
    let mut last = String::new();
    let mut found = None;
    for _ in 0..LIST_PAGES {
        let request = Request::post(
            "/tasks/list",
            json!({"completion":"all", "path":prefix, "limit":LIST_LIMIT, "cursor":cursor}),
        );
        let bytes = exchange(request).map_err(|error| error.diagnostic)?;
        let page = json_reply(&bytes)?;
        let count = page["total"].as_u64().ok_or_else(incomplete)?;
        if count > (LIST_PAGES * LIST_LIMIT) as u64
            || total.replace(count).is_some_and(|prior| prior != count)
        {
            return Err(incomplete());
        }
        let items = page["items"].as_array().ok_or_else(incomplete)?;
        if items.len() > LIST_LIMIT {
            return Err(incomplete());
        }
        for row in items {
            let id = row["id"]
                .as_str()
                .filter(|id| validate_id(id).is_ok())
                .ok_or_else(incomplete)?;
            let path = row["path"]
                .as_str()
                .filter(|path| {
                    task_path(path) && prefix.is_none_or(|prefix| path.starts_with(prefix))
                })
                .ok_or_else(incomplete)?;
            if path <= last.as_str() {
                return Err(incomplete());
            }
            last = path.to_owned();
            seen += 1;
            let leaf = path.trim_end_matches('/').rsplit('/').next();
            if prefix.map_or(leaf == Some(target), |exact| path == exact) {
                if found.is_some() {
                    return Err(failure(
                        "task path leaf is ambiguous; use a canonical path or exact ID",
                    ));
                }
                found = Some((id.to_owned(), path.to_owned()));
            }
        }
        match page.get("next_cursor") {
            Some(Value::Null) if seen == count => return Ok(found),
            Some(Value::String(next))
                if !next.is_empty()
                    && next.len() <= 2048
                    && cursor.as_deref() != Some(next)
                    && !items.is_empty()
                    && seen < count =>
            {
                cursor = Some(next.clone());
            }
            _ => return Err(incomplete()),
        }
    }
    Err(incomplete())
}

fn phase_status(id: &str, exchange: &mut Exchange<'_>) -> Output<Vec<u8>> {
    validate_id(id).map_err(input_error)?;
    let request = Request::new(Method::GET, format!("/phases/{id}/status"), None);
    match exchange(request) {
        Ok(body) => Ok(body),
        Err(error) => {
            if error.status == Some(http::StatusCode::NOT_FOUND)
                && let Ok(bytes) = exchange(node_request(id))
                && let Ok(record) = json_reply(&bytes)
                && matches_node(&record, id, None)
            {
                let (code, diagnostic) = error.diagnostic;
                Err((
                    code,
                    format!(
                        "{diagnostic}\nThis ID resolves to a readable task-tree record. Try tix read {id} or tix graph dependencies --task {id}."
                    ).into(),
                ))
            } else {
                Err(error.diagnostic)
            }
        }
    }
}

pub(super) fn turns_request(id: &str, after: u64) -> Request {
    Request::new(
        Method::GET,
        format!("/tasks/{id}/turns?after={after}"),
        None,
    )
}

fn comment_history(args: &Comments, exchange: &mut Exchange<'_>) -> Output<Value> {
    validate_id(&args.id).map_err(input_error)?;
    if args.after > MAX_SEQUENCE {
        return Err(input_error("after must be a valid comment sequence"));
    }
    if let Some(limit) = args.latest
        && let Some(tail) = comment_tail(args, limit, exchange)?
    {
        return Ok(tail);
    }
    forward_history(args, exchange)
}

fn comment_tail(args: &Comments, limit: u32, exchange: &mut Exchange<'_>) -> Output<Option<Value>> {
    let kind = args.turns_only.then_some("turn_update");
    let filter = if kind.is_some() {
        "&kind=turn_update"
    } else {
        ""
    };
    let mut request = Request::new(
        Method::GET,
        format!(
            "/tasks/{}/turns?latest={limit}&after={}{filter}",
            args.id, args.after
        ),
        None,
    );
    request.legacy_turn_tail_probe = true;
    let bytes = match exchange(request) {
        Ok(bytes) => bytes,
        // Legacy hosts reject any query other than the exact after cursor.
        Err(error) if error.diagnostic.1.is::<retry::LegacyTurnTail>() => return Ok(None),
        Err(error) => return Err(error.diagnostic),
    };
    if bytes.len() > COMMENT_BYTES {
        return Err(failure(
            "latest history exceeds the response limit; request fewer updates",
        ));
    }
    let mut page = json_reply(&bytes)?;
    if page.get("mode").is_none() {
        // Some legacy hosts may ignore new parameters. Re-read all pages
        // from the requested cursor instead of accepting an unmarked page.
        return Ok(None);
    }
    let invalid = || failure("invalid latest turn history response");
    if page["mode"] != "latest"
        || page.get("kind") != Some(&json!(kind))
        || page.get("next_cursor") != Some(&Value::Null)
    {
        return Err(invalid());
    }
    let cursor = page["cursor"]
        .as_u64()
        .filter(|cursor| (args.after..=MAX_SEQUENCE).contains(cursor))
        .ok_or_else(invalid)?;
    let rows = page["updates"].as_array_mut().ok_or_else(invalid)?;
    if rows.len() > limit as usize {
        return Err(invalid());
    }
    let mut last = args.after;
    for row in rows.iter() {
        last = checked_update(row, &args.id, last).ok_or_else(invalid)?;
        if args.turns_only && row["kind"] != "turn_update" {
            return Err(invalid());
        }
    }
    if last > cursor || !args.turns_only && last != cursor {
        return Err(invalid());
    }
    Ok(Some(
        json!({"updates":std::mem::take(rows), "cursor":cursor, "next_cursor":null}),
    ))
}

fn checked_update(row: &Value, id: &str, after: u64) -> Option<u64> {
    (row["task_id"] == id)
        .then(|| row["sequence"].as_u64())
        .flatten()
        .filter(|next| (after + 1..=MAX_SEQUENCE).contains(next))
}

fn forward_history(args: &Comments, exchange: &mut Exchange<'_>) -> Output<Value> {
    let bound = || {
        failure(if args.latest.is_some() {
            "this host does not confirm native latest history and the fallback exceeds the scan bound; upgrade the host or read one page with tix comments ID --after CURSOR"
        } else {
            "comment history exceeds the scan bound; read one page with tix comments ID --after CURSOR"
        })
    };
    let invalid = || failure("invalid comment history page or cursor");
    let mut after = args.after;
    let mut updates = VecDeque::new();
    let mut read_bytes = 0;
    for _ in 0..COMMENT_PAGES {
        let bytes = exchange(turns_request(&args.id, after)).map_err(|error| error.diagnostic)?;
        read_bytes += bytes.len();
        if read_bytes > COMMENT_BYTES {
            return Err(bound());
        }
        let mut page = json_reply(&bytes)?;
        let rows = page["updates"].as_array_mut().ok_or_else(invalid)?;
        if rows.len() > COMMENT_PAGE_SIZE {
            return Err(invalid());
        }
        let mut cursor = after;
        for row in rows.drain(..) {
            cursor = checked_update(&row, &args.id, cursor).ok_or_else(invalid)?;
            if args.turns_only && row["kind"] != "turn_update" {
                continue;
            }
            if args
                .latest
                .is_some_and(|limit| updates.len() == limit as usize)
            {
                updates.pop_front();
            }
            updates.push_back(row);
        }
        if page["cursor"].as_u64() != Some(cursor) {
            return Err(invalid());
        }
        match page.get("next_cursor") {
            Some(Value::Null) => {
                return Ok(json!({"updates":updates, "cursor":cursor, "next_cursor":null}));
            }
            Some(next) if next.as_u64() == Some(cursor) && cursor > after => after = cursor,
            _ => return Err(invalid()),
        }
    }
    Err(bound())
}

#[cfg(test)]
mod tests;
