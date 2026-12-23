use std::{
    collections::BTreeSet,
    path::PathBuf,
    time::{Duration, Instant},
};

use clap::Args;
use serde_json::{Value, json};

use super::*;

type Output<T> = std::result::Result<T, CliError>;

#[derive(Args)]
pub(crate) struct NewTask {
    /// Exact ID for the new task
    id: String,
    /// Title of the task
    title: String,
    /// Explicit assigned priority, including 0 or 255
    #[arg(long)]
    priority: Option<u8>,
    /// Task document as a JSON object from this file or - for stdin
    #[arg(long, conflicts_with_all = ["description", "criterion"])]
    document: Option<PathBuf>,
    /// Description for a task document
    #[arg(long)]
    description: Option<String>,
    /// Acceptance criterion for a task document. May be repeated.
    #[arg(long)]
    criterion: Vec<String>,
}

#[derive(Args)]
pub(crate) struct Create {
    #[command(flatten)]
    draft: NewTask,
    /// Canonical task path. Defaults to /task/ID/.
    #[arg(long, conflicts_with = "phase")]
    path: Option<String>,
    /// Create the task directly under this existing phase
    #[arg(long)]
    phase: Option<String>,
}

#[derive(Args)]
#[command(
    after_long_help = "The task and requested dependencies commit together. Each edge requires the usual write and read permissions. Use a CLI and server that support --depends-on. Verify with tix graph dependencies --task TASK --depth 1 --include-completed. For a pinned task use tix workflow accept --help."
)]
pub(crate) struct Append {
    /// ID of the existing readable phase
    phase: String,
    #[command(flatten)]
    draft: NewTask,
    /// Exact prerequisite task ID. Repeat for up to 100 distinct prerequisites.
    #[arg(long = "depends-on", value_name = "ID")]
    dependencies: Vec<String>,
}

#[derive(Args)]
pub(crate) struct Accept {
    /// Exact task ID
    id: String,
    /// Replace the previously admitted policy using its fingerprint
    #[arg(long)]
    expected_policy: Option<String>,
}

#[derive(Args)]
pub(crate) struct Priority {
    /// Assigned priority from 0 to 255. The server calculates downstream scores separately.
    value: u8,
    /// Exact task IDs, up to 100
    #[arg(required = true, num_args = 1..)]
    ids: Vec<String>,
}

fn task_path(path: &str) -> Output<()> {
    validate_path(path).map_err(input_error)?;
    if !path.starts_with("/task/") || path == "/task/" {
        return Err(input_error("provide a canonical path below /task/"));
    }
    Ok(())
}

impl NewTask {
    fn request(self, path: String) -> Output<Request> {
        self.request_with_dependencies(path, Vec::new())
    }

    fn request_with_dependencies(self, path: String, dependencies: Vec<String>) -> Output<Request> {
        validate_id(&self.id).map_err(input_error)?;
        task_path(&path)?;
        let mut body = json!({"id":self.id, "path":path, "title":self.title});
        if let Some(priority) = self.priority {
            body["priority"] = json!(priority);
        }
        if let Some(file) = self.document {
            let document: Value = serde_json::from_slice(&read_json(&file).map_err(input_error)?)
                .map_err(input_error)?;
            if !document.is_object() {
                return Err(input_error("task document must be a JSON object"));
            }
            body["document"] = document;
        } else if self.description.is_some() || !self.criterion.is_empty() {
            let mut document = json!({"ticket_schema_version":1,"issue_type":"task"});
            if let Some(description) = self.description {
                document["description"] = json!(description);
            }
            if !self.criterion.is_empty() {
                document["acceptance_criteria"] = json!(self.criterion);
            }
            body["document"] = document;
        }
        if !dependencies.is_empty() {
            body["depends_on"] = json!(dependencies);
        }
        let request = Request::post("/nodes", body);
        if request
            .body
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_BODY)
        {
            return Err(input_error("task request exceeds 64 KiB"));
        }
        Ok(request)
    }
}

impl Accept {
    pub(crate) fn request(self) -> Result<Request> {
        validate_id(&self.id)?;
        let body = self
            .expected_policy
            .map_or_else(|| json!({}), |value| json!({"expected_policy":value}));
        Ok(Request::post(format!("/tasks/{}/accept", self.id), body))
    }
}

struct Exchange<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
    deadline: Instant,
}

impl<'a> Exchange<'a> {
    fn new(origin: &'a str, project: &'a str, credentials: &'a Credentials) -> Self {
        Self {
            origin,
            project,
            credentials,
            deadline: Instant::now() + Duration::from_secs(60),
        }
    }

    fn json(&self, request: Request) -> Output<Value> {
        if Instant::now() >= self.deadline {
            return Err(failure("task command reached its deadline"));
        }
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let bytes = recover_http(
            &request,
            &url,
            self.credentials,
            http_bytes,
            &mut |request, url, limit, retrying| {
                http_exchange(
                    request,
                    url,
                    self.credentials,
                    Some(limit.map_or(self.deadline, |deadline| deadline.min(self.deadline))),
                    retrying,
                )
            },
        )?;
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid signed task response"))
    }

    fn send(&self, request: Request) -> Output<()> {
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        super::send(request, url, self.credentials)
    }
}

pub(crate) fn create(
    args: Create,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Output<()> {
    let exchange = Exchange::new(origin, project, credentials);
    if let Some(phase) = args.phase {
        append_with(&exchange, phase, args.draft, Vec::new())
    } else {
        let path = args
            .path
            .unwrap_or_else(|| format!("/task/{}/", args.draft.id));
        exchange.send(args.draft.request(path)?)
    }
}

pub(crate) fn append(
    args: Append,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Output<()> {
    append_with(
        &Exchange::new(origin, project, credentials),
        args.phase,
        args.draft,
        args.dependencies,
    )
}

fn validate_dependencies(task: &str, dependencies: &[String]) -> Output<()> {
    if dependencies.len() > 100 {
        return Err(input_error("append supports at most 100 dependencies"));
    }
    let mut unique = BTreeSet::new();
    for id in dependencies {
        validate_id(id).map_err(input_error)?;
        if id == task || !unique.insert(id) {
            return Err(input_error(
                "dependencies must be distinct and exclude the appended task",
            ));
        }
    }
    Ok(())
}

fn append_with(
    exchange: &Exchange<'_>,
    phase: String,
    draft: NewTask,
    dependencies: Vec<String>,
) -> Output<()> {
    validate_id(&phase).map_err(input_error)?;
    validate_id(&draft.id).map_err(input_error)?;
    validate_dependencies(&draft.id, &dependencies)?;
    let response = exchange.json(Request::new(Method::GET, format!("/phases/{phase}"), None))?;
    let path = phase_child_path(&response, &phase, &draft.id)?;
    let id = draft.id.clone();
    exchange.send(draft.request_with_dependencies(path, dependencies)?)?;
    if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        let _ = writeln!(
            io::stderr().lock(),
            "Next, use the authorized acceptor profile to run tix accept {id} before claim."
        );
    }
    Ok(())
}

fn phase_child_path(response: &Value, phase: &str, child: &str) -> Output<String> {
    let root = response["path"]
        .as_str()
        .filter(|path| task_path(path).is_ok())
        .filter(|_| response["kind"] == "phase" && response["id"] == phase)
        .ok_or_else(|| failure("signed phase response did not match the requested phase"))?;
    Ok(format!("{root}{child}/"))
}

fn matching_task(record: &Value, id: &str) -> bool {
    record["id"] == id
        && record["tree"] == "task"
        && record["path"]
            .as_str()
            .is_some_and(|path| task_path(path).is_ok())
}

fn bulk_priority(args: Priority, mut send: impl FnMut(Request) -> Output<Value>) -> Output<Value> {
    if args.ids.len() > 100 {
        return Err(input_error(
            "set priority for at most 100 tasks per invocation",
        ));
    }
    let mut seen = BTreeSet::new();
    for id in &args.ids {
        validate_id(id).map_err(input_error)?;
        if !seen.insert(id) {
            return Err(input_error("each exact task ID can appear only once"));
        }
    }
    // Read every version and confirm the current task identity before the first write.
    let mut inputs = Vec::with_capacity(args.ids.len());
    for id in args.ids {
        let current = send(Request::new(Method::GET, format!("/nodes/{id}"), None))?;
        let version = current["version"]
            .as_u64()
            .filter(|version| *version > 0)
            .filter(|_| matching_task(&current, &id))
            .ok_or_else(|| failure("signed node response did not match a versioned task"))?;
        let current_priority = current["priority"]
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .ok_or_else(|| failure("signed task response did not include an assigned priority"))?;
        inputs.push((id, version, current_priority));
    }
    let mut receipts = Vec::with_capacity(inputs.len());
    let mut updated = Vec::new();
    for (id, version, current_priority) in inputs {
        if current_priority == args.value {
            receipts.push(json!({"id":id,"priority":args.value,"version":version,"updated":false}));
            continue;
        }
        let mut request = Request::post(
            format!("/nodes/{id}"),
            json!({
                "expected_version":version,"priority":args.value,
            }),
        );
        request.method = Method::PATCH;
        let reply = send(request).and_then(|reply| {
            if matching_task(&reply, &id)
                && reply["priority"] == args.value
                && reply["version"].as_u64().is_some_and(|next| next > version)
            {
                Ok(reply)
            } else {
                Err(unknown_outcome(
                    "priority response did not confirm the expected update",
                ))
            }
        });
        let reply =
            reply.map_err(|(code, error)| {
                (code, format!(
            "Stopped on {id}. Confirmed updates: {}. No later tasks were written. {error}",
            if updated.is_empty() { "none".into() } else { updated.join(", ") },
        ).into())
            })?;
        receipts
            .push(json!({"id":id,"priority":args.value,"version":reply["version"],"updated":true}));
        updated.push(id);
    }
    Ok(json!({"total":receipts.len(),"items":receipts}))
}

pub(crate) fn priority(
    args: Priority,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Output<()> {
    let exchange = Exchange::new(origin, project, credentials);
    let output = bulk_priority(args, |request| exchange.json(request))?;
    let mut stdout = io::stdout().lock();
    writeln!(&mut stdout, "{output}").map_err(unknown_outcome)?;
    stdout.flush().map_err(unknown_outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, value: u8, version: u64) -> Value {
        json!({"id":id,"path":format!("/task/{id}/"),"tree":"task","priority":value,"version":version})
    }

    #[test]
    fn bulk_reads_each_version_before_writing_and_sends_explicit_zero() {
        let mut calls = 0;
        let result = bulk_priority(
            Priority {
                value: 0,
                ids: vec!["a".into(), "b".into()],
            },
            |request| {
                calls += 1;
                match calls {
                    1 => {
                        assert_eq!(request.method, Method::GET);
                        Ok(record("a", 255, 3))
                    }
                    2 => {
                        assert_eq!(request.method, Method::GET);
                        Ok(record("b", 0, 7))
                    }
                    3 => {
                        assert_eq!(request.method, Method::PATCH);
                        assert_eq!(
                            serde_json::from_slice::<Value>(request.body.as_ref().unwrap())
                                .unwrap(),
                            json!({"expected_version":3,"priority":0})
                        );
                        Ok(record("a", 0, 4))
                    }
                    _ => panic!("unexpected write for unchanged task"),
                }
            },
        )
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(
            result,
            json!({"total":2,"items":[
                {"id":"a","priority":0,"version":4,"updated":true},
                {"id":"b","priority":0,"version":7,"updated":false}
            ]})
        );
    }

    #[test]
    fn bulk_stops_before_writes_on_preflight_failure_and_after_conflict_during_writes() {
        let mut ids = 0;
        let all = || Priority {
            value: 255,
            ids: vec!["one".into(), "two".into(), "three".into()],
        };
        let failed = bulk_priority(all(), |request| {
            assert_eq!(request.method, Method::GET);
            ids += 1;
            if ids == 2 {
                return Err(failure("404"));
            }
            Ok(record("one", 0, 1))
        })
        .unwrap_err();
        assert_eq!(failed.1.to_string(), "404");

        let mut reads = ["one", "two", "three"].into_iter();
        let mut writes = 0;
        let failed = bulk_priority(all(), |request| {
            if request.method == Method::GET {
                return Ok(record(reads.next().unwrap(), 0, 1));
            }
            writes += 1;
            match writes {
                1 => Ok(record("one", 255, 2)),
                2 => Err(failure("409 version conflict")),
                _ => panic!("wrote a later task after failure"),
            }
        })
        .unwrap_err();
        assert_eq!(writes, 2);
        assert!(failed.1.to_string().contains("Confirmed updates: one."));
        assert!(failed.1.to_string().contains("409 version conflict"));
    }

    #[test]
    fn append_dependencies_reject_invalid_duplicate_self_and_excess_ids() {
        for dependencies in [
            vec!["child".into()],
            vec!["bad/id".into()],
            vec!["a".into(), "a".into()],
            vec!["a".into(); 101],
        ] {
            assert!(validate_dependencies("child", &dependencies).is_err());
        }
        assert!(validate_dependencies("child", &["a".into(), "b".into()]).is_ok());
    }

    #[test]
    fn phase_path_is_verified_and_task_create_does_not_serialize_missing_priority() {
        let path = phase_child_path(
            &json!({"id":"floor","kind":"phase","path":"/task/a/floor/"}),
            "floor",
            "child",
        )
        .unwrap();
        assert_eq!(path, "/task/a/floor/child/");
        assert!(
            phase_child_path(
                &json!({"id":"another","kind":"phase","path":"/task/other/"}),
                "floor",
                "child"
            )
            .is_err()
        );
        let draft = |priority| NewTask {
            id: "child".into(),
            title: "New task".into(),
            priority,
            document: None,
            description: Some("Context".into()),
            criterion: vec!["Works".into()],
        };
        for value in [None, Some(0), Some(255)] {
            let req = draft(value).request(path.clone()).unwrap();
            assert_eq!(req.method, Method::POST);
            let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            assert_eq!(
                body.get("priority").and_then(Value::as_u64),
                value.map(u64::from)
            );
            assert_eq!(body["document"]["acceptance_criteria"], json!(["Works"]));
            assert!(body.get("depends_on").is_none());
        }
        let req = draft(None)
            .request_with_dependencies(path, vec!["a".into(), "b".into()])
            .unwrap();
        let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["depends_on"], json!(["a", "b"]));
    }
}
