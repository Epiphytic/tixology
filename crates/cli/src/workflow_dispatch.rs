use super::*;
use clap::{Args, ValueEnum};
use std::time::Instant;
use watch_runtime::{connect_watch_until, read_watch};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum Stage {
    Build,
    Review,
    Integration,
}

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Review => "review",
            Self::Integration => "integration",
        }
    }
}

#[derive(Args)]
pub(super) struct Selection {
    /// Select a stage queue on a workflow-role-preview server (requires --phase)
    #[arg(long, requires = "phase")]
    pub stage: Option<Stage>,
    /// Restrict dispatch to one phase
    #[arg(long, requires = "stage")]
    pub phase: Option<String>,
    /// Restrict dispatch to one task within the phase
    #[arg(long, requires = "stage")]
    pub task: Option<String>,
}

#[derive(Args)]
pub(super) struct ClaimSelection {
    /// Select one workflow queue
    #[arg(long, requires = "phase")]
    pub stage: Option<Stage>,
    /// Allow dispatch to choose among these comma-separated working stages
    #[arg(long, value_delimiter = ',', requires = "phase")]
    pub stages: Vec<Stage>,
    /// Restrict dispatch to one phase
    #[arg(long, requires = "dispatch_stages")]
    pub phase: Option<String>,
    /// Restrict dispatch to one task within the phase
    #[arg(long, requires = "dispatch_stages")]
    pub task: Option<String>,
}

impl ClaimSelection {
    pub(super) fn is_dispatch(&self) -> bool {
        self.stage.is_some() || !self.stages.is_empty()
    }

    fn stages(&self) -> Result<Vec<Stage>> {
        if let Some(stage) = self.stage {
            return Ok(vec![stage]);
        }
        let selected = [Stage::Integration, Stage::Review, Stage::Build]
            .into_iter()
            .filter(|stage| self.stages.contains(stage))
            .collect::<Vec<_>>();
        if selected.is_empty() || selected.len() != self.stages.len() {
            return Err("--stages requires distinct working stages".into());
        }
        Ok(selected)
    }
}

type Output<T> = std::result::Result<T, CliError>;

struct Scope<'a> {
    stage: Stage,
    phase: &'a str,
    task: Option<&'a str>,
}

impl Scope<'_> {
    fn query(&self) -> Result<String> {
        validate_id(self.phase)?;
        let mut query = format!("phase={}&stage={}", self.phase, self.stage.name());
        if let Some(task) = self.task {
            validate_id(task)?;
            query.push_str("&task=");
            query.push_str(task);
        }
        Ok(query)
    }
}

impl Selection {
    pub(super) fn ready(&self) -> Result<Request> {
        let scope = self.scope()?;
        Ok(Request::new(
            Method::GET,
            format!("/workflow/dispatch?{}", scope.query()?),
            None,
        ))
    }

    pub(super) fn explain(&self, view: &str, task: Option<&str>) -> Result<Request> {
        let mut scope = self.scope()?;
        if let Some(task) = task {
            if scope.task.is_some() {
                return Err("use the positional task ID with why".into());
            }
            scope.task = Some(task);
        }
        Ok(Request::new(
            Method::GET,
            format!("/workflow/dispatch/{view}?{}", scope.query()?),
            None,
        ))
    }

    fn scope(&self) -> Result<Scope<'_>> {
        Ok(Scope {
            stage: self.stage.ok_or("set --stage")?,
            phase: self.phase.as_deref().ok_or("set --phase")?,
            task: self.task.as_deref(),
        })
    }
}

pub(super) struct Connection<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
}

impl<'a> Connection<'a> {
    pub(super) fn new(origin: &'a str, project: &'a str, credentials: &'a Credentials) -> Self {
        Self {
            origin,
            project,
            credentials,
        }
    }

    fn request(
        &self,
        request: &Request,
        deadline: Instant,
    ) -> std::result::Result<Value, AttemptFailure> {
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let mut reply = http_exchange(request, &url, self.credentials, Some(deadline), false)?;
        if let Some(error) = retry::Transient::status(reply.status(), reply.headers()) {
            return Err(AttemptFailure::Transient(error));
        }
        let body = http_bytes(&mut reply)?;
        if !reply.status().is_success() {
            return Err(failure(format!(
                "HTTP {}\n{}",
                reply.status(),
                String::from_utf8_lossy(&body)
            ))
            .into());
        }
        Ok(serde_json::from_slice(&body).map_err(unknown_outcome)?)
    }

    fn wait(
        &self,
        scope: &Scope<'_>,
        wait: bool,
        mutation: bool,
        check: impl FnMut(Instant) -> std::result::Result<Option<Value>, AttemptFailure>,
    ) -> Output<Value> {
        let query = scope.query().map_err(input_error)?;
        let watch = Request::new(Method::GET, format!("/watch?{query}"), None);
        let url = watch.url(self.origin, self.project).map_err(input_error)?;
        agent::wait_queue(wait, mutation, check, |deadline| {
            let mut socket = connect_watch_until(&watch, &url, self.credentials, deadline)?;
            Ok(move |deadline, clock| read_watch(&mut socket, deadline, clock))
        })
    }
}

fn valid_cursor(cursor: &str) -> bool {
    cursor.len() <= 90
        && !cursor.is_empty()
        && cursor
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.')
}

pub(super) fn watch(
    stage: Stage,
    phase: &str,
    task: Option<&str>,
    cursor: Option<String>,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Output<()> {
    let scope = Scope { stage, phase, task };
    let query = scope.query().map_err(input_error)?;
    let mut cursor = cursor;
    if cursor.as_deref().is_some_and(|value| !valid_cursor(value)) {
        return Err(input_error("invalid workflow dispatch cursor"));
    }
    let connection = Connection {
        origin,
        project,
        credentials,
    };
    let mut stdout = io::stdout().lock();
    let mut previous_snapshot = None;
    connection.wait(&scope, true, false, |deadline| {
        loop {
            let route = cursor.as_ref().map_or_else(
                || format!("/workflow/dispatch?{query}"),
                |cursor| format!("/workflow/dispatch?{query}&cursor={cursor}"),
            );
            let request = Request::new(Method::GET, route, None);
            let response = connection.request(&request, deadline)?;
            let next = response["cursor"]
                .as_str()
                .filter(|value| valid_cursor(value))
                .ok_or_else(|| failure("invalid workflow dispatch response cursor"))?;
            let more = response["more"] == true;
            let unchanged = cursor.as_deref() == Some(next);
            match response["type"].as_str() {
                Some("snapshot" | "resync_required") if response["tasks"].is_array() && !more => {}
                Some("replay") if response["events"].is_array() && !(more && unchanged) => {
                    if unchanged
                        && response["events"]
                            .as_array()
                            .is_some_and(|list| !list.is_empty())
                    {
                        return Err(failure("workflow dispatch repeated an event page").into());
                    }
                }
                _ => return Err(failure("invalid workflow dispatch page").into()),
            }
            let mut emit = !unchanged || response["type"] != "replay";
            let frame = if response["type"] != "replay" {
                previous_snapshot = Some(snapshot_contents(&response));
                response.clone()
            } else if unchanged {
                // Eligibility can change without a role receipt, such as at an
                // expiry deadline or when a prerequisite changes.
                let snapshot = connection.request(
                    &Request::new(Method::GET, format!("/workflow/dispatch?{query}"), None),
                    deadline,
                )?;
                if snapshot["cursor"] != next {
                    // A journal entry arrived during refresh. Replay it using
                    // the old cursor before moving the watch position.
                    continue;
                }
                let contents = snapshot_contents(&snapshot);
                emit = previous_snapshot.as_ref() != Some(&contents);
                previous_snapshot = Some(contents);
                snapshot
            } else {
                response.clone()
            };
            if emit {
                writeln!(stdout, "{frame}").map_err(failure)?;
                stdout.flush().map_err(failure)?;
            }
            cursor = Some(next.to_owned());
            if !more {
                return Ok(None);
            }
        }
    })?;
    Ok(())
}

fn snapshot_contents(frame: &Value) -> Value {
    json!([frame["tasks"], frame["live"], frame["expiry_alerts"]])
}

pub(super) fn claim(
    selection: &ClaimSelection,
    wait: bool,
    lease_seconds: u64,
    operation_key: Option<&str>,
    provider_and_worker: (Option<&Path>, &worker_selection::Args),
    connection: Connection<'_>,
) -> Output<()> {
    let (provider_observation, worker) = provider_and_worker;
    if env::var_os("TIXOLOGY_TURN_BINDING").is_some() {
        return Err(input_error(
            "workflow dispatch requires its own role signing session",
        ));
    }
    let stages = selection.stages().map_err(input_error)?;
    let scope = Scope {
        stage: stages[0],
        phase: selection
            .phase
            .as_deref()
            .ok_or_else(|| input_error("set --phase"))?,
        task: selection.task.as_deref(),
    };
    let generated;
    let operation_key = if let Some(key) = operation_key {
        validate_id(key).map_err(input_error)?;
        key
    } else {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| failure("random source unavailable"))?;
        generated = hex::encode(nonce);
        &generated
    };
    if !(1..=300).contains(&lease_seconds) {
        return Err(input_error(
            "workflow dispatch requires a lease of 1 to 300 seconds",
        ));
    }
    let mut body = json!({
        "phase": scope.phase, "stage": scope.stage.name(), "task": scope.task,
        "lease_seconds": lease_seconds, "operation_key": operation_key,
    });
    if selection.stage.is_none() {
        body.as_object_mut()
            .expect("claim body is an object")
            .remove("stage");
        body["stages"] = json!(stages.iter().map(|stage| stage.name()).collect::<Vec<_>>());
    }
    if let Some(path) = provider_observation {
        if stages != [Stage::Integration] || scope.task.is_none() {
            return Err(input_error(
                "--provider-observation requires a specific integration task",
            ));
        }
        let source =
            read_bounded_workflow_file(path, "provider observation").map_err(input_error)?;
        body["provider_observation"] =
            serde_json::from_str::<Value>(&source).map_err(input_error)?;
    }
    worker.apply(&mut body);
    let request =
        worker_selection::claim_request("/workflow/dispatch/claim", body).map_err(input_error)?;
    let output = connection
        .wait(&scope, wait, true, |deadline| {
            let response = connection.request(&request, deadline)?;
            Ok((!wait || !response["task_id"].is_null()).then_some(response))
        })
        .map_err(|(status, error)| {
            if status == 3 {
                (
                    status,
                    format!("{error}. Retry with --operation-key {operation_key}").into(),
                )
            } else {
                (status, error)
            }
        })?;
    writeln!(io::stdout().lock(), "{output}").map_err(failure)
}
