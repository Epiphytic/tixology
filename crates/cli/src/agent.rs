use super::*;
use clap::Args;
use http::StatusCode;
use serde::Deserialize;
use std::{path::PathBuf, time::Instant};
use watch_runtime::{Recovery, WatchEvent, connect_watch_until, read_watch};

pub(crate) mod add;
mod current;
pub(crate) mod deferral;
pub(crate) mod release;
pub(crate) mod resolution;
pub(super) use current::AssignmentArgs;
mod exact_claim;
mod execution_brief;
pub(super) const EXECUTION_BRIEF_PROTOCOL: &str = execution_brief::FORMAT;

// The server receipt is final even when its local lease bookkeeping fails.
fn committed_lease_error(_: CliError) -> CliError {
    (3, "the server accepted the task operation, but local lease bookkeeping did not finish. Check the ticket and binding before retrying".into())
}

const QUEUE_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(30);

pub(super) const DETACHED_REVIEW_PROTOCOL: &str = "detached-review-v1";
pub(super) const ATTENDED_RECOVERY_PROTOCOL: &str = "attended-detached-recovery-v1";

#[derive(Subcommand)]
pub(crate) enum QueueCommand {
    /// Run one validation step. Completion does not indicate acceptance or approval.
    Advance {
        id: String,
    },
    List {
        #[arg(long)]
        after: Option<String>,
    },
    Show {
        id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum SubagentCommand {
    /// Provision a subagent signer with scoped grants
    #[command(
        visible_alias = "provision",
        after_long_help = "Retry with the same signer, arguments, and --operation value. Keep the same origin and project."
    )]
    New(NewAgent),
    /// Revoke grants you provisioned to this signer in the selected project
    #[command(
        after_long_help = "For site-wide revocation, use tix authority revoke. To look up a registered worktree's public key, run tix credentials workspace --workspace PATH --origin URL --project ID. Reconcile retained or active work before revoking. This command leaves local credentials intact."
    )]
    Revoke {
        /// Public key of the provisioned signer
        key: String,
    },
}

#[derive(Args)]
pub(crate) struct NewAgent {
    /// Stable retry ID. Generated and printed before provisioning if omitted.
    #[arg(long)]
    operation: Option<String>,
    #[arg(long, requires = "tix")]
    parent: Option<String>,
    /// Direct child ticket object or - for stdin
    #[arg(long, requires = "parent")]
    tix: Option<PathBuf>,
    /// Create the child signer (default)
    #[arg(long)]
    newkey: bool,
    /// Repeat for each action:path, for example claim:/task/jobs/
    #[arg(long)]
    grant: Vec<String>,
    #[arg(long)]
    nogrants: bool,
    /// Write a public signer reference for --identity-file after successful provisioning, replacing any existing file
    #[arg(long)]
    identity_out: Option<PathBuf>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pointer {
    pub(crate) profile: String,
    pub(crate) public_key: String,
}

pub(crate) fn read_pointer(path: &Path) -> std::result::Result<Pointer, CliError> {
    let pointer: Pointer =
        serde_json::from_slice(&read_input(path).map_err(input_error)?).map_err(input_error)?;
    keystore::profile_name(&pointer.profile)?;
    nostr_public_key(&pointer.public_key).map_err(input_error)?;
    Ok(pointer)
}

pub(crate) fn verify_pointer(pointer: &Pointer) -> std::result::Result<(), CliError> {
    pointer_credentials(pointer).map(drop)
}

pub(crate) fn pointer_credentials(pointer: &Pointer) -> std::result::Result<Credentials, CliError> {
    let credentials = Credentials::from_env(Some(&pointer.profile))?;
    let key = credentials.public_key().map_err(input_error)?;
    if key != pointer.public_key {
        return Err(input_error(
            "selected identity does not match the pinned public key",
        ));
    }
    Ok(credentials)
}

type Output<T> = std::result::Result<T, CliError>;

const LINKED_INTAKE: &str = "rdf-neighborhood-v1";

#[derive(Default)]
struct IntakeProtocols {
    linked: bool,
    brief: bool,
}

fn intake_protocols(status: StatusCode, body: &[u8]) -> Output<IntakeProtocols> {
    if status != StatusCode::OK && status != StatusCode::NOT_FOUND {
        return Err(failure(format!("HTTP {status}")));
    }
    let supplied = execution_brief::decode(body).map_err(failure)?;
    if status == StatusCode::NOT_FOUND && supplied["error"] == "route not found" {
        return Ok(IntakeProtocols::default());
    }
    if status != StatusCode::OK || !supplied.is_object() {
        return Err(failure("invalid intake capability response"));
    }
    let supports = |key: &str, protocol: &str| match supplied.get(key) {
        None => Ok(false),
        Some(value) if value.is_string() => Ok(value == protocol),
        _ => Err(failure("invalid intake capability response")),
    };
    Ok(IntakeProtocols {
        linked: supports("linked_intake", LINKED_INTAKE)?,
        brief: supports("execution_brief", EXECUTION_BRIEF_PROTOCOL)?,
    })
}

struct Client<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
}

impl Client<'_> {
    fn query(&self, request: Request) -> Output<Value> {
        self.query_with(request, |bytes| serde_json::from_slice(bytes))
    }

    fn query_with(
        &self,
        request: Request,
        decode: fn(&[u8]) -> serde_json::Result<Value>,
    ) -> Output<Value> {
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let mut res = response(request, url, self.credentials)?;
        let body = Zeroizing::new(res.body_mut().read_to_vec().map_err(unknown_outcome)?);
        decode(&body).map_err(unknown_outcome)
    }

    #[cfg(feature = "workflow-role-preview")]
    fn integration_receipt(&self, request: Request, missing: &str) -> Output<Option<Value>> {
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let as_cli_error = |error| match error {
            AttemptFailure::Terminal { error, .. } => error,
            AttemptFailure::Transient(error) => error.error,
        };
        let mut response = http_exchange(
            &request,
            &url,
            self.credentials,
            Some(Instant::now() + Duration::from_secs(10)),
            false,
        )
        .map_err(as_cli_error)?;
        let status = response.status();
        let body = http_bytes(&mut response).map_err(as_cli_error)?;
        workflow_integration::parse_receipt_lookup(status, &body, missing)
    }

    fn intake_protocols(&self, requested: bool) -> Output<IntakeProtocols> {
        if !requested {
            return Ok(IntakeProtocols::default());
        }
        let request = Request::new(Method::GET, "/tasks/intake-capabilities", None);
        let (status, body) = self.read_response(request)?;
        intake_protocols(status, &body)
    }

    fn read_linked_intake(&self, route: &str) -> Output<Value> {
        let (status, body) = self.read_response(Request::post(route, json!({})))?;
        let result: Value = serde_json::from_slice(&body).map_err(failure)?;
        if status.is_success() {
            return Ok(result);
        }
        if matches!(status.as_u16(), 404 | 409 | 422 | 429 | 503) && result["error"].is_string() {
            return Ok(json!({
                "format":LINKED_INTAKE, "status":status.as_u16(), "error":result["error"]
            }));
        }
        Err(failure(format!("HTTP {status}")))
    }

    fn read_response(&self, request: Request) -> Output<(StatusCode, Vec<u8>)> {
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let as_cli_error = |error| match error {
            AttemptFailure::Terminal { error, .. } => error,
            AttemptFailure::Transient(error) => error.error,
        };
        let mut response = http_exchange(
            &request,
            &url,
            self.credentials,
            Some(Instant::now() + Duration::from_secs(10)),
            false,
        )
        .map_err(as_cli_error)?;
        let status = response.status();
        let body = http_bytes(&mut response).map_err(as_cli_error)?;
        Ok((status, body))
    }

    fn query_until(
        &self,
        request: Request,
        deadline: Instant,
        decode: fn(&[u8]) -> serde_json::Result<Value>,
    ) -> std::result::Result<Value, AttemptFailure> {
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        // The queue owns the retry budget, including its watch reconnects.
        // Use the shared HTTP attempt and response classification here.
        let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
        let res = http_exchange(&request, &url, self.credentials, Some(deadline), false)?;
        let status = res.status();
        if let Some(error) = retry::Transient::status(status, res.headers()) {
            return Err(AttemptFailure::Transient(error));
        }
        if !status.is_success() {
            return Err(failure(format!("HTTP {status}")).into());
        }
        let mut res = res;
        let body = Zeroizing::new(http_bytes(&mut res)?);
        Ok(decode(&body).map_err(unknown_outcome)?)
    }

    fn wait_for(
        &self,
        queue: &str,
        wait: bool,
        mutation: bool,
        check: impl FnMut(Instant) -> std::result::Result<Option<Value>, AttemptFailure>,
    ) -> Output<Value> {
        let watch = Request::new(Method::GET, format!("/watch?queue={queue}"), None);
        let url = watch.url(self.origin, self.project).map_err(input_error)?;
        wait_queue(wait, mutation, check, |deadline| {
            let mut socket = connect_watch_until(&watch, &url, self.credentials, deadline)?;
            Ok(move |deadline, clock| read_watch(&mut socket, deadline, clock))
        })
    }

    fn save_claim_binding(
        &self,
        claim: &mut Value,
        binding: Option<(PathBuf, String)>,
    ) -> Output<()> {
        if let Some((path, owner)) = binding
            && !claim.is_null()
        {
            let ticket = field(&claim["task"], "id")?;
            let reference = field(claim, "claim_id")?;
            let token = field(claim, "token")?;
            let expires = claim["expires_at"]
                .as_i64()
                .ok_or_else(|| failure("missing lease deadline"))?;
            lifecycle::lease(self.origin, self.project, reference, token, &owner, expires)
                .map_err(committed_lease_error)?;
            let mut binding = json!({"project":self.project,"ticket":ticket,"claim":reference});
            if let Some(generation) = claim["generation"].as_str() {
                binding["generation"] = json!(generation);
                binding["origin"] = json!(self.origin);
                binding["signer"] = json!(owner);
            }
            if claim["intake"]["format"] == LINKED_INTAKE {
                binding["intake_format"] = json!(LINKED_INTAKE);
            }
            write_reference(&path, &binding).map_err(committed_lease_error)?;
            claim.as_object_mut().unwrap().remove("token");
        }
        Ok(())
    }

    fn binding_owner(&self, path: Option<PathBuf>) -> Output<Option<(PathBuf, String)>> {
        path.map(|path| {
            self.credentials
                .working_principal(self.project)
                .map(|owner| (path, owner))
                .map_err(input_error)
        })
        .transpose()
    }

    fn finish_claim(&self, claim: &mut Value, brief: bool) -> Output<()> {
        if brief && !claim.is_null() {
            execution_brief::check(
                &claim["execution_brief"],
                self.project,
                field(&claim["task"], "id")?,
                &claim["generation"],
                &claim["revision"],
            )
        } else {
            self.finish_context(claim)
        }
    }

    fn finish_context(&self, claim: &mut Value) -> Output<()> {
        if claim["context"]["next_cursor"].is_null() {
            return validate_optional_groups(&claim["context"]);
        }
        let id = field(&claim["task"], "id")?.to_owned();
        validate_id(&id).map_err(failure)?;
        let linked = claim["intake"]["format"] == LINKED_INTAKE;
        let context_path = if linked { "context/linked" } else { "context" };
        paginate_context(&mut claim["context"], |cursor| {
            self.query(Request::new(
                Method::GET,
                format!("/tasks/{id}/{context_path}?cursor={cursor}"),
                None,
            ))
        })
    }

    fn update_lease(
        &self,
        id: &str,
        token_file: Option<&Path>,
        seconds: Option<u64>,
        revision: Option<u64>,
        suggest_next: bool,
    ) -> Output<()> {
        use sha2::{Digest, Sha256};
        validate_id(id).map_err(input_error)?;
        let binding = env::var_os("TIXOLOGY_TURN_BINDING");
        let from_binding = token_file.is_none()
            && env::var_os("TIXOLOGY_LEASE_TOKEN").is_none()
            && binding.is_some();
        let token = if from_binding {
            let data: Value = serde_json::from_slice(
                &read_input(Path::new(&binding.unwrap())).map_err(input_error)?,
            )
            .map_err(input_error)?;
            if field(&data, "project")? != self.project || field(&data, "ticket")? != id {
                return Err(input_error("turn binding does not match ticket"));
            }
            keystore::load_lease(self.origin, self.project, field(&data, "claim")?)?
                .ok_or_else(|| {
                    input_error(format!(
                        "bound lease is unavailable or expired. Check signed status with `tix status {id}` and verify the claimant and generation against the original turn binding. For a live claim, select the original signer and set TIXOLOGY_TURN_BINDING to the original binding file before launching `tix session run`."
                    ))
                })?
        } else {
            read_token(token_file).map_err(input_error)?
        };
        let token = token.trim();
        let reference = hex::encode(Sha256::digest(token.as_bytes()));
        let action = if seconds.is_some() {
            "heartbeat"
        } else {
            "complete"
        };
        let route = format!("/tasks/{id}/{action}");
        let req = if suggest_next {
            Request::post(
                route,
                json!({"token":token,"revision":revision,"suggest_next":true}),
            )
        } else if let Some(revision) = revision {
            Request::post(route, json!({ "token": token, "revision": revision }))
        } else {
            Request::lease(route, Some(token), seconds).map_err(input_error)?
        };
        execution_trace::task_context(id, Some(&reference), revision);
        if !from_binding && !lifecycle::tracked(self.origin, self.project, &reference)? {
            let url = req.url(self.origin, self.project).map_err(input_error)?;
            return send(req, url, self.credentials);
        }
        let mut result = self.query(req)?;
        if seconds.is_some() {
            let expires = result["expires_at"]
                .as_i64()
                .ok_or_else(|| failure("missing renewed lease deadline"))?;
            lifecycle::lease(
                self.origin,
                self.project,
                &reference,
                token,
                &self
                    .credentials
                    .working_principal(self.project)
                    .map_err(input_error)?,
                expires,
            )
            .map_err(committed_lease_error)?;
            if from_binding {
                result.as_object_mut().unwrap().remove("token");
            }
        } else {
            execution_trace::completion(&result, false);
            secrets_runtime::evict_active(self.origin, self.project, self.credentials);
            lifecycle::retire_lease(self.origin, self.project, &reference)
                .map_err(committed_lease_error)?;
        }
        print_json(&result)
    }

    fn decision(&self, id: &str, decision: &str) -> Output<Value> {
        validate_id(id).map_err(input_error)?;
        self.query(Request::new(
            Method::POST,
            format!("/proposals/{id}/{decision}"),
            None,
        ))
    }

    fn approvals(&self, command: Option<QueueCommand>, wait: bool) -> Output<()> {
        if let Some(QueueCommand::Advance { id }) = &command {
            return print_json(&self.decision(id, "advance")?);
        }
        if let Some(QueueCommand::Show { id }) = &command {
            validate_id(id).map_err(input_error)?;
            return print_json(&self.query(Request::new(
                Method::GET,
                format!("/proposals/{id}"),
                None,
            ))?);
        }
        let interactive = command.is_none() && io::stdin().is_terminal();
        let after = match command {
            Some(QueueCommand::List { after }) => after,
            _ => None,
        };
        if let Some(id) = &after {
            validate_id(id).map_err(input_error)?;
        }
        let mut skipped = std::collections::BTreeSet::new();
        loop {
            let value = self.wait_for("approvals", wait, false, |deadline| {
                let mut cursor = after.clone();
                loop {
                    let route = cursor
                        .as_ref()
                        .map(|id| format!("/proposals?after={id}"))
                        .unwrap_or_else(|| "/proposals".into());
                    let mut v = self.query_until(
                        Request::new(Method::GET, route, None),
                        deadline,
                        |bytes| serde_json::from_slice(bytes),
                    )?;
                    let rows = v["proposals"]
                        .as_array_mut()
                        .ok_or_else(|| failure("invalid approvals response"))?;
                    rows.retain(|r| r["id"].as_str().is_some_and(|id| !skipped.contains(id)));
                    if !rows.is_empty() {
                        return Ok(Some(v));
                    }
                    let Some(next) = v["next"].as_str() else {
                        return Ok((!wait).then_some(v));
                    };
                    validate_id(next).map_err(failure)?;
                    if cursor.as_deref() == Some(next) {
                        return Err(failure("repeated approval cursor").into());
                    }
                    cursor = Some(next.to_owned());
                }
            })?;
            if !interactive {
                return print_json(&value);
            }
            let rows = value["proposals"]
                .as_array()
                .ok_or_else(|| failure("invalid approvals response"))?;
            if rows.is_empty() {
                eprintln!("No pending proposals.");
                return Ok(());
            }
            for row in rows {
                let id = field(row, "id")?;
                println!("Proposal {id} from {}", field(row, "proposer")?);
                println!(
                    "Current\n{}",
                    serde_json::to_string_pretty(&row["before"]).map_err(failure)?
                );
                println!(
                    "Proposed\n{}",
                    serde_json::to_string_pretty(&row["change"]).map_err(failure)?
                );
                eprint!("[a]pprove  [r]eject  [s]kip  [q]uit > ");
                io::stderr().flush().map_err(failure)?;
                let mut choice = String::new();
                if io::stdin().read_line(&mut choice).map_err(failure)? == 0 {
                    return Ok(());
                }
                match choice.trim() {
                    "a" => print_json(&self.decision(id, "approve")?)?,
                    "r" => print_json(&self.decision(id, "reject")?)?,
                    "q" => return Ok(()),
                    _ => {
                        skipped.insert(id.to_owned());
                    }
                }
            }
            if !wait && value["next"].is_null() {
                return Ok(());
            }
        }
    }
}

fn refresh_queue(
    subscription: &mut Recovery,
    mutation: bool,
    check: &mut impl FnMut(Instant) -> std::result::Result<Option<Value>, AttemptFailure>,
) -> Output<Option<Value>> {
    // An empty snapshot cannot settle a socket outage. Keep its deadline
    // across attempts while allowing a result to resolve the wait.
    let mut refresh = Recovery::new("http");
    let socket_outage = subscription.active_deadline().is_some();
    let recovery = if socket_outage {
        subscription
    } else {
        &mut refresh
    };
    loop {
        let started = Instant::now();
        let deadline = recovery.deadline(started);
        match check(deadline) {
            Ok(result) => {
                recovery.ensure_time()?;
                if Instant::now() >= deadline {
                    return Err(unknown_outcome("queue refresh deadline expired"));
                }
                if !socket_outage || result.is_some() {
                    recovery.recovered();
                }
                return Ok(result);
            }
            Err(AttemptFailure::Terminal { error, .. }) => {
                let outcome = if error.0 == 3 {
                    "uncertain"
                } else {
                    "permanent"
                };
                return recovery
                    .terminal(started, "refresh", error, outcome)
                    .map(|()| None);
            }
            Err(AttemptFailure::Transient(error)) => {
                if mutation && !error.not_sent {
                    return recovery
                        .terminal(started, error.reason, error.error, "unresolved")
                        .map(|()| None);
                }
                recovery.back_off(started, error.reason, error.error, error.retry_after)?;
            }
        }
    }
}

pub(super) fn wait_queue<R>(
    wait: bool,
    mutation: bool,
    mut check: impl FnMut(Instant) -> std::result::Result<Option<Value>, AttemptFailure>,
    mut subscribe: impl FnMut(Instant) -> std::result::Result<R, AttemptFailure>,
) -> Output<Value>
where
    R: FnMut(Option<Instant>, Clock) -> Output<WatchEvent>,
{
    let mut subscription = Recovery::new("watch");
    'subscribe: loop {
        if let Some(value) = refresh_queue(&mut subscription, mutation, &mut check)? {
            return Ok(value);
        }
        if !wait {
            return Ok(Value::Null);
        }
        let started = Instant::now();
        let mut read = match subscribe(subscription.deadline(started)) {
            Ok(read) => read,
            Err(error) => {
                subscription.handshake(started, error)?;
                continue;
            }
        };
        let mut clock = Clock::start();
        // Close the race between the initial snapshot and subscription.
        loop {
            if let Some(value) = refresh_queue(&mut subscription, mutation, &mut check)? {
                return Ok(value);
            }
            let snapshot_at = Instant::now() + QUEUE_SNAPSHOT_INTERVAL;
            let mut probation = subscription.probation();
            loop {
                match read(
                    subscription.receive_deadline(Some(probation.unwrap_or(snapshot_at))),
                    clock,
                ) {
                    Ok(WatchEvent::Text(_)) => {
                        subscription.ensure_time()?;
                        subscription.recovered();
                        clock = Clock::start();
                        break;
                    }
                    Ok(WatchEvent::Idle) if probation.is_none() => {
                        subscription.ensure_time()?;
                        break;
                    }
                    Ok(WatchEvent::Activity) => {}
                    Ok(WatchEvent::Idle) => {
                        subscription.ensure_time()?;
                        subscription.recovered();
                        probation = None;
                    }
                    result => {
                        let error = result
                            .err()
                            .unwrap_or_else(|| unknown_outcome("queue subscription closed"));
                        drop(read);
                        subscription.retry(Instant::now(), "disconnected", error)?;
                        continue 'subscribe;
                    }
                }
            }
        }
    }
}

fn field<'a>(v: &'a Value, name: &str) -> Output<&'a str> {
    v[name]
        .as_str()
        .ok_or_else(|| input_error(format!("missing string field {name}")))
}

fn print_json(value: &Value) -> Output<()> {
    writeln!(io::stdout().lock(), "{value}").map_err(failure)
}

pub(crate) fn dispatch(
    command: Command,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Output<Option<Command>> {
    let c = Client {
        origin,
        project,
        credentials,
    };
    match command {
        Command::Resolve(args) => resolution::resolve(&c, args)?,
        Command::Release(args) => release::run(&c, args)?,
        Command::Defer(args) => deferral::defer(&c, args)?,
        Command::Undefer(args) => deferral::undefer(&c, args)?,
        Command::Resolution { id } => resolution::read(&c, &id)?,
        Command::Add(args) => add::run(&c, args)?,
        Command::Context(args) => print_json(&current::view(&c, args, true)?)?,
        Command::Current(args) => print_json(&current::view(&c, args, false)?)?,
        #[cfg(feature = "workflow-role-preview")]
        Command::Workflow(WorkflowCommand::Integration(integration)) => {
            let result = integration.run(
                origin,
                project,
                credentials,
                |lookup, missing| c.integration_receipt(lookup, missing),
                |request| c.query(request),
            )?;
            print_json(&result)?;
        }
        Command::Workflow(WorkflowCommand::Review(review)) => {
            let request = review.request(|fetch| c.query(fetch))?;
            print_json(&c.query(request)?)?;
        }
        Command::Ticket(cmd) => {
            print_json(&c.query(cmd.request(origin, project).map_err(input_error)?)?)?
        }
        Command::Reference(cmd) => {
            print_json(&c.query(cmd.request(origin, project).map_err(input_error)?)?)?
        }
        Command::Heartbeat {
            id,
            token_file,
            lease_seconds,
        } => c.update_lease(&id, token_file.as_deref(), Some(lease_seconds), None, false)?,
        Command::Complete {
            id,
            token_file,
            revision,
            suggest_next,
        } => c.update_lease(&id, token_file.as_deref(), None, revision, suggest_next)?,
        Command::Approvals { command, wait } => c.approvals(command, wait)?,
        Command::Approve { id } => print_json(&c.decision(&id, "approve")?)?,
        Command::Reject { id } => print_json(&c.decision(&id, "reject")?)?,
        Command::ClaimExact {
            operation,
            state_dir,
            execution_brief,
        } => {
            print_json(&exact_claim::bind(
                &c,
                &operation,
                &state_dir,
                execution_brief,
            )?)?;
        }
        Command::Claim(args) if args.execution_brief || args.turn_binding.is_some() => {
            let crate::ClaimArgs {
                id,
                force,
                lease_seconds,
                execution_brief,
                turn_binding,
                worker,
            } = *args;
            if env::var_os("TIXOLOGY_TURN_BINDING").is_some() {
                return Err(input_error(
                    "use the existing turn binding for a read-only claim view",
                ));
            }
            validate_id(&id).map_err(input_error)?;
            let route = format!("/tasks/{id}/{}", if force { "force" } else { "claim" });
            let brief = c.intake_protocols(execution_brief)?.brief;
            let binding = c.binding_owner(turn_binding)?;
            let mut claim = c.query_with(
                claim_request(&route, lease_seconds, brief, false, &worker)?,
                claim_decoder(brief),
            )?;
            execution_trace::claim(&claim);
            c.save_claim_binding(&mut claim, binding)?;
            c.finish_claim(&mut claim, brief)?;
            print_json(&claim)?;
        }
        Command::ClaimNext(args) => {
            let crate::ClaimNextArgs {
                wait,
                lease_seconds,
                turn_binding,
                capabilities: _,
                admission_operation,
                linked_intake,
                execution_brief,
                worker,
                ..
            } = *args;
            if let Some(path) = env::var_os("TIXOLOGY_TURN_BINDING") {
                if admission_operation.is_some() || worker.options().is_some() {
                    return Err(input_error(
                        "worker selection cannot change an existing turn binding",
                    ));
                }
                if turn_binding.is_some() || path == "-" || path.is_empty() {
                    return Err(input_error(
                        "use the existing turn binding for a read-only claim view",
                    ));
                }
                let binding: Value =
                    serde_json::from_slice(&read_json(Path::new(&path)).map_err(input_error)?)
                        .map_err(input_error)?;
                let principal = credentials
                    .working_principal(project)
                    .map_err(input_error)?;
                let linked = linked_intake || binding["intake_format"] == LINKED_INTAKE;
                let supported = c.intake_protocols(linked || execution_brief)?;
                if execution_brief && !supported.brief {
                    validate_execution_binding(&binding, origin, project, &principal)?;
                    print_json(&json!({"view":"legacy"}))?;
                    return Ok(None);
                }
                let claim = if execution_brief {
                    read_bound_execution_brief(&c, &binding, &principal)?
                } else {
                    read_bound_claim(
                        &binding,
                        origin,
                        project,
                        &principal,
                        linked && supported.linked,
                        |method, route| {
                            if method == Method::POST {
                                c.read_linked_intake(route)
                            } else {
                                c.query(Request::new(method, route, None))
                            }
                        },
                    )?
                };
                execution_trace::task_context(
                    field(&claim["task"], "id")?,
                    claim["claim_id"].as_str(),
                    claim["revision"].as_u64(),
                );
                print_json(&claim)?;
                return Ok(None);
            }
            let supported = c.intake_protocols(linked_intake || execution_brief)?;
            let brief = execution_brief && supported.brief;
            let linked = !brief && (linked_intake || execution_brief) && supported.linked;
            let binding = c.binding_owner(turn_binding)?;
            let route = match admission_operation {
                Some(operation) => {
                    let valid = operation.split_once('-').is_some_and(|(expiry, nonce)| {
                        expiry.len() <= 19
                            && expiry.parse::<u64>().is_ok()
                            && nonce.len() == 32
                            && nonce
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    });
                    if !valid {
                        return Err(input_error("invalid admission operation"));
                    }
                    format!("/tasks/claim-admission/{operation}/acquire")
                }
                None => "/tasks/claim-next".into(),
            };
            let mut claim = c.wait_for("tasks", wait, true, |deadline| {
                let request = claim_request(&route, lease_seconds, brief, linked, &worker)?;
                let value = c.query_until(request, deadline, claim_decoder(brief))?;
                Ok((!value.is_null()).then_some(value))
            })?;
            execution_trace::claim(&claim);
            c.save_claim_binding(&mut claim, binding)?;
            c.finish_claim(&mut claim, brief)?;
            print_json(&claim)?;
        }
        Command::TurnUpdate { .. } => {
            let input: Value =
                serde_json::from_slice(&read_json(Path::new("-")).map_err(input_error)?)
                    .map_err(input_error)?;
            if field(&input, "project")? != project {
                return Err(input_error("hook binding belongs to another project"));
            }
            let id = field(&input, "ticket")?.to_owned();
            validate_id(&id).map_err(input_error)?;
            let reference = field(&input, "claim")?.to_owned();
            let completed = input["state"] == "completed";
            let detached = input["protocol"] == DETACHED_REVIEW_PROTOCOL;
            let release_match = detached.then(|| {
                [
                    "generation",
                    "revision",
                    "operation_id",
                    "artifact_head",
                    "next_owner",
                ]
                .map(|field| (field, input[field].clone()))
            });
            let attended = input.get("recovery_approval").is_some();
            let recovery_owner = if attended {
                if !detached || input["action"] != "submit" {
                    return Err(input_error(
                        "attended recovery only supports detached submission",
                    ));
                }
                let path = env::var_os("TIXOLOGY_TURN_BINDING")
                    .filter(|path| Path::new(path).is_absolute())
                    .ok_or_else(|| {
                        input_error("attended recovery requires the original turn binding")
                    })?;
                let bound: Value =
                    serde_json::from_slice(&read_json(Path::new(&path)).map_err(input_error)?)
                        .map_err(input_error)?;
                let owner = credentials.public_key().map_err(input_error)?;
                if bound["origin"] != origin
                    || bound["signer"] != owner
                    || ["project", "ticket", "claim", "generation"]
                        .iter()
                        .any(|key| bound[*key] != input[*key] || bound[*key].as_str().is_none())
                {
                    return Err(input_error(
                        "attended recovery differs from the original signing scope",
                    ));
                }
                Some(owner)
            } else {
                None
            };
            let release_state = if input["action"] == "hold" {
                "held"
            } else {
                "awaiting_review"
            };
            execution_trace::task_context(&id, Some(&reference), input["revision"].as_u64());
            let approval = if let Some(owner) = &recovery_owner {
                use sha2::{Digest, Sha256};

                let operation = field(&input, "recovery_approval")?;
                validate_id(operation).map_err(input_error)?;
                let route = format!("/tasks/{id}/detached-review/recovery-approval/{operation}");
                let approval = c.query(Request::new(Method::GET, route, None))?;
                let evidence_sha256 = format!(
                    "{:x}",
                    Sha256::digest(field(&input, "evidence")?.as_bytes())
                );
                if approval["operation_id"] != operation
                    || approval["task_id"] != id
                    || approval["project"] != project
                    || approval["owner"] != *owner
                    || approval["claim_id"] != reference
                    || approval["evidence_sha256"] != evidence_sha256
                    || ["generation", "revision", "artifact_head"]
                        .iter()
                        .any(|key| approval[*key] != input[*key])
                {
                    return Err(input_error(
                        "signed recovery approval differs from the exact handoff",
                    ));
                }
                Some(approval)
            } else {
                None
            };
            let token = if attended {
                session::recovery_lease(origin, project, &reference, credentials, false)?
            } else {
                keystore::load_lease(origin, project, &reference)?
            };
            let result = c.query(turn_update_request(
                &id,
                input,
                token.as_deref().cloned().unwrap_or_default(),
            )?)?;
            if let Some(expected) = release_match {
                if result["released"] != true
                    || result["task_id"] != id
                    || result["claim_id"] != reference
                    || result["state"] != release_state
                    || recovery_owner
                        .as_ref()
                        .is_some_and(|owner| result["owner"] != *owner)
                    || approval
                        .as_ref()
                        .is_some_and(|approval| result["recovery_approval"] != *approval)
                    || expected
                        .iter()
                        .any(|(field, value)| result[*field] != *value)
                {
                    return Err(unknown_outcome(
                        "detached handoff receipt does not match request",
                    ));
                }
                secrets_runtime::evict_active(origin, project, credentials);
                if attended {
                    session::recovery_lease(origin, project, &reference, credentials, true)
                        .map_err(committed_lease_error)?;
                } else {
                    lifecycle::retire_lease(origin, project, &reference)
                        .map_err(committed_lease_error)?;
                }
            } else if completed {
                execution_trace::completion(&result, true);
                secrets_runtime::evict_active(origin, project, credentials);
                lifecycle::retire_lease(origin, project, &reference)
                    .map_err(committed_lease_error)?;
            }
            print_json(&result)?;
        }
        Command::Subagent(SubagentCommand::Revoke { key }) => {
            nostr_public_key(&key).map_err(input_error)?;
            print_json(&c.query(Request::new(
                Method::POST,
                format!("/tasks/provision/{key}/revoke"),
                None,
            ))?)?;
        }
        Command::Subagent(SubagentCommand::New(args)) => provision(&c, args)?,
        other => return Ok(Some(other)),
    }
    Ok(None)
}

const OPTIONAL_CONTEXT_GROUPS: [&str; 2] = ["external_references", "schema"];
const MAX_CONTEXT_PAGES: usize = 4096;

fn validate_optional_groups(page: &Value) -> Output<()> {
    for group in OPTIONAL_CONTEXT_GROUPS {
        if page.get(group).is_some_and(|items| !items.is_array()) {
            return Err(failure("invalid context page"));
        }
    }
    Ok(())
}

fn paginate_context(
    context: &mut Value,
    mut next_page: impl FnMut(&str) -> Output<Value>,
) -> Output<()> {
    validate_optional_groups(context)?;
    let mut seen = std::collections::BTreeSet::new();
    while !context["next_cursor"].is_null() {
        // The initial page counts too. Fresh cursors must not allow unbounded reads.
        if seen.len() >= MAX_CONTEXT_PAGES - 1 {
            return Err(failure("context page limit reached"));
        }
        let cursor = field(context, "next_cursor")?;
        if cursor.is_empty()
            || !cursor
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
            || !seen.insert(cursor.to_owned())
        {
            return Err(failure("invalid or repeated context cursor"));
        }
        let mut page = next_page(cursor)?;
        validate_optional_groups(&page)?;
        for group in OPTIONAL_CONTEXT_GROUPS {
            if page.get(group).is_some() && context.get(group).is_none() {
                context[group] = json!([]);
            }
        }
        for group in [
            "project_ontologies",
            "specifications",
            "rules",
            "decisions",
            "notes",
            "effective_grants",
        ]
        .into_iter()
        .chain(OPTIONAL_CONTEXT_GROUPS)
        {
            if let Some(items) = page[group].as_array_mut() {
                let prior = context[group]
                    .as_array_mut()
                    .ok_or_else(|| failure("invalid context page"))?;
                prior.append(items);
            }
        }
        context["next_cursor"] = page["next_cursor"].take();
    }
    Ok(())
}

fn claim_request(
    route: &str,
    lease_seconds: u64,
    brief: bool,
    linked: bool,
    worker: &worker_selection::Args,
) -> Output<Request> {
    let mut body = json!({"lease_seconds":lease_seconds});
    if brief {
        body["execution_brief"] = json!(EXECUTION_BRIEF_PROTOCOL);
    } else if linked {
        body["linked_intake"] = json!(true);
    }
    worker.apply(&mut body);
    worker_selection::claim_request(route, body).map_err(input_error)
}

fn claim_decoder(brief: bool) -> fn(&[u8]) -> serde_json::Result<Value> {
    if brief {
        execution_brief::decode
    } else {
        |bytes| serde_json::from_slice(bytes)
    }
}

pub(super) fn validate_execution_binding(
    binding: &Value,
    origin: &str,
    project: &str,
    signer: &str,
) -> Output<()> {
    let ticket = field(binding, "ticket")?;
    validate_id(ticket).map_err(input_error)?;
    if binding["project"] != project
        || binding["origin"] != origin
        || binding["signer"] != signer
        || ["claim", "generation"].iter().any(|key| {
            binding[*key].as_str().is_none_or(|value| {
                value.len() != 64
                    || !value
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            })
        })
    {
        return Err(input_error(
            "turn binding does not match this signing scope",
        ));
    }
    Ok(())
}

fn read_bound_execution_brief(client: &Client<'_>, binding: &Value, signer: &str) -> Output<Value> {
    validate_execution_binding(binding, client.origin, client.project, signer)?;
    let ticket = field(binding, "ticket")?;
    let envelope = client.query_with(
        Request::new(
            Method::GET,
            format!("/tasks/{ticket}/execution-brief"),
            None,
        ),
        execution_brief::decode,
    )?;
    let revision = &envelope["payload"]["revision"];
    execution_brief::check(
        &envelope,
        client.project,
        ticket,
        &binding["generation"],
        revision,
    )?;
    Ok(json!({
        "view":"bound", "task":{"id":ticket}, "claim_id":binding["claim"],
        "generation":binding["generation"], "revision":revision, "resumed":true,
        "execution_brief":envelope,
    }))
}

fn read_bound_claim(
    binding: &Value,
    origin: &str,
    project: &str,
    principal: &str,
    linked: bool,
    mut read: impl FnMut(Method, &str) -> Output<Value>,
) -> Output<Value> {
    let ticket = field(binding, "ticket")?;
    let claim = field(binding, "claim")?;
    validate_id(ticket).map_err(input_error)?;
    let sha256 =
        |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
    if binding["project"] != project
        || !sha256(claim)
        || binding.get("origin").is_some_and(|value| value != origin)
        || binding
            .get("signer")
            .is_some_and(|value| value != principal)
    {
        return Err(input_error(
            "turn binding does not match this signing scope",
        ));
    }

    let status_route = format!("/tasks/{ticket}/status");
    let check_status = |status: &Value| -> Output<(String, i64)> {
        let generation = field(status, "generation")?;
        if status["id"] != ticket
            || status["status"] != "claimed"
            || status["claimant"] != principal
            || !sha256(generation)
            || binding
                .get("generation")
                .is_some_and(|value| value != generation)
        {
            return Err(input_error("turn binding is no longer the current claim"));
        }
        let expires = status["expires_at"]
            .as_i64()
            .ok_or_else(|| failure("missing lease deadline"))?;
        Ok((generation.to_owned(), expires))
    };
    let (generation, _) = check_status(&read(Method::GET, &status_route)?)?;
    let context_path = if linked { "context/linked" } else { "context" };
    let intake_path = if linked { "intake/linked" } else { "intake" };
    let context_route = format!("/tasks/{ticket}/{context_path}");
    let intake_route = format!("/tasks/{ticket}/{intake_path}");
    let mut context = read(Method::GET, &context_route)?;
    let revision = context["revision"]
        .as_u64()
        .filter(|value| *value > 0)
        .ok_or_else(|| failure("missing bound work revision"))?;
    let scope = field(&context, "scope_digest")?.to_owned();
    let check_page = |page: &Value, intake: bool| {
        if page["project"] != project
            || page["revision"] != revision
            || page["scope_digest"] != scope
            || (intake && (page["ticket"] != ticket || page["claim_id"] != claim))
        {
            return Err(input_error(
                "claim or scope changed during signed context reads",
            ));
        }
        if page.get("next_cursor").is_none() {
            return Err(failure("missing context pagination metadata"));
        }
        Ok(())
    };
    check_page(&context, false)?;

    let mut intake = read(
        if linked { Method::POST } else { Method::GET },
        &intake_route,
    )?;
    if linked {
        let optional_error = matches!(intake["status"].as_u64(), Some(404 | 409 | 422 | 429 | 503))
            && intake["error"].is_string();
        if intake["format"] != LINKED_INTAKE
            || (!optional_error
                && (intake["project"] != project
                    || intake["ticket"] != ticket
                    || intake["claim_id"] != claim
                    || intake["generation"] != generation
                    || intake["revision"] != revision
                    || !intake["neighborhood"].is_object()))
        {
            return Err(input_error("claim changed during signed linked intake"));
        }
    } else {
        check_page(&intake, true)?;
    }

    let task = read(Method::GET, &format!("/nodes/{ticket}"))?;
    if task["id"] != ticket {
        return Err(failure("unexpected task in signed read"));
    }
    paginate_context(&mut context, |cursor| {
        let page = read(Method::GET, &format!("{context_route}?cursor={cursor}"))?;
        check_page(&page, false)?;
        Ok(page)
    })?;
    if linked {
        check_page(&read(Method::GET, &context_route)?, false)?;
    } else {
        paginate_context(&mut intake, |cursor| {
            let page = read(Method::GET, &format!("{intake_route}?cursor={cursor}"))?;
            check_page(&page, true)?;
            Ok(page)
        })?;
        check_page(&read(Method::GET, &intake_route)?, true)?;
    }
    let (latest_generation, expires) = check_status(&read(Method::GET, &status_route)?)?;
    if latest_generation != generation {
        return Err(input_error("claim changed during signed context reads"));
    }
    Ok(json!({
        "task":task,"claim_id":claim,"generation":generation,"expires_at":expires,
        "revision":revision,"pending_revision":context["pending_revision"],
        "view":"bound","context":context,"intake":intake,"intake_route":intake_route,
        "notice":"Read-only view of the current turn binding."
    }))
}

fn turn_update_request(id: &str, mut input: Value, token: String) -> Output<Request> {
    let fields = input
        .as_object_mut()
        .ok_or_else(|| input_error("expected turn update object"))?;
    fields.remove("project");
    fields.remove("ticket");
    fields.remove("origin");
    fields.remove("signer");
    fields.insert("token".into(), Value::String(token));
    if let Some(protocol) = fields.remove("protocol") {
        if protocol != DETACHED_REVIEW_PROTOCOL {
            return Err(input_error("unsupported hook handoff protocol"));
        }
        let action = match fields.remove("action").as_ref().and_then(Value::as_str) {
            Some("submit") => "submit",
            Some("hold") => "hold",
            _ => return Err(input_error("invalid detached hook handoff action")),
        };
        let claim = fields
            .remove("claim")
            .ok_or_else(|| input_error("missing claim binding"))?;
        fields.insert("claim_id".into(), claim);
        return Ok(Request::post(
            format!("/tasks/{id}/detached-review/{action}"),
            input,
        ));
    }
    // Generation is local launcher metadata in the legacy turn protocol.
    fields.remove("generation");
    Ok(Request::post(format!("/tasks/{id}/turn"), input))
}

#[cfg(test)]
#[test]
fn turn_update_with_claim_binding_sends_only_server_fields() {
    let input = json!({
        "project": "fixture",
        "ticket": "first",
        "claim": "claim-reference",
        "generation": "f".repeat(64),
        "origin": "https://fixture.example",
        "signer": "a".repeat(64),
        "turn_id": "gc/first",
        "comment": "Done",
        "state": "completed",
        "revision": 2,
    });
    let request = turn_update_request("first", input, "lease-token".into()).unwrap();
    assert_eq!(request.method, Method::POST);
    assert_eq!(request.route, "/tasks/first/turn");
    let body: Value = serde_json::from_slice(&request.body.unwrap()).unwrap();
    assert_eq!(
        body,
        json!({
            "token": "lease-token",
            "claim": "claim-reference",
            "turn_id": "gc/first",
            "comment": "Done",
            "state": "completed",
            "revision": 2,
        })
    );
}

#[cfg(test)]
#[test]
fn explicit_detached_review_keeps_generation_and_uses_native_token() {
    let input = json!({
        "protocol":"detached-review-v1","action":"submit","project":"fixture","ticket":"first",
        "claim":"claim-reference","generation":"f".repeat(64),"revision":2,
        "operation_id":"submission","artifact_head":"a".repeat(40),"evidence":"Verified QA",
        "token":"untrusted caller token",
    });
    let request = turn_update_request("first", input, "native-token".into()).unwrap();
    assert_eq!(request.route, "/tasks/first/detached-review/submit");
    let body: Value = serde_json::from_slice(&request.body.unwrap()).unwrap();
    assert_eq!(body["token"], "native-token");
    assert_eq!(body["claim_id"], "claim-reference");
    assert_eq!(body["generation"], "f".repeat(64));
    assert!(body.get("protocol").is_none());
    assert!(body.get("claim").is_none());
}

fn write_reference(path: &Path, value: &Value) -> Output<()> {
    use std::fs::OpenOptions;
    let parent = path
        .parent()
        .ok_or_else(|| input_error("invalid reference path"))?;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| failure("random source unavailable"))?;
    let tmp = parent.join(format!(".tix-{}.tmp", hex::encode(nonce)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(failure)?;
    let result = (|| {
        writeln!(file, "{value}")?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result.map_err(failure)
}

fn provision(client: &Client, args: NewAgent) -> Output<()> {
    use sha2::{Digest, Sha256};
    let mut grants = Vec::new();
    for grant in args.grant {
        let (action, branch) = grant
            .split_once(':')
            .ok_or_else(|| input_error("expected --grant action:/tree/path/"))?;
        validate_path(branch).map_err(input_error)?;
        grants.push(json!({"action":action,"branch":branch}));
    }
    if args.tix.is_none() && grants.is_empty() {
        return Err(input_error("supply a ticket or queue-worker grants"));
    }
    let task = args
        .tix
        .as_deref()
        .map(read_json)
        .transpose()
        .map_err(input_error)?
        .map(|b| serde_json::from_slice::<Value>(&b))
        .transpose()
        .map_err(input_error)?;
    let operation = match args.operation {
        Some(op) => {
            validate_id(&op).map_err(input_error)?;
            op
        }
        None => {
            let mut nonce = [0u8; 16];
            getrandom::fill(&mut nonce).map_err(|_| failure("random source unavailable"))?;
            hex::encode(nonce)
        }
    };
    eprintln!("Provisioning operation {operation}. Reuse --operation {operation} to retry.");
    let scope = json!([
        client.origin,
        client.project,
        client
            .credentials
            .working_principal(client.project)
            .map_err(input_error)?,
        operation
    ]);
    let digest = hex::encode(Sha256::digest(scope.to_string().as_bytes()));
    let profile = format!("agent-{}", &digest[..26]);
    let public = lifecycle::worker(&profile, client.origin, client.project, &operation)?;
    let reader = args.nogrants
        && task.is_none()
        && grants.iter().all(|grant| {
            grant["action"] == "read"
                && grant["branch"]
                    .as_str()
                    .is_some_and(|branch| branch.starts_with("/task/"))
        });
    let reader_branches = reader.then(|| {
        grants
            .iter()
            .filter_map(|grant| grant["branch"].as_str().map(str::to_owned))
            .collect()
    });
    let mut body = json!({"idempotency_key":operation,"assignee":public,"grants":grants,"nogrants":args.nogrants});
    if let Some(task) = task {
        body["task"] = task;
        body["parent_id"] = args.parent.into();
    }
    let result = client.query(Request::post("/tasks/provision", body))?;
    if let Some(branches) = reader_branches {
        let confirmed = dashboard_reader_branches(&result, &public)
            .filter(|confirmed| *confirmed == branches)
            .ok_or_else(|| {
                failure("provisioning response did not confirm the dashboard read grants")
            })?;
        lifecycle::record_dashboard_reader(&profile, &public, confirmed)?;
    }
    let pointer = json!({"profile":profile,"public_key":public});
    if let Some(path) = args.identity_out {
        write_reference(&path, &pointer)?;
    }
    print_json(&json!({"identity":pointer,"operation":operation,"result":result}))
}

fn dashboard_reader_branches(
    result: &Value,
    public: &str,
) -> Option<std::collections::BTreeSet<String>> {
    if !result["task"].is_null() {
        return None;
    }
    let mut branches = std::collections::BTreeSet::new();
    for grant in result["grants"].as_array()? {
        let branch = grant["branch"].as_str()?;
        if grant["recipient"] != public
            || grant["actions"] != json!(["read"])
            || grant["delegable"] != false
            || grant["tree"] != "task"
            || !branch.starts_with("/task/")
            || validate_path(branch).is_err()
        {
            return None;
        }
        branches.insert(branch.to_owned());
    }
    (!branches.is_empty()).then_some(branches)
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;
    #[test]
    fn execution_brief_is_opt_in_for_each_claim_path() {
        for args in [
            vec!["tix", "claim-next", "--execution-brief"],
            vec!["tix", "claim", "out", "--execution-brief"],
            vec![
                "tix",
                "claim-exact",
                "--operation",
                "intent.json",
                "--state-dir",
                "/state",
                "--execution-brief",
            ],
        ] {
            assert!(Options::try_parse_from(&args).is_ok(), "{args:?}");
        }
        assert!(
            Options::try_parse_from(["tix", "claim-next", "--stage", "build", "--execution-brief"])
                .is_err()
        );
        let options = Options::try_parse_from(["tix", "claim-next", "--capabilities"]).unwrap();
        assert!(
            crate::command_capabilities(&options.command).unwrap()["protocols"]
                .as_array()
                .unwrap()
                .contains(&json!("execution-brief-v1"))
        );
    }

    fn linked_intake_capability(status: StatusCode, body: &[u8]) -> Output<bool> {
        intake_protocols(status, body).map(|advertised| advertised.linked)
    }

    #[test]
    fn linked_intake_is_explicit_and_only_a_known_legacy_route_falls_back() {
        let options = Options::try_parse_from(["tix", "claim-next", "--linked-intake"]).unwrap();
        assert!(matches!(
            &options.command,
            Command::ClaimNext(args) if args.linked_intake
        ));
        assert!(
            Options::try_parse_from(["tix", "claim-next", "--linked-intake", "--capabilities"])
                .is_err()
        );
        assert!(
            linked_intake_capability(
                StatusCode::OK,
                br#"{"linked_intake":"rdf-neighborhood-v1"}"#
            )
            .unwrap()
        );
        assert!(
            !linked_intake_capability(StatusCode::NOT_FOUND, br#"{"error":"route not found"}"#)
                .unwrap()
        );
        for status in [
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(linked_intake_capability(status, br#"{"error":"route not found"}"#).is_err());
        }
        assert!(
            linked_intake_capability(StatusCode::NOT_FOUND, br#"{"error":"project not found"}"#)
                .is_err()
        );
        assert!(linked_intake_capability(StatusCode::OK, br#"[]"#).is_err());
    }

    #[test]
    fn dashboard_reader_scope_needs_only_non_delegable_task_reads_in_the_receipt() {
        let mut receipt = json!({"task":null,"grants":[
            {"recipient":"viewer","actions":["read"],"delegable":false,"tree":"task","branch":"/task/phase/"}
        ]});
        let scope = dashboard_reader_branches(&receipt, "viewer").unwrap();
        assert_eq!(scope.into_iter().collect::<Vec<_>>(), ["/task/phase/"]);
        assert!(dashboard_reader_branches(&receipt, "another").is_none());
        receipt["grants"][0]["delegable"] = json!(true);
        assert!(dashboard_reader_branches(&receipt, "viewer").is_none());
        receipt["grants"][0]["delegable"] = json!(false);
        receipt["grants"][0]["actions"] = json!(["read", "write"]);
        assert!(dashboard_reader_branches(&receipt, "viewer").is_none());
    }

    #[test]
    fn credential_lifecycle_commands_do_not_require_project_arguments() {
        for args in [
            vec!["tix", "credentials", "gc"],
            vec!["tix", "credentials", "attach", "--pid", "123"],
        ] {
            assert!(Options::try_parse_from(args).is_ok());
        }
    }
}

#[cfg(test)]
mod wait_recovery_tests {
    use super::*;
    use std::time::Instant;

    fn transient_refresh(message: &'static str) -> AttemptFailure {
        AttemptFailure::Transient(retry::Transient {
            reason: "disconnect",
            retry_after: Duration::ZERO,
            not_sent: false,
            error: unknown_outcome(message),
        })
    }

    fn client(credentials: &Credentials) -> Client<'_> {
        Client {
            origin: "http://127.0.0.1:1",
            project: "fixture",
            credentials,
        }
    }

    #[test]
    fn claim_next_without_wait_recovers_a_definite_pre_send_error() {
        let credentials = Credentials::Jwt {
            token: Zeroizing::new("fixture".into()),
            dpop_secret: None,
        };
        let mut calls = 0;
        let result = client(&credentials).wait_for("tasks", false, true, |_| {
            calls += 1;
            if calls == 1 {
                Err(retry::http_transport_error(
                    ureq::Error::ConnectionFailed,
                    false,
                ))
            } else {
                Ok(Some(json!({"task": "available"})))
            }
        });
        assert_eq!(result.unwrap(), json!({"task": "available"}));
    }

    #[test]
    fn approvals_wait_surfaces_persistent_refresh_failure_at_the_deadline() {
        let credentials = Credentials::Jwt {
            token: Zeroizing::new("fixture".into()),
            dpop_secret: None,
        };
        let started = Instant::now();
        let result = client(&credentials).wait_for("approvals", true, false, |_| {
            if started.elapsed() >= Duration::from_secs(16) {
                return Ok(Some(json!({"proposals": ["too late"]})));
            }
            Err(transient_refresh("persistent refresh failure"))
        });
        let (code, error) = result.unwrap_err();
        assert_eq!(code, 3);
        assert!(error.to_string().contains("persistent refresh failure"));
        assert!(started.elapsed() < Duration::from_millis(15_750));
    }

    #[test]
    fn wait_returns_a_permanent_refresh_error_without_retry() {
        let credentials = Credentials::Jwt {
            token: Zeroizing::new("fixture".into()),
            dpop_secret: None,
        };
        let mut calls = 0;
        let result = client(&credentials).wait_for("tasks", true, true, |_| {
            calls += 1;
            Err(input_error("invalid lease").into())
        });
        assert_eq!(result.unwrap_err().0, 2);
        assert_eq!(calls, 1);
    }
}

#[cfg(test)]
mod queue_snapshot_tests {
    use super::*;
    use std::{cell::RefCell, collections::VecDeque};

    #[test]
    fn queue_wait_checks_before_and_after_subscription_then_refreshes_after_a_wakeup() {
        let steps = RefCell::new(VecDeque::from([
            "snapshot",
            "subscribe",
            "snapshot",
            "idle",
            "snapshot",
            "disconnect",
            "snapshot",
            "subscribe",
            "snapshot",
            "notify",
            "snapshot",
        ]));
        let result = wait_queue(
            true,
            false,
            |_| {
                let mut steps = steps.borrow_mut();
                assert_eq!(steps.pop_front(), Some("snapshot"));
                Ok(steps.is_empty().then(|| json!({"proposals": ["ready"]})))
            },
            |_| {
                assert_eq!(steps.borrow_mut().pop_front(), Some("subscribe"));
                Ok(|deadline: Option<Instant>, _| {
                    assert!(deadline.unwrap() > Instant::now());
                    match steps.borrow_mut().pop_front() {
                        Some("idle") => Ok(WatchEvent::Idle),
                        Some("disconnect") => Err(unknown_outcome("socket disconnected")),
                        Some("notify") => Ok(WatchEvent::Text("{}".into())),
                        step => panic!("unexpected watch read at {step:?}"),
                    }
                })
            },
        )
        .unwrap();
        assert_eq!(result, json!({"proposals": ["ready"]}));
    }

    #[test]
    fn queue_claim_is_never_replayed_after_an_unanswered_claim() {
        let mut attempts = 0;
        let result = wait_queue(
            false,
            true,
            |_| {
                attempts += 1;
                assert_eq!(attempts, 1, "claim-next replayed an uncertain write");
                Err(AttemptFailure::Transient(retry::Transient {
                    reason: "disconnect",
                    retry_after: Duration::ZERO,
                    not_sent: false,
                    error: unknown_outcome("claim response lost"),
                }))
            },
            |_| Ok(|_, _| panic!("non-waiting claim opened a subscription")),
        );
        assert!(
            result
                .unwrap_err()
                .1
                .to_string()
                .contains("claim response lost")
        );
        assert_eq!(attempts, 1);
    }
}

#[cfg(test)]
mod bound_claim_tests {
    use super::*;

    #[test]
    fn missing_bound_lease_explains_how_to_check_the_claim() {
        const TEST: &str =
            "agent::bound_claim_tests::missing_bound_lease_explains_how_to_check_the_claim";
        if env::var_os("TIX_TEST_BOUND_LEASE_CHILD").is_none() {
            let directory = tempfile::tempdir().unwrap();
            let binding = directory.path().join("binding.json");
            std::fs::write(
                &binding,
                json!({"project":"fixture", "ticket":"job", "claim":"a".repeat(64)}).to_string(),
            )
            .unwrap();
            let child = std::process::Command::new(env::current_exe().unwrap())
                .args(["--exact", TEST])
                .env_clear()
                .env("TIX_TEST_BOUND_LEASE_CHILD", "1")
                .env("TIX_TEST_LEASE_STORE", directory.path())
                .env("TIXOLOGY_TURN_BINDING", binding)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&child.stdout);
            assert!(
                child.status.success() && stdout.contains("1 passed"),
                "{}{}",
                stdout,
                String::from_utf8_lossy(&child.stderr)
            );
            return;
        }

        let credentials = Credentials::Jwt {
            token: Zeroizing::new("fixture".into()),
            dpop_secret: None,
        };
        for args in [["tix", "heartbeat", "job"], ["tix", "complete", "job"]] {
            let options = Options::try_parse_from(args).unwrap();
            let (code, error) = dispatch(
                options.command,
                "http://127.0.0.1:1",
                "fixture",
                &credentials,
            )
            .err()
            .expect("missing bound lease must fail");
            assert_eq!(code, 2);
            let error = error.to_string();
            for guidance in [
                "unavailable or expired",
                "signed status with `tix status job`",
                "claimant and generation",
                "original signer",
                "TIXOLOGY_TURN_BINDING",
                "tix session run",
            ] {
                assert!(error.contains(guidance), "missing {guidance:?}: {error}");
            }
        }
    }

    #[test]
    fn context_pages_bound_claim_reads_exact_paginated_context_and_never_returns_a_token() {
        let identity = "scope";
        let claim = "a".repeat(64);
        let generation = "b".repeat(64);
        let binding = json!({"project":"fixture","ticket":"job","claim":claim,
                             "signer":identity,"generation":generation,"origin":"http://localhost:1"});
        let result = read_bound_claim(&binding, "http://localhost:1", "fixture", identity, false, |method, route| {
            assert_eq!(method, Method::GET);
            let value = match route {
                "/tasks/job/status" => json!({"id":"job","status":"claimed","claimant":identity,
                    "generation":generation,"expires_at":900}),
                "/nodes/job" => json!({"id":"job","document":{"description":"Build"}}),
                "/tasks/job/context" => json!({"project":"fixture","revision":2,"scope_digest":"scope",
                    "project_ontologies":[1],"next_cursor":"page.two"}),
                "/tasks/job/context?cursor=page.two" => json!({"project":"fixture","revision":2,"scope_digest":"scope",
                    "project_ontologies":[2],"schema":[{"version":4}],"next_cursor":null}),
                "/tasks/job/intake" => json!({"project":"fixture","ticket":"job","claim_id":claim,
                    "revision":2,"scope_digest":"scope","project_ontologies":[3],"next_cursor":"page.next"}),
                "/tasks/job/intake?cursor=page.next" => json!({"project":"fixture","ticket":"job","claim_id":claim,
                    "revision":2,"scope_digest":"scope","project_ontologies":[4],"external_references":[{"id":"ref"}],"next_cursor":null}),
                _ => panic!("unexpected route: {route}"),
            };
            Ok(value)
        }).unwrap();
        assert_eq!(result["context"]["project_ontologies"], json!([1, 2]));
        assert_eq!(result["intake"]["project_ontologies"], json!([3, 4]));
        assert_eq!(result["context"]["schema"], json!([{"version":4}]));
        assert_eq!(
            result["intake"]["external_references"],
            json!([{"id":"ref"}])
        );
        assert_eq!(result["expires_at"], 900);
        assert_eq!(result["claim_id"], claim);
        assert_eq!(result["generation"], generation);
        assert!(result.get("token").is_none());
    }

    #[test]
    fn bound_claim_rejects_superseded_generation_before_reading_context() {
        let binding = json!({"project":"fixture","ticket":"job","claim":"a".repeat(64),
                             "generation":"b".repeat(64),"signer":"scope","origin":"http://localhost:1"});
        let result = read_bound_claim(
            &binding,
            "http://localhost:1",
            "fixture",
            "scope",
            false,
            |method, route| {
                assert_eq!(method, Method::GET);
                assert_eq!(route, "/tasks/job/status");
                Ok(json!({"id":"job","status":"claimed","claimant":"scope",
                      "generation":"c".repeat(64),"expires_at":900}))
            },
        );
        assert!(result.is_err());
    }

    #[test]
    fn context_pages_preserve_legacy_omissions_and_reject_bad_shapes() {
        let mut old = json!({"rules":[1],"next_cursor":"a"});
        paginate_context(&mut old, |_| Ok(json!({"rules":[2],"next_cursor":null}))).unwrap();
        assert_eq!(old, json!({"rules":[1,2],"next_cursor":null}));
        for key in ["schema", "external_references"] {
            for value in [Value::Null, json!({}), json!(1)] {
                let mut first = json!({key:value,"next_cursor":null});
                assert!(paginate_context(&mut first, |_| unreachable!()).is_err());
                let mut initial = json!({"next_cursor":"a"});
                assert!(paginate_context(&mut initial, |_| Ok(first.clone())).is_err());
            }
        }
    }

    #[test]
    fn context_pages_stop_fresh_and_repeated_cursor_loops() {
        let mut context = json!({"next_cursor":"a"});
        assert!(paginate_context(&mut context, |_| Ok(json!({"next_cursor":"a"}))).is_err());
        let mut count = 1;
        let result = paginate_context(&mut context, |_| {
            count += 1;
            assert!(count <= 4096);
            Ok(json!({"next_cursor":count.to_string()}))
        });
        assert_eq!(count, 4096);
        assert!(
            result
                .unwrap_err()
                .1
                .to_string()
                .contains("context page limit")
        );
    }
}
