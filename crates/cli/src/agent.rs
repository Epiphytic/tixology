use super::*;
use clap::Args;
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Subcommand)]
pub(crate) enum QueueCommand {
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
    New(NewAgent),
    Revoke { key: String },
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
    /// Write an explicitly selectable, public signer reference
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
    let key = Credentials::from_env(Some(&pointer.profile))?
        .public_key()
        .map_err(input_error)?;
    if key != pointer.public_key {
        return Err(input_error(
            "selected identity does not match the pinned public key",
        ));
    }
    Ok(())
}

type Output<T> = std::result::Result<T, CliError>;

struct Client<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
}

impl Client<'_> {
    fn query(&self, request: Request) -> Output<Value> {
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let mut res = response(request, url, self.credentials)?;
        let body = Zeroizing::new(res.body_mut().read_to_vec().map_err(unknown_outcome)?);
        serde_json::from_slice(&body).map_err(unknown_outcome)
    }

    fn watch_queue(&self, queue: &str) -> Output<WatchSocket> {
        let watch = Request::new(Method::GET, format!("/watch?queue={queue}"), None);
        let url = watch.url(self.origin, self.project).map_err(input_error)?;
        connect_watch(watch, url, self.credentials)
    }

    fn wait_for(
        &self,
        queue: &str,
        wait: bool,
        mut check: impl FnMut() -> Output<Option<Value>>,
    ) -> Output<Value> {
        // Both refresh operations are safe after an uncertain outcome: a
        // claim by this signer is resumed, and approval listing is read-only.
        let mut refresh = || {
            let mut delay = 1;
            loop {
                match check() {
                    Err((3, _)) if wait => {
                        execution_trace::wait_backoff(Duration::from_secs(delay));
                        delay = (delay * 2).min(8);
                    }
                    outcome => return outcome,
                }
            }
        };
        let mut delay = 1;
        loop {
            if let Some(value) = refresh()? {
                return Ok(value);
            }
            if !wait {
                return Ok(Value::Null);
            }
            let mut socket = match self.watch_queue(queue) {
                Ok(socket) => socket,
                Err((3, _)) => {
                    execution_trace::wait_backoff(Duration::from_secs(delay));
                    delay = (delay * 2).min(8);
                    continue;
                }
                Err(error) => return Err(error),
            };
            // Catch changes between the first queue check and subscription.
            if let Some(value) = refresh()? {
                return Ok(value);
            }
            loop {
                let clock = Clock::start();
                let received = socket.read();
                execution_trace::emit(TraceKind::Wait, clock, |event| {
                    event.outcome = Some(
                        if received.is_ok() {
                            "notification"
                        } else {
                            "disconnected"
                        }
                        .into(),
                    );
                });
                match received {
                    Ok(Message::Text(_)) => {
                        delay = 1;
                        if let Some(value) = refresh()? {
                            return Ok(value);
                        }
                    }
                    Ok(Message::Ping(_)) => {
                        if socket.flush().is_err() {
                            break;
                        }
                    }
                    Ok(Message::Close(Some(frame))) if u16::from(frame.code) == 4003 => {
                        return Err(failure("subscription authority ended"));
                    }
                    Ok(Message::Close(_)) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            execution_trace::wait_backoff(Duration::from_secs(delay));
            delay = (delay * 2).min(8);
        }
    }

    fn finish_context(&self, claim: &mut Value) -> Output<()> {
        if claim["context"]["next_cursor"].is_null() {
            return Ok(());
        }
        let id = field(&claim["task"], "id")?.to_owned();
        validate_id(&id).map_err(failure)?;
        let context = &mut claim["context"];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(cursor) = context["next_cursor"].as_str() {
            if !cursor
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
                || !seen.insert(cursor.to_owned())
            {
                return Err(failure("invalid or repeated context cursor"));
            }
            let mut page = self.query(Request::new(
                Method::GET,
                format!("/tasks/{id}/context?cursor={cursor}"),
                None,
            ))?;
            for group in [
                "project_ontologies",
                "specifications",
                "rules",
                "decisions",
                "notes",
                "effective_grants",
            ] {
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

    fn update_lease(
        &self,
        id: &str,
        token_file: Option<&Path>,
        seconds: Option<u64>,
        revision: Option<u64>,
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
                .ok_or_else(|| input_error("bound lease has expired"))?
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
        let req = if let Some(revision) = revision {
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
            )?;
            if from_binding {
                result.as_object_mut().unwrap().remove("token");
            }
        } else {
            execution_trace::completion(&result, false);
            secrets_runtime::evict_active(self.origin, self.project, self.credentials);
            lifecycle::retire_lease(self.origin, self.project, &reference)?;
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
            let value = self.wait_for("approvals", wait, || {
                let mut cursor = after.clone();
                loop {
                    let route = cursor
                        .as_ref()
                        .map(|id| format!("/proposals?after={id}"))
                        .unwrap_or_else(|| "/proposals".into());
                    let mut v = self.query(Request::new(Method::GET, route, None))?;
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
                        return Err(failure("repeated approval cursor"));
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
        Command::Ticket(cmd) => {
            print_json(&c.query(cmd.request(origin, project).map_err(input_error)?)?)?
        }
        Command::Heartbeat {
            id,
            token_file,
            lease_seconds,
        } => c.update_lease(&id, token_file.as_deref(), Some(lease_seconds), None)?,
        Command::Complete {
            id,
            token_file,
            revision,
        } => c.update_lease(&id, token_file.as_deref(), None, revision)?,
        Command::Approvals { command, wait } => c.approvals(command, wait)?,
        Command::Approve { id } => print_json(&c.decision(&id, "approve")?)?,
        Command::Reject { id } => print_json(&c.decision(&id, "reject")?)?,
        Command::ClaimNext {
            wait,
            lease_seconds,
            turn_binding,
        } => {
            let binding_owner = turn_binding
                .as_ref()
                .map(|_| credentials.working_principal(project))
                .transpose()
                .map_err(input_error)?;
            let mut claim = c.wait_for("tasks", wait, || {
                let value = c.query(
                    Request::lease("/tasks/claim-next", None, Some(lease_seconds))
                        .map_err(input_error)?,
                )?;
                Ok((!value.is_null()).then_some(value))
            })?;
            execution_trace::claim(&claim);
            if let (Some(path), Some(owner)) = (turn_binding, binding_owner)
                && !claim.is_null()
            {
                let ticket = field(&claim["task"], "id")?;
                let reference = field(&claim, "claim_id")?;
                let token = field(&claim, "token")?;
                let expires = claim["expires_at"]
                    .as_i64()
                    .ok_or_else(|| failure("missing lease deadline"))?;
                lifecycle::lease(origin, project, reference, token, &owner, expires)?;
                write_reference(
                    &path,
                    &json!({"project":project,"ticket":ticket,"claim":reference}),
                )?;
                claim.as_object_mut().unwrap().remove("token");
            }
            c.finish_context(&mut claim)?;
            print_json(&claim)?;
        }
        Command::TurnUpdate { .. } => {
            let mut input: Value =
                serde_json::from_slice(&read_json(Path::new("-")).map_err(input_error)?)
                    .map_err(input_error)?;
            if field(&input, "project")? != project {
                return Err(input_error("hook binding belongs to another project"));
            }
            let id = field(&input, "ticket")?.to_owned();
            validate_id(&id).map_err(input_error)?;
            let reference = field(&input, "claim")?.to_owned();
            let completed = input["state"] == "completed";
            execution_trace::task_context(&id, Some(&reference), input["revision"].as_u64());
            let token = keystore::load_lease(origin, project, &reference)?;
            let fields = input
                .as_object_mut()
                .ok_or_else(|| input_error("expected turn update object"))?;
            fields.remove("project");
            fields.remove("ticket");
            fields.insert(
                "token".into(),
                Value::String(token.as_deref().cloned().unwrap_or_default()),
            );
            let result = c.query(Request::post(format!("/tasks/{id}/turn"), input))?;
            if completed {
                execution_trace::completion(&result, true);
                secrets_runtime::evict_active(origin, project, credentials);
                lifecycle::retire_lease(origin, project, &reference)?;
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
    let mut body = json!({"idempotency_key":operation,"assignee":public,"grants":grants,"nogrants":args.nogrants});
    if let Some(task) = task {
        body["task"] = task;
        body["parent_id"] = args.parent.into();
    }
    let result = client.query(Request::post("/tasks/provision", body))?;
    let pointer = json!({"profile":profile,"public_key":public});
    if let Some(path) = args.identity_out {
        write_reference(&path, &pointer)?;
    }
    print_json(&json!({"identity":pointer,"operation":operation,"result":result}))
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;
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
