#[path = "access_admin.rs"]
mod admin;
#[path = "access_agents.rs"]
mod agents;

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Args, Subcommand};
use qrcode::{QrCode, render::unicode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ureq::http::Method;

use crate::{
    CliError, Credentials, Options, Request, failure, input_error, keystore,
    retry::{AttemptFailure, Transient, http_transport_error},
};

const ROUTE: &str = "/v1/deployment/requests";
const MAX_JSON: u64 = 32 * 1024;

#[derive(Debug, Args)]
pub(crate) struct Submit {
    /// Private state file. Reuse it to resume with the original operation ID
    #[arg(long)]
    state: PathBuf,
    /// Requested canonical branch path
    #[arg(long)]
    scope: String,
    /// Requested permission; repeat this option for each permission
    #[arg(long = "permission", required = true)]
    permissions: Vec<String>,
    #[arg(long, default_value_t = 3600, value_parser = clap::value_parser!(u32).range(1..=604800))]
    duration_seconds: u32,
    #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u32).range(1..=900))]
    request_ttl_seconds: u32,
    #[arg(long)]
    delegable: bool,
    #[arg(long)]
    elevation: bool,
    #[arg(long)]
    reason: String,
    #[arg(long)]
    ticket: Option<String>,
    #[arg(long)]
    agent_identity: Option<String>,
    /// Write the link and code to a new private file. Use this option without a foreground terminal
    #[arg(long)]
    handoff_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct Follow {
    #[arg(long)]
    state: PathBuf,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Submit or recover an access request with an existing local profile
    Request(Submit),
    /// Print current request status and effective access
    Status(Follow),
    /// Poll for a terminal decision within a bounded time
    Wait {
        #[command(flatten)]
        follow: Follow,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u32).range(1..=900))]
        timeout_seconds: u32,
    },
    /// Cancel a pending request
    Cancel(Follow),
    #[command(flatten)]
    Admin(admin::Command),
    /// Manage deployment agent directory access
    #[command(subcommand)]
    Agent(agents::Command),
}

pub(crate) enum Action<'a> {
    Join(&'a Submit),
    Access(&'a Command),
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Submission {
    operation_id: String,
    kind: String,
    origin: String,
    project: String,
    principal: String,
    scope: String,
    permissions: Vec<String>,
    duration_seconds: u32,
    delegable: bool,
    reason: String,
    request_ttl_seconds: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_identity: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    profile: String,
    created_at: i64,
    request: Submission,
    request_id: Option<String>,
}

#[derive(Deserialize)]
struct Reply {
    request_id: String,
    request_sha256: String,
    request: Submission,
    state: Phase,
    expires_at: i64,
    handoff: Option<Handoff>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Pending,
    Approved,
    Denied,
    Cancelled,
    Expired,
}

#[derive(Deserialize)]
struct Handoff {
    link: String,
    code: String,
    qr_payload: String,
}

impl Action<'_> {
    pub(crate) fn run(
        &self,
        options: &Options,
        explicit: bool,
        explicit_target: bool,
    ) -> Result<(), CliError> {
        if let Self::Access(Command::Agent(command)) = self {
            return command.run(options);
        }
        if let Self::Access(Command::Admin(command)) = self {
            return command.run(options, explicit_target);
        }
        if crate::session::active() {
            return Err(input_error(
                "a project signing session cannot sign deployment requests; use the same worker's local Nostr profile outside the session",
            ));
        }
        if options.identity_file.is_some() || options.site.is_some() {
            return Err(input_error(
                "access requires a local Nostr profile outside a signing session",
            ));
        }
        match self {
            Self::Join(args) => submit(args, options, explicit, true),
            Self::Access(Command::Request(args)) => submit(args, options, explicit, false),
            Self::Access(Command::Status(follow)) => follow_request(follow, options, None, false),
            Self::Access(Command::Wait {
                follow,
                timeout_seconds,
            }) => follow_request(follow, options, Some(*timeout_seconds), false),
            Self::Access(Command::Cancel(follow)) => follow_request(follow, options, None, true),
            Self::Access(Command::Admin(_) | Command::Agent(_)) => unreachable!(),
        }
    }
}

fn submit(args: &Submit, options: &Options, explicit: bool, join: bool) -> Result<(), CliError> {
    if !explicit {
        return Err(input_error(
            "submission requires explicit --origin, --project, and --profile",
        ));
    }
    if join && args.elevation {
        return Err(input_error(
            "use access request --elevation for an elevation request",
        ));
    }
    let profile = options.profile.as_deref().ok_or_else(invalid)?;
    let (origin, _) = crate::canonical_origin(options.origin.as_deref().ok_or_else(invalid)?)
        .map_err(input_error)?;
    let project = options.project.as_deref().ok_or_else(invalid)?;
    keystore::profile_name(profile)?;
    crate::validate_id(project).map_err(input_error)?;
    tixology::validate_path(&args.scope)
        .map_err(|_| input_error("invalid access request scope"))?;
    if args.reason.trim().is_empty() || args.reason.len() > 2048 {
        return Err(input_error(
            "access request reason must contain between 1 and 2048 bytes",
        ));
    }
    for id in [&args.ticket, &args.agent_identity].into_iter().flatten() {
        crate::validate_id(id).map_err(input_error)?;
    }
    if let Some(path) = &args.handoff_file {
        match path.symlink_metadata() {
            Ok(_) => {
                return Err(input_error(
                    "handoff destination already exists; use a fresh path",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(failure(error)),
        }
    }
    let current = read_state(&args.state)?;
    if join && current.is_none() {
        if crate::federation::Profile::load(profile)?.is_some()
            || crate::init::has_env_credentials()
        {
            return Err(input_error(
                "join requires a local Nostr profile without environment credentials",
            ));
        }
        keystore::signup(profile, None, None::<io::Empty>)?;
    }
    let signer = local_signer(profile)?;
    let key = signer.public_key().map_err(input_error)?;
    let operation_id = match &current {
        Some(state) => state.request.operation_id.clone(),
        None => {
            let mut random = [0; 24];
            getrandom::fill(&mut random)
                .map_err(|_| failure("could not allocate access request ID"))?;
            hex::encode(random)
        }
    };
    let request = Submission {
        operation_id,
        kind: if args.elevation {
            "elevation"
        } else {
            "enrollment"
        }
        .into(),
        origin: origin.into(),
        project: project.into(),
        principal: key,
        scope: args.scope.clone(),
        permissions: args.permissions.clone(),
        duration_seconds: args.duration_seconds,
        delegable: args.delegable,
        reason: args.reason.clone(),
        request_ttl_seconds: args.request_ttl_seconds,
        ticket: args.ticket.clone(),
        agent_identity: args.agent_identity.clone(),
    };
    let mut state = if let Some(state) = current {
        if state.profile != profile || state.request != request {
            return Err(input_error(
                "the state file is pinned to different request inputs or signer",
            ));
        }
        state
    } else {
        let state = State {
            profile: profile.into(),
            created_at: unix_time()?,
            request,
            request_id: None,
        };
        write_private(
            &args.state,
            &serde_json::to_vec(&state).map_err(failure)?,
            false,
        )?;
        state
    };
    let reply = request_status(&args.state, &mut state, &signer, true, None)?;
    if reply.state == Phase::Pending {
        let handoff = reply.handoff.as_ref().ok_or_else(invalid)?;
        handoff.deliver(origin, &reply, args.handoff_file.as_deref())?;
    }
    print_status(&state, &signer, &reply, None)?;
    Ok(())
}

fn follow_request(
    follow: &Follow,
    options: &Options,
    timeout: Option<u32>,
    cancel: bool,
) -> Result<(), CliError> {
    let deadline = timeout.map(|seconds| Instant::now() + Duration::from_secs(seconds.into()));
    let mut state = read_state(&follow.state)?
        .ok_or_else(|| input_error("access request state file was not found"))?;
    if options
        .profile
        .as_ref()
        .is_some_and(|profile| profile != &state.profile)
        || options
            .project
            .as_ref()
            .is_some_and(|project| project != &state.request.project)
        || options
            .origin
            .as_ref()
            .is_some_and(|origin| origin.trim_end_matches('/') != state.request.origin)
    {
        return Err(input_error(
            "selected profile or target differs from the access request state",
        ));
    }
    let signer = local_signer(&state.profile)?;
    if signer.public_key().map_err(input_error)? != state.request.principal {
        return Err(input_error(
            "local signer changed since the access request was created",
        ));
    }
    loop {
        let mut reply = request_status(&follow.state, &mut state, &signer, false, deadline)?;
        if cancel && matches!(reply.state, Phase::Pending | Phase::Cancelled) {
            reply = exchange(
                &state,
                &signer,
                Method::POST,
                &format!("{ROUTE}/{}/cancel", reply.request_id),
                Some(json!({})),
                deadline,
            )?;
            check_reply(&state, &reply)?;
        }
        let pending = reply.state == Phase::Pending;
        if let Some(deadline) = deadline
            && pending
            && let Some(remaining) = deadline.checked_duration_since(Instant::now())
            && remaining > Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        let verified = print_status(&state, &signer, &reply, deadline)?;
        if timeout.is_some() && !verified {
            return Err(failure("no effective access confirmed"));
        }
        if cancel && reply.state != Phase::Cancelled {
            return Err(failure("the request was not cancelled"));
        }
        return Ok(());
    }
}

fn local_signer(profile: &str) -> Result<Credentials, CliError> {
    if crate::federation::Profile::load(profile)?.is_some() {
        return Err(input_error("access requires a local Nostr profile"));
    }
    Credentials::from_env(Some(profile))
}

fn request_status(
    path: &Path,
    state: &mut State,
    signer: &Credentials,
    replay: bool,
    deadline: Option<Instant>,
) -> Result<Reply, CliError> {
    if let Some(id) = &state.request_id {
        let current: Reply = exchange(
            state,
            signer,
            Method::GET,
            &format!("{ROUTE}/{id}"),
            None,
            deadline,
        )?;
        check_reply(state, &current)?;
        if !replay || current.state != Phase::Pending {
            return Ok(current);
        }
    }
    let age = unix_time()?.saturating_sub(state.created_at);
    if !(0..=i64::from(state.request.request_ttl_seconds)).contains(&age) {
        return Err(input_error(
            "the local recovery window elapsed; keep the state file for audit",
        ));
    }
    let reply = exchange(
        state,
        signer,
        Method::POST,
        ROUTE,
        Some(serde_json::to_value(&state.request).map_err(failure)?),
        deadline,
    )?;
    check_reply(state, &reply)?;
    if state.request_id.is_none() {
        state.request_id = Some(reply.request_id.clone());
        write_private(path, &serde_json::to_vec(state).map_err(failure)?, true)?;
    }
    Ok(reply)
}

fn exchange<T: serde::de::DeserializeOwned>(
    state: &State,
    signer: &Credentials,
    method: Method,
    route: &str,
    body: Option<Value>,
    deadline: Option<Instant>,
) -> Result<T, CliError> {
    let (_, origin) = crate::canonical_origin(&state.request.origin).map_err(input_error)?;
    let url = origin.join(route).map_err(input_error)?;
    let request = Request::new(
        method,
        route,
        body.map(|body| body.to_string().into_bytes()),
    );
    let wait = deadline.is_some();
    let deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(15));
    loop {
        match exchange_once(&request, &url, signer, deadline) {
            Ok(bytes) => return serde_json::from_slice(&bytes).map_err(|_| invalid()),
            Err(AttemptFailure::Terminal { error, .. }) => return Err(error),
            Err(AttemptFailure::Transient(interruption)) if wait => {
                let delay = interruption.retry_after.max(Duration::from_millis(250));
                if delay >= deadline.saturating_duration_since(Instant::now()) {
                    return Err(crate::unknown_outcome(format!(
                        "access wait deadline cannot accommodate another retry after {}",
                        interruption.reason,
                    )));
                }
                std::thread::sleep(delay);
            }
            Err(AttemptFailure::Transient(interruption)) => return Err(interruption.error),
        }
    }
}

fn exchange_once(
    request: &Request,
    url: &url::Url,
    signer: &Credentials,
    deadline: Instant,
) -> Result<Vec<u8>, AttemptFailure> {
    let transport = |error| {
        let diagnostic = crate::unknown_outcome(
            "access request transport failed; resume with the same state file",
        );
        match error {
            AttemptFailure::Transient(mut interruption) => {
                interruption.error = diagnostic;
                AttemptFailure::Transient(interruption)
            }
            AttemptFailure::Terminal { .. } => diagnostic.into(),
        }
    };
    let mut response =
        crate::http_exchange(request, url, signer, Some(deadline), false).map_err(transport)?;
    let status = response.status();
    if !matches!(status.as_u16(), 200 | 201) {
        if let Some(mut interruption) = Transient::status(status, response.headers()) {
            interruption.error =
                crate::unknown_outcome(format!("HTTP {status}; resume with the same state file"));
            return Err(AttemptFailure::Transient(interruption));
        }
        return Err(failure(format!(
            "access request endpoint returned HTTP {}",
            status.as_u16()
        ))
        .into());
    }
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_JSON + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| transport(http_transport_error(error.into(), true)))?;
    if bytes.len() as u64 > MAX_JSON {
        return Err(invalid().into());
    }
    Ok(bytes)
}

fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn check_reply(state: &State, reply: &Reply) -> Result<(), CliError> {
    let request = serde_json::to_value(&state.request).map_err(failure)?;
    let digest = hex::encode(Sha256::digest(request.to_string().as_bytes()));
    if !lowercase_hex(&reply.request_id, 48)
        || state
            .request_id
            .as_ref()
            .is_some_and(|id| id != &reply.request_id)
        || reply.request != state.request
        || reply.request_sha256 != digest
        || reply.expires_at <= 0
    {
        return Err(invalid());
    }
    Ok(())
}

fn unix_time() -> Result<i64, CliError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|now| now.as_secs() as i64)
        .map_err(failure)
}

#[derive(Deserialize)]
struct Effective {
    grant: Option<Grant>,
}
#[derive(Deserialize)]
struct Grant {
    project: String,
    recipient: String,
    scope: String,
    permissions: Vec<String>,
    expires_at: i64,
    delegable: bool,
}

fn print_status(
    state: &State,
    signer: &Credentials,
    reply: &Reply,
    deadline: Option<Instant>,
) -> Result<bool, CliError> {
    let verified = if reply.state == Phase::Approved {
        let effective: Effective = exchange(
            state,
            signer,
            Method::GET,
            &format!("{ROUTE}/{}/effective", reply.request_id),
            None,
            deadline,
        )?;
        let now = unix_time()?;
        effective.grant.is_some_and(|grant| {
            grant.project == state.request.project
                && grant.recipient == state.request.principal
                && tixology::validate_path(&grant.scope).is_ok()
                && state.request.scope.starts_with(&grant.scope)
                && state
                    .request
                    .permissions
                    .iter()
                    .all(|permission| grant.permissions.contains(permission))
                && grant.expires_at > now
                && (!state.request.delegable || grant.delegable)
        })
    } else {
        false
    };
    let status = if reply.state == Phase::Approved && !verified {
        json!("approved_unverified")
    } else {
        json!(reply.state)
    };
    writeln!(
        io::stdout().lock(),
        "{}",
        json!({
            "request_id": reply.request_id, "request_sha256": reply.request_sha256,
            "state": status, "expires_at": reply.expires_at, "access_verified": verified,
        })
    )
    .map_err(failure)?;
    Ok(verified)
}

impl Handoff {
    fn deliver(&self, origin: &str, reply: &Reply, file: Option<&Path>) -> Result<(), CliError> {
        let prefix = format!("{origin}/v1/deployment/request#access=");
        if self.qr_payload != self.link
            || !self
                .link
                .strip_prefix(&prefix)
                .is_some_and(|token| lowercase_hex(token, 64))
            || self.code.len() != 24
            || !self.code.split('-').all(|chunk| {
                chunk.len() == 4
                    && chunk
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
            })
        {
            return Err(invalid());
        }
        if let Some(file) = file {
            let encoded = serde_json::to_vec(&json!({
                "approval_url": self.link, "code": self.code, "qr": self.qr()?,
                "request_sha256": reply.request_sha256, "expires_at": reply.expires_at,
            }))
            .map_err(failure)?;
            write_private(file, &encoded, false)?;
            return Ok(());
        }
        #[cfg(unix)]
        if let Ok(mut terminal) = crate::dashboard_invite::terminal_sink() {
            writeln!(terminal, "Approval URL: {}\nCode: {}\nRequest fingerprint: {}\nExpires at (Unix seconds): {}\n{}",
                self.link, self.code, reply.request_sha256, reply.expires_at, self.qr()?).map_err(failure)?;
            return Ok(());
        }
        let _ = writeln!(
            io::stderr().lock(),
            "No foreground terminal for the private handoff. Repeat the request with the same state file and a fresh --handoff-file path."
        );
        Ok(())
    }

    fn qr(&self) -> Result<String, CliError> {
        Ok(QrCode::new(self.qr_payload.as_bytes())
            .map_err(|_| invalid())?
            .render::<unicode::Dense1x2>()
            .build())
    }
}

fn invalid() -> CliError {
    input_error("invalid access request state or server response")
}

fn read_state(path: &Path) -> Result<Option<State>, CliError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failure(error)),
    };
    let metadata = file.metadata().map_err(failure)?;
    if !metadata.is_file() || metadata.len() > MAX_JSON {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(input_error(
                "access request state must be owned by you and private",
            ));
        }
    }
    let state: State = serde_json::from_reader(file.take(MAX_JSON + 1)).map_err(|_| invalid())?;
    if state
        .request_id
        .as_ref()
        .is_some_and(|id| !lowercase_hex(id, 48))
    {
        return Err(invalid());
    }
    Ok(Some(state))
}

fn write_private(path: &Path, bytes: &[u8], replace: bool) -> Result<(), CliError> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(directory).map_err(failure)?;
    temporary.write_all(bytes).map_err(failure)?;
    temporary.as_file().sync_all().map_err(failure)?;
    if replace {
        temporary
            .persist(path)
            .map_err(|error| failure(error.error))?;
    } else {
        temporary
            .persist_noclobber(path)
            .map_err(|error| failure(error.error))?;
    }
    File::open(directory)
        .and_then(|dir| dir.sync_all())
        .map_err(failure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        net::{TcpListener, TcpStream},
    };
    use zeroize::Zeroizing;

    fn fixture(origin: &str) -> (State, Credentials) {
        let signer = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
        let state = State {
            profile: "fixture".into(),
            created_at: unix_time().unwrap(),
            request_id: None,
            request: Submission {
                operation_id: "fixture-operation".into(),
                kind: "enrollment".into(),
                origin: origin.into(),
                project: "fixture".into(),
                principal: signer.public_key().unwrap(),
                scope: "/task/fixture/".into(),
                permissions: vec!["read".into()],
                duration_seconds: 300,
                delegable: false,
                reason: "synthetic access request".into(),
                request_ttl_seconds: 900,
                ticket: None,
                agent_identity: None,
            },
        };
        (state, signer)
    }

    fn receive(socket: &mut TcpStream, url: &str, method: &str) -> Value {
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with(&format!("{method} ")));
        let mut authorization = String::new();
        let mut length = 0;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.trim_end().split_once(':').unwrap();
            if name.eq_ignore_ascii_case("authorization") {
                authorization = value.trim().into();
            } else if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        tixology_identity::verify(&authorization, url, method, &body, unix_time().unwrap())
            .unwrap();
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        }
    }

    #[test]
    fn lost_reply_replays_same_signed_submission_after_reloading_state() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (mut state, signer) = fixture(&origin);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        write_private(&path, &serde_json::to_vec(&state).unwrap(), false).unwrap();
        let payload = serde_json::to_value(&state.request).unwrap();
        let id = "a".repeat(48);
        let server_id = id.clone();
        let server = std::thread::spawn(move || {
            let url = format!("{origin}{ROUTE}");
            let (mut socket, _) = listener.accept().unwrap();
            assert_eq!(receive(&mut socket, &url, "POST"), payload);
            drop(socket);
            let (mut socket, _) = listener.accept().unwrap();
            assert_eq!(receive(&mut socket, &url, "POST"), payload);
            let reply = json!({
                "request_id": server_id,
                "request_sha256": hex::encode(Sha256::digest(payload.to_string())),
                "request": payload, "state": "pending", "expires_at": unix_time().unwrap() + 60,
            })
            .to_string();
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
        });
        let error = request_status(&path, &mut state, &signer, true, None)
            .err()
            .unwrap();
        assert_eq!(error.0, 3);
        let mut restored = read_state(&path).unwrap().unwrap();
        let reply = request_status(&path, &mut restored, &signer, false, None).unwrap();
        assert_eq!(reply.request_id, id);
        assert_eq!(read_state(&path).unwrap().unwrap().request_id, Some(id));
        server.join().unwrap();
    }

    #[test]
    fn wait_retries_disconnect_429_and_503_but_stops_on_forbidden() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (state, signer) = fixture(&origin);
        let server = std::thread::spawn(move || {
            for status in [None, Some(429), Some(503), Some(403)] {
                let (mut socket, _) = listener.accept().unwrap();
                assert_eq!(
                    receive(&mut socket, &format!("{origin}{ROUTE}"), "GET"),
                    Value::Null
                );
                if let Some(status) = status {
                    write!(socket, "HTTP/1.1 {status} Fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = exchange::<Value>(&state, &signer, Method::GET, ROUTE, None, Some(deadline))
            .unwrap_err();
        assert!(error.1.to_string().contains("HTTP 403"), "{}", error.1);
        assert!(Instant::now() < deadline);
        server.join().unwrap();
    }

    #[test]
    fn request_http_interruption_reports_the_status_with_recovery_guidance() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (state, signer) = fixture(&origin);
        let server = std::thread::spawn(move || {
            for status in [429, 503] {
                let (mut socket, _) = listener.accept().unwrap();
                receive(&mut socket, &format!("{origin}{ROUTE}"), "POST");
                write!(
                    socket,
                    "HTTP/1.1 {status} Fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        for status in [429, 503] {
            let error =
                exchange::<Value>(&state, &signer, Method::POST, ROUTE, Some(json!({})), None)
                    .unwrap_err();
            assert_eq!(error.0, 3);
            let message = error.1.to_string();
            assert!(message.contains(&format!("HTTP {status}")), "{message}");
            assert!(message.contains("same state file"), "{message}");
        }
        server.join().unwrap();
    }

    #[test]
    fn retry_after_beyond_wait_deadline_is_not_followed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (state, signer) = fixture(&origin);
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            receive(&mut socket, &format!("{origin}{ROUTE}"), "GET");
            write!(socket, "HTTP/1.1 429 Fixture\r\nRetry-After: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let error = exchange::<Value>(&state, &signer, Method::GET, ROUTE, None, Some(deadline))
            .unwrap_err();
        assert!(error.1.to_string().contains("deadline cannot accommodate"));
        assert!(Instant::now() < deadline);
        server.join().unwrap();
    }

    #[test]
    fn headless_handoff_reports_recovery_without_disclosing_proof() {
        const FIXTURE: &str = "TIX_TEST_HEADLESS_ACCESS_HANDOFF";
        let token = "c".repeat(64);
        let code = "1234-1234-1234-1234-1234";
        if std::env::var_os(FIXTURE).is_some() {
            let origin = "https://example.test";
            let (state, _) = fixture(origin);
            let reply = Reply {
                request_id: "a".repeat(48),
                request_sha256: "b".repeat(64),
                request: state.request,
                state: Phase::Pending,
                expires_at: unix_time().unwrap() + 60,
                handoff: None,
            };
            let link = format!("{origin}/v1/deployment/request#access={token}");
            Handoff {
                qr_payload: link.clone(),
                link,
                code: code.into(),
            }
            .deliver(origin, &reply, None)
            .unwrap();
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "access_request::tests::headless_handoff_reports_recovery_without_disclosing_proof",
                "--nocapture",
            ])
            .env(FIXTURE, "1")
            .output()
            .unwrap();
        assert!(output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("same state file") && stderr.contains("--handoff-file"),
            "{stderr}"
        );
        for bytes in [&stderr, &String::from_utf8(output.stdout).unwrap()] {
            assert!(!bytes.contains(&token) && !bytes.contains(code));
        }
    }

    #[test]
    fn handoff_file_is_private_and_rejects_cross_origin_or_replacement() {
        let (state, _) = fixture("https://example.test");
        let reply = Reply {
            request_id: "a".repeat(48),
            request_sha256: "b".repeat(64),
            request: state.request,
            state: Phase::Pending,
            expires_at: unix_time().unwrap() + 60,
            handoff: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("handoff.json");
        let link = format!(
            "https://evil.test/v1/deployment/request#access={}",
            "c".repeat(64)
        );
        let mut handoff = Handoff {
            qr_payload: link.clone(),
            link,
            code: "1234-1234-1234-1234-1234".into(),
        };
        assert!(
            handoff
                .deliver("https://example.test", &reply, Some(&path))
                .is_err()
        );
        assert!(!path.exists());
        handoff.link = handoff.link.replace("evil.test", "example.test");
        handoff.qr_payload = handoff.link.clone();
        handoff
            .deliver("https://example.test", &reply, Some(&path))
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        }
        assert!(
            handoff
                .deliver("https://example.test", &reply, Some(&path))
                .is_err()
        );
        let data: Value = serde_json::from_reader(File::open(path).unwrap()).unwrap();
        assert_eq!(data["approval_url"], handoff.link);
        assert!(data["qr"].as_str().unwrap().contains('\n'));
    }
}
