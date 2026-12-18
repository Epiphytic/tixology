//! Local manager and per-worker custody. The host sees only signed bindings and ciphertext.
use super::*;
use clap::Subcommand;
use std::{
    ffi::OsString,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use tixology::secret_authorization::{WORKER_INELIGIBLE, WORKER_INELIGIBLE_MESSAGE};
use tixology_identity::{SecretBinding, SecretFrame, sign_secret_event};

mod bundle;
mod managed;
mod manager;
mod supervision;
pub(crate) use supervision::{claim_readiness, task_readiness};
mod worker;

type Output<T> = std::result::Result<T, CliError>;

#[derive(Debug, Subcommand)]
pub(crate) enum SecretRuntimeCommand {
    /// Serve checked-out references from a private Turtle recipe graph
    Serve {
        #[arg(long)]
        recipes: PathBuf,
    },
    /// Serve and renew explicitly selected checkouts for a supervised provider
    ///
    /// Run as the designated manager. After the provider reports ready, use
    /// tix secrets task-readiness from the same host, account and state directory.
    #[command(
        after_long_help = r#"A project checkout file can contain this JSON array.
  [{"scope_kind":"project","scope_path":"","reference":"registry-read","ttl":120}]

Use tix secrets supervise --checkouts CHECKOUTS.json --recipes RECIPES.ttl."#
    )]
    Supervise {
        /// Owner-only JSON array of up to 64 checkouts with TTLs of 12 to 3600 seconds
        #[arg(long, value_name = "FILE")]
        checkouts: PathBuf,
        /// Owner-only Turtle recipes for the selected references
        #[arg(long, value_name = "FILE")]
        recipes: Option<PathBuf>,
    },
    /// Start a claim-scoped secret session for a worker
    ///
    /// A native worker supplies a child command after --. A trusted supervisor
    /// starts --managed inside the existing signing-only worker session and
    /// keeps stdin open for the lifetime of the assignment.
    #[command(
        after_long_help = r#"Start a native worker from the shell with its current lease generation.
  tix secrets session TICKET_ID LEASE_GENERATION -- /absolute/path/to/worker

Inside the signing-only worker session, the supervisor can start a managed recipient.
  tix secrets session TICKET_ID LEASE_GENERATION --managed --revision WORK_REVISION \
    --consumer-policy /private/consumers.json --controller-fd FD

The policy and controller are required when the pinned revision has effective
secret references. Closing stdin ends managed custody."#
    )]
    Session {
        /// Native task ID from the claim
        #[arg(value_name = "TICKET_ID")]
        ticket: String,
        /// Exact generation from the current claim receipt
        #[arg(value_name = "LEASE_GENERATION")]
        lease_generation: String,
        /// Request a reference ahead of use in a native session if the manager recipe permits it
        #[arg(long, conflicts_with = "managed", value_name = "REFERENCE")]
        prefetch: Vec<String>,
        #[command(flatten)]
        managed: managed::Args,
        /// Child program and arguments for a native session, following --
        #[arg(
            last = true,
            required_unless_present = "managed",
            conflicts_with = "managed"
        )]
        command: Vec<OsString>,
    },
    /// Authorize managed recipients over an inherited private controller connection
    ///
    /// Run with the designated manager's native Nostr profile and supervised
    /// provider. Use the same CLI build on both ends of the private Unix socket
    /// pair. The trusted supervisor passes the peer descriptor to the managed
    /// secret session and keeps both ends away from the model host.
    #[command(
        after_long_help = r#"The supervisor starts this process with the manager end already open.
  tix --profile registry-manager secrets recipient-controller --fd FD \
    --recipes /private/registry.ttl --policy-sha256 DIGEST"#
    )]
    RecipientController {
        /// Inherited manager end of a connected Unix socket pair, greater than 2
        #[arg(long, value_name = "FD")]
        fd: i32,
        /// Owner-only supervised Turtle recipe file with scoped recipients enabled
        #[arg(long, value_name = "FILE")]
        recipes: PathBuf,
        /// Lowercase hex SHA-256 of the exact policy file bytes (64 characters)
        #[arg(long, value_name = "DIGEST")]
        policy_sha256: String,
    },
    /// Request a reference and cache its encrypted delivery
    Fetch {
        reference: String,
        /// Explicitly request a replacement using a fresh issuance ID
        #[arg(long)]
        refresh: bool,
    },
    /// Deliver a cached secret directly to a local child process
    Exec {
        reference: String,
        /// Permit this environment variable from the selected bundle
        #[arg(long = "env", value_name = "NAME")]
        names: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    /// Deliver a value to the trusted consumer pinned for this reference
    ///
    /// Run inside an authorized managed worker session. The CLI can fetch the
    /// reference on demand and checks the claim again before starting the pinned
    /// consumer. The program receives the value on stdin and runs with an empty
    /// environment. Its output is discarded.
    #[command(
        after_long_help = "Use the public logical reference name from the assignment.\n  tix secrets consume registry-read"
    )]
    Consume {
        /// Logical reference from the effective task document and consumer policy
        reference: String,
    },
    /// Check the private scoped recipient connection without requesting a secret
    RecipientProbe,
    /// Evict all cached secrets for this worker session
    Evict,
}

impl SecretRuntimeCommand {
    pub(crate) fn fence_controller_channel(&self) -> Output<()> {
        let fd = match self {
            Self::Session { managed, .. } => managed.controller_fd,
            Self::RecipientController { fd, .. } => Some(*fd),
            _ => None,
        };
        fd.map_or(Ok(()), managed::fence_inherited)
    }

    pub(crate) fn allowed_in_signing_session(&self) -> bool {
        matches!(self, Self::Session { managed, .. } if managed.managed)
            || matches!(
                self,
                Self::Fetch { .. } | Self::Consume { .. } | Self::RecipientProbe | Self::Evict
            )
    }
}

pub(crate) fn run(
    cmd: SecretRuntimeCommand,
    origin: &str,
    project: &str,
    credentials: &Credentials,
    profile: Option<&str>,
) -> Output<()> {
    let target = Target::new(origin, project, credentials)?;
    match cmd {
        SecretRuntimeCommand::Serve { recipes } => manager::serve(&target, &recipes),
        SecretRuntimeCommand::Supervise { checkouts, recipes } => {
            manager::supervise(&target, &checkouts, recipes.as_deref())
        }
        SecretRuntimeCommand::Session {
            ticket,
            lease_generation,
            prefetch,
            managed,
            command,
        } => {
            if managed.managed {
                worker::managed_session(&target, ticket, lease_generation, managed)
            } else {
                worker::session(
                    &target,
                    profile,
                    ticket,
                    lease_generation,
                    &prefetch,
                    &command,
                )
            }
        }
        SecretRuntimeCommand::RecipientController {
            fd,
            recipes,
            policy_sha256,
        } => managed::controller(&target, fd, &recipes, &policy_sha256),
        SecretRuntimeCommand::Fetch { reference, refresh } => {
            worker::fetch(&target, reference, refresh)
        }
        SecretRuntimeCommand::Exec {
            reference,
            names,
            command,
        } => worker::execute(&target, reference, &names, &command),
        SecretRuntimeCommand::Consume { reference } => worker::consume(&target, reference),
        SecretRuntimeCommand::RecipientProbe => worker::probe(&target),
        SecretRuntimeCommand::Evict => worker::evict(&target),
    }
}

pub(crate) fn evict_active(origin: &str, project: &str, credentials: &Credentials) {
    if worker::has_session()
        && let Ok(target) = Target::new(origin, project, credentials)
    {
        let _ = worker::evict(&target);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthorityFailure {
    Ineligible,
    Denied,
    Unavailable,
}

impl AuthorityFailure {
    fn error(self) -> CliError {
        match self {
            Self::Ineligible => {
                failure(format!("{WORKER_INELIGIBLE}: {WORKER_INELIGIBLE_MESSAGE}"))
            }
            Self::Denied | Self::Unavailable => {
                failure("secret authority could not be established")
            }
        }
    }
}

#[derive(serde::Deserialize)]
struct Authority {
    expires_at: i64,
    discarded_for: Option<String>,
}

fn same_issuance_scope(left: &SecretBinding, right: &SecretBinding) -> bool {
    left.deployment == right.deployment
        && left.ticket == right.ticket
        && left.worker == right.worker
        && left.lease_generation == right.lease_generation
        && left.reference == right.reference
        && left.manager == right.manager
        && left.checkout_generation == right.checkout_generation
        && left.recipient == right.recipient
}

struct Target<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
    deployment: String,
    key: String,
    secret: Option<&'a str>,
}

impl<'a> Target<'a> {
    fn new(origin: &'a str, project: &'a str, credentials: &'a Credentials) -> Output<Self> {
        let secret = match credentials {
            Credentials::Nostr(secret) => Some(secret.as_str()),
            Credentials::Session(_) => None,
            _ => return Err(input_error("secret custody requires a Nostr identity")),
        };
        let deployment = deployment(origin, project)?;
        Ok(Self {
            origin,
            project,
            credentials,
            deployment,
            secret,
            key: credentials.public_key().map_err(input_error)?,
        })
    }

    fn native_secret(&self) -> Output<&str> {
        self.secret
            .ok_or_else(|| input_error("this secret operation requires the native custody profile"))
    }

    fn checked_request<T: serde::de::DeserializeOwned>(
        &self,
        request: Request,
    ) -> std::result::Result<T, AuthorityFailure> {
        let url = request
            .url(self.origin, self.project)
            .map_err(|_| AuthorityFailure::Unavailable)?;
        checked_request_at(self.credentials, request, url)
    }

    fn request<T: serde::de::DeserializeOwned>(&self, request: Request) -> Output<T> {
        self.checked_request(request)
            .map_err(AuthorityFailure::error)
    }

    fn post<T: serde::de::DeserializeOwned>(&self, route: &str, data: Value) -> Output<T> {
        self.request(Request::post(route, data))
    }

    fn check_authority(
        &self,
        binding: &SecretBinding,
        manager: bool,
    ) -> std::result::Result<Authority, AuthorityFailure> {
        if binding.deployment != self.deployment {
            return Err(AuthorityFailure::Denied);
        }
        let mut body = json!({ "binding": binding });
        if manager {
            body["role"] = "manager".into();
        }
        let mut authority: Authority =
            self.checked_request(Request::post("/secrets/check", body))?;
        authority.expires_at = binding.expires_at.min(authority.expires_at);
        if authority.expires_at <= now().map_err(|_| AuthorityFailure::Unavailable)? {
            return Err(AuthorityFailure::Denied);
        }
        Ok(authority)
    }

    fn check(&self, binding: &SecretBinding) -> Output<i64> {
        self.check_authority(binding, false)
            .map(|authority| authority.expires_at)
            .map_err(AuthorityFailure::error)
    }

    fn check_manager(&self, binding: &SecretBinding) -> Output<i64> {
        self.check_authority(binding, true)
            .map(|authority| authority.expires_at)
            .map_err(AuthorityFailure::error)
    }

    fn connect(&self) -> Output<WatchSocket> {
        let request = Request::new(Method::GET, "/secrets/relay", None);
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let mut socket = connect_watch(request, url, self.credentials)
            .map_err(|_| failure("could not connect to secret relay"))?;
        let tcp = match socket.get_ref() {
            MaybeTlsStream::Plain(stream) => &stream.tcp,
            MaybeTlsStream::Rustls(tls) => &tls.sock.tcp,
            _ => return Err(failure("unsupported secret relay socket")),
        };
        tcp.set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(failure)?;
        tcp.set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(failure)?;
        if !matches!(receive(&mut socket)?, Incoming::Ready) {
            return Err(failure("secret relay did not become ready"));
        }
        Ok(socket)
    }

    fn sign(
        &self,
        binding: &SecretBinding,
        content: &str,
    ) -> Output<tixology_identity::SecretEvent> {
        let delivery = !content.is_empty();
        let recipient = if delivery {
            binding.recipient_key()
        } else {
            binding.manager.as_str()
        };
        let bytes = serde_json::to_vec(binding).map_err(failure)?;
        sign_secret_event(
            self.native_secret()?,
            delivery,
            recipient,
            &bytes,
            content,
            now()?,
        )
        .map_err(|_| failure("could not sign secret relay event"))
    }
}

fn checked_request_at<T: serde::de::DeserializeOwned>(
    credentials: &Credentials,
    request: Request,
    url: Url,
) -> std::result::Result<T, AuthorityFailure> {
    let mut response = response(request, url, credentials).map_err(|(_, error)| {
        match error.downcast_ref::<retry::HttpFailure>() {
            Some(error) if error.worker_ineligible => AuthorityFailure::Ineligible,
            Some(error) if matches!(error.status.as_u16(), 401 | 403 | 404 | 409 | 410) => {
                AuthorityFailure::Denied
            }
            _ => AuthorityFailure::Unavailable,
        }
    })?;
    let bytes = response
        .body_mut()
        .read_to_vec()
        .map_err(|_| AuthorityFailure::Unavailable)?;
    serde_json::from_slice(&bytes).map_err(|_| AuthorityFailure::Unavailable)
}

fn deployment(origin: &str, project: &str) -> Output<String> {
    Ok(Request::new(Method::GET, "/", None)
        .url(origin, project)
        .map_err(input_error)?
        .as_str()
        .trim_end_matches('/')
        .to_owned())
}

fn now() -> Output<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(failure)?
        .as_secs() as i64)
}

fn random_id() -> Output<String> {
    let mut buffer = Zeroizing::new([0_u8; 32]);
    getrandom::fill(buffer.as_mut())
        .map_err(|_| failure("could not generate secure randomness"))?;
    Ok(hex::encode(buffer.as_ref()))
}

enum Incoming {
    Ready,
    Frame(Box<SecretFrame>),
    Pong(tungstenite::Bytes),
    Rejected,
    Accepted { forwarded: bool },
    Idle,
    Other,
}

fn receive(socket: &mut WatchSocket) -> Output<Incoming> {
    match socket.read() {
        Ok(Message::Text(text)) => {
            let wire: Value =
                serde_json::from_str(&text).map_err(|_| failure("invalid secret relay frame"))?;
            match wire.get("type").and_then(Value::as_str) {
                Some("ready") => Ok(Incoming::Ready),
                Some("request" | "delivery") => serde_json::from_value(wire)
                    .map(Incoming::Frame)
                    .map_err(|_| failure("invalid signed secret frame")),
                Some("error") => Ok(Incoming::Rejected),
                Some("accepted") => Ok(Incoming::Accepted {
                    forwarded: wire["forwarded"].as_bool().unwrap_or(false),
                }),
                _ => Ok(Incoming::Other),
            }
        }
        Ok(Message::Pong(bytes)) => Ok(Incoming::Pong(bytes)),
        Ok(Message::Ping(_)) => {
            socket
                .flush()
                .map_err(|_| failure("secret relay disconnected"))?;
            Ok(Incoming::Other)
        }
        Err(tungstenite::Error::Io(error))
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Ok(Incoming::Idle)
        }
        Ok(Message::Close(_)) | Err(_) => Err(failure("secret relay disconnected")),
        Ok(_) => Ok(Incoming::Other),
    }
}

fn transmit(socket: &mut WatchSocket, frame: &SecretFrame) -> Output<()> {
    let wire = serde_json::to_string(frame).map_err(|_| failure("invalid secret relay frame"))?;
    if wire.len() > MAX_BODY {
        return Err(failure("secret relay frame exceeds the request limit"));
    }
    socket
        .send(Message::Text(wire.into()))
        .map_err(|_| failure("secret relay disconnected"))
}
