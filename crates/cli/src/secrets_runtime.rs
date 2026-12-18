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
    Supervise {
        /// Read a JSON array of scoped checkout inputs
        #[arg(long)]
        checkouts: PathBuf,
        /// Read the private Turtle recipe graph for those references
        #[arg(long)]
        recipes: Option<PathBuf>,
    },
    /// Start a worker process with a claim-scoped RAM cache
    Session {
        ticket: String,
        lease_generation: String,
        /// Request a reference ahead of use if its private manager recipe permits it
        #[arg(long, conflicts_with = "managed")]
        prefetch: Vec<String>,
        #[command(flatten)]
        managed: managed::Args,
        #[arg(
            last = true,
            required_unless_present = "managed",
            conflicts_with = "managed"
        )]
        command: Vec<OsString>,
    },
    /// Authorize managed recipients over an inherited private controller connection
    RecipientController {
        #[arg(long)]
        fd: i32,
        #[arg(long)]
        recipes: PathBuf,
        #[arg(long)]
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
    Consume { reference: String },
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
