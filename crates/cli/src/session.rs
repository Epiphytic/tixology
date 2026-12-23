use super::*;

pub(crate) mod doctor;
pub(crate) mod identity;
pub(crate) mod recovery;
use serde::Deserialize;
use std::{
    collections::HashMap,
    ffi::OsString,
    fs,
    os::fd::AsRawFd,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, symlink},
        net::{UnixListener, UnixStream},
        process::{CommandExt, ExitStatusExt},
    },
    path::PathBuf,
    process::{Child, Command as Process},
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const SOCKET: &str = "TIXOLOGY_SESSION_SOCKET";
const CAPABILITY: &str = "TIXOLOGY_SESSION_CAPABILITY";
pub(crate) const INVENTORY: &str = "TIXOLOGY_SESSION_INVENTORY";
pub(crate) const MAX_LEASES: usize = 128;
pub(crate) const ARTIFACT_CHUNK: usize = 1024 * 1024;
const FRAME_LIMIT: usize = MAX_BODY * 5 + 16 * 1024;

#[derive(Subcommand)]
pub(crate) enum Control {
    /// Manage local agent attribution for an explicit origin and project
    #[command(subcommand)]
    Identity(identity::Operation),
    /// Run a fixed trusted command repeatedly with one registered Nostr signer
    Daemon(identity::Daemon),
    /// Verify the inherited signing session and any bound lease
    Check,
    /// Run a command with a local, profile-scoped signing session
    Run {
        /// Fail if macOS Keychain access requires user interaction
        #[arg(long)]
        no_prompt: bool,
        /// Open only the original bound lease for attended submission or exact receipt replay
        #[arg(long)]
        attended_recovery: bool,
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
}

pub(crate) fn active() -> bool {
    [SOCKET, CAPABILITY, INVENTORY]
        .into_iter()
        .any(|name| env::var_os(name).is_some())
}

pub(crate) fn explicit_selection() -> bool {
    // The leading selector is part of the capability the broker authenticates.
    // Changing it cannot turn a workspace session into an explicit session.
    env::var(CAPABILITY)
        .map(Zeroizing::new)
        .is_ok_and(|capability| capability.len() == 64 && capability.starts_with('1'))
}

pub(crate) struct Signer {
    socket: PathBuf,
    capability: Zeroizing<String>,
    profile: Option<String>,
    public_key: String,
}

#[derive(Serialize)]
struct Outbound<'a> {
    capability: &'a str,
    profile: Option<&'a str>,
    action: &'a Action,
}

#[derive(Deserialize)]
struct Inbound {
    capability: String,
    profile: Option<String>,
    action: Action,
}

#[derive(Deserialize, Serialize)]
enum Action {
    PublicKey,
    Check {
        target: String,
        lease: Option<String>,
    },
    CheckManaged(String),
    AttachWorker {
        target: String,
        pid: u32,
        expected_key: Option<String>,
    },
    Sign {
        url: String,
        method: String,
        body: Vec<u8>,
    },
    SignArtifactChunk {
        url: String,
        sha256: [u8; 32],
    },
    ReadLease(String),
    RecoveryLease {
        target: String,
        entry: String,
        retire: bool,
    },
    SaveLease {
        entry: String,
        token: String,
        expires: i64,
    },
    DeleteLease(String),
}

impl Drop for Action {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Sign { body, .. } => body.zeroize(),
            Self::SaveLease { token, .. } => token.zeroize(),
            _ => (),
        }
    }
}

struct Lease {
    token: Zeroizing<String>,
    expires: i64,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(i64::MAX)
}

impl Signer {
    pub(crate) fn connect(profile: Option<&str>) -> std::result::Result<Self, CliError> {
        let profile = keystore::profile_name(profile.unwrap_or(keystore::DEFAULT_PROFILE))?;
        let mut signer = Self::from_environment(Some(profile.to_owned()))?;
        let key = signer
            .exchange(&Action::PublicKey)?
            .ok_or_else(unavailable)?;
        nostr_public_key(&key).map_err(|_| unavailable())?;
        signer.public_key = key.to_string();
        Ok(signer)
    }

    fn from_environment(profile: Option<String>) -> std::result::Result<Self, CliError> {
        let recovery = recovery::Deadline::new().attempt("signing_socket");
        let socket = env::var_os(SOCKET).map(PathBuf::from).ok_or_else(|| {
            recovery.event("socket_missing", "permanent");
            unavailable()
        })?;
        let capability = Zeroizing::new(env::var(CAPABILITY).map_err(|_| {
            recovery.event("authority_ended", "permanent");
            unavailable()
        })?);
        if !socket.is_absolute()
            || capability.len() != 64
            || !capability.bytes().all(|b| b.is_ascii_hexdigit())
        {
            recovery.event("socket_invalid", "permanent");
            return Err(unavailable());
        }
        Ok(Self {
            socket,
            capability,
            profile,
            public_key: String::new(),
        })
    }

    pub(crate) fn public_key(&self) -> &str {
        &self.public_key
    }

    pub(crate) fn sign(
        &self,
        url: &Url,
        method: &str,
        body: &[u8],
    ) -> std::result::Result<Zeroizing<String>, CliError> {
        if body.len() > MAX_BODY && method == "PUT" && body.len() <= ARTIFACT_CHUNK {
            use sha2::{Digest, Sha256};
            return self
                .exchange(&Action::SignArtifactChunk {
                    url: url.to_string(),
                    sha256: Sha256::digest(body).into(),
                })?
                .ok_or_else(unavailable);
        }
        self.exchange(&Action::Sign {
            url: url.to_string(),
            method: method.to_owned(),
            body: body.to_vec(),
        })?
        .ok_or_else(unavailable)
    }

    fn exchange(
        &self,
        action: &Action,
    ) -> std::result::Result<Option<Zeroizing<String>>, CliError> {
        let budget = recovery::Deadline::new();
        let mut recovery = budget.attempt("signing_socket");
        let (stream, endpoint) =
            recovery::connect_signer(&self.socket, &mut recovery).map_err(|_| unavailable())?;
        recovery.recovered();
        let frame_limit = Instant::now() + Duration::from_secs(5);
        let deadline = if crate::recovery_budget::duration().is_zero() {
            frame_limit
        } else {
            budget.end().min(frame_limit)
        };
        self.exchange_connected(action, &stream, deadline, &recovery, Some(endpoint))
    }

    fn exchange_connected(
        &self,
        action: &Action,
        stream: &UnixStream,
        deadline: Instant,
        recovery: &recovery::Recovery,
        endpoint: Option<recovery::Endpoint>,
    ) -> std::result::Result<Option<Zeroizing<String>>, CliError> {
        let frame = encode_frame(&Outbound {
            capability: &self.capability,
            profile: self.profile.as_deref(),
            action,
        })
        .inspect_err(|_| recovery.event("protocol", "permanent"))?;
        // Reconnect only before HTTP dispatch. A lease change may already have
        // committed, so it must never enter the second exchange.
        let send = |socket: &UnixStream| {
            write_encoded(socket, deadline, &frame)?;
            read_encoded::<std::result::Result<Option<String>, String>>(socket, deadline)
        };
        let mut result = send(stream);
        if let Err(error) = &result
            && matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
            )
            && matches!(
                action,
                Action::Sign { .. }
                    | Action::SignArtifactChunk { .. }
                    | Action::Check { .. }
                    | Action::PublicKey
            )
            && let Some(identity) = endpoint
            && !crate::recovery_budget::duration().is_zero()
            && Instant::now() < deadline
        {
            recovery.event("socket_exchange_failed", "retrying");
            result = recovery::connect_once(&self.socket, Some(identity))
                .and_then(|(next, _)| send(&next));
            if matches!(result, Ok(Ok(_))) {
                recovery.event("socket_exchange_failed", "recovered");
            } else if result.is_ok() {
                recovery.event("socket_exchange_failed", "permanent");
            }
        }
        let result = result.map_err(|_| {
            recovery.event("socket_exchange_failed", "uncertain");
            if matches!(action, Action::SaveLease { .. } | Action::DeleteLease(_)) {
                unknown_outcome("signing session did not confirm the lease change")
            } else {
                unavailable()
            }
        })?;
        result
            .map(|value| value.map(Zeroizing::new))
            .map_err(input_error)
    }
}

#[derive(Debug)]
pub(crate) struct Unavailable;

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("signing session is unavailable or has expired. Exit the session and run tix credentials binding from the original worktree in an operator shell. Relaunch with the same enrolled signer and original project, then run tix session check. For an interrupted write, verify the original operation receipt before retrying.")
    }
}

impl Error for Unavailable {}

pub(crate) fn unavailable() -> CliError {
    input_error(Unavailable)
}

#[cfg(test)]
#[test]
fn unavailable_session_explains_same_identity_and_receipt_check() {
    let (exit, diagnostic) = unavailable();
    assert_eq!(exit, 2);
    let text = diagnostic.to_string();
    assert!(text.contains("same enrolled signer"), "{text}");
    assert!(text.contains("receipt before retrying"), "{text}");
    assert!(text.contains("tix credentials binding"), "{text}");
    assert!(text.contains("tix session check"), "{text}");
}

fn configure(stream: &UnixStream) -> std::result::Result<(), CliError> {
    // On macOS accepted sockets inherit the listener's nonblocking flag.
    stream.set_nonblocking(false).map_err(|_| unavailable())
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(timeout)
}

fn read_frame<T: serde::de::DeserializeOwned>(
    stream: &UnixStream,
    deadline: Instant,
) -> std::result::Result<T, CliError> {
    read_encoded(stream, deadline).map_err(|_| unavailable())
}

fn read_encoded<T: serde::de::DeserializeOwned>(
    stream: &UnixStream,
    deadline: Instant,
) -> io::Result<T> {
    read_encoded_with(stream, || {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| io::ErrorKind::InvalidInput.into())
    })
}

fn read_encoded_with<T: serde::de::DeserializeOwned>(
    mut stream: &UnixStream,
    mut ready: impl FnMut() -> io::Result<()>,
) -> io::Result<T> {
    let mut data = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0; 4096]);
    loop {
        ready()?;
        let read = match stream.read(&mut *chunk) {
            Ok(0) if data.is_empty() => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(0) => return Err(io::ErrorKind::InvalidData.into()),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if data.is_empty() => return Err(error),
            Err(_) => return Err(io::ErrorKind::InvalidData.into()),
        };
        if data.len() + read > FRAME_LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        data.extend_from_slice(&chunk[..read]);
        if chunk[..read].contains(&b'\n') {
            if data.pop() != Some(b'\n') {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return serde_json::from_slice(&data).map_err(|_| io::ErrorKind::InvalidData.into());
        }
    }
}

fn write_frame(
    stream: &UnixStream,
    deadline: Instant,
    frame: &impl Serialize,
) -> std::result::Result<(), CliError> {
    write_encoded(stream, deadline, &encode_frame(frame)?).map_err(|_| unavailable())
}

fn encode_frame(frame: &impl Serialize) -> std::result::Result<Zeroizing<Vec<u8>>, CliError> {
    let mut data = Zeroizing::new(serde_json::to_vec(frame).map_err(failure)?);
    if data.len() >= FRAME_LIMIT {
        return Err(input_error(
            "signing session message exceeds its size limit",
        ));
    }
    data.push(b'\n');
    Ok(data)
}

fn write_encoded(
    mut stream: &UnixStream,
    deadline: Instant,
    mut unwritten: &[u8],
) -> io::Result<()> {
    let total = unwritten.len();
    while !unwritten.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        match stream.write(unwritten) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => unwritten = &unwritten[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if total == unwritten.len() => return Err(error),
            Err(_) => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
    Ok(())
}

pub(crate) fn load_lease(
    entry: String,
) -> std::result::Result<Option<Zeroizing<String>>, CliError> {
    inherited_signer()?.exchange(&Action::ReadLease(entry))
}

pub(crate) fn save_lease(
    entry: String,
    token: &str,
    expires: i64,
) -> std::result::Result<(), CliError> {
    inherited_signer()?.exchange(&Action::SaveLease {
        entry,
        token: token.to_owned(),
        expires,
    })?;
    Ok(())
}

pub(crate) fn delete_lease(entry: String) -> std::result::Result<(), CliError> {
    inherited_signer()?.exchange(&Action::DeleteLease(entry))?;
    Ok(())
}

fn inherited_signer() -> std::result::Result<Signer, CliError> {
    Signer::from_environment(None)
}

fn parent_pid() -> Option<u32> {
    // SAFETY: getppid has no preconditions.
    let pid = unsafe { libc::getppid() };
    u32::try_from(pid).ok().filter(|pid| *pid > 1)
}

struct Broker<'a> {
    credentials: &'a Credentials,
    profile: &'a str,
    capability: &'a str,
    public_key: String,
    target: Target,
    leases: HashMap<String, Lease>,
    managed_leases: Option<lifecycle::ManagedLeases>,
    recovery_entry: Option<String>,
    supervisor: Option<(u32, String)>,
}

impl<'a> Broker<'a> {
    fn new(
        credentials: &'a Credentials,
        profile: &'a str,
        capability: &'a str,
        target: Target,
        attended_recovery: bool,
    ) -> std::result::Result<Self, CliError> {
        let public_key = credentials.public_key().map_err(input_error)?;
        let managed_leases = lifecycle::ManagedLeases::for_session(
            profile,
            &public_key,
            &target.origin,
            &target.project,
        )?;
        #[cfg(target_os = "macos")]
        if managed_leases.is_some() {
            keystore::configure_interaction(false);
        }
        let mut leases = HashMap::new();
        let bound = bound_claim(&target)?;
        let recovery_entry = if attended_recovery {
            let (_, entry) = bound
                .as_ref()
                .filter(|_| managed_leases.is_some())
                .ok_or_else(|| {
                    input_error("attended recovery requires an original managed turn binding")
                })?;
            Some(entry.clone())
        } else {
            None
        };
        if let Some((claim, entry)) = bound.filter(|_| !attended_recovery) {
            let (token, expires) = if let Some(managed) = &managed_leases {
                managed.load(&entry, now())?.ok_or_else(missing_lease)?
            } else {
                let expires = lifecycle::lease_expiry(&entry, &public_key)?
                    .filter(|expires| *expires > now())
                    .ok_or_else(missing_lease)?;
                let token = keystore::load_lease(&target.origin, &target.project, &claim)?
                    .ok_or_else(missing_lease)?;
                (token, expires)
            };
            leases.insert(entry, Lease { token, expires });
        }
        let supervisor = managed_leases.as_ref().and_then(|_| {
            let pid = parent_pid()?;
            lifecycle::worker_process_identity(pid)
                .ok()
                .map(|stamp| (pid, stamp))
        });
        Ok(Self {
            credentials,
            profile,
            capability,
            public_key,
            target,
            leases,
            managed_leases,
            recovery_entry,
            supervisor,
        })
    }

    fn handle(
        &mut self,
        stream: UnixStream,
        daemon: Option<&identity::Daemon>,
    ) -> std::result::Result<(), CliError> {
        configure(&stream)?;
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut request: Inbound = read_frame(&stream, deadline)?;
        let authenticated = bool::from(
            request
                .capability
                .as_bytes()
                .ct_eq(self.capability.as_bytes()),
        );
        zeroize::Zeroize::zeroize(&mut request.capability);
        let wrong_profile = match &request.action {
            Action::PublicKey
            | Action::Check { .. }
            | Action::Sign { .. }
            | Action::SignArtifactChunk { .. }
            | Action::RecoveryLease { .. } => request.profile.as_deref() != Some(self.profile),
            Action::AttachWorker { .. } => request
                .profile
                .as_deref()
                .is_some_and(|profile| profile != self.profile),
            _ => false,
        };
        let result = if !authenticated {
            Err("invalid signing session capability".to_owned())
        } else if wrong_profile {
            Err("profile does not match the active signing session".to_owned())
        } else {
            let _guard = daemon
                .map(|d| d.check(&self.target, &self.public_key))
                .transpose()?;
            self.perform(&request.action)
                .map_err(|(_, error)| error.to_string())
        };
        // Serialize borrowed values so signed request and token responses remain zeroized.
        write_frame(
            &stream,
            deadline,
            &result.as_ref().map(|value| value.as_deref()),
        )
    }

    fn perform(
        &mut self,
        action: &Action,
    ) -> std::result::Result<Option<Zeroizing<String>>, CliError> {
        let time = now();
        self.leases.retain(|_, lease| lease.expires > time);
        match action {
            Action::PublicKey => Ok(Some(Zeroizing::new(self.public_key.clone()))),
            Action::CheckManaged(target) => {
                if target != self.target.url.as_str() || self.managed_leases.is_none() {
                    return Err(input_error(
                        "exact claim requires a managed signing session for this project",
                    ));
                }
                Ok(None)
            }
            Action::AttachWorker {
                target,
                pid,
                expected_key,
            } => {
                if expected_key
                    .as_deref()
                    .is_some_and(|key| key != self.public_key)
                {
                    return Err(input_error(
                        "selected identity does not match the active signing session",
                    ));
                }
                if target != self.target.url.as_str() {
                    return Err(input_error(
                        "request target does not match the signing session project",
                    ));
                }
                let managed = self.managed_leases.as_ref().ok_or_else(|| {
                    input_error("worker attachment requires an enrolled managed signing session")
                })?;
                let (_, stamp) = self
                    .supervisor
                    .as_ref()
                    .filter(|(parent, _)| parent == pid && parent_pid() == Some(*pid))
                    .ok_or_else(|| {
                        input_error("worker PID must be the original signing session supervisor")
                    })?;
                managed.attach_supervisor(*pid, stamp)?;
                Ok(None)
            }
            Action::Check { target, lease } => {
                if target != self.target.url.as_str() {
                    return Err(input_error(
                        "request target does not match the signing session project",
                    ));
                }
                if let Some(entry) = lease
                    && !self.leases.contains_key(entry)
                {
                    return Err(missing_lease());
                }
                Ok(None)
            }
            Action::Sign { url, method, body } => {
                let url = Url::parse(url).map_err(input_error)?;
                let valid = url.origin() == self.target.url.origin()
                    && url.path().starts_with(self.target.url.path())
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none();
                if !valid {
                    return Err(input_error(
                        "request target does not match the signing session project",
                    ));
                }
                if body.len() > MAX_BODY {
                    return Err(input_error("request body exceeds signing session limit"));
                }
                let method = Method::from_bytes(method.as_bytes()).map_err(input_error)?;
                self.credentials
                    .sign_nostr(&url, method.as_str(), body)
                    .map(Some)
            }
            Action::SignArtifactChunk { url, sha256 } => {
                let target = Url::parse(url).map_err(input_error)?;
                let Credentials::Nostr(secret) = &self.credentials else {
                    return Err(unavailable());
                };
                let (now, nonce) = crate::auth::signing_inputs()?;
                tixology_identity::sign_artifact_chunk(
                    secret,
                    &self.target.url,
                    &target,
                    *sha256,
                    now,
                    &nonce,
                )
                .map(Zeroizing::new)
                .map(Some)
                .map_err(input_error)
            }
            Action::ReadLease(entry) => Ok(self.leases.get(entry).map(|lease| lease.token.clone())),
            Action::RecoveryLease {
                target,
                entry,
                retire,
            } => {
                let managed = self
                    .managed_leases
                    .as_ref()
                    .filter(|_| {
                        target == self.target.url.as_str()
                            && self.recovery_entry.as_ref() == Some(entry)
                    })
                    .ok_or_else(|| {
                        input_error(
                            "attended recovery requires a managed signing session for this project",
                        )
                    })?;
                if *retire {
                    managed.retire(entry)?;
                    self.leases.remove(entry);
                    Ok(None)
                } else {
                    Ok(managed.load(entry, time)?.map(|(token, _)| token))
                }
            }
            Action::SaveLease {
                entry,
                token,
                expires,
            } => {
                use sha2::{Digest, Sha256};
                let claim = hex::encode(Sha256::digest(token.as_bytes()));
                let mut decoded = Zeroizing::new([0u8; 32]);
                hex::decode_to_slice(token, &mut *decoded)
                    .map_err(|_| input_error("invalid server lease token"))?;
                if keystore::lease_entry(&self.target.origin, &self.target.project, &claim)?
                    != *entry
                {
                    return Err(input_error(
                        "lease does not match the signing session project or claim",
                    ));
                }
                if *expires <= time {
                    return Err(input_error("cannot save an expired signing session lease"));
                }
                if self.leases.len() >= MAX_LEASES && !self.leases.contains_key(entry) {
                    return Err(input_error("signing session lease limit reached"));
                }
                if let Some(managed) = &self.managed_leases {
                    // Native lease tokens round-trip through their canonical hex representation.
                    if token.bytes().any(|byte| byte.is_ascii_uppercase()) {
                        return Err(input_error("invalid server lease token"));
                    }
                    managed.save(&claim, token, time, *expires)?;
                }
                self.leases.insert(
                    entry.clone(),
                    Lease {
                        token: Zeroizing::new(token.clone()),
                        expires: *expires,
                    },
                );
                Ok(None)
            }
            Action::DeleteLease(entry) => {
                if let Some(managed) = &self.managed_leases
                    && self.leases.contains_key(entry)
                {
                    managed.retire(entry)?;
                }
                self.leases.remove(entry);
                Ok(None)
            }
        }
    }
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> std::result::Result<Self, CliError> {
        Self::reap_abandoned();
        let random = random()?;
        let path =
            Path::new("/tmp").join(format!("tix-sign-{}-{}", std::process::id(), &random[..32]));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(failure)?;
        Ok(Self(path))
    }

    fn reap_abandoned() {
        let Ok(entries) = fs::read_dir("/tmp") else {
            return;
        };
        // SAFETY: geteuid only reads the effective user ID of this process.
        let uid = unsafe { libc::geteuid() };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some((pid, nonce)) = name
                .to_str()
                .and_then(|name| name.strip_prefix("tix-sign-"))
                .and_then(|name| name.split_once('-'))
            else {
                continue;
            };
            let Some(pid) = pid.parse::<libc::pid_t>().ok().filter(|pid| *pid > 0) else {
                continue;
            };
            if nonce.len() != 32 || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                continue;
            }
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
                continue;
            }
            // SAFETY: signal 0 queries liveness for this positive PID.
            if unsafe { libc::kill(pid, 0) } == -1
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                drop(Self(path));
            }
        }
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        for name in ["sock", "tix", "tixology"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

fn random() -> std::result::Result<String, CliError> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *bytes).map_err(|_| failure("random source unavailable"))?;
    Ok(hex::encode(bytes.as_ref()))
}

pub(crate) fn require_active() -> std::result::Result<(), CliError> {
    if active() { Ok(()) } else { Err(unavailable()) }
}

pub(crate) fn require_complete() -> std::result::Result<(), CliError> {
    if env::var_os(SOCKET).is_some()
        && env::var_os(CAPABILITY).is_some()
        && env::var(INVENTORY)
            .is_ok_and(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        Ok(())
    } else {
        Err(unavailable())
    }
}

#[derive(Clone)]
pub(crate) struct Target {
    origin: String,
    project: String,
    url: Url,
}

impl Target {
    pub(crate) fn new(
        origin: Option<&str>,
        project: Option<&str>,
    ) -> std::result::Result<Self, CliError> {
        let (origin, project) = origin
            .zip(project)
            .ok_or_else(|| input_error("signing session requires an origin and project"))?;
        let url = Request::new(Method::GET, "/", None)
            .url(origin, project)
            .map_err(input_error)?;
        Ok(Self {
            origin: origin.to_owned(),
            project: project.to_owned(),
            url,
        })
    }
}

#[cfg(test)]
mod artifact_chunk_tests {
    use super::*;
    use tixology_identity::artifact_chunk_target;

    #[test]
    fn large_frames_sign_only_exact_project_upload_chunks() {
        let project = Url::parse("https://example.com/projects/work/").unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        let route = format!("artifact-uploads/{id}/chunks/0");
        assert!(artifact_chunk_target(
            &project,
            &project.join(&route).unwrap()
        ));
        for wrong in [
            format!("{route}?other=1"),
            format!("{route}/extra"),
            format!("{route}0"),
            format!("artifact-uploads/{id}/chunks/256"),
            format!("/projects/work2/{route}"),
            format!("artifacts/{id}/chunks/0"),
            "artifact-uploads/%2ftask/chunks/0".into(),
        ] {
            assert!(
                !artifact_chunk_target(&project, &project.join(&wrong).unwrap()),
                "{wrong}"
            );
        }
    }
}

fn bound_claim(target: &Target) -> std::result::Result<Option<(String, String)>, CliError> {
    let Some(path) = env::var_os("TIXOLOGY_TURN_BINDING") else {
        return Ok(None);
    };
    if path == "-" {
        return Err(input_error("signing session requires a turn binding file"));
    }
    let data: Value = serde_json::from_slice(&read_json(Path::new(&path)).map_err(input_error)?)
        .map_err(input_error)?;
    let claim = data["claim"]
        .as_str()
        .filter(|_| data["project"] == target.project)
        .ok_or_else(|| input_error("turn binding does not match the signing session project"))?;
    let ticket = data["ticket"]
        .as_str()
        .ok_or_else(|| input_error("missing turn binding ticket"))?;
    validate_id(ticket).map_err(input_error)?;
    let entry = keystore::lease_entry(&target.origin, &target.project, claim)?;
    Ok(Some((claim.to_owned(), entry)))
}

fn missing_lease() -> CliError {
    input_error(
        "signing session has no live lease for the turn binding. Recover the original claim with the same signing identity before launching",
    )
}

pub(crate) fn recovery_lease(
    origin: &str,
    project: &str,
    claim: &str,
    credentials: &Credentials,
    retire: bool,
) -> std::result::Result<Option<Zeroizing<String>>, CliError> {
    let Credentials::Session(signer) = credentials else {
        return Err(input_error(
            "attended recovery requires the original managed signing session",
        ));
    };
    let target = Target::new(Some(origin), Some(project))?;
    signer.exchange(&Action::RecoveryLease {
        target: target.url.to_string(),
        entry: keystore::lease_entry(origin, project, claim)?,
        retire,
    })
}

pub(crate) fn attach_worker(
    target: &Target,
    profile: Option<&str>,
    expected_key: Option<&str>,
    pid: u32,
) -> std::result::Result<(), CliError> {
    require_complete()?;
    let profile = profile
        .map(keystore::profile_name)
        .transpose()?
        .map(str::to_owned);
    Signer::from_environment(profile)?.exchange(&Action::AttachWorker {
        target: target.url.to_string(),
        pid,
        expected_key: expected_key.map(str::to_owned),
    })?;
    Ok(())
}

pub(crate) fn check_managed(
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    let Credentials::Session(signer) = credentials else {
        return Err(input_error(
            "exact claim requires a managed signing session",
        ));
    };
    let target = Target::new(Some(origin), Some(project))?;
    signer.exchange(&Action::CheckManaged(target.url.to_string()))?;
    Ok(())
}

pub(crate) fn check(
    target: &Target,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    let Credentials::Session(signer) = credentials else {
        return Err(unavailable());
    };
    let lease = bound_claim(target)?.map(|(_, entry)| entry);
    signer.exchange(&Action::Check {
        target: target.url.to_string(),
        lease,
    })?;
    Ok(())
}

#[derive(Clone)]
pub(crate) struct Launch<'a> {
    pub(crate) profile: &'a str,
    pub(crate) supplied_profile: Option<&'a str>,
    pub(crate) explicit_selection: bool,
    pub(crate) identity_file: Option<&'a Path>,
    pub(crate) site: Option<&'a str>,
    pub(crate) target: Target,
    pub(crate) attended_recovery: bool,
}

impl Launch<'_> {
    fn configure(&self, process: &mut Process) {
        process
            .env("TIXOLOGY_ORIGIN", &self.target.origin)
            .env("TIXOLOGY_PROJECT", &self.target.project)
            .env_remove("TIXOLOGY_KEYCHAIN")
            .env_remove("TIXOLOGY_SECRET_KEY")
            .env_remove("TIXOLOGY_ACCESS_TOKEN")
            .env_remove("TIXOLOGY_DPOP_SECRET_KEY");
        if let Some(selected) = self.supplied_profile {
            process.env("TIXOLOGY_PROFILE", selected);
        }
        if let Some(pointer) = self.identity_file {
            process.env("TIXOLOGY_IDENTITY_FILE", pointer);
        }
        if let Some(site) = self.site {
            process.env("TIXOLOGY_SITE", site);
        }
    }
}

pub(crate) fn exec_inherited(
    command: &[OsString],
    launch: Launch<'_>,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    check(&launch.target, credentials)?;
    let mut process = Process::new(&command[0]);
    process.args(&command[1..]);
    launch.configure(&mut process);
    Err(failure(process.exec()))
}

pub(crate) fn run(
    command: &[OsString],
    launch: Launch<'_>,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    run_broker(command, launch, credentials, false, None)
}

pub(crate) fn run_interactive(
    command: &[OsString],
    launch: Launch<'_>,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    run_broker(command, launch, credentials, true, None)
}

fn run_broker(
    command: &[OsString],
    launch: Launch<'_>,
    credentials: &Credentials,
    child_handles_terminal_interrupt: bool,
    daemon: Option<&identity::Daemon>,
) -> std::result::Result<(), CliError> {
    if !matches!(credentials, Credentials::Nostr(_)) {
        return Err(input_error(
            "signing session requires a native Nostr profile",
        ));
    }
    let mut process = Process::new(&command[0]);
    process.args(&command[1..]);
    if daemon.is_some() {
        process.process_group(0).env_clear();
        for name in [
            "HOME",
            "XDG_STATE_HOME",
            "XDG_CONFIG_HOME",
            "TMPDIR",
            "LANG",
            "USER",
        ] {
            if let Some(value) = env::var_os(name) {
                process.env(name, value);
            }
        }
    }
    launch.configure(&mut process);
    let Launch {
        profile,
        explicit_selection,
        target,
        attended_recovery,
        ..
    } = launch;
    let mut capability = Zeroizing::new(random()?);
    capability.replace_range(..1, if explicit_selection { "1" } else { "0" });
    let mut broker = Broker::new(credentials, profile, &capability, target, attended_recovery)?;
    let directory = Directory::new()?;
    let socket = directory.0.join("sock");
    let listener = UnixListener::bind(&socket).map_err(failure)?;
    listener.set_nonblocking(true).map_err(failure)?;
    let executable = env::current_exe().map_err(failure)?;
    let tix = directory.0.join("tix");
    symlink(&executable, &tix).map_err(failure)?;
    symlink(&executable, directory.0.join("tixology")).map_err(failure)?;
    let search_path = env::var_os("PATH").unwrap_or_default();
    let search_path =
        env::join_paths(std::iter::once(directory.0.clone()).chain(env::split_paths(&search_path)))
            .map_err(failure)?;
    process
        .env(SOCKET, &socket)
        .env(CAPABILITY, capability.as_str())
        .env(INVENTORY, lifecycle::inventory_namespace())
        .env("PATH", search_path)
        .env("TIXOLOGY_TURN_BINARY", tix);
    if daemon.is_some() {
        let managed = broker.managed_leases.as_ref().ok_or_else(|| {
            input_error("daemon requires a managed worker for this key, origin and project")
        })?;
        let pid = std::process::id();
        managed.attach_supervisor(pid, &lifecycle::worker_process_identity(pid)?)?;
    } else {
        lifecycle::attach(Some(profile), std::process::id())?;
    }
    let _signals = daemon.is_none().then(SignalHandler::install).transpose()?;
    let mut child = {
        let _guard = daemon
            .map(|d| d.check(&broker.target, &broker.public_key))
            .transpose()?;
        process.spawn().map_err(failure)?
    };
    let outcome = loop {
        let signal = STOP_SIGNAL.swap(0, Ordering::Relaxed);
        // The terminal signals the entire foreground process group. An
        // interactive Codex can handle Ctrl-C while keeping the session open.
        if signal != 0
            && !(child_handles_terminal_interrupt && interactive_interrupt(signal, &child))
        {
            if daemon.is_some() {
                break Err(((128 + signal.abs()) as u8, "daemon interrupted".into()));
            }
            drop(listener);
            drop(directory);
            return terminate(&mut child, signal);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    break Ok(());
                }
                let code = status
                    .code()
                    .or_else(|| status.signal().map(|signal| 128 + signal));
                break Err((
                    code.and_then(|code| u8::try_from(code).ok()).unwrap_or(1),
                    format!("signing session command exited with {status}").into(),
                ));
            }
            Ok(None) => (),
            Err(error) => break Err(failure(error)),
        }
        if let Some(d) = daemon
            && let Err(error) = d.poll(&broker.target, &broker.public_key)
        {
            break Err(error);
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = broker.handle(stream, daemon);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let mut descriptor = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: descriptor is live for this call and has one valid entry.
                unsafe { libc::poll(&mut descriptor, 1, 50) };
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => break Err(failure(error)),
        }
    };
    drop(listener);
    drop(directory);
    if daemon.is_some() {
        stop_worker_group(&mut child);
    } else if outcome.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    outcome
}

// Daemon workers start in their own group. Revoke their endpoint first,
// then stop any descendants even when the direct worker already exited.
fn stop_worker_group(child: &mut Child) {
    let group = -(child.id() as libc::pid_t);
    // SAFETY: process_group(0) made the worker PID the group ID.
    let signal = |sig| unsafe { libc::kill(group, sig) };
    if signal(libc::SIGTERM) == 0 {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let _ = child.try_wait();
            if signal(0) != 0 {
                break;
            }
            if Instant::now() >= deadline {
                signal(libc::SIGKILL);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    let _ = child.wait();
}

static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_signal(signal: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: SA_SIGINFO supplies a valid siginfo pointer for this handler invocation.
    let terminal_interrupt =
        signal == libc::SIGINT && !info.is_null() && unsafe { (*info).si_pid() } == 0;
    STOP_SIGNAL.store(
        if terminal_interrupt { -signal } else { signal },
        Ordering::Relaxed,
    );
}

pub(crate) struct SignalHandler(Vec<(libc::c_int, libc::sigaction)>);

impl SignalHandler {
    pub(crate) fn interrupted() -> bool {
        STOP_SIGNAL.load(Ordering::Relaxed) != 0
    }

    pub(crate) fn install() -> std::result::Result<Self, CliError> {
        STOP_SIGNAL.store(0, Ordering::Relaxed);
        let mut handler = Self(Vec::new());
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: sigaction is a C struct with integer and pointer fields.
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: both structures are valid storage; the handler writes only to an atomic.
            unsafe {
                if libc::sigaction(signal, std::ptr::null(), &mut previous) != 0 {
                    return Err(failure(io::Error::last_os_error()));
                }
                if previous.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                action.sa_sigaction = handle_signal as *const () as libc::sighandler_t;
                action.sa_flags = libc::SA_SIGINFO;
                libc::sigemptyset(&mut action.sa_mask);
                if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                    return Err(failure(io::Error::last_os_error()));
                }
            }
            handler.0.push((signal, previous));
        }
        Ok(handler)
    }
}

impl Drop for SignalHandler {
    fn drop(&mut self) {
        for (signal, previous) in &self.0 {
            // SAFETY: previous was returned by libc::sigaction for this signal.
            unsafe { libc::sigaction(*signal, previous, std::ptr::null_mut()) };
        }
    }
}

fn interactive_interrupt(event: libc::c_int, child: &Child) -> bool {
    if event == -libc::SIGINT {
        return shares_process_group(child);
    }
    #[cfg(target_os = "macos")]
    if event == libc::SIGINT && shares_process_group(child) {
        // Darwin can report a terminal-generated SIGINT with the same sender
        // metadata as an explicit SIGINT. Leave foreground interrupts to Codex.
        // SAFETY: tcgetpgrp only reads the terminal state and rejects a non-TTY fd.
        return unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) == libc::getpgrp() };
    }
    false
}

fn shares_process_group(child: &Child) -> bool {
    // SAFETY: The child has not been reaped and still owns its positive PID.
    unsafe { libc::getpgid(child.id() as libc::pid_t) == libc::getpgrp() }
}

fn terminate(child: &mut Child, event: libc::c_int) -> std::result::Result<(), CliError> {
    let signal = event.abs();
    let pid = child.id() as libc::pid_t;
    // A terminal SIGINT already reached the child if it shares our process group.
    if event > 0 || !shares_process_group(child) {
        // SAFETY: the unreaped child still owns this positive PID.
        unsafe { libc::kill(pid, signal) };
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(((128 + signal) as u8, "signing session interrupted".into()))
}

#[cfg(test)]
mod tests;
