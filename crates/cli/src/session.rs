use super::*;
use serde::Deserialize;
use std::{
    collections::HashMap,
    ffi::OsString,
    fs,
    io::{BufRead, BufReader},
    os::fd::AsRawFd,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, symlink},
        net::{UnixListener, UnixStream},
        process::ExitStatusExt,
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
const MAX_LEASES: usize = 128;
const FRAME_LIMIT: usize = MAX_BODY * 5 + 16 * 1024;

#[derive(Subcommand)]
pub(crate) enum Control {
    /// Verify the inherited signing session and any bound lease
    Check,
    /// Run a command with a local, profile-scoped signing session
    Run {
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
}

pub(crate) fn active() -> bool {
    env::var_os(SOCKET).is_some() || env::var_os(CAPABILITY).is_some()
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
        target: Option<String>,
        lease: Option<String>,
    },
    Sign {
        url: String,
        method: String,
        body: Vec<u8>,
    },
    ReadLease(String),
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
        let socket = env::var_os(SOCKET)
            .map(PathBuf::from)
            .ok_or_else(unavailable)?;
        let capability = Zeroizing::new(env::var(CAPABILITY).map_err(|_| unavailable())?);
        if !socket.is_absolute()
            || capability.len() != 64
            || !capability.bytes().all(|b| b.is_ascii_hexdigit())
        {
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
        // Verify the endpoint before sending the bearer capability or request body.
        let directory = self.socket.parent().ok_or_else(unavailable)?;
        let metadata = fs::symlink_metadata(directory).map_err(|_| unavailable())?;
        // SAFETY: geteuid reads the effective user ID of this process.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(unavailable());
        }
        let metadata = fs::symlink_metadata(&self.socket).map_err(|_| unavailable())?;
        if !metadata.file_type().is_socket() || metadata.uid() != uid {
            return Err(unavailable());
        }
        let stream = UnixStream::connect(&self.socket).map_err(|_| unavailable())?;
        configure(&stream, Duration::from_secs(5))?;
        write_frame(
            &stream,
            &Outbound {
                capability: &self.capability,
                profile: self.profile.as_deref(),
                action,
            },
        )?;
        let result: std::result::Result<Option<String>, String> = read_frame(&stream)?;
        result
            .map(|value| value.map(Zeroizing::new))
            .map_err(input_error)
    }
}

fn unavailable() -> CliError {
    input_error("signing session is unavailable or has expired")
}

fn configure(stream: &UnixStream, timeout: Duration) -> std::result::Result<(), CliError> {
    stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_read_timeout(Some(timeout)))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|_| unavailable())
}

fn read_frame<T: serde::de::DeserializeOwned>(
    stream: &UnixStream,
) -> std::result::Result<T, CliError> {
    let mut data = Zeroizing::new(Vec::new());
    BufReader::new(stream)
        .take((FRAME_LIMIT + 1) as u64)
        .read_until(b'\n', &mut data)
        .map_err(|_| unavailable())?;
    if data.len() > FRAME_LIMIT || data.last() != Some(&b'\n') {
        return Err(unavailable());
    }
    serde_json::from_slice(&data).map_err(|_| unavailable())
}

fn write_frame(
    mut stream: &UnixStream,
    frame: &impl Serialize,
) -> std::result::Result<(), CliError> {
    let data = Zeroizing::new(serde_json::to_vec(frame).map_err(failure)?);
    if data.len() >= FRAME_LIMIT {
        return Err(input_error(
            "signing session message exceeds its size limit",
        ));
    }
    stream
        .write_all(&data)
        .and_then(|()| stream.write_all(b"\n"))
        .map_err(|_| unavailable())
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

struct Broker<'a> {
    credentials: &'a Credentials,
    profile: &'a str,
    capability: &'a str,
    public_key: String,
    target: Option<Url>,
    origin: Option<&'a str>,
    project: Option<&'a str>,
    leases: HashMap<String, Lease>,
}

impl Broker<'_> {
    fn handle(&mut self, stream: UnixStream) -> std::result::Result<(), CliError> {
        configure(&stream, Duration::from_secs(1))?;
        let mut request: Inbound = read_frame(&stream)?;
        let authenticated = bool::from(
            request
                .capability
                .as_bytes()
                .ct_eq(self.capability.as_bytes()),
        );
        zeroize::Zeroize::zeroize(&mut request.capability);
        let result = if !authenticated {
            Err("invalid signing session capability".to_owned())
        } else if matches!(
            request.action,
            Action::PublicKey | Action::Check { .. } | Action::Sign { .. }
        ) && request.profile.as_deref() != Some(self.profile)
        {
            Err("profile does not match the active signing session".to_owned())
        } else {
            self.perform(&request.action)
                .map_err(|(_, error)| error.to_string())
        };
        // Serialize borrowed values so signed request and token responses remain zeroized.
        write_frame(&stream, &result.as_ref().map(|value| value.as_deref()))
    }

    fn perform(
        &mut self,
        action: &Action,
    ) -> std::result::Result<Option<Zeroizing<String>>, CliError> {
        self.leases.retain(|_, lease| lease.expires > now());
        match action {
            Action::PublicKey => Ok(Some(Zeroizing::new(self.public_key.clone()))),
            Action::Check { target, lease } => {
                if target.as_deref() != self.target.as_ref().map(Url::as_str) {
                    return Err(input_error(
                        "request target does not match the signing session project",
                    ));
                }
                if lease
                    .as_ref()
                    .is_some_and(|entry| !self.leases.contains_key(entry))
                {
                    return Err(missing_lease());
                }
                Ok(None)
            }
            Action::Sign { url, method, body } => {
                let url = Url::parse(url).map_err(input_error)?;
                let valid = self.target.as_ref().is_some_and(|target| {
                    url.origin() == target.origin()
                        && url.path().starts_with(target.path())
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.fragment().is_none()
                });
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
            Action::ReadLease(entry) => Ok(self.leases.get(entry).map(|lease| lease.token.clone())),
            Action::SaveLease {
                entry,
                token,
                expires,
            } => {
                use sha2::{Digest, Sha256};
                let (origin, project) = self
                    .origin
                    .zip(self.project)
                    .ok_or_else(|| input_error("signing session requires a project for leases"))?;
                let claim = hex::encode(Sha256::digest(token.as_bytes()));
                let mut decoded = Zeroizing::new([0u8; 32]);
                hex::decode_to_slice(token, &mut *decoded)
                    .map_err(|_| input_error("invalid server lease token"))?;
                if keystore::lease_entry(origin, project, &claim)? != *entry {
                    return Err(input_error(
                        "lease does not match the signing session project or claim",
                    ));
                }
                if self.leases.len() >= MAX_LEASES && !self.leases.contains_key(entry) {
                    return Err(input_error("signing session lease limit reached"));
                }
                if *expires <= now() {
                    return Err(input_error("cannot save an expired signing session lease"));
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

fn target(
    origin: Option<&str>,
    project: Option<&str>,
) -> std::result::Result<Option<Url>, CliError> {
    origin
        .zip(project)
        .map(|(origin, project)| Request::new(Method::GET, "/", None).url(origin, project))
        .transpose()
        .map_err(input_error)
}

fn bound_claim(
    origin: Option<&str>,
    project: Option<&str>,
) -> std::result::Result<Option<(String, String)>, CliError> {
    let Some(path) = env::var_os("TIXOLOGY_TURN_BINDING") else {
        return Ok(None);
    };
    if path == "-" {
        return Err(input_error("signing session requires a turn binding file"));
    }
    let (origin, project) = origin
        .zip(project)
        .ok_or_else(|| input_error("turn binding requires a signing session project"))?;
    let data: Value = serde_json::from_slice(&read_json(Path::new(&path)).map_err(input_error)?)
        .map_err(input_error)?;
    let claim = data["claim"]
        .as_str()
        .filter(|_| data["project"] == project)
        .ok_or_else(|| input_error("turn binding does not match the signing session project"))?;
    let ticket = data["ticket"]
        .as_str()
        .ok_or_else(|| input_error("missing turn binding ticket"))?;
    validate_id(ticket).map_err(input_error)?;
    let entry = keystore::lease_entry(origin, project, claim)?;
    Ok(Some((claim.to_owned(), entry)))
}

fn missing_lease() -> CliError {
    input_error(
        "signing session has no live lease for the turn binding. Clear TIXOLOGY_TURN_BINDING and run claim-next as the same signing identity to recover the claim",
    )
}

pub(crate) fn check(
    origin: Option<&str>,
    project: Option<&str>,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    let Credentials::Session(signer) = credentials else {
        return Err(unavailable());
    };
    let target = target(origin, project)?.map(|target| target.to_string());
    let lease = bound_claim(origin, project)?.map(|(_, entry)| entry);
    signer.exchange(&Action::Check { target, lease })?;
    Ok(())
}

pub(crate) fn run(
    command: &[OsString],
    profile: &str,
    supplied_profile: Option<&str>,
    identity_file: Option<&Path>,
    site: Option<&str>,
    origin: Option<&str>,
    project: Option<&str>,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    let target = target(origin, project)?;
    let public_key = credentials.public_key().map_err(input_error)?;
    let mut leases = HashMap::new();
    if let Some((claim, entry)) = bound_claim(origin, project)? {
        let expires = lifecycle::lease_expiry(&entry, &public_key)?
            .filter(|expires| *expires > now())
            .ok_or_else(missing_lease)?;
        let token = keystore::load_lease(
            origin.expect("bound claim has an origin"),
            project.expect("bound claim has a project"),
            &claim,
        )?
        .ok_or_else(missing_lease)?;
        leases.insert(entry, Lease { token, expires });
    }
    let directory = Directory::new()?;
    let socket = directory.0.join("sock");
    let listener = UnixListener::bind(&socket).map_err(failure)?;
    listener.set_nonblocking(true).map_err(failure)?;
    let capability = Zeroizing::new(random()?);
    let mut broker = Broker {
        credentials,
        profile,
        capability: &capability,
        public_key,
        target,
        origin,
        project,
        leases,
    };
    let executable = env::current_exe().map_err(failure)?;
    let tix = directory.0.join("tix");
    symlink(&executable, &tix).map_err(failure)?;
    symlink(&executable, directory.0.join("tixology")).map_err(failure)?;
    let search_path = env::var_os("PATH").unwrap_or_default();
    let search_path =
        env::join_paths(std::iter::once(directory.0.clone()).chain(env::split_paths(&search_path)))
            .map_err(failure)?;
    let mut process = Process::new(&command[0]);
    process
        .args(&command[1..])
        .env(SOCKET, &socket)
        .env(CAPABILITY, capability.as_str())
        .env(INVENTORY, lifecycle::inventory_namespace())
        .env("PATH", search_path)
        .env("TIXOLOGY_TURN_BINARY", tix)
        .env_remove("TIXOLOGY_KEYCHAIN")
        .env_remove("TIXOLOGY_SECRET_KEY")
        .env_remove("TIXOLOGY_ACCESS_TOKEN")
        .env_remove("TIXOLOGY_DPOP_SECRET_KEY");
    if let Some(selected) = supplied_profile {
        process.env("TIXOLOGY_PROFILE", selected);
    }
    if let Some(pointer) = identity_file {
        process.env("TIXOLOGY_IDENTITY_FILE", pointer);
    }
    if let Some(site) = site {
        process.env("TIXOLOGY_SITE", site);
    }
    if let Some(origin) = origin {
        process.env("TIXOLOGY_ORIGIN", origin);
    }
    if let Some(project) = project {
        process.env("TIXOLOGY_PROJECT", project);
    }
    lifecycle::attach(Some(profile), std::process::id())?;
    let _signals = SignalHandler::install()?;
    let mut child = process.spawn().map_err(failure)?;
    let outcome = loop {
        let signal = STOP_SIGNAL.load(Ordering::Relaxed);
        if signal != 0 {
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
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = broker.handle(stream);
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
    if outcome.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    outcome
}

static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_signal(signal: libc::c_int) {
    STOP_SIGNAL.store(signal, Ordering::Relaxed);
}

struct SignalHandler(Vec<(libc::c_int, libc::sighandler_t)>);

impl SignalHandler {
    fn install() -> std::result::Result<Self, CliError> {
        STOP_SIGNAL.store(0, Ordering::Relaxed);
        let mut handler = Self(Vec::new());
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: the handler only stores to a lock-free atomic.
            let previous =
                unsafe { libc::signal(signal, handle_signal as *const () as libc::sighandler_t) };
            if previous == libc::SIG_ERR {
                return Err(failure(io::Error::last_os_error()));
            }
            handler.0.push((signal, previous));
        }
        Ok(handler)
    }
}

impl Drop for SignalHandler {
    fn drop(&mut self) {
        for &(signal, previous) in &self.0 {
            // SAFETY: previous was returned by libc::signal for this signal.
            unsafe { libc::signal(signal, previous) };
        }
    }
}

fn terminate(child: &mut Child, signal: libc::c_int) -> std::result::Result<(), CliError> {
    // SAFETY: child has not been reaped, so the positive PID still identifies that child.
    unsafe { libc::kill(child.id() as libc::pid_t, signal) };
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
mod tests {
    use super::*;

    const TEST_CHILD: &str = "session::tests::cli_child";

    #[test]
    fn cli_child() {
        let Some(arguments) = env::var_os("TIX_TEST_CLI_ARGUMENTS") else {
            return;
        };
        let arguments: Vec<String> = serde_json::from_str(arguments.to_str().unwrap()).unwrap();
        let mut matches = Options::command().try_get_matches_from(arguments).unwrap();
        let explicit_profile = matches.value_source("profile") == Some(ValueSource::CommandLine);
        let options = Options::from_arg_matches_mut(&mut matches).unwrap();
        let result = crate::run(options, explicit_profile, false);
        if let Err((code, error)) = result {
            eprintln!("{error}");
            std::process::exit(code.into());
        }
        std::process::exit(0);
    }

    // The outer process keeps the test runner's environment and signal handlers isolated.
    #[test]
    fn independent_commands_share_only_the_scoped_broker() {
        use std::os::unix::fs::PermissionsExt;
        let old = Directory::new().unwrap();
        let old_tix = old.0.join("tix");
        fs::write(&old_tix, "#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&old_tix, fs::Permissions::from_mode(0o700)).unwrap();
        let out = Process::new(env::current_exe().unwrap())
            .args(["--exact", "session::tests::isolated_broker", "--nocapture"])
            .env_clear()
            .env("TIX_TEST_ISOLATED_BROKER", "1")
            .env("PATH", &old.0)
            .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
            .env("TIXOLOGY_KEYCHAIN", "/unavailable-private-keychain")
            .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    #[test]
    fn isolated_broker() {
        if env::var_os("TIX_TEST_ISOLATED_BROKER").is_none() {
            return;
        }
        use std::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server_origin = origin.clone();
        let server = thread::spawn(move || {
            let mut nonces = std::collections::HashSet::new();
            for route in ["/tasks/a", "/tasks/b"] {
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err)
                            if err.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(err) => panic!("expected CLI request: {err}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(
                    line.trim_end(),
                    format!("GET /projects/fixture{route} HTTP/1.1")
                );
                let mut authorization = String::new();
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    let (key, value) = line.split_once(':').unwrap();
                    if key.eq_ignore_ascii_case("authorization") {
                        authorization = value.trim().to_owned();
                    }
                }
                let verified = tixology_identity::verify(
                    &authorization,
                    &format!("{server_origin}/projects/fixture{route}"),
                    "GET",
                    b"",
                    now(),
                )
                .unwrap();
                assert_eq!(
                    verified.principal,
                    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                );
                assert!(nonces.insert(authorization));
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .unwrap();
            }
        });
        let exe = env::current_exe().unwrap().into_os_string();
        let script = r#"
            set -eu
            test -z "${TIXOLOGY_SECRET_KEY+x}"
            test -z "$(/usr/bin/printenv TIXOLOGY_KEYCHAIN 2>/dev/null || true)" || exit 7
            test "$TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE" = 1 || exit 6
            test "$(command -v tix)" = "$(/usr/bin/dirname "$TIXOLOGY_SESSION_SOCKET")/tix" || exit 8
            test "$TIXOLOGY_TURN_BINARY" = "$(command -v tix)" || exit 9
            tix() { TIX_TEST_CLI_ARGUMENTS="$1" "$2" --exact "$3" --nocapture; }
            tix '["tix","request","GET","/tasks/a"]' "$1" "$2" || exit 10
            tix '["tix","request","GET","/tasks/b"]' "$1" "$2" || exit 11
            if tix '["tix","--profile","wrong","pubkey"]' "$1" "$2"; then exit 12; fi
            if tix '["tix","--project","wrong","request","GET","/tasks/a"]' "$1" "$2"; then exit 13; fi
            exit 17
        "#;
        let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
        let result = run(
            &[
                "/bin/sh".into(),
                "-c".into(),
                script.into(),
                "_".into(),
                exe,
                TEST_CHILD.into(),
            ],
            "fixture",
            Some("fixture"),
            None,
            None,
            Some(&origin),
            Some("fixture"),
            &credentials,
        );
        assert_eq!(result.unwrap_err().0, 17);
        server.join().unwrap();
    }
}
