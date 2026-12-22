use super::{
    bundle::{Bundle, open},
    *,
};
use crate::session::recovery;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    io::BufRead,
    os::unix::{
        fs::DirBuilderExt,
        net::{UnixListener, UnixStream},
    },
    process::{Command, Stdio},
    thread,
    time::Instant,
};
use subtle::ConstantTimeEq;

const SESSION: &str = "TIXOLOGY_SECRET_SESSION";
const CAPABILITY: &str = "TIXOLOGY_SECRET_CAPABILITY";
const MAX_ENTRIES: usize = 128;
const IPC_LIMIT: usize = MAX_BODY + 1024;

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Fetch { reference: String, refresh: bool },
    Get { reference: String },
    Consume { reference: String },
    Probe,
    Evict,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalRequest {
    capability: String,
    worker: String,
    deployment: String,
    action: Action,
}

impl Drop for LocalRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.capability.zeroize();
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum LocalResponse {
    Ok,
    Delivery { frame: Box<SecretFrame> },
    Unavailable { reason: Option<String> },
}

struct Cached {
    frame: SecretFrame,
    expires_at: i64,
}

struct Worker<'a> {
    ticket: String,
    generation: String,
    target: &'a Target<'a>,
    managed: Option<managed::Claim<'a>>,
    cache: HashMap<String, Cached>,
    pending: HashMap<String, SecretFrame>,
}

#[derive(Deserialize)]
struct Catalog {
    catalog: Vec<CatalogEntry>,
}

#[derive(Deserialize)]
struct CatalogEntry {
    reference: String,
    available: bool,
    manager: Option<String>,
    checkout_generation: Option<String>,
    checkout_expires_at: Option<i64>,
    max_ttl: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FetchFailure {
    Ineligible,
    Denied,
    Uncertain,
    Unavailable,
    Discarded,
    Rejected,
    TimedOut,
}

impl FetchFailure {
    fn error(self) -> CliError {
        let message = match self {
            Self::Ineligible => return AuthorityFailure::Ineligible.error(),
            Self::Denied => "secret manager denied the request",
            Self::Uncertain => "secret provider outcome is uncertain",
            Self::Unavailable => "secret provider is unavailable",
            Self::Discarded => "secret delivery was discarded in favor of another bundle",
            Self::Rejected => "secret request was rejected",
            Self::TimedOut => "secret delivery is unavailable within the wait window",
        };
        failure(message)
    }
}

impl Worker<'_> {
    fn valid_for_claim(&self, binding: &SecretBinding) -> bool {
        binding.worker == self.target.key
            && binding.deployment == self.target.deployment
            && binding.ticket == self.ticket
            && binding.lease_generation == self.generation
            && self.managed.as_ref().map_or_else(
                || binding.recipient.is_none(),
                |claim| claim.matches(binding),
            )
    }

    fn accept(
        &mut self,
        frame: SecretFrame,
        mut authorize: impl FnMut(&Target<'_>, &SecretBinding) -> Output<i64>,
    ) -> Output<()> {
        let binding = frame.binding();
        if !self.valid_for_claim(binding) {
            return Err(failure(
                "secret delivery does not belong to the active claim",
            ));
        }
        let verified = match &self.managed {
            Some(claim) => claim.open(&frame)?,
            None => open(self.target, &frame)?,
        };
        let expiry = verified.expires_at;
        if authorize(self.target, binding)?.min(expiry) <= now()? {
            return Err(failure("secret authorization expired"));
        }
        let reference = binding.reference.clone();
        if let Some(current) = self.cache.get(&reference) {
            let old = current.frame.binding();
            let same_scope = same_issuance_scope(old, binding);
            if same_scope
                && current.expires_at.min(old.expires_at) >= expiry.min(binding.expires_at)
                && authorize(self.target, old).is_ok_and(|deadline| {
                    deadline.min(current.expires_at) > now().unwrap_or(i64::MAX)
                })
            {
                self.discard(&frame, &current.frame, same_scope);
                return Ok(());
            }
            self.discard(&current.frame, &frame, same_scope);
        }
        self.cache.insert(
            reference,
            Cached {
                frame,
                expires_at: expiry,
            },
        );
        Ok(())
    }

    fn discard(&self, loser: &SecretFrame, winner: &SecretFrame, same_scope: bool) {
        let (binding, winner) = (loser.binding(), winner.binding());
        if let SecretFrame::Delivery { event, .. } = loser {
            eprintln!(
                "{}",
                json!({
                    "outcome":"discarded", "request_id":binding.request_id, "event_id":event.id(),
                    "at":now().ok(),
                })
            );
        }
        if same_scope && binding.request_id != winner.request_id {
            let _: Output<Value> = self.target.post(
                "/secrets/discard",
                json!({
                    "binding":binding, "winner":winner,
                }),
            );
        }
    }

    fn get(&mut self, reference: &str) -> Output<SecretFrame> {
        let Some(current) = self.cache.get(reference) else {
            self.catalog()?;
            return Err(failure("secret reference is absent from this session"));
        };
        if current.expires_at.min(current.frame.binding().expires_at) <= now()? {
            self.cache.remove(reference);
            return Err(failure("secret authorization expired"));
        }
        if let Err(error) = self.target.check_authority(current.frame.binding(), false) {
            self.cache.remove(reference);
            if error == AuthorityFailure::Ineligible {
                self.cache.clear();
                self.pending.clear();
            }
            return Err(error.error());
        }
        Ok(current.frame.clone())
    }

    fn catalog(&mut self) -> Output<Catalog> {
        self.target
            .checked_request(Request::new(
                Method::GET,
                format!(
                    "/tasks/{}/secrets?lease_generation={}",
                    self.ticket, self.generation
                ),
                None,
            ))
            .map_err(|error| {
                if error == AuthorityFailure::Ineligible {
                    self.cache.clear();
                    self.pending.clear();
                }
                error.error()
            })
    }

    fn make_request(&mut self, reference: &str, preemptive: bool) -> Output<SecretFrame> {
        if let Some(claim) = &self.managed {
            return claim.request(reference, preemptive);
        }
        let catalog = self.catalog()?;
        let entry = catalog
            .catalog
            .into_iter()
            .find(|entry| entry.reference == reference && entry.available)
            .ok_or_else(|| failure("secret reference has no available manager"))?;
        let time = now()?;
        let mut request_id = random_id()?;
        if preemptive {
            request_id.insert_str(0, "preemptive-");
        }
        let binding = SecretBinding {
            deployment: self.target.deployment.clone(),
            ticket: self.ticket.clone(),
            worker: self.target.key.clone(),
            lease_generation: self.generation.clone(),
            reference: reference.into(),
            manager: entry
                .manager
                .ok_or_else(|| failure("missing secret manager"))?,
            checkout_generation: entry
                .checkout_generation
                .ok_or_else(|| failure("missing checkout generation"))?,
            request_id,
            expires_at: entry
                .checkout_expires_at
                .ok_or_else(|| failure("missing checkout deadline"))?
                .min(time.saturating_add(entry.max_ttl.clamp(1, 3600))),
            recipient: None,
        };
        if binding.expires_at <= time {
            return Err(failure("secret manager checkout expired"));
        }
        let event = self.target.sign(&binding, "")?;
        Ok(SecretFrame::Request { binding, event })
    }

    fn pending_request(&mut self, reference: &str, preemptive: bool) -> Output<SecretFrame> {
        let frame = match self.pending.get(reference) {
            Some(frame) => frame.clone(),
            None => {
                let frame = self.make_request(reference, preemptive)?;
                self.pending.insert(reference.into(), frame.clone());
                frame
            }
        };
        Ok(frame)
    }

    fn fetch(&mut self, reference: &str, refresh: bool, preemptive: bool) -> Output<()> {
        if self
            .managed
            .as_ref()
            .is_some_and(|claim| !claim.live() || !claim.contains(reference))
        {
            return Err(failure("secret reference is outside the active claim"));
        }
        if refresh {
            self.pending.remove(reference);
        } else if self.cache.contains_key(reference) && self.get(reference).is_ok() {
            return Ok(());
        }
        if self.cache.len() + self.pending.len() >= MAX_ENTRIES
            && !self.pending.contains_key(reference)
        {
            return Err(failure("worker secret cache is full"));
        }
        let duration = if preemptive {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(40)
        };
        let limit = Instant::now() + duration;
        loop {
            if self.pending.contains_key(reference) {
                self.catalog()?;
            }
            let request = self.pending_request(reference, preemptive)?;
            match self.wait_for_delivery(&request, limit)? {
                None => {
                    self.pending.remove(reference);
                    return Ok(());
                }
                Some(FetchFailure::Denied)
                    if !preemptive
                        && request.binding().request_id.starts_with("preemptive-")
                        && Instant::now() < limit =>
                {
                    // A recipe can disallow prefetch while allowing an on-demand issuance.
                    self.pending.remove(reference);
                }
                Some(outcome) => {
                    if outcome == FetchFailure::Ineligible {
                        self.cache.clear();
                        self.pending.clear();
                    } else if matches!(outcome, FetchFailure::Rejected | FetchFailure::Unavailable)
                    {
                        self.pending.remove(reference);
                    }
                    return Err(outcome.error());
                }
            }
        }
    }

    fn wait_for_delivery(
        &mut self,
        request: &SecretFrame,
        limit: Instant,
    ) -> Output<Option<FetchFailure>> {
        let binding = request.binding();
        while Instant::now() < limit && now()? < binding.expires_at {
            if self.managed.as_ref().is_some_and(|claim| !claim.live()) {
                return Ok(Some(FetchFailure::Ineligible));
            }
            if let Ok(mut socket) = self.target.connect()
                && transmit(&mut socket, request).is_ok()
            {
                let mut forwarded = false;
                while Instant::now() < limit {
                    if self.managed.as_ref().is_some_and(|claim| !claim.live()) {
                        return Ok(Some(FetchFailure::Ineligible));
                    }
                    match receive(&mut socket) {
                        Ok(Incoming::Frame(frame)) => {
                            let requested = frame.binding() == binding;
                            if self
                                .accept(*frame, |target, binding| target.check(binding))
                                .is_ok()
                                && requested
                            {
                                return Ok(None);
                            }
                        }
                        Ok(Incoming::Rejected) => {
                            return Ok(Some(
                                self.terminal_outcome(binding)
                                    .unwrap_or(FetchFailure::Rejected),
                            ));
                        }
                        Ok(Incoming::Accepted { forwarded: true }) => forwarded = true,
                        Ok(Incoming::Accepted { forwarded: false }) => break,
                        Ok(Incoming::Idle) if forwarded => {
                            if let Some(outcome) = self.terminal_outcome(binding) {
                                return Ok(Some(outcome));
                            }
                        }
                        Ok(Incoming::Idle) | Err(_) => break,
                        _ => (),
                    }
                }
            }
            thread::sleep(Duration::from_millis(200));
        }
        Ok(Some(
            self.terminal_outcome(binding)
                .unwrap_or(FetchFailure::TimedOut),
        ))
    }

    fn terminal_outcome(&self, binding: &SecretBinding) -> Option<FetchFailure> {
        #[derive(Deserialize)]
        struct Status {
            state: String,
        }
        let status: Status = match self.target.checked_request(Request::post(
            "/secrets/status",
            json!({ "binding": binding }),
        )) {
            Ok(status) => status,
            Err(AuthorityFailure::Ineligible) => return Some(FetchFailure::Ineligible),
            Err(_) => return None,
        };
        match status.state.as_str() {
            "denied" => Some(FetchFailure::Denied),
            "uncertain" => Some(FetchFailure::Uncertain),
            "unavailable" => Some(FetchFailure::Unavailable),
            "discarded" => Some(FetchFailure::Discarded),
            _ => None,
        }
    }

    fn prune(&mut self, check: bool) {
        if let Ok(time) = now() {
            self.cache.retain(|_, value| {
                value.expires_at.min(value.frame.binding().expires_at) > time
                    && (!check || self.target.check(value.frame.binding()).is_ok())
            });
            self.pending
                .retain(|_, frame| frame.binding().expires_at > time);
        } else {
            self.cache.clear();
            self.pending.clear();
        }
    }

    fn handle(&mut self, request: LocalRequest) -> Output<LocalResponse> {
        match &request.action {
            Action::Fetch { reference, refresh } => {
                validate_id(reference).map_err(input_error)?;
                self.fetch(reference, *refresh, false)?;
                Ok(LocalResponse::Ok)
            }
            Action::Get { reference } => {
                validate_id(reference).map_err(input_error)?;
                if self.managed.is_some() {
                    return Err(failure(
                        "scoped secret delivery requires the pinned consumer",
                    ));
                }
                let frame = Box::new(self.get(reference)?);
                Ok(LocalResponse::Delivery { frame })
            }
            Action::Consume { reference } => {
                validate_id(reference).map_err(input_error)?;
                if self.managed.is_none() {
                    return Err(failure("no active scoped secret recipient"));
                }
                self.fetch(reference, false, false)?;
                let frame = self.get(reference)?;
                let claim = self.managed.as_ref().expect("checked scoped recipient");
                let plain = claim.open(&frame)?;
                if plain.one_time {
                    self.cache.remove(reference);
                }
                claim.consume(plain)?;
                Ok(LocalResponse::Ok)
            }
            Action::Probe => {
                let claim = self
                    .managed
                    .as_ref()
                    .ok_or_else(|| failure("no active scoped secret recipient"))?;
                if !claim.live() {
                    return Err(failure("scoped secret session ended"));
                }
                Ok(LocalResponse::Ok)
            }
            Action::Evict => {
                self.managed.take();
                self.cache.clear();
                self.pending.clear();
                Ok(LocalResponse::Ok)
            }
        }
    }
}

fn require_native_key() -> Output<()> {
    if env::var_os("TIXOLOGY_SECRET_KEY").is_some() {
        return Err(input_error(
            "secret session decryption requires a native signing profile",
        ));
    }
    Ok(())
}

struct SocketDirectory(PathBuf);

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("sock"));
        let _ = fs::remove_dir(&self.0);
    }
}

fn socket_directory() -> Output<SocketDirectory> {
    let random = random_id()?;
    let pid = std::process::id();
    let directory = Path::new("/tmp").join(format!("tix-s-{pid}-{}", &random[..32]));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(failure)?;
    Ok(SocketDirectory(directory))
}

fn reap_abandoned(base: &Path) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    // SAFETY: geteuid only reads the process's effective UID.
    let uid = unsafe { libc::geteuid() };
    for entry in entries.flatten() {
        let entry_name = entry.file_name();
        let Some((pid, random)) = entry_name
            .to_str()
            .and_then(|name| name.strip_prefix("tix-s-"))
            .and_then(|rest| rest.split_once('-'))
        else {
            continue;
        };
        let Some(pid) = pid.parse::<libc::pid_t>().ok().filter(|pid| *pid > 0) else {
            continue;
        };
        if random.len() != 32 || !random.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let dir = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            continue;
        }
        // SAFETY: positive pid and signal 0 query liveness without sending a signal.
        if unsafe { libc::kill(pid, 0) } == 0
            || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
        {
            continue;
        }
        let socket = dir.join("sock");
        match fs::symlink_metadata(&socket) {
            Ok(metadata) if metadata.file_type().is_socket() && metadata.uid() == uid => {
                if UnixStream::connect(&socket)
                    .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
                {
                    let _ = fs::remove_file(socket);
                    let _ = fs::remove_dir(dir);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let _ = fs::remove_dir(dir);
            }
            _ => (),
        }
    }
}

#[cfg(target_os = "macos")]
fn same_account(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: both pointers reference valid writable UID/GID storage, and the socket is live.
    unsafe {
        libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) == 0 && uid == libc::geteuid()
    }
}

#[cfg(target_os = "linux")]
fn same_account(stream: &UnixStream) -> bool {
    use std::{mem, os::fd::AsRawFd};
    let mut credentials: libc::ucred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = mem::size_of_val(&credentials) as libc::socklen_t;
    // SAFETY: both outputs reference valid writable storage sized as required by SO_PEERCRED.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    // SAFETY: geteuid has no preconditions and only reads the effective UID.
    result == 0
        && size as usize == mem::size_of_val(&credentials)
        && credentials.uid == unsafe { libc::geteuid() }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn same_account(_: &UnixStream) -> bool {
    false
}

fn read_frame<T: serde::de::DeserializeOwned>(stream: &UnixStream) -> Output<T> {
    let mut line = Zeroizing::new(Vec::new());
    io::BufReader::new(stream)
        .take(IPC_LIMIT as u64 + 1)
        .read_until(b'\n', &mut line)
        .map_err(|_| failure("could not read worker secret session message"))?;
    if line.len() > IPC_LIMIT || line.last() != Some(&b'\n') {
        return Err(failure("invalid worker secret session message"));
    }
    serde_json::from_slice(&line).map_err(|_| failure("invalid worker secret session message"))
}

fn write_frame(mut stream: &UnixStream, frame: &impl Serialize) -> Output<()> {
    let bytes = Zeroizing::new(
        serde_json::to_vec(frame).map_err(|_| failure("invalid worker secret session message"))?,
    );
    if bytes.len() + 1 > IPC_LIMIT {
        return Err(failure("worker secret session message exceeds size limit"));
    }
    stream
        .write_all(&bytes)
        .and_then(|()| stream.write_all(b"\n"))
        .map_err(|_| failure("could not write worker secret session message"))
}

fn handle_connection(worker: &mut Worker<'_>, stream: UnixStream, capability: &str) -> Output<()> {
    if !same_account(&stream) {
        return Err(failure("worker secret session account mismatch"));
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(failure)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .map_err(failure)?;
    let request: LocalRequest = read_frame(&stream)?;
    if !bool::from(request.capability.as_bytes().ct_eq(capability.as_bytes()))
        || request.worker != worker.target.key
        || request.deployment != worker.target.deployment
    {
        return Err(failure("worker secret session authentication failed"));
    }
    let reply = worker
        .handle(request)
        .unwrap_or_else(|(_, error)| LocalResponse::Unavailable {
            reason: Some(error.to_string()),
        });
    write_frame(&stream, &reply)
}

pub(super) fn has_session() -> bool {
    env::var_os(SESSION).is_some()
}

pub(super) fn session(
    target: &Target<'_>,
    profile: Option<&str>,
    ticket: String,
    generation: String,
    prefetch: &[String],
    command: &[OsString],
) -> Output<()> {
    require_native_key()?;
    validate_id(&ticket).map_err(input_error)?;
    validate_id(&generation).map_err(input_error)?;
    if prefetch.len() > MAX_ENTRIES {
        return Err(input_error("too many secret prefetch references"));
    }
    for reference in prefetch {
        validate_id(reference).map_err(input_error)?;
    }
    reap_abandoned(Path::new("/tmp"));
    let directory = socket_directory()?;
    let socket = directory.0.join("sock");
    let listener = UnixListener::bind(&socket).map_err(failure)?;
    listener.set_nonblocking(true).map_err(failure)?;
    let capability = Zeroizing::new(random_id()?);
    let mut process = Command::new(&command[0]);
    process
        .args(&command[1..])
        .env(SESSION, &socket)
        .env(CAPABILITY, capability.as_str())
        .env("TIXOLOGY_ORIGIN", target.origin)
        .env("TIXOLOGY_PROJECT", target.project);
    if let Some(profile) = profile {
        process
            .env("TIXOLOGY_PROFILE", profile)
            .env_remove("TIXOLOGY_IDENTITY_FILE");
    }
    lifecycle::attach(profile, std::process::id())?;
    let mut child = process.spawn().map_err(failure)?;
    let result = (|| {
        if let Err(error) = lifecycle::attach(profile, child.id())
            && child.try_wait().map_err(failure)?.is_none()
        {
            return Err(error);
        }
        let mut worker = Worker {
            ticket,
            generation,
            target,
            managed: None,
            cache: HashMap::new(),
            pending: HashMap::new(),
        };
        for reference in prefetch {
            let _ = worker.fetch(reference, false, true);
        }
        let mut last_check = Instant::now();
        loop {
            if let Some(status) = child.try_wait().map_err(failure)? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(failure("worker secret session child failed"))
                };
            }
            let check = last_check.elapsed() >= Duration::from_secs(5);
            worker.prune(check);
            if check {
                last_check = Instant::now();
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = handle_connection(&mut worker, stream, &capability);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(error) => return Err(failure(error)),
            }
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = lifecycle::collect(false);
    result
}

pub(super) fn managed_session(
    target: &Target<'_>,
    ticket: String,
    generation: String,
    args: managed::Args,
) -> Output<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    validate_id(&ticket).map_err(input_error)?;
    validate_id(&generation).map_err(input_error)?;
    let alive = Arc::new(AtomicBool::new(true));
    let monitor = Arc::clone(&alive);
    thread::spawn(move || {
        // The supervisor sends no data. EOF, an error, or any byte ends custody.
        let _ = io::stdin().lock().read(&mut [0]);
        monitor.store(false, Ordering::Release);
    });
    let Some(claim) = managed::Claim::prepare(target, &ticket, &generation, args, alive)? else {
        return announce(&json!({"status":"not_required"}));
    };
    let references = claim.prefetch();
    reap_abandoned(Path::new("/tmp"));
    let directory = socket_directory()?;
    let socket = directory.0.join("sock");
    let listener = UnixListener::bind(&socket).map_err(failure)?;
    listener.set_nonblocking(true).map_err(failure)?;
    let capability = Zeroizing::new(random_id()?);
    let mut worker = Worker {
        ticket,
        generation,
        target,
        managed: Some(claim),
        cache: HashMap::new(),
        pending: HashMap::new(),
    };
    for reference in references {
        worker.fetch(&reference, false, true)?;
    }
    let confirm = |worker: &Worker<'_>| -> Output<()> {
        let claim = worker
            .managed
            .as_ref()
            .ok_or_else(|| failure("scoped secret session ended"))?;
        let cutoff = Some(Instant::now() + Duration::from_secs(3));
        crate::recovery_budget::with_attempt(cutoff, |_| claim.confirm())
    };
    confirm(&worker)?;
    announce(&json!({"status":"ready","socket":socket,"capability":capability.as_str()}))?;
    let mut last_check = Instant::now();
    while worker.managed.as_ref().is_some_and(managed::Claim::live) {
        if last_check.elapsed() >= Duration::from_secs(5) {
            confirm(&worker)?;
            last_check = Instant::now();
        }
        worker.prune(false);
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = handle_connection(&mut worker, stream, &capability);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return Err(failure("scoped secret session listener failed")),
        }
    }
    Ok(())
}

fn announce(message: &Value) -> Output<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, message)
        .map_err(|_| failure("could not report secret session readiness"))?;
    output
        .write_all(
            b"
",
        )
        .and_then(|()| output.flush())
        .map_err(|_| failure("could not report secret session readiness"))
}

fn local(target: &Target<'_>, action: Action) -> Output<LocalResponse> {
    let mut recovery = recovery::Deadline::new().attempt("worker_socket");
    let socket = env::var_os(SESSION).ok_or_else(|| {
        recovery.event("socket_missing", "permanent");
        input_error("no active worker secret session")
    })?;
    let capability = Zeroizing::new(env::var(CAPABILITY).map_err(|_| {
        recovery.event("authority_ended", "permanent");
        input_error("no active worker secret session capability")
    })?);
    require_native_key().inspect_err(|_| recovery.event("authority_ended", "permanent"))?;
    let stream = recovery::connect(Path::new(&socket), &mut recovery).map_err(|_| {
        failure("worker secret session is unavailable; start a new secrets session")
    })?;
    local_exchange(target, action, capability, stream, &recovery)
}

fn local_exchange(
    target: &Target<'_>,
    action: Action,
    mut capability: Zeroizing<String>,
    stream: UnixStream,
    recovery: &recovery::Recovery,
) -> Output<LocalResponse> {
    if !same_account(&stream) {
        recovery.event("socket_peer_mismatch", "permanent");
        return Err(failure("worker secret session account mismatch"));
    }
    recovery.recovered();
    stream
        .set_read_timeout(Some(Duration::from_secs(75)))
        .map_err(failure)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(failure)?;
    write_frame(
        &stream,
        &LocalRequest {
            capability: std::mem::take(&mut *capability),
            worker: target.key.clone(),
            deployment: target.deployment.clone(),
            action,
        },
    )
    .and_then(|()| read_frame(&stream))
    .map_err(|_| {
        recovery.event("socket_exchange_failed", "uncertain");
        crate::unknown_outcome("worker secret session did not confirm the local action")
    })
}

pub(super) fn fetch(target: &Target<'_>, reference: String, refresh: bool) -> Output<()> {
    match local(target, Action::Fetch { reference, refresh })? {
        LocalResponse::Ok => Ok(()),
        LocalResponse::Unavailable { reason } => Err(failure(
            reason.unwrap_or_else(|| "secret delivery unavailable".into()),
        )),
        _ => Err(failure("secret delivery unavailable")),
    }
}

pub(super) fn consume(target: &Target<'_>, reference: String) -> Output<()> {
    match local(target, Action::Consume { reference })? {
        LocalResponse::Ok => Ok(()),
        LocalResponse::Unavailable {
            reason: Some(reason),
        } => Err(failure(reason)),
        _ => Err(failure("scoped secret consumer is unavailable")),
    }
}

pub(super) fn probe(target: &Target<'_>) -> Output<()> {
    match local(target, Action::Probe)? {
        LocalResponse::Ok => Ok(()),
        _ => Err(failure("scoped secret recipient is unavailable")),
    }
}

pub(super) fn evict(target: &Target<'_>) -> Output<()> {
    match local(target, Action::Evict)? {
        LocalResponse::Ok => Ok(()),
        _ => Err(failure("could not evict worker secret session cache")),
    }
}

fn consumer_env_matches(bundle: &Bundle, names: &[String]) -> bool {
    match bundle {
        Bundle::Value { .. } => names.is_empty(),
        Bundle::Env { env } => {
            let permitted: BTreeSet<&str> = names.iter().map(String::as_str).collect();
            env.keys().map(String::as_str).eq(permitted)
        }
    }
}

pub(super) fn execute(
    target: &Target<'_>,
    reference: String,
    names: &[String],
    command: &[OsString],
) -> Output<()> {
    let frame = match local(
        target,
        Action::Get {
            reference: reference.clone(),
        },
    )? {
        LocalResponse::Delivery { frame } => frame,
        LocalResponse::Unavailable {
            reason: Some(reason),
        } => return Err(failure(reason)),
        _ => return Err(failure("secret is unavailable in this session")),
    };
    execute_delivery(target, &reference, names, command, &frame)
}

fn execute_delivery(
    target: &Target<'_>,
    reference: &str,
    names: &[String],
    command: &[OsString],
    frame: &SecretFrame,
) -> Output<()> {
    if frame.binding().reference != reference {
        return Err(failure(
            "worker secret session returned a different reference",
        ));
    }
    let plain = open(target, frame)?;
    if !consumer_env_matches(&plain.bundle, names) {
        return Err(input_error(
            "name every allowed secret bundle variable with --env",
        ));
    }
    let authority = target
        .check_authority(&plain.binding, false)
        .map_err(|error| {
            let _ = evict(target);
            error.error()
        })?;
    let deadline = plain.expires_at.min(authority.expires_at);
    if deadline <= now()? {
        return Err(failure("secret credential expired"));
    }
    let mut command = {
        let mut process = Command::new(&command[0]);
        process
            .args(&command[1..])
            .env_clear()
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        process
    };
    match &plain.bundle {
        Bundle::Value { .. } => {
            command.stdin(Stdio::piped());
        }
        Bundle::Env { env } => {
            command.envs(env).stdin(Stdio::null());
        }
    }
    let mut child = command
        .spawn()
        .map_err(|_| failure("could not start secret consumer"))?;
    drop(command);
    if let Bundle::Value { value } = &plain.bundle {
        let written = child
            .stdin
            .take()
            .expect("piped consumer input")
            .write_all(value.as_bytes());
        if written.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(failure("secret consumer closed its input"));
        }
    }
    drop(plain);
    let status = child
        .wait()
        .map_err(|_| failure("could not wait for secret consumer"))?;
    if !status.success() {
        return Err((
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
            "secret consumer failed".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_local_eviction_reply_leaves_the_outcome_uncertain() {
        let credentials = Credentials::Nostr(Zeroizing::new("01".repeat(32)));
        let target = Target::new("http://127.0.0.1:1", "p", &credentials).unwrap();
        let (client, broker) = UnixStream::pair().unwrap();
        let broker = thread::spawn(move || {
            let request: LocalRequest = read_frame(&broker).unwrap();
            assert!(matches!(request.action, Action::Evict));
        });
        let recovery = recovery::Deadline::new().attempt("worker_socket");
        let result = local_exchange(
            &target,
            Action::Evict,
            Zeroizing::new("fixture-capability".into()),
            client,
            &recovery,
        );
        broker.join().unwrap();
        let error = result.err().unwrap();
        assert_eq!(error.0, 3);
        assert!(!error.1.to_string().contains("fixture-capability"));
    }

    #[test]
    fn demand_resumes_the_signed_prefetch_request_before_creating_a_new_one() {
        let credentials = Credentials::Nostr(Zeroizing::new("01".repeat(32)));
        let target = Target::new("http://127.0.0.1:1", "p", &credentials).unwrap();
        let mut worker = Worker {
            ticket: "t".into(),
            generation: "g".into(),
            target: &target,
            managed: None,
            cache: HashMap::new(),
            pending: HashMap::new(),
        };
        let binding = SecretBinding {
            deployment: target.deployment.clone(),
            ticket: "t".into(),
            worker: target.key.clone(),
            lease_generation: "g".into(),
            reference: "deploy".into(),
            manager: target.key.clone(),
            checkout_generation: "c".into(),
            request_id: "preemptive-r".into(),
            expires_at: now().unwrap() + 80,
            recipient: None,
        };
        let event = target.sign(&binding, "").unwrap();
        worker
            .pending
            .insert("deploy".into(), SecretFrame::Request { binding, event });
        let request = worker.pending_request("deploy", false).unwrap();
        assert_eq!(request.binding().request_id, "preemptive-r");
    }

    #[test]
    fn a_lease_heartbeat_cannot_replace_the_later_expiring_bundle() {
        use crate::secrets_runtime::bundle::{Envelope, seal};
        let manager_credentials = Credentials::Nostr(Zeroizing::new("01".repeat(32)));
        let worker_credentials = Credentials::Nostr(Zeroizing::new("02".repeat(32)));
        let origin = "http://127.0.0.1:1";
        let manager = Target::new(origin, "p", &manager_credentials).unwrap();
        let target = Target::new(origin, "p", &worker_credentials).unwrap();
        let mut worker = Worker {
            ticket: "t".into(),
            generation: "g".into(),
            target: &target,
            managed: None,
            cache: HashMap::new(),
            pending: HashMap::new(),
        };
        let time = now().unwrap();
        let make = |request_id: &str, expires_at, binding_expiry| {
            let binding = SecretBinding {
                deployment: target.deployment.clone(),
                ticket: "t".into(),
                worker: target.key.clone(),
                lease_generation: "g".into(),
                reference: "deploy".into(),
                manager: manager.key.clone(),
                checkout_generation: "c".into(),
                request_id: request_id.into(),
                expires_at: binding_expiry,
                recipient: None,
            };
            let plain = Envelope {
                one_time: false,
                binding: binding.clone(),
                recipe_version: "v1".into(),
                expires_at,
                bundle: Bundle::Value {
                    value: request_id.into(),
                },
            };
            let ciphertext = seal(&manager, &plain).unwrap();
            let event = manager.sign(&binding, &ciphertext).unwrap();
            SecretFrame::Delivery {
                binding,
                event,
                recipe_version: "v1".into(),
            }
        };
        worker
            .accept(make("later", time + 80, time + 90), |_, _| Ok(time + 30))
            .unwrap();
        worker
            .accept(make("earlier", time + 50, time + 90), |_, _| Ok(time + 70))
            .unwrap();
        let winning = open(&target, &worker.cache["deploy"].frame).unwrap();
        assert!(matches!(&winning.bundle, Bundle::Value { value } if value == "later"));
        worker
            .accept(make("longer-request", time + 80, time + 100), |_, _| {
                Ok(time + 100)
            })
            .unwrap();
        let winning = open(&target, &worker.cache["deploy"].frame).unwrap();
        assert!(matches!(&winning.bundle, Bundle::Value { value } if value == "later"));

        worker.cache.clear();
        worker
            .accept(make("short-request", time + 80, time + 40), |_, _| {
                Ok(time + 40)
            })
            .unwrap();
        worker
            .accept(make("long-request", time + 80, time + 60), |_, _| {
                Ok(time + 60)
            })
            .unwrap();
        let winning = open(&target, &worker.cache["deploy"].frame).unwrap();
        assert!(matches!(&winning.bundle, Bundle::Value { value } if value == "long-request"));
    }

    #[test]
    fn consumer_receives_no_bundle_when_the_final_check_fails() {
        use crate::secrets_runtime::bundle::{Envelope, seal};
        use std::io::BufRead;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let expires_at = now().unwrap() + 60;
        let server = thread::spawn(move || {
            let success = json!({"expires_at":expires_at}).to_string();
            let denial =
                json!({"code":WORKER_INELIGIBLE,"error":"synthetic private server detail"})
                    .to_string();
            for (status, body) in [
                ("200 OK", success.as_str()),
                ("403 Forbidden", denial.as_str()),
                ("200 OK", "unverifiable authority"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = std::io::BufReader::new(&stream);
                let mut line = String::new();
                request.read_line(&mut line).unwrap();
                assert!(line.starts_with("POST /projects/fixture/secrets/check "));
                let mut length = 0;
                loop {
                    line.clear();
                    request.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut bytes = vec![0; length];
                request.read_exact(&mut bytes).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let manager_credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 2)));
        let worker_credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 3)));
        let manager = Target::new(&origin, "fixture", &manager_credentials).unwrap();
        let target = Target::new(&origin, "fixture", &worker_credentials).unwrap();
        let binding = SecretBinding {
            deployment: target.deployment.clone(),
            ticket: "build".into(),
            worker: target.key.clone(),
            lease_generation: "a".repeat(64),
            reference: "fixture".into(),
            manager: manager.key.clone(),
            checkout_generation: "b".repeat(64),
            request_id: "fixture".into(),
            expires_at,
            recipient: None,
        };
        let envelope = Envelope {
            one_time: false,
            binding: binding.clone(),
            recipe_version: "v1".into(),
            expires_at,
            bundle: Bundle::Value {
                value: "synthetic credential".into(),
            },
        };
        let event = manager
            .sign(&binding, &seal(&manager, &envelope).unwrap())
            .unwrap();
        let frame = SecretFrame::Delivery {
            binding,
            event,
            recipe_version: "v1".into(),
        };
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("consumer");
        let command = [
            OsString::from("/bin/sh"),
            OsString::from("-c"),
            OsString::from(r#"/bin/cat > "$1""#),
            OsString::from("consumer"),
            marker.as_os_str().to_owned(),
        ];
        execute_delivery(&target, "fixture", &[], &command, &frame).unwrap();
        assert_eq!(fs::read_to_string(&marker).unwrap(), "synthetic credential");
        fs::remove_file(&marker).unwrap();
        for expected in [
            WORKER_INELIGIBLE,
            "secret authority could not be established",
        ] {
            let (_, error) =
                execute_delivery(&target, "fixture", &[], &command, &frame).unwrap_err();
            let error = error.to_string();
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains("synthetic private server detail"));
            assert!(!marker.exists());
        }
        server.join().unwrap();
    }

    #[test]
    fn consumer_env_cannot_add_a_variable_outside_its_allowlist() {
        let allowed = vec!["TOKEN".into()];
        let mut env = std::collections::BTreeMap::from([("TOKEN".into(), "canary".into())]);
        assert!(consumer_env_matches(
            &Bundle::Env { env: env.clone() },
            &allowed
        ));
        env.insert("LD_PRELOAD".into(), "/arbitrary/library".into());
        assert!(!consumer_env_matches(&Bundle::Env { env }, &allowed));
    }

    #[test]
    fn removes_abandoned_sockets_without_touching_a_live_session() {
        let base = socket_directory().unwrap();
        let mut finished = Command::new("/usr/bin/true").spawn().unwrap();
        let finished_pid = finished.id();
        assert!(finished.wait().unwrap().success());
        let abandoned = base.0.join(format!(
            "tix-s-{finished_pid}-12345678901234567890123456789012"
        ));
        let live = base.0.join(format!(
            "tix-s-{}-12345678901234567890123456789012",
            std::process::id()
        ));
        for dir in [&abandoned, &live] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        drop(UnixListener::bind(abandoned.join("sock")).unwrap());
        let socket = UnixListener::bind(live.join("sock")).unwrap();
        reap_abandoned(&base.0);
        let abandoned_removed = !abandoned.exists();
        let live_kept = live.join("sock").exists();
        drop(socket);
        fs::remove_dir_all(&live).unwrap();
        if abandoned.exists() {
            fs::remove_dir_all(&abandoned).unwrap();
        }
        assert!(abandoned_removed && live_kept);
    }
}
