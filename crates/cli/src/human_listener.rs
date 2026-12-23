//! Local transport for the signed human run lease.
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const CONTROL: &str = "control.sock";
const MAX_INPUT: u64 = 16 * 1024;
const MAX_FRAME: u64 = 128 * 1024;
const RUN_API: &str = "/v1/deployment/agent-runs";

#[derive(clap::Args)]
pub(crate) struct Args {
    #[arg(long)]
    root: PathBuf,
    #[command(subcommand)]
    command: Control,
}

#[derive(clap::Subcommand)]
enum Control {
    /// Create a private listener configuration for a trusted local coding adapter
    Init {
        #[arg(long)]
        engine: PathBuf,
        #[arg(long)]
        enable_autostart: bool,
        /// Enable the offline simulator for this exact deployment and project
        #[arg(long)]
        simulator_project: Option<String>,
    },
    /// Generate a new isolated worker and print a session manifest for human review
    Prepare {
        #[arg(long)]
        human: String,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        agent: String,
        #[arg(long = "scope", required = true, value_names = ["PROJECT", "BRANCH"], num_args = 2)]
        scopes: Vec<String>,
        #[arg(long)]
        write: bool,
    },
    /// Sign the exact reviewed manifest with the prepared worker
    Proof { manifest: PathBuf },
    /// Pair this listener to the authenticated browser workspace
    Pair {
        #[arg(long)]
        allow_write: bool,
        #[arg(long, requires = "allow_write")]
        allow_admin: bool,
        #[arg(long)]
        print_url: bool,
    },
    /// Start the local listener explicitly
    Serve,
    #[command(hide = true)]
    Supervise {
        directory: PathBuf,
        #[arg(long)]
        write: bool,
    },
    /// Check listener availability without launching it
    Status,
    /// Run an authorized input file or a signed conversation message
    Run {
        #[arg(long)]
        worker: String,
        #[arg(long)]
        session: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        request: String,
        #[arg(long, required_unless_present = "conversation", conflicts_with_all = ["conversation", "message"])]
        input: Option<PathBuf>,
        #[arg(long, requires = "message")]
        conversation: Option<String>,
        #[arg(long, requires = "conversation")]
        message: Option<String>,
        /// Select an explicit offline simulated route
        #[arg(long, value_enum)]
        simulated: Option<placement::Mode>,
    },
    /// Cancel the local run for this worker and request
    Cancel {
        #[arg(long)]
        worker: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        request: String,
    },
    /// Stop accepting work and retire the listener when active work returns
    Drain,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listener: String,
    engine: PathBuf,
    auto: bool,
    #[serde(default)]
    placement: placement::Placement,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ConversationMessage {
    conversation: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConversationReply {
    text: String,
}

enum RunInput<'a> {
    Local(&'a str),
    Conversation(&'a ConversationMessage),
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Message {
    Status,
    Drain,
    Run {
        worker: String,
        session: String,
        project: String,
        request: String,
        input: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        conversation: Option<ConversationMessage>,
        #[serde(default)]
        simulated: Option<placement::Mode>,
    },
    Cancel {
        worker: String,
        project: String,
        request: String,
    },
}

struct Local {
    root: PathBuf,
    config: Config,
    draining: AtomicBool,
    clients: AtomicUsize,
}

fn why(message: &str) -> Box<dyn std::error::Error> {
    message.to_owned().into()
}

fn random() -> crate::Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| why("local randomness unavailable"))?;
    Ok(hex::encode(bytes))
}

fn now() -> crate::Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

fn identifier(value: &str) -> crate::Result<()> {
    tixology::validate_id(value).map_err(Into::into)
}

fn validate_listener_root(path: &Path) -> crate::Result<()> {
    if [
        "/usr",
        "/bin",
        "/lib",
        "/lib64",
        "/System",
        "/dev",
        "/proc",
        "/private/var/db/dyld",
    ]
    .iter()
    .any(|runtime| path.starts_with(runtime))
    {
        return Err(why("listener state must be outside sandbox runtime paths"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_keys_stay_outside_adapter_runtime_paths() {
        assert!(validate_listener_root(Path::new("/usr/local/agent-state")).is_err());
        assert!(validate_listener_root(Path::new("/System/Library/agent-state")).is_err());
        assert!(validate_listener_root(Path::new("/private/var/folders/agent-state")).is_ok());
    }
}

fn private_dir(path: &Path, create: bool) -> crate::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(why("listener path must be absolute"));
    }
    if create {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    let checked = path.canonicalize()?;
    let meta = fs::symlink_metadata(path)?;
    if checked != path
        || !meta.is_dir()
        || meta.mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(why("listener path must be a private owned directory"));
    }
    Ok(checked)
}

fn write_private(path: &Path, bytes: &[u8]) -> crate::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn read_private(path: &Path) -> crate::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(why("listener file must be private and owned"));
    }
    bounded(file)
}

fn bounded(input: impl Read) -> crate::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(MAX_FRAME + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FRAME {
        return Err(why("listener input exceeds the limit"));
    }
    Ok(bytes)
}

fn peer_root(root: &Path) -> crate::Result<Config> {
    Ok(serde_json::from_slice(&read_private(
        &root.join("listener.json"),
    )?)?)
}

fn key_dir(root: &Path, worker: &str) -> crate::Result<PathBuf> {
    crate::nostr_public_key(worker)?;
    private_dir(&root.join("keys").join(worker), false)
}

fn prepared(root: &Path, worker: &str) -> crate::Result<(Value, Zeroizing<String>)> {
    let key = key_dir(root, worker)?;
    let manifest: Value = serde_json::from_slice(&read_private(&key.join("manifest.json"))?)?;
    let secret = Zeroizing::new(String::from_utf8(read_private(&key.join("key"))?)?);
    if tixology_identity::public_key(&secret)? != worker {
        return Err(why("worker material does not match its review"));
    }
    Ok((manifest, secret))
}

impl Args {
    pub(crate) fn run(&self, origin: Option<&str>) -> crate::Result<()> {
        validate_listener_root(&self.root)?;
        if let Control::Init {
            engine,
            enable_autostart,
            simulator_project,
        } = &self.command
        {
            let engine = engine.canonicalize()?;
            if !engine.is_file() || engine.metadata()?.permissions().mode() & 0o111 == 0 {
                return Err(why("coding adapter must be an executable file"));
            }
            let root = private_dir(&self.root, true)?;
            private_dir(&root.join("keys"), true)?;
            private_dir(&root.join("runs"), true)?;
            if let Some(project) = simulator_project {
                let origin =
                    origin.ok_or_else(|| why("simulator init requires a deployment origin"))?;
                placement::Profile::init(&root, &engine, origin, project)?;
            }
            return write_private(
                &root.join("listener.json"),
                &serde_json::to_vec(&Config {
                    listener: random()?,
                    engine,
                    auto: *enable_autostart,
                    placement: placement::Placement::Local,
                })?,
            );
        }
        let root = private_dir(&self.root, false)?;
        let config = peer_root(&root)?;
        match &self.command {
            Control::Init { .. } => unreachable!(),
            Control::Prepare {
                human,
                device,
                agent,
                scopes,
                write,
            } => {
                let origin =
                    origin.ok_or_else(|| why("prepare requires an explicit deployment origin"))?;
                let (origin, _) = crate::canonical_origin(origin)?;
                crate::nostr_public_key(human)?;
                let device = device.as_deref().unwrap_or(human);
                crate::nostr_public_key(device)?;
                identifier(agent)?;
                let mut projects = BTreeMap::<String, Vec<String>>::new();
                for pair in scopes.as_chunks::<2>().0 {
                    identifier(&pair[0])?;
                    tixology::validate_path(&pair[1])?;
                    projects
                        .entry(pair[0].clone())
                        .or_default()
                        .push(pair[1].clone());
                }
                if projects.is_empty()
                    || projects.len() > 16
                    || projects.values().any(|items| items.len() > 16)
                {
                    return Err(why("invalid project scope count"));
                }
                let secret = Zeroizing::new(random()?);
                let worker = tixology_identity::public_key(&secret)?;
                let manifest = json!({
                    "origin": origin, "human":human,"device":device,"worker":worker,"agent":agent,
                    "nonce":random()?, "expires_at":now()?+480, "projects":projects,
                    "mode":if *write { "read-write" } else { "read-only" },
                });
                let key = private_dir(&root.join("keys").join(&worker), true)?;
                write_private(&key.join("key"), secret.as_bytes())?;
                write_private(&key.join("manifest.json"), &serde_json::to_vec(&manifest)?)?;
                println!("{manifest}");
                Ok(())
            }
            Control::Proof { manifest } => {
                let raw = bounded(File::open(manifest)?)?;
                let reviewed: Value = serde_json::from_slice(&raw)?;
                let worker = reviewed["worker"]
                    .as_str()
                    .ok_or_else(|| why("review has no worker"))?;
                let (expected, secret) = prepared(&root, worker)?;
                if expected != reviewed || reviewed["expires_at"].as_i64().unwrap_or(0) <= now()? {
                    return Err(why("review is stale or changed the prepared manifest"));
                }
                let origin = reviewed["origin"]
                    .as_str()
                    .ok_or_else(|| why("review has no origin"))?;
                let url = format!("{origin}/v1/passkeys/agent-sessions/proof");
                println!(
                    "{}",
                    tixology_identity::sign(&secret, &url, "POST", &raw, now()?, &random()?)?
                );
                Ok(())
            }
            Control::Pair {
                allow_write,
                allow_admin,
                print_url,
            } => pairing::pair(
                root,
                config,
                origin.ok_or_else(|| why("pair requires an explicit deployment origin"))?,
                *allow_write,
                *allow_admin,
                *print_url,
            ),
            Control::Serve => serve(root, config),
            Control::Supervise { directory, write } => {
                let directory = private_dir(directory, false)?;
                if !directory.starts_with(root.join("runs")) {
                    return Err(why("invalid supervisor workspace"));
                }
                let executable =
                    placement::Run::engine(&root, &directory)?.unwrap_or(config.engine);
                engine::supervise(&executable, &directory, *write)
            }
            Control::Status => {
                let status = send(&root, &Message::Status)
                    .unwrap_or_else(|_| json!({"ready":false,"auto_start":config.auto}));
                println!("{status}");
                Ok(())
            }
            Control::Drain => print_reply(send(&root, &Message::Drain)?),
            Control::Cancel {
                worker,
                project,
                request,
            } => print_reply(send(
                &root,
                &Message::Cancel {
                    worker: worker.clone(),
                    project: project.clone(),
                    request: request.clone(),
                },
            )?),
            Control::Run {
                worker,
                session,
                project,
                request,
                input,
                conversation,
                message,
                simulated,
            } => {
                let input = input
                    .as_ref()
                    .map(|path| -> crate::Result<String> {
                        Ok(String::from_utf8(bounded(File::open(path)?)?)?)
                    })
                    .transpose()?;
                let conversation =
                    conversation
                        .as_ref()
                        .zip(message.as_ref())
                        .map(|(conversation, message)| ConversationMessage {
                            conversation: conversation.clone(),
                            message: message.clone(),
                        });
                let message = Message::Run {
                    worker: worker.clone(),
                    session: session.clone(),
                    project: project.clone(),
                    request: request.clone(),
                    input,
                    conversation,
                    simulated: *simulated,
                };
                if config.auto && UnixStream::connect(root.join(CONTROL)).is_err() {
                    Command::new(std::env::current_exe()?)
                        .args(["human-listener", "--root"])
                        .arg(&root)
                        .arg("serve")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .env_clear()
                        .process_group(0)
                        .spawn()?;
                    let deadline = Instant::now() + Duration::from_secs(3);
                    while UnixStream::connect(root.join(CONTROL)).is_err() {
                        if Instant::now() >= deadline {
                            return Err(why("listener did not become ready"));
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                }
                print_reply(send(&root, &message)?)
            }
        }
    }
}

fn print_reply(reply: Value) -> crate::Result<()> {
    if let Some(error) = reply["error"].as_str() {
        return Err(why(error));
    }
    println!("{reply}");
    Ok(())
}

fn send(root: &Path, message: &Message) -> crate::Result<Value> {
    let mut socket = UnixStream::connect(root.join(CONTROL))?;
    socket.set_read_timeout(Some(Duration::from_secs(40)))?;
    let encoded = serde_json::to_vec(message)?;
    if encoded.len() as u64 > MAX_FRAME {
        return Err(why("listener request frame exceeds the limit"));
    }
    socket
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .map_err(|err| why(&format!("listener request header: {err}")))?;
    socket
        .write_all(&encoded)
        .map_err(|err| why(&format!("listener request body: {err}")))?;

    Ok(serde_json::from_slice(&bounded(socket)?)?)
}

fn serve(root: PathBuf, config: Config) -> crate::Result<()> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join("listener.lock"))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(why("listener already owns this root"));
    }
    let path = root.join(CONTROL);
    if path.exists() {
        fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let local = Arc::new(Local {
        root,
        config,
        draining: AtomicBool::new(false),
        clients: AtomicUsize::new(0),
    });
    let mut next_cleanup = Instant::now();
    let exit = loop {
        if Instant::now() >= next_cleanup && local.clients.load(Ordering::Acquire) == 0 {
            let _ = reap_expired(&local.root);
            let _ = placement::Run::sweep(&local.root);
            next_cleanup = Instant::now() + Duration::from_secs(5);
        }
        if local.draining.load(Ordering::Acquire) && local.clients.load(Ordering::Acquire) == 0 {
            break Ok(());
        }
        match listener.accept() {
            Ok((socket, _)) => {
                if local.clients.fetch_add(1, Ordering::AcqRel) >= 16 {
                    local.clients.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let shared = Arc::clone(&local);
                thread::spawn(move || {
                    handle(&shared, socket);
                    shared.clients.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25))
            }
            Err(error) => break Err(error.into()),
        }
    };
    fs::remove_file(path)?;
    exit
}

use std::os::fd::AsRawFd;

fn reap_expired(root: &Path) -> crate::Result<()> {
    let cutoff = now()?.saturating_sub(30);
    for entry in fs::read_dir(root.join("keys"))? {
        let entry = entry?;
        let Some(worker) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(key) = key_dir(root, &worker) else {
            continue;
        };
        let Ok(bytes) = read_private(&key.join("manifest.json")) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(expires) = manifest["expires_at"].as_i64() else {
            continue;
        };
        if manifest["worker"] != worker {
            continue;
        }
        let expired = expires <= cutoff;
        let runs = root.join("runs").join(&worker);
        if runs.exists() {
            private_dir(&runs, false)?;
            let (_, secret) = prepared(root, &worker)?;
            let origin = manifest["origin"]
                .as_str()
                .ok_or_else(|| why("invalid worker origin"))?;
            if !retire_requests(root, &runs, origin, &secret, expired)? {
                continue;
            }
            if expired {
                fs::remove_dir_all(&runs)?;
            }
        }
        if expired {
            fs::remove_dir_all(key)?;
        }
    }
    Ok(())
}

fn retire_requests(
    root: &Path,
    runs: &Path,
    origin: &str,
    secret: &str,
    expired: bool,
) -> crate::Result<bool> {
    let mut all_retired = true;
    for project in fs::read_dir(runs)? {
        for request in fs::read_dir(private_dir(&project?.path(), false)?)? {
            let request = private_dir(&request?.path(), false)?;
            let control = request.join("control.json");
            let marked = request.join("cleanup-needed");
            let legacy_payload =
                request.join("engine-in").exists() || request.join("engine-out").exists();
            if !control.exists() || (!expired && !marked.exists() && !legacy_payload) {
                continue;
            }
            let reconciled = (|| -> crate::Result<()> {
                mark_cleanup(&request)?;
                release_execution(root, &request, None, false)?;
                let control = serde_json::from_slice(&read_private(&control)?)?;
                authority(origin, secret, "retire", &control)?;
                if marked.exists() {
                    fs::remove_file(marked)?;
                }
                Ok(())
            })();
            all_retired &= reconciled.is_ok();
        }
    }
    Ok(all_retired)
}

fn mark_cleanup(path: &Path) -> crate::Result<()> {
    match write_private(&path.join("cleanup-needed"), b"retirement required") {
        Err(_) if path.join("cleanup-needed").exists() => Ok(()),
        result => result,
    }
}

fn handle(local: &Local, mut socket: UnixStream) {
    let result = (|| -> crate::Result<Value> {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut size = [0; 4];
        socket.read_exact(&mut size)?;
        let size = u32::from_be_bytes(size);
        if u64::from(size) > MAX_FRAME {
            return Err(why("listener request frame exceeds the limit"));
        }
        let mut encoded = vec![0; size as usize];
        socket.read_exact(&mut encoded)?;
        match serde_json::from_slice::<Message>(&encoded)? {
            Message::Status => Ok(json!({"ready":!local.draining.load(Ordering::Acquire),
                                          "active_requests":local.clients.load(Ordering::Acquire).saturating_sub(1)})),
            Message::Drain => {
                local.draining.store(true, Ordering::Release);
                Ok(json!({"draining":true}))
            }
            Message::Run {
                worker,
                session,
                project,
                request,
                input,
                conversation,
                simulated,
            } => {
                if local.draining.load(Ordering::Acquire) {
                    return Err(why("listener is draining"));
                }
                let input = match (&input, &conversation) {
                    (Some(input), None) => RunInput::Local(input),
                    (None, Some(message)) => RunInput::Conversation(message),
                    _ => return Err(why("select one local file or conversation message")),
                };
                let simulated = simulated.or(match local.config.placement {
                    placement::Placement::Local => None,
                    placement::Placement::Simulated { mode } => Some(mode),
                });
                let mut reply = run(
                    local, &worker, &session, &project, &request, input, simulated, None,
                )?;
                if let Some(mode) = simulated {
                    reply["placement"] = json!({"provider":"simulator","mode":mode});
                }
                Ok(reply)
            }
            Message::Cancel {
                worker,
                project,
                request,
            } => cancel(local, &worker, &project, &request),
        }
    })();
    let reply =
        result.unwrap_or_else(|_| json!({"error":"local run or authorization unavailable"}));
    if let Ok(bytes) = serde_json::to_vec(&reply) {
        let _ = socket.write_all(&bytes);
    }
}

fn authority(origin: &str, secret: &str, verb: &str, payload: &Value) -> crate::Result<Value> {
    signed_post(origin, secret, &format!("{RUN_API}/{verb}"), payload)
}

fn signed_post(origin: &str, secret: &str, route: &str, payload: &Value) -> crate::Result<Value> {
    let raw = serde_json::to_vec(payload)?;
    let url = format!("{origin}{route}");
    let proof = tixology_identity::sign(secret, &url, "POST", &raw, now()?, &random()?)?;
    let client = crate::http_agent(&url::Url::parse(&url)?, Duration::from_secs(3));
    let mut response = client
        .post(&url)
        .header("Authorization", proof)
        .header("Origin", origin)
        .header("Content-Type", "application/json")
        .send(raw)?;
    if !response.status().is_success() {
        return Err(why("deployment denied the run"));
    }
    Ok(serde_json::from_slice(&bounded(
        response.body_mut().as_reader(),
    )?)?)
}

fn request_dir(
    local: &Local,
    worker: &str,
    project: &str,
    request: &str,
) -> crate::Result<PathBuf> {
    crate::nostr_public_key(worker)?;
    identifier(project)?;
    identifier(request)?;
    let worker_path = local.root.join("runs").join(worker);
    ensure_dir(&worker_path)?;
    let parent = worker_path.join(project);
    ensure_dir(&parent)?;
    let path = parent.join(request);
    if !path.exists() {
        let _ = fs::DirBuilder::new().mode(0o700).create(&path);
    }
    private_dir(&path, false)
}

fn ensure_dir(path: &Path) -> crate::Result<()> {
    if !path.exists() {
        let _ = fs::DirBuilder::new().mode(0o700).create(path);
    }
    private_dir(path, false)?;
    Ok(())
}

fn retire_workspace(path: &Path) -> crate::Result<()> {
    for name in ["workspace", "home"] {
        let item = path.join(name);
        if item.exists() {
            private_dir(&item, false)?;
            fs::remove_dir_all(item)?;
        }
    }
    for name in ["engine-in", "engine-out"] {
        let item = path.join(name);
        if item.exists() {
            fs::remove_file(item)?;
        }
    }
    Ok(())
}

fn release_execution(
    root: &Path,
    path: &Path,
    simulator: Option<placement::Run>,
    warm_ready: bool,
) -> crate::Result<()> {
    if path.join("supervisor-intent").exists() && !engine::verified_stopped(path)? {
        return Err(why("sandbox still holds the run"));
    }
    retire_workspace(path)?;
    match simulator {
        Some(run) => run.settle(path, warm_ready)?,
        None => {
            placement::Run::released(root, path)?;
        }
    }
    Ok(())
}

fn cancel(local: &Local, worker: &str, project: &str, request: &str) -> crate::Result<Value> {
    let (manifest, secret) = prepared(&local.root, worker)?;
    let origin = manifest["origin"]
        .as_str()
        .ok_or_else(|| why("invalid local worker"))?;
    let path = request_dir(local, worker, project, request)?;
    let control: Value = serde_json::from_slice(&read_private(&path.join("control.json"))?)?;
    let release = || -> crate::Result<()> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path.join("request.lock"))?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(why("run still owns its resources"));
        }
        release_execution(&local.root, &path, None, false)
    };
    let reply = match authority(origin, &secret, "cancel", &control) {
        Ok(reply) => reply,
        Err(error) => {
            let reply = match authority(origin, &secret, "status", &control) {
                Ok(reply) => reply,
                Err(_) if release().is_ok() => {
                    return authority(origin, &secret, "retire", &control);
                }
                Err(_) => return Err(error),
            };
            if !matches!(reply["state"].as_str(), Some("held" | "cancelled")) {
                return Err(error);
            }
            reply
        }
    };
    if reply["state"] == "held" {
        mark_cleanup(&path)?;
        if release().is_ok() {
            return authority(origin, &secret, "retire", &control);
        }
    }
    Ok(reply)
}

#[path = "human_listener/model_attachments.rs"]
mod model_attachments;

#[path = "human_listener/engine.rs"]
mod engine;
#[path = "human_listener/placement.rs"]
mod placement;

#[path = "human_listener/pairing.rs"]
mod pairing;

#[allow(clippy::too_many_arguments)]
fn run(
    local: &Local,
    worker: &str,
    session: &str,
    project: &str,
    request: &str,
    input: RunInput<'_>,
    simulated: Option<placement::Mode>,
    expected_warm: Option<&str>,
) -> crate::Result<Value> {
    if simulated.is_some() && !local.root.join("simulator/profile.json").is_file() {
        return Err(why("simulator is not enabled for this listener"));
    }
    for value in [session, project, request] {
        identifier(value)?;
    }
    let input_digest = match &input {
        RunInput::Local(text) => {
            if text.len() as u64 > MAX_INPUT {
                return Err(why("coding input exceeds the limit"));
            }
            hex::encode(sha2::Sha256::digest(text.as_bytes()))
        }
        RunInput::Conversation(message) => {
            identifier(&message.conversation)?;
            identifier(&message.message)?;
            let reference = serde_json::to_vec(message)?;
            format!(
                "conversation-{}",
                hex::encode(sha2::Sha256::digest(reference))
            )
        }
    };
    let (manifest, secret) = prepared(&local.root, worker)?;
    let origin = manifest["origin"]
        .as_str()
        .ok_or_else(|| why("invalid local worker"))?;
    let writable = matches!(manifest["mode"].as_str(), Some("read-write" | "admin"));
    if manifest["projects"].get(project).is_none() {
        return Err(why("project outside the prepared manifest"));
    }
    let path = request_dir(local, worker, project, request)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.join("request.lock"))?;
    let input_digest = if let Some(mode) = simulated {
        let mut digest = sha2::Sha256::new();
        digest.update(b"tixology/simulated-placement/v1\0");
        digest.update(serde_json::to_vec(&mode)?);
        digest.update(input_digest.as_bytes());
        hex::encode(digest.finalize())
    } else {
        input_digest
    };
    let digest_path = path.join("input-digest");
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        if read_private(&digest_path)? != input_digest.as_bytes() {
            return Err(why("request identifier was used with different input"));
        }
        return Ok(json!({"state":"running","request":request}));
    }
    if digest_path.exists() && read_private(&digest_path)? != input_digest.as_bytes() {
        return Err(why("request identifier was used with different input"));
    }
    let mut reservation = json!({
        "session":session,"project":project,"request":request,"listener":local.config.listener,"write":writable,
    });
    if let RunInput::Conversation(message) = &input {
        reservation["conversation"] = json!(message.conversation);
        reservation["message"] = json!(message.message);
    }
    let reserve = authority(origin, &secret, "reserve", &reservation)?;
    let control = json!({"binding":{
        "run":reserve["run"], "epoch":reserve["epoch"], "session":session,"project":project,
    },"listener":local.config.listener,"request":request});
    if reserve["state"] == "running" {
        authority(origin, &secret, "recover", &control)?;
        if release_execution(&local.root, &path, None, false).is_ok() {
            return authority(origin, &secret, "retire", &control);
        }
        return Ok(
            json!({"state":"held","request":request,"reason":"previous dispatch outcome is uncertain"}),
        );
    }
    if reserve["state"] == "finished" || reserve["state"] == "held" {
        let pending = path.join("result.json");
        if pending.exists() {
            let result = serde_json::from_slice(&read_private(&pending)?)?;
            return confirmed_reply(&reserve, result);
        }
        return Ok(reserve);
    }
    if reserve["state"] != "queued" {
        return Ok(reserve);
    }
    if !path.join("input-digest").exists() {
        write_private(&path.join("input-digest"), input_digest.as_bytes())?;
    }
    if !path.join("control.json").exists() {
        write_private(&path.join("control.json"), &serde_json::to_vec(&control)?)?;
    }
    if local.draining.load(Ordering::Acquire) {
        authority(origin, &secret, "drain", &control)?;
        return Err(why("listener is draining"));
    }
    if path.join("supervisor-intent").exists() {
        return Err(why("previous launch needs reconciliation"));
    }
    let obsolete_stop = path.join("supervisor-stopped");
    if obsolete_stop.exists() {
        fs::remove_file(obsolete_stop)?;
        File::open(&path)?.sync_all()?;
    }
    let conversation = matches!(&input, RunInput::Conversation(_));
    mark_cleanup(&path)?;
    if let Err(error) = authority(origin, &secret, "dispatch", &control) {
        // No local supervisor has been launched. Retire any remote reservation
        // that accepted dispatch before the connection was interrupted.
        if release_execution(&local.root, &path, None, false).is_ok() {
            let _ = authority(origin, &secret, "retire", &control);
        }
        return Err(error);
    }
    let mut simulator = None;
    let mut live = || {
        (simulated.is_none() || !local.draining.load(Ordering::Acquire))
            && authority(origin, &secret, "guard", &control).is_ok()
    };
    let outcome = (|| -> crate::Result<Value> {
        if let Some(mode) = simulated {
            simulator = Some(placement::Run::start(
                local,
                &path,
                origin,
                project,
                &control,
                mode,
                expected_warm,
                &mut live,
            )?);
        }
        let mut execute = |text| {
            let output = engine::execute(local, &path, text, writable, || {
                live()
                    && simulator
                        .as_mut()
                        .is_none_or(placement::Run::authorizes_use)
            })?;
            if simulated.is_some()
                && (!live()
                    || !simulator
                        .as_mut()
                        .is_some_and(placement::Run::authorizes_use))
            {
                return Err(why("simulated publication authority ended"));
            }
            Ok(output)
        };
        match input {
            RunInput::Local(text) => Ok(json!(execute(text)?)),
            RunInput::Conversation(message) => {
                let route = format!("/v1/passkeys/conversations/{}", message.conversation);
                let delivery = json!({"binding":control["binding"],"request":request,"message":message.message});
                let prompt = signed_post(origin, &secret, &format!("{route}/deliver"), &delivery)?;
                if prompt["conversation"] != message.conversation
                    || prompt["message"] != message.message
                {
                    return Err(why("deployment delivery does not match the queued message"));
                }
                let text = prompt["text"]
                    .as_str()
                    .ok_or_else(|| why("invalid conversation delivery"))?;
                let output = if model_attachments::advertised(&prompt)? {
                    let input =
                        model_attachments::deliver(origin, &secret, &route, &delivery, text)?;
                    execute(&input)?
                } else {
                    execute(text)?
                };
                let reply: ConversationReply = serde_json::from_str(&output)?;
                let run = reserve["run"]
                    .as_str()
                    .ok_or_else(|| why("invalid run receipt"))?;
                let body =
                    json!({"delivery":delivery,"id":format!("reply-{run}"),"text":reply.text});
                signed_post(origin, &secret, &format!("{route}/agent-events"), &body)
            }
        }
    })();
    let (label, output) = match outcome {
        Ok(output) => ("succeeded", output),
        Err(_) => ("uncertain", Value::Null),
    };
    if label == "uncertain" {
        mark_cleanup(&path)?;
    }
    let mut pending = json!({
        "state":if label == "succeeded" { "finished" } else { "held" },
        "run":reserve["run"],"epoch":reserve["epoch"],"session":session,"project":project,
        "request":request,"outcome":label,
    });
    pending[if conversation { "reply" } else { "output" }] = output;
    // Persist before publishing the result. A retry exposes local bytes only
    // after a fresh live read confirms the immutable remote disposition.
    write_private(&path.join("result.json"), &serde_json::to_vec(&pending)?)?;
    let mut finished = control.clone();
    finished["outcome"] = json!(label);
    let stopped = release_execution(&local.root, &path, simulator, label == "succeeded").is_ok();
    if !stopped && label == "succeeded" {
        return Err(why("execution still needs cleanup reconciliation"));
    }
    let receipt = match authority(origin, &secret, "result", &finished) {
        Ok(receipt) => receipt,
        Err(error) => match authority(origin, &secret, "status", &control) {
            Ok(current) if current["state"] == pending["state"] => current,
            _ => {
                if stopped {
                    let _ = authority(origin, &secret, "retire", &control);
                }
                return Err(error);
            }
        },
    };
    if label == "uncertain" && stopped && receipt["state"] == "held" {
        return authority(origin, &secret, "retire", &control);
    }
    if label == "succeeded" {
        fs::remove_file(path.join("cleanup-needed"))?;
    }
    confirmed_reply(&receipt, pending)
}

fn confirmed_reply(receipt: &Value, pending: Value) -> crate::Result<Value> {
    if [
        "state", "run", "epoch", "session", "project", "request", "outcome",
    ]
    .iter()
    .any(|key| receipt[*key] != pending[*key])
    {
        return Err(why("delivery outcome needs reconciliation"));
    }
    Ok(pending)
}

use sha2::Digest;

#[cfg(test)]
mod placement_contract {
    use super::*;

    #[test]
    fn listener_placement_is_explicit_and_fails_closed() {
        let legacy = r#"{"listener":"listener","engine":"/bin/false","auto":false}"#;
        let config: Config = serde_json::from_str(legacy).unwrap();
        assert_eq!(serde_json::to_value(config).unwrap()["placement"], "local");
        let mut selected: Value = serde_json::from_str(legacy).unwrap();
        selected["placement"] = json!({"simulated":{"mode":"cold"}});
        assert!(serde_json::from_value::<Config>(selected.clone()).is_ok());
        for mode in ["any", "warm-or-cold", "real"] {
            selected["placement"]["simulated"]["mode"] = json!(mode);
            assert!(serde_json::from_value::<Config>(selected.clone()).is_err());
        }
        selected["placement"] = json!({"simulated":{"mode":"cold","fallback":"local"}});
        assert!(serde_json::from_value::<Config>(selected).is_err());
        for route in ["gcp", "remote-podman", "cloud", "simulated"] {
            let mut value: Value = serde_json::from_str(legacy).unwrap();
            value["placement"] = json!(route);
            assert!(serde_json::from_value::<Config>(value).is_err(), "{route}");
        }
    }
}
