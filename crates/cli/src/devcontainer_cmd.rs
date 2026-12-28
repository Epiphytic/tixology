//! Thin CLI subcommands wrapping `tixology-plugin-sandbox-devcontainer`,
//! `tixology-plugin-harness`, and `tixology-config-core::placement` for the
//! local subscription pilot, SSH worker receipts, native harness turns, and
//! placement admission checks.

use std::{
    collections::BTreeMap,
    env,
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        io::{AsRawFd, FromRawFd},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::placement::{
    LocalPlacementClaim, LocalPlacementPolicy, parse_subscription_placement_policy,
};
use tixology_plugin_harness::{
    AGY_ORCHESTRATOR_MODEL, SystemProcessRunner, run_agy_orchestrator_turn,
    run_agy_readiness_probe, run_claude_native_turn,
};
use tixology_plugin_sandbox_devcontainer::{
    receipt::{
        MAX_INPUT_BYTES, MAX_RESPONSE_BYTES, ReceiptMode, ReceiptStatement, SSHSIG_NAMESPACE,
        build_receipt_statement, canonical_json, compute_receipt_context_sha256,
        format_receipt_envelope, sha256_hex, validate_ed25519_pin, validate_sshsig_armor,
    },
    subscription::{
        admit_subscription_placement, build_isolated_runner_argv, build_ustar_archive,
        classify_provider_error, compute_task_slot_offset, default_isolated_runner_config,
        public_reason, public_reason_guidance, shlex_join, validate_model_id,
        validate_module_filename, validate_native_policy, validate_rust_module_path,
        validate_ssh_alias,
    },
};

const SOURCE_LIMIT: usize = 64 * 1024;
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_interrupt(_sig: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

struct InterruptGuard {
    old_int: Option<libc::sigaction>,
    old_term: Option<libc::sigaction>,
    old_hup: Option<libc::sigaction>,
}

impl InterruptGuard {
    fn install_one(sig: libc::c_int, sa: &libc::sigaction) -> Option<libc::sigaction> {
        let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::sigaction(sig, std::ptr::null(), &mut prev) };
        if rc == 0 && prev.sa_sigaction == libc::SIG_IGN {
            // Respect inherited SIG_IGN (e.g. `nohup`) instead of overriding or restoring it.
            return None;
        }
        unsafe {
            libc::sigaction(sig, sa, &mut prev);
        }
        Some(prev)
    }

    fn install() -> Self {
        INTERRUPTED.store(false, Ordering::SeqCst);
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = handle_interrupt as *const () as libc::sighandler_t;
        unsafe {
            libc::sigemptyset(&mut sa.sa_mask);
        }
        Self {
            old_int: Self::install_one(libc::SIGINT, &sa),
            old_term: Self::install_one(libc::SIGTERM, &sa),
            old_hup: Self::install_one(libc::SIGHUP, &sa),
        }
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        unsafe {
            if let Some(old) = &self.old_int {
                libc::sigaction(libc::SIGINT, old, std::ptr::null_mut());
            }
            if let Some(old) = &self.old_term {
                libc::sigaction(libc::SIGTERM, old, std::ptr::null_mut());
            }
            if let Some(old) = &self.old_hup {
                libc::sigaction(libc::SIGHUP, old, std::ptr::null_mut());
            }
        }
    }
}

#[derive(clap::Subcommand)]
pub enum DevcontainerCommand {
    /// Run a local subscription preflight, proposal, allocation, or remote test pilot
    Subscription(SubscriptionArgs),
    /// Create a private 0600 operator policy file for the current claimed ticket
    PreparePolicy(PreparePolicyArgs),
    /// Execute or verify SSH worker container receipts
    #[command(subcommand)]
    Receipt(ReceiptCommand),
    /// Run isolated native Claude Code or Antigravity harness turns
    #[command(subcommand)]
    Harness(HarnessCommand),
    /// Evaluate local subscription placement admission policy
    #[command(subcommand)]
    Placement(PlacementCommand),
}

#[derive(clap::Args)]
pub struct SubscriptionArgs {
    /// Request a source proposal for the given development instruction
    #[arg(long, conflicts_with_all = ["allocate", "preflight", "rust_test"])]
    pub propose: Option<String>,
    /// Gate a private operator provisioner script after a fresh Codex probe
    #[arg(long, conflicts_with_all = ["propose", "preflight", "rust_test"])]
    pub allocate: bool,
    /// Run native subscription preflight check only
    #[arg(long, conflicts_with_all = ["propose", "allocate", "rust_test"])]
    pub preflight: bool,
    /// Run unit tests for one standalone Rust module under crates/
    #[arg(long, conflicts_with_all = ["propose", "allocate", "preflight"])]
    pub rust_test: Option<String>,
    /// Refuse unsigned dispatch if the policy omits receipt_key
    #[arg(long)]
    pub require_receipt: bool,
    /// Private 0600 operator policy JSON file
    #[arg(long)]
    pub policy: PathBuf,
    /// Trusted SSH alias for the worker host
    #[arg(long)]
    pub host: Option<String>,
    /// Full 64-hex container image ID on the worker host
    #[arg(long)]
    pub image: Option<String>,
    /// Private SSH configuration file
    #[arg(long)]
    pub ssh_config: Option<PathBuf>,
    /// Claimed ticket ID
    #[arg(long)]
    pub ticket: String,
    /// Requested native subscription model ID
    #[arg(long)]
    pub model: String,
    /// Directory containing Python modules (defaults to .devcontainer/tix-worker)
    #[arg(long)]
    pub source_dir: Option<PathBuf>,
    /// Repository root containing crates/ (defaults to current directory)
    #[arg(long)]
    pub repo_root: Option<PathBuf>,
    /// Override remote receipt command executed over SSH
    #[arg(long)]
    pub remote_receipt_cmd: Option<String>,
    /// Selected Python module filenames
    pub files: Vec<String>,
}

#[derive(clap::Args)]
pub struct PreparePolicyArgs {
    /// Claimed ticket ID
    #[arg(long)]
    pub ticket: String,
    /// Approved native subscription model ID
    #[arg(long)]
    pub model: String,
    /// Local native provider
    #[arg(long, value_parser = ["codex", "claude", "antigravity"])]
    pub provider: String,
    /// Output path for the new private 0600 policy file (must not exist)
    #[arg(long)]
    pub policy: PathBuf,
    /// Optional pinned Ed25519 worker receipt public key
    #[arg(long)]
    pub receipt_key: Option<String>,
    /// Optional permission mode (only "auto" is allowed for antigravity)
    #[arg(long)]
    pub permissions: Option<String>,
    /// Optional absolute path to a private operator provisioner script
    #[arg(long)]
    pub provisioner: Option<String>,
    /// Optional SHA-256 hex digest of the provisioner script
    #[arg(long)]
    pub provisioner_sha256: Option<String>,
}

#[derive(clap::Subcommand)]
pub enum ReceiptCommand {
    /// Run the isolated container on stdin archive and emit an Ed25519 SSHSIG
    Execute {
        #[arg(long, value_parser = ["python", "rust"])]
        mode: String,
        #[arg(long)]
        image: String,
        #[arg(long)]
        context_sha256: String,
        #[arg(long)]
        nonce: String,
        /// Worker config directory containing `result` key and `image` (defaults to ~/.config/tix-worker)
        #[arg(long)]
        config_dir: Option<PathBuf>,
    },
    /// Verify a signed worker container receipt against a pinned Ed25519 public key
    Verify {
        /// Pinned `ssh-ed25519 <base64>` public key
        #[arg(long)]
        pin: String,
        /// JSON receipt envelope file (`{"statement":...,"signature":...}`)
        #[arg(long, conflicts_with_all = ["statement", "signature"])]
        receipt: Option<PathBuf>,
        /// Canonical statement JSON file
        #[arg(long, requires = "signature")]
        statement: Option<PathBuf>,
        /// Raw SSH signature armor file
        #[arg(long, requires = "statement")]
        signature: Option<PathBuf>,
    },
}

#[derive(clap::Subcommand)]
pub enum HarnessCommand {
    /// Execute one isolated native Claude Code Opus turn (prompt on stdin)
    ClaudeTurn {
        #[arg(long)]
        model: String,
    },
    /// Probe local Antigravity Neon readiness
    AgyReady {
        #[arg(long)]
        model: String,
    },
    /// Execute one isolated Antigravity Orchestrator turn (prompt on stdin)
    AgyTurn {
        #[arg(long)]
        model: String,
    },
}

#[derive(clap::Subcommand)]
pub enum PlacementCommand {
    /// Evaluate local subscription placement policy against a claim
    Admit {
        /// Policy JSON file path or inline JSON string
        #[arg(long)]
        policy: String,
        /// Claim JSON file path or inline JSON string
        #[arg(long)]
        claim: String,
        /// Current Unix epoch seconds
        #[arg(long)]
        now: i64,
        /// Active slot count
        #[arg(long)]
        active: i64,
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
}

impl DevcontainerCommand {
    pub fn execute(&self) -> Result<(), (u8, String)> {
        match self {
            Self::Subscription(args) => run_subscription(args),
            Self::PreparePolicy(args) => run_prepare_policy(args),
            Self::Receipt(cmd) => run_receipt(cmd),
            Self::Harness(cmd) => run_harness(cmd),
            Self::Placement(cmd) => run_placement(cmd),
        }
    }
}

struct PasswdInfo {
    name: String,
    dir: String,
}

fn current_passwd() -> Result<PasswdInfo, String> {
    let uid = unsafe { libc::getuid() };
    let mut pwd = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    loop {
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return Err("admission_failed".to_owned());
        }
        let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
            .to_string_lossy()
            .into_owned();
        let dir = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }
            .to_string_lossy()
            .into_owned();
        return Ok(PasswdInfo { name, dir });
    }
}

fn model_env() -> Result<BTreeMap<String, String>, String> {
    let path = env::var("PATH").map_err(|_| "admission_failed".to_owned())?;
    let home = env::var("HOME").map_err(|_| "admission_failed".to_owned())?;
    let pw = current_passwd()?;
    Ok(BTreeMap::from([
        ("PATH".to_owned(), path),
        ("HOME".to_owned(), home),
        ("USER".to_owned(), pw.name),
    ]))
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn bounded_read_at(dir_fd: libc::c_int, leaf: &str) -> Result<Vec<u8>, String> {
    let c_leaf = CString::new(leaf).map_err(|_| "invalid_module".to_owned())?;
    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
    let st_rc =
        unsafe { libc::fstatat(dir_fd, c_leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if st_rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err("regular file required".to_owned());
    }
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err("regular file required".to_owned());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|_| "regular file required".to_owned())?;
    if !meta.file_type().is_file() {
        return Err("regular file required".to_owned());
    }
    let mut data = Vec::new();
    Read::by_ref(&mut file)
        .take((SOURCE_LIMIT + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| "admission_failed".to_owned())?;
    if data.len() > SOURCE_LIMIT {
        return Err("module too large".to_owned());
    }
    Ok(data)
}

fn read_python_source(root: &Path, name: &str) -> Result<Vec<u8>, String> {
    validate_module_filename(name).map_err(|_| "invalid_module".to_owned())?;
    let c_root =
        CString::new(root.as_os_str().as_bytes()).map_err(|_| "admission_failed".to_owned())?;
    let dir_fd = unsafe { libc::open(c_root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    if dir_fd < 0 {
        return Err("admission_failed".to_owned());
    }
    let res = bounded_read_at(dir_fd, name);
    unsafe {
        libc::close(dir_fd);
    }
    res
}

fn read_rust_source(root: &Path, name: &str) -> Result<Vec<u8>, String> {
    validate_rust_module_path(name).map_err(|_| "select a Rust module under crates".to_owned())?;
    let c_root = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| "cannot open Rust module".to_owned())?;
    let mut dir_fd = unsafe { libc::open(c_root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    if dir_fd < 0 {
        return Err("cannot open Rust module".to_owned());
    }
    let parts: Vec<&str> = name.split('/').collect();
    for part in &parts[..parts.len() - 1] {
        let Ok(c_part) = CString::new(*part) else {
            unsafe {
                libc::close(dir_fd);
            }
            return Err("cannot open Rust module".to_owned());
        };
        let child = unsafe {
            libc::openat(
                dir_fd,
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        unsafe {
            libc::close(dir_fd);
        }
        if child < 0 {
            return Err("cannot open Rust module".to_owned());
        }
        dir_fd = child;
    }
    let res = bounded_read_at(dir_fd, parts[parts.len() - 1]);
    unsafe {
        libc::close(dir_fd);
    }
    res
}

const PIPE_JOIN_GRACE: Duration = Duration::from_millis(250);

fn kill_pg(pgid: libc::pid_t) {
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

fn create_private_dir_all(path: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = path;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        missing.push(cur);
        match cur.parent() {
            Some(p) if p != cur && !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    for dir in missing.into_iter().rev() {
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn run_local_cmd(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    cwd: Option<&Path>,
    env_map: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
    if INTERRUPTED.load(Ordering::SeqCst) {
        return Err("interrupted".to_owned());
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(env_map)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let mut child = cmd.spawn().map_err(|_| "admission_failed".to_owned())?;
    let pgid = child.id() as libc::pid_t;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = &mut stdout_pipe {
            let mut chunk = [0u8; 8192];
            loop {
                match r.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() < 2 * 1024 * 1024 {
                            let rem = 2 * 1024 * 1024 - buf.len();
                            buf.extend_from_slice(&chunk[..n.min(rem)]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        let _ = out_tx.send(buf);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = &mut stderr_pipe {
            let mut chunk = [0u8; 8192];
            loop {
                match r.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() < 2 * 1024 * 1024 {
                            let rem = 2 * 1024 * 1024 - buf.len();
                            buf.extend_from_slice(&chunk[..n.min(rem)]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        let _ = err_tx.send(buf);
    });
    if let Some(bytes) = input
        && let Some(mut stdin) = child.stdin.take()
    {
        let payload = bytes.to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&payload);
            let _ = stdin.flush();
            drop(stdin);
        });
    }

    let deadline = Instant::now() + timeout;
    let (status, stdout, stderr) = loop {
        if INTERRUPTED.load(Ordering::SeqCst) {
            kill_pg(pgid);
            let _ = child.kill();
            let _ = child.wait();
            return Err("interrupted".to_owned());
        }
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let wait_rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pgid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if wait_rc == 0 {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let exited_pid = unsafe { info.si_pid() };
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let exited_pid = info.si_pid;
            if exited_pid != 0 {
                // Leader is still a zombie owning its PGID; drain pipes before reaping.
                let mut pgid_killed = false;
                let stdout = match out_rx.recv_timeout(PIPE_JOIN_GRACE) {
                    Ok(buf) => buf,
                    Err(_) => {
                        kill_pg(pgid);
                        pgid_killed = true;
                        out_rx.recv_timeout(PIPE_JOIN_GRACE).unwrap_or_default()
                    }
                };
                let stderr = match err_rx.recv_timeout(PIPE_JOIN_GRACE) {
                    Ok(buf) => buf,
                    Err(_) => {
                        if !pgid_killed {
                            kill_pg(pgid);
                        }
                        err_rx.recv_timeout(PIPE_JOIN_GRACE).unwrap_or_default()
                    }
                };
                let st = child.wait().map_err(|_| "admission_failed".to_owned())?;
                break (st, stdout, stderr);
            }
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR)
                && let Some(st) = child
                    .try_wait()
                    .map_err(|_| "admission_failed".to_owned())?
            {
                let stdout = out_rx.recv_timeout(PIPE_JOIN_GRACE).unwrap_or_default();
                let stderr = err_rx.recv_timeout(PIPE_JOIN_GRACE).unwrap_or_default();
                break (st, stdout, stderr);
            }
        }
        if Instant::now() >= deadline {
            kill_pg(pgid);
            let _ = child.kill();
            let _ = child.wait();
            return Err("timeout".to_owned());
        }
        thread::sleep(Duration::from_millis(20));
    };
    Ok((status.code().unwrap_or(1), stdout, stderr))
}

fn fetch_claim_record(ticket: &str) -> Result<Map<String, Value>, String> {
    let env_map: BTreeMap<String, String> = env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    let run_tix_json = |args: &[&str]| -> Result<Value, String> {
        let (code, stdout, _) =
            run_local_cmd("tix", args, None, None, &env_map, Duration::from_secs(180))?;
        if code != 0 {
            return Err("admission_failed".to_owned());
        }
        serde_json::from_slice(&stdout).map_err(|_| "admission_failed".to_owned())
    };
    let workspace = run_tix_json(&["credentials", "workspace"])?;
    let pubkey = workspace
        .get("public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| "admission_failed".to_owned())?;
    let project = workspace
        .get("project")
        .and_then(Value::as_str)
        .ok_or_else(|| "admission_failed".to_owned())?;
    let status = run_tix_json(&[
        "session",
        "run",
        "--no-prompt",
        "--",
        "tix",
        "status",
        ticket,
    ])?;
    if status.get("status").and_then(Value::as_str) != Some("claimed")
        || status.get("claimant").and_then(Value::as_str) != Some(pubkey)
    {
        return Err("claim required".to_owned());
    }
    let why = run_tix_json(&["session", "run", "--no-prompt", "--", "tix", "why", ticket])?;
    let revision = why
        .get("work_revision")
        .and_then(Value::as_i64)
        .ok_or_else(|| "admission_failed".to_owned())?;
    let generation = status
        .get("generation")
        .and_then(Value::as_str)
        .ok_or_else(|| "admission_failed".to_owned())?;
    let rev_s = revision.to_string();
    let ready = run_tix_json(&[
        "session",
        "run",
        "--no-prompt",
        "--",
        "tix",
        "secrets",
        "claim-readiness",
        ticket,
        "--generation",
        generation,
        "--revision",
        &rev_s,
    ])?;
    if ready.get("status").and_then(Value::as_str) != Some("not_required") {
        return Err("pilot accepts only tasks without secret references".to_owned());
    }
    let task_id = status
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| "admission_failed".to_owned())?;
    let expires = status
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or_else(|| "admission_failed".to_owned())?;
    let mut rec = Map::new();
    rec.insert("user".to_owned(), json!(pubkey));
    rec.insert("tenant".to_owned(), json!(project));
    rec.insert("task".to_owned(), json!(task_id));
    rec.insert("generation".to_owned(), json!(generation));
    rec.insert("expires".to_owned(), json!(expires));
    rec.insert("revision".to_owned(), json!(revision));
    Ok(rec)
}

fn check_policy_claim(
    ticket: &str,
    model: &str,
    policy: &Map<String, Value>,
) -> Result<(), String> {
    let current = fetch_claim_record(ticket)?;
    if policy.get("revision").and_then(Value::as_i64)
        != current.get("revision").and_then(Value::as_i64)
        || policy.get("capacity").and_then(Value::as_i64) != Some(1)
    {
        return Err("admission_failed".to_owned());
    }
    let provider = policy
        .get("provider")
        .and_then(Value::as_str)
        .ok_or_else(|| "admission_failed".to_owned())?;
    let p_obj = LocalPlacementPolicy {
        user: policy
            .get("user")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        tenant: policy
            .get("tenant")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        task: policy
            .get("task")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        generation: policy
            .get("generation")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        provider: provider.to_owned(),
        model: policy
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        host: policy
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        expires: policy
            .get("expires")
            .and_then(Value::as_i64)
            .ok_or_else(|| "admission_failed".to_owned())?,
        capacity: policy
            .get("capacity")
            .and_then(Value::as_i64)
            .ok_or_else(|| "admission_failed".to_owned())?,
    };
    let c_obj = LocalPlacementClaim {
        user: current["user"].as_str().unwrap_or("").to_owned(),
        tenant: current["tenant"].as_str().unwrap_or("").to_owned(),
        task: current["task"].as_str().unwrap_or("").to_owned(),
        generation: current["generation"].as_str().unwrap_or("").to_owned(),
        provider: provider.to_owned(),
        model: model.to_owned(),
        host: "local".to_owned(),
        expires: current["expires"].as_i64().unwrap_or(0),
    };
    admit_subscription_placement(&p_obj, &c_obj, now_unix_secs(), 0)
        .map(|_| ())
        .map_err(|_| "admission_failed".to_owned())
}

fn codex_infer(model: &str, prompt: &[u8], capture: bool) -> Result<(Vec<u8>, Vec<u8>), String> {
    validate_model_id(model).map_err(|_| "admission_failed".to_owned())?;
    let cwd = tempfile::tempdir().map_err(|_| "admission_failed".to_owned())?;
    let env_map = model_env()?;
    let (login_code, login_out, login_err) = run_local_cmd(
        "codex",
        &["login", "status"],
        None,
        Some(cwd.path()),
        &env_map,
        Duration::from_secs(180),
    )?;
    let combined = [login_out.as_slice(), login_err.as_slice()].concat();
    let trimmed = String::from_utf8_lossy(&combined).trim().to_owned();
    if login_code != 0 || trimmed != "Logged in using ChatGPT" {
        return Err("login_required".to_owned());
    }
    let timeout = if capture {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(180)
    };
    let (code, stdout, stderr) = run_local_cmd(
        "codex",
        &[
            "exec",
            "--ephemeral",
            "--ignore-user-config",
            "--no-subagents",
            "--disable",
            "shell_tool",
            "--disable",
            "unified_exec",
            "--disable",
            "hooks",
            "--disable",
            "plugins",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "--model",
            model,
            "-c",
            "forced_login_method=\"chatgpt\"",
            "-",
        ],
        Some(prompt),
        Some(cwd.path()),
        &env_map,
        timeout,
    )?;
    if code != 0 {
        let diag = String::from_utf8_lossy(&stderr);
        return Err(classify_provider_error(&diag).to_owned());
    }
    let ans = String::from_utf8_lossy(&stdout).trim().as_bytes().to_vec();
    Ok((ans, stderr))
}

fn provider_turn(
    model: &str,
    prompt: &[u8],
    policy: &Map<String, Value>,
) -> Result<Vec<u8>, String> {
    validate_native_policy(policy).map_err(|e| e.code)?;
    let provider = policy
        .get("provider")
        .and_then(Value::as_str)
        .unwrap_or("codex");
    match provider {
        "antigravity" => {
            let env_map = model_env()?;
            let pw = current_passwd()?;
            if env_map.get("HOME").map(String::as_str) != Some(pw.dir.as_str()) {
                return Err("turn_failed".to_owned());
            }
            run_agy_orchestrator_turn(
                &SystemProcessRunner::with_interrupt(&INTERRUPTED),
                "agy",
                model,
                prompt,
                &env_map,
            )
            .map_err(|e| {
                if e.code == "process_interrupted" {
                    "interrupted".to_owned()
                } else {
                    e.code
                }
            })
        }
        "claude" => {
            let env_map = model_env()?;
            run_claude_native_turn(
                &SystemProcessRunner::with_interrupt(&INTERRUPTED),
                "claude",
                model,
                prompt,
                &env_map,
            )
            .map_err(|e| {
                if e.code == "process_interrupted" {
                    "interrupted".to_owned()
                } else {
                    e.code
                }
            })
        }
        "codex" => codex_infer(model, prompt, false).map(|(out, _)| out),
        _ => Err("unsupported_provider".to_owned()),
    }
}

fn run_preflight(ticket: &str, model: &str, policy: &Map<String, Value>) -> Result<(), String> {
    validate_native_policy(policy).map_err(|e| e.code)?;
    check_policy_claim(ticket, model, policy)?;
    if policy.get("provider").and_then(Value::as_str) == Some("antigravity") {
        let env_map = model_env()?;
        let pw = current_passwd()?;
        if env_map.get("HOME").map(String::as_str) != Some(pw.dir.as_str()) {
            return Err("native_probe_failed".to_owned());
        }
        run_agy_readiness_probe(
            &SystemProcessRunner::with_interrupt(&INTERRUPTED),
            "agy",
            model,
            &env_map,
        )
        .map_err(|e| {
            if e.code == "process_interrupted" {
                "interrupted".to_owned()
            } else {
                e.code
            }
        })?;
    } else {
        let reply = provider_turn(model, b"Reply exactly READY. No tools.", policy)?;
        if reply != b"READY" {
            return Err("unexpected_response".to_owned());
        }
    }
    check_policy_claim(ticket, model, policy)
}

fn extract_reported_models(diagnostic: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(diagnostic)
        .lines()
        .filter_map(|line| line.trim_end_matches('\r').strip_prefix("model: "))
        .map(str::to_owned)
        .collect()
}

fn run_allocate(ticket: &str, model: &str, policy: &Map<String, Value>) -> Result<(), String> {
    validate_native_policy(policy).map_err(|e| e.code)?;
    check_policy_claim(ticket, model, policy)?;
    if policy
        .get("provider")
        .and_then(Value::as_str)
        .unwrap_or("codex")
        != "codex"
    {
        return Err("unsupported_mode".to_owned());
    }
    let (reply, diagnostic) = codex_infer(model, b"Reply exactly READY. No tools.", true)?;
    let finished = Instant::now();
    let models = extract_reported_models(&diagnostic);
    if reply != b"READY" || models != vec![model.to_owned()] {
        return Err("unexpected_response".to_owned());
    }
    let prov_str = policy
        .get("provisioner")
        .and_then(Value::as_str)
        .unwrap_or("");
    let prov_path = Path::new(prov_str);
    if !prov_path.is_absolute()
        || fs::canonicalize(prov_path).map_err(|_| "invalid_helper".to_owned())? != prov_path
    {
        return Err("invalid_helper".to_owned());
    }
    let uid = unsafe { libc::getuid() };
    for item in [prov_path.parent().ok_or("invalid_helper")?, prov_path] {
        let meta = fs::symlink_metadata(item).map_err(|_| "invalid_helper".to_owned())?;
        if meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err("invalid_helper".to_owned());
        }
    }
    let parent = prov_path.parent().ok_or("invalid_helper")?;
    let leaf = prov_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid_helper")?;
    let c_parent =
        CString::new(parent.as_os_str().as_bytes()).map_err(|_| "invalid_helper".to_owned())?;
    let dir_fd = unsafe { libc::open(c_parent.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    if dir_fd < 0 {
        return Err("invalid_helper".to_owned());
    }
    let program_res = bounded_read_at(dir_fd, leaf);
    unsafe {
        libc::close(dir_fd);
    }
    let program = program_res.map_err(|_| "invalid_helper".to_owned())?;
    let expected_sha = policy.get("sha256").and_then(Value::as_str).unwrap_or("");
    if !program.starts_with(b"#!/bin/sh\n") || hex::encode(Sha256::digest(&program)) != expected_sha
    {
        return Err("invalid_helper".to_owned());
    }
    check_policy_claim(ticket, model, policy)?;
    if finished.elapsed() >= Duration::from_secs(15) {
        return Err("stale".to_owned());
    }

    // Execute the verified bytes from an anonymous fd so a path swap cannot run.
    let mut script = tempfile::tempfile().map_err(|_| "helper_failed".to_owned())?;
    script
        .write_all(&program)
        .map_err(|_| "helper_failed".to_owned())?;
    use std::io::Seek;
    script
        .seek(io::SeekFrom::Start(0))
        .map_err(|_| "helper_failed".to_owned())?;
    let fd = script.as_raw_fd();
    let env_map = model_env()?;
    let outcome = (|| -> Result<i32, String> {
        if INTERRUPTED.load(Ordering::SeqCst) {
            return Err("helper_interrupted".to_owned());
        }
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(format!("/dev/fd/{fd}"))
            .current_dir(parent)
            .env_clear()
            .envs(&env_map)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        wait_helper_with_timeout(cmd, Duration::from_secs(180))
    })();
    let code = outcome?;
    if code != 0 {
        return Err("helper_failed".to_owned());
    }
    Ok(())
}

fn wait_helper_with_timeout(mut cmd: Command, timeout: Duration) -> Result<i32, String> {
    let mut child = cmd.spawn().map_err(|_| "helper_failed".to_owned())?;
    let pid = child.id() as libc::pid_t;
    let deadline = Instant::now() + timeout;
    let status_res = loop {
        if INTERRUPTED.load(Ordering::SeqCst) {
            break Err("helper_interrupted".to_owned());
        }
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st.code().unwrap_or(1)),
            Ok(None) if Instant::now() >= deadline => break Err("helper_timeout".to_owned()),
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => break Err("helper_failed".to_owned()),
        }
    };
    let kill_rc = unsafe { libc::kill(-pid, libc::SIGKILL) };
    if kill_rc != 0 && child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    status_res
}

fn bounded_exchange(
    program: &str,
    args: &[String],
    data: &[u8],
    env_map: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(env_map)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| "ssh_unavailable".to_owned())?;
    if let Some(mut stdin) = child.stdin.take() {
        let payload = data.to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        });
    }
    let mut stdout_pipe = child.stdout.take();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = &mut stdout_pipe {
            let mut chunk = [0u8; 512];
            loop {
                match r.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > MAX_RESPONSE_BYTES {
                            let _ = tx.send(Err("receipt_invalid".to_owned()));
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        let _ = tx.send(Ok(buf));
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if INTERRUPTED.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("interrupted".to_owned());
        }
        match child.try_wait().map_err(|_| "ssh_unavailable".to_owned())? {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timeout".to_owned());
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    let reply = rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| "receipt_invalid".to_owned())??;
    match status.code() {
        Some(0) => Ok(reply),
        Some(255) => Err("ssh_unavailable".to_owned()),
        _ => Err("worker_failed".to_owned()),
    }
}

fn verify_ssh_signature(
    pin: &str,
    body: &ReceiptStatement,
    signature: &[u8],
) -> Result<(), String> {
    validate_ed25519_pin(pin).map_err(|_| "receipt_invalid".to_owned())?;
    validate_sshsig_armor(signature).map_err(|_| "receipt_invalid".to_owned())?;
    let canon = canonical_json(body).map_err(|_| "receipt_invalid".to_owned())?;
    let tmp = tempfile::tempdir().map_err(|_| "receipt_invalid".to_owned())?;
    let allowed = tmp.path().join("allowed");
    let sig = tmp.path().join("signature");
    fs::write(&allowed, format!("worker {pin}\n")).map_err(|_| "receipt_invalid".to_owned())?;
    fs::write(&sig, signature).map_err(|_| "receipt_invalid".to_owned())?;
    let mut cmd = Command::new("ssh-keygen");
    cmd.args([
        "-Y",
        "verify",
        "-f",
        allowed.to_str().ok_or("receipt_invalid")?,
        "-I",
        "worker",
        "-n",
        SSHSIG_NAMESPACE,
        "-s",
        sig.to_str().ok_or("receipt_invalid")?,
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| "receipt_invalid".to_owned())?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&canon);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait().map_err(|_| "receipt_invalid".to_owned())? {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("receipt_invalid".to_owned());
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    };
    if !status.success() {
        return Err("receipt_invalid".to_owned());
    }
    Ok(())
}

fn dispatch_remote(
    args: &SubscriptionArgs,
    policy: &Map<String, Value>,
    host: &str,
    image: &str,
    ssh_config: &Path,
) -> Result<String, String> {
    validate_ssh_alias(host).map_err(|_| "admission_failed".to_owned())?;
    let cfg = default_isolated_runner_config();
    let rust_mode = args.rust_test.is_some();
    let mut entries = BTreeMap::new();
    if let Some(rust_mod) = &args.rust_test {
        if !args.files.is_empty() {
            return Err("admission_failed".to_owned());
        }
        let repo_root = args
            .repo_root
            .clone()
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let data = read_rust_source(&repo_root, rust_mod)?;
        entries.insert("module.rs".to_owned(), data);
    } else {
        if args.files.is_empty()
            || args.files.len() > 20
            || !args.files.iter().any(|f| f.starts_with("test_"))
        {
            return Err("admission_failed".to_owned());
        }
        let src_dir = args
            .source_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(".devcontainer/tix-worker"));
        for name in &args.files {
            if !entries.contains_key(name) {
                let data = read_python_source(&src_dir, name)?;
                entries.insert(name.clone(), data);
            }
        }
    }
    let archive = build_ustar_archive(&entries).map_err(|_| "admission_failed".to_owned())?;
    let env_map = model_env()?;
    let ssh_base = vec![
        "-F".to_owned(),
        ssh_config.to_string_lossy().into_owned(),
        "-a".to_owned(),
        "-T".to_owned(),
        "-oBatchMode=yes".to_owned(),
        "-oStrictHostKeyChecking=yes".to_owned(),
        "-oClearAllForwardings=yes".to_owned(),
        host.to_owned(),
    ];

    if let Some(pin_val) = policy.get("receipt_key") {
        let pin = pin_val
            .as_str()
            .ok_or_else(|| "receipt_invalid".to_owned())?;
        validate_ed25519_pin(pin).map_err(|_| "receipt_invalid".to_owned())?;
        let context_sha =
            compute_receipt_context_sha256(policy).map_err(|_| "receipt_invalid".to_owned())?;
        let mut nonce_bytes = [0u8; 32];
        getrandom::fill(&mut nonce_bytes).map_err(|_| "admission_failed".to_owned())?;
        let nonce = hex::encode(nonce_bytes);
        let mode = if rust_mode {
            ReceiptMode::Rust
        } else {
            ReceiptMode::Python
        };
        let mode_str = if rust_mode { "rust" } else { "python" };
        let statement = build_receipt_statement(mode, image, &context_sha, &nonce, &archive, &cfg)
            .map_err(|_| "admission_failed".to_owned())?;
        let remote_cmd = match &args.remote_receipt_cmd {
            Some(base) => format!(
                "{base} --mode {mode_str} --image {image} --context-sha256 {context_sha} --nonce {nonce}"
            ),
            None => shlex_join(&[
                "tix".to_owned(),
                "devcontainer".to_owned(),
                "receipt".to_owned(),
                "execute".to_owned(),
                "--mode".to_owned(),
                mode_str.to_owned(),
                "--image".to_owned(),
                image.to_owned(),
                "--context-sha256".to_owned(),
                context_sha.clone(),
                "--nonce".to_owned(),
                nonce.clone(),
            ]),
        };
        let mut ssh_args = ssh_base;
        ssh_args.push(remote_cmd);
        let sig_bytes = bounded_exchange(
            "ssh",
            &ssh_args,
            &archive,
            &env_map,
            Duration::from_secs(150),
        )?;
        verify_ssh_signature(pin, &statement, &sig_bytes)?;
        let sig_ascii =
            std::str::from_utf8(&sig_bytes).map_err(|_| "receipt_invalid".to_owned())?;
        return format_receipt_envelope(&statement, sig_ascii)
            .map_err(|_| "receipt_invalid".to_owned());
    }

    let runner = build_isolated_runner_argv(image, &cfg, rust_mode)
        .map_err(|_| "admission_failed".to_owned())?;
    let mut ssh_args = ssh_base;
    ssh_args.push(shlex_join(&runner));
    let mut cmd = Command::new("ssh");
    cmd.args(&ssh_args)
        .env_clear()
        .envs(&env_map)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| "ssh_unavailable".to_owned())?;
    if let Some(mut stdin) = child.stdin.take() {
        let payload = archive.clone();
        thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        });
    }
    let deadline = Instant::now() + Duration::from_secs(150);
    let status = loop {
        if INTERRUPTED.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("interrupted".to_owned());
        }
        match child.try_wait().map_err(|_| "ssh_unavailable".to_owned())? {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timeout".to_owned());
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    match status.code() {
        Some(0) => Ok(sha256_hex(&archive)),
        Some(255) => Err("ssh_unavailable".to_owned()),
        _ => Err("worker_failed".to_owned()),
    }
}

fn lock_task_slot(slot_path: &Path, policy: &Map<String, Value>) -> Result<File, String> {
    let tenant = policy
        .get("tenant")
        .and_then(Value::as_str)
        .ok_or_else(|| "admission_failed".to_owned())?;
    let task = policy
        .get("task")
        .and_then(Value::as_str)
        .ok_or_else(|| "admission_failed".to_owned())?;
    let offset = compute_task_slot_offset(tenant, task);
    if let Some(parent) = slot_path.parent() {
        create_private_dir_all(parent).map_err(|_| "admission_failed".to_owned())?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(slot_path)
        .map_err(|_| "admission_failed".to_owned())?;
    let meta = file.metadata().map_err(|_| "admission_failed".to_owned())?;
    let uid = unsafe { libc::getuid() };
    if !meta.file_type().is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err("admission_failed".to_owned());
    }
    let fl = libc::flock {
        l_start: offset as libc::off_t,
        l_len: 1,
        l_pid: 0,
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
    };
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &fl) };
    if rc != 0 {
        return Err("task is in use".to_owned());
    }
    Ok(file)
}

fn subscription_fail(reason: &str) -> (u8, String) {
    if reason == "interrupted" {
        eprintln!(
            "interrupted. Outcome unknown. Inspect worker and provider inventory before retrying."
        );
        return (2, String::new());
    }
    let pub_r = public_reason(reason);
    let guidance = public_reason_guidance(pub_r);
    if guidance.is_empty() {
        eprintln!("{pub_r}");
    } else {
        eprintln!("{pub_r} {guidance}");
    }
    (2, String::new())
}

fn run_subscription(args: &SubscriptionArgs) -> Result<(), (u8, String)> {
    let policy_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&args.policy)
        .map_err(|_| subscription_fail("admission_failed"))?;
    let meta = policy_file
        .metadata()
        .map_err(|_| subscription_fail("admission_failed"))?;
    let uid = unsafe { libc::getuid() };
    if !meta.file_type().is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        eprintln!("expected a private operator policy");
        return Err((2, String::new()));
    }
    let rc = unsafe { libc::flock(policy_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        eprintln!("this policy is in use");
        return Err((2, String::new()));
    }
    let mut raw = String::new();
    (&policy_file)
        .read_to_string(&mut raw)
        .map_err(|_| subscription_fail("admission_failed"))?;
    let policy_val: Value =
        serde_json::from_str(&raw).map_err(|_| subscription_fail("admission_failed"))?;
    let policy = policy_val.as_object().ok_or_else(|| {
        eprintln!("expected a policy object");
        (2, String::new())
    })?;

    if args.require_receipt {
        if args.allocate || args.preflight || args.propose.is_some() {
            eprintln!("--require-receipt applies only to remote tests");
            return Err((2, String::new()));
        }
        if !policy.contains_key("receipt_key") {
            eprintln!("--require-receipt requires receipt_key in the operator policy");
            return Err((2, String::new()));
        }
    }

    if let Err(e) = validate_native_policy(policy) {
        return Err(subscription_fail(&e.code));
    }

    let pw = current_passwd().map_err(|r| subscription_fail(&r))?;
    let slot_path = PathBuf::from(pw.dir).join(".local/state/tixology/subscription.slots");
    let _slot = lock_task_slot(&slot_path, policy).map_err(|r| subscription_fail(&r))?;

    let _sig = InterruptGuard::install();

    if args.allocate {
        run_allocate(&args.ticket, &args.model, policy).map_err(|r| subscription_fail(&r))?;
        println!("provisioner_completed");
        Ok(())
    } else if args.preflight {
        run_preflight(&args.ticket, &args.model, policy).map_err(|r| subscription_fail(&r))?;
        println!("ready");
        Ok(())
    } else if let Some(instruction) = &args.propose {
        check_policy_claim(&args.ticket, &args.model, policy).map_err(|r| subscription_fail(&r))?;
        if args.files.is_empty() || args.files.len() > 8 || instruction.trim().is_empty() {
            return Err(subscription_fail("admission_failed"));
        }
        let src_dir = args
            .source_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(".devcontainer/tix-worker"));
        let mut prompt = b"Return proposed Python source only. No tools or Markdown.\n".to_vec();
        prompt.extend_from_slice(instruction.as_bytes());
        for name in &args.files {
            prompt.push(b'\n');
            prompt.extend_from_slice(name.as_bytes());
            prompt.push(b'\n');
            let data = read_python_source(&src_dir, name).map_err(|r| subscription_fail(&r))?;
            prompt.extend_from_slice(&data);
        }
        let answer =
            provider_turn(&args.model, &prompt, policy).map_err(|r| subscription_fail(&r))?;
        check_policy_claim(&args.ticket, &args.model, policy).map_err(|r| subscription_fail(&r))?;
        if answer.is_empty() || answer.len() > SOURCE_LIMIT {
            return Err(subscription_fail("admission_failed"));
        }
        io::stdout()
            .write_all(&answer)
            .map_err(|_| subscription_fail("admission_failed"))?;
        let _ = writeln!(io::stdout());
        Ok(())
    } else if let (Some(host), Some(image), Some(ssh_config)) =
        (&args.host, &args.image, &args.ssh_config)
    {
        if policy.get("provider").and_then(Value::as_str) == Some("antigravity")
            && args.model != AGY_ORCHESTRATOR_MODEL
        {
            return Err(subscription_fail("unsupported_mode"));
        }
        if let Some(pin_val) = policy.get("receipt_key") {
            let pin = pin_val.as_str().unwrap_or("");
            if validate_ed25519_pin(pin).is_err() {
                return Err(subscription_fail("receipt_invalid"));
            }
        }
        run_preflight(&args.ticket, &args.model, policy).map_err(|r| subscription_fail(&r))?;
        let out = dispatch_remote(args, policy, host, image, ssh_config)
            .map_err(|r| subscription_fail(&r))?;
        if let Err(reason) = check_policy_claim(&args.ticket, &args.model, policy) {
            if reason == "interrupted" {
                return Err(subscription_fail("interrupted"));
            }
            return Err(subscription_fail("claim_recheck_failed"));
        }
        println!("{out}");
        Ok(())
    } else {
        eprintln!("give --propose or --host, --image and --ssh-config");
        Err((2, String::new()))
    }
}

fn run_prepare_policy(args: &PreparePolicyArgs) -> Result<(), (u8, String)> {
    let _sig = InterruptGuard::install();
    let mut rec = fetch_claim_record(&args.ticket).map_err(|r| (2, r))?;
    rec.insert("provider".to_owned(), json!(args.provider));
    rec.insert("model".to_owned(), json!(args.model));
    rec.insert("host".to_owned(), json!("local"));
    rec.insert("capacity".to_owned(), json!(1));
    if let Some(pin) = &args.receipt_key {
        validate_ed25519_pin(pin).map_err(|e| (2, e.message))?;
        rec.insert("receipt_key".to_owned(), json!(pin));
    }
    if let Some(perms) = &args.permissions {
        rec.insert("permissions".to_owned(), json!(perms));
    }
    if let Some(prov) = &args.provisioner {
        rec.insert("provisioner".to_owned(), json!(prov));
    }
    if let Some(sha) = &args.provisioner_sha256 {
        rec.insert("sha256".to_owned(), json!(sha));
    }
    validate_native_policy(&rec).map_err(|e| (2, e.code))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&args.policy)
        .map_err(|e| (2, format!("cannot create policy file: {e}")))?;
    let encoded = serde_json::to_vec(&Value::Object(rec)).map_err(|e| (1, e.to_string()))?;
    file.write_all(&encoded).map_err(|e| (1, e.to_string()))?;
    Ok(())
}

fn run_receipt(cmd: &ReceiptCommand) -> Result<(), (u8, String)> {
    match cmd {
        ReceiptCommand::Execute {
            mode,
            image,
            context_sha256,
            nonce,
            config_dir,
        } => {
            let mut data = Vec::new();
            io::stdin()
                .take((MAX_INPUT_BYTES + 1) as u64)
                .read_to_end(&mut data)
                .map_err(|_| (2, "invalid worker input".to_owned()))?;
            // Install handlers only after stdin EOF so read_to_end never swallows signals.
            let _sig = InterruptGuard::install();
            let rmode = match mode.as_str() {
                "python" => ReceiptMode::Python,
                "rust" => ReceiptMode::Rust,
                _ => return Err((2, "invalid worker input".to_owned())),
            };
            let cfg = default_isolated_runner_config();
            let statement =
                build_receipt_statement(rmode, image, context_sha256, nonce, &data, &cfg)
                    .map_err(|e| (2, e.message))?;
            let root = match config_dir {
                Some(d) => d.clone(),
                None => {
                    let pw = current_passwd().map_err(|r| (2, r))?;
                    PathBuf::from(pw.dir).join(".config/tix-worker")
                }
            };
            let key_path = root.join("result");
            let meta = fs::symlink_metadata(&key_path)
                .map_err(|_| (2, "worker configuration mismatch".to_owned()))?;
            let expected_image = fs::read_to_string(root.join("image"))
                .map_err(|_| (2, "worker configuration mismatch".to_owned()))?;
            if !meta.file_type().is_file()
                || meta.mode() & 0o077 != 0
                || expected_image.trim() != statement.image
            {
                return Err((2, "worker configuration mismatch".to_owned()));
            }
            let argv =
                build_isolated_runner_argv(&statement.image, &cfg, rmode == ReceiptMode::Rust)
                    .map_err(|e| (2, e.message))?;
            let mut env_map = model_env().map_err(|r| (2, r))?;
            // Preserve XDG_RUNTIME_DIR when present so rootless Podman can locate its runtime socket.
            if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR").and_then(|v| v.into_string().ok()) {
                env_map.insert("XDG_RUNTIME_DIR".to_owned(), xdg);
            }
            let mut podman = Command::new(&argv[0]);
            podman
                .args(&argv[1..])
                .env_clear()
                .envs(&env_map)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0);
            let mut child = podman
                .spawn()
                .map_err(|_| (1, "worker_failed".to_owned()))?;
            let pgid = child.id() as libc::pid_t;
            if let Some(mut stdin) = child.stdin.take() {
                let payload = data;
                thread::spawn(move || {
                    let _ = stdin.write_all(&payload);
                    let _ = stdin.flush();
                    drop(stdin);
                });
            }
            let deadline = Instant::now() + Duration::from_secs(130);
            let status = loop {
                if INTERRUPTED.load(Ordering::SeqCst) {
                    kill_pg(pgid);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err((1, "interrupted".to_owned()));
                }
                match child
                    .try_wait()
                    .map_err(|_| (1, "worker_failed".to_owned()))?
                {
                    Some(st) => break st,
                    None if Instant::now() >= deadline => {
                        kill_pg(pgid);
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err((1, "timeout".to_owned()));
                    }
                    None => thread::sleep(Duration::from_millis(20)),
                }
            };
            if !status.success() {
                return Err((1, "worker_failed".to_owned()));
            }
            let canon = canonical_json(&statement).map_err(|e| (1, e.message))?;
            let mut signer = Command::new("ssh-keygen");
            signer
                .args([
                    "-Y",
                    "sign",
                    "-f",
                    key_path
                        .to_str()
                        .ok_or((2, "worker configuration mismatch".to_owned()))?,
                    "-n",
                    SSHSIG_NAMESPACE,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .process_group(0);
            let mut sc = signer
                .spawn()
                .map_err(|_| (1, "receipt_sign_failed".to_owned()))?;
            let sc_pgid = sc.id() as libc::pid_t;
            let mut sc_stdout = sc.stdout.take();
            let (sig_tx, sig_rx) = std::sync::mpsc::channel();
            thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(r) = &mut sc_stdout {
                    let _ = r.take(64 * 1024).read_to_end(&mut buf);
                }
                let _ = sig_tx.send(buf);
            });
            if let Some(mut stdin) = sc.stdin.take() {
                thread::spawn(move || {
                    let _ = stdin.write_all(&canon);
                    let _ = stdin.flush();
                    drop(stdin);
                });
            }
            let sign_deadline = Instant::now() + Duration::from_secs(5);
            let sign_status = loop {
                if INTERRUPTED.load(Ordering::SeqCst) {
                    kill_pg(sc_pgid);
                    let _ = sc.kill();
                    let _ = sc.wait();
                    return Err((1, "interrupted".to_owned()));
                }
                match sc
                    .try_wait()
                    .map_err(|_| (1, "receipt_sign_failed".to_owned()))?
                {
                    Some(st) => break st,
                    None if Instant::now() >= sign_deadline => {
                        kill_pg(sc_pgid);
                        let _ = sc.kill();
                        let _ = sc.wait();
                        return Err((1, "receipt_sign_failed".to_owned()));
                    }
                    None => thread::sleep(Duration::from_millis(10)),
                }
            };
            if !sign_status.success() {
                return Err((1, "receipt_sign_failed".to_owned()));
            }
            let sig_bytes = sig_rx
                .recv_timeout(PIPE_JOIN_GRACE)
                .map_err(|_| (1, "receipt_sign_failed".to_owned()))?;
            io::stdout()
                .write_all(&sig_bytes)
                .map_err(|_| (1, "receipt_sign_failed".to_owned()))?;
            Ok(())
        }
        ReceiptCommand::Verify {
            pin,
            receipt,
            statement,
            signature,
        } => {
            let (stmt_val, sig_bytes): (ReceiptStatement, Vec<u8>) = if let Some(path) = receipt {
                let raw = fs::read(path).map_err(|_| (2, "cannot read receipt file".to_owned()))?;
                let doc: Value =
                    serde_json::from_slice(&raw).map_err(|_| (2, "receipt_invalid".to_owned()))?;
                let stmt: ReceiptStatement = serde_json::from_value(
                    doc.get("statement")
                        .cloned()
                        .ok_or_else(|| (2, "receipt_invalid".to_owned()))?,
                )
                .map_err(|_| (2, "receipt_invalid".to_owned()))?;
                let sig = doc
                    .get("signature")
                    .and_then(Value::as_str)
                    .ok_or_else(|| (2, "receipt_invalid".to_owned()))?
                    .as_bytes()
                    .to_vec();
                (stmt, sig)
            } else if let (Some(stmt_path), Some(sig_path)) = (statement, signature) {
                let sraw = fs::read(stmt_path)
                    .map_err(|_| (2, "cannot read statement file".to_owned()))?;
                let stmt: ReceiptStatement =
                    serde_json::from_slice(&sraw).map_err(|_| (2, "receipt_invalid".to_owned()))?;
                let sig =
                    fs::read(sig_path).map_err(|_| (2, "cannot read signature file".to_owned()))?;
                (stmt, sig)
            } else {
                return Err((
                    2,
                    "supply --receipt or both --statement and --signature".to_owned(),
                ));
            };
            if !is_hex64(&stmt_val.image)
                || !is_hex64(&stmt_val.context_sha256)
                || !is_hex64(&stmt_val.nonce)
            {
                return Err((2, "receipt_invalid".to_owned()));
            }
            verify_ssh_signature(pin, &stmt_val, &sig_bytes).map_err(|r| (2, r))?;
            println!("ok");
            Ok(())
        }
    }
}

fn run_harness(cmd: &HarnessCommand) -> Result<(), (u8, String)> {
    let runner = SystemProcessRunner::with_interrupt(&INTERRUPTED);
    let map_err = |e: tixology_plugin_sdk::PluginError| {
        if e.code == "process_interrupted" {
            (2, "interrupted".to_owned())
        } else {
            (2, e.code)
        }
    };
    match cmd {
        HarnessCommand::ClaudeTurn { model } => {
            let mut prompt = Vec::new();
            io::stdin()
                .read_to_end(&mut prompt)
                .map_err(|_| (2, "turn_failed".to_owned()))?;
            let _sig = InterruptGuard::install();
            let env_map = model_env().map_err(|r| (2, r))?;
            let out = run_claude_native_turn(&runner, "claude", model, &prompt, &env_map)
                .map_err(map_err)?;
            io::stdout()
                .write_all(&out)
                .map_err(|_| (1, "turn_failed".to_owned()))?;
            Ok(())
        }
        HarnessCommand::AgyReady { model } => {
            let _sig = InterruptGuard::install();
            let env_map = model_env().map_err(|r| (2, r))?;
            let pw = current_passwd().map_err(|_| (2, "native_probe_failed".to_owned()))?;
            if env_map.get("HOME").map(String::as_str) != Some(pw.dir.as_str()) {
                return Err((2, "native_probe_failed".to_owned()));
            }
            run_agy_readiness_probe(&runner, "agy", model, &env_map).map_err(map_err)?;
            Ok(())
        }
        HarnessCommand::AgyTurn { model } => {
            let mut prompt = Vec::new();
            io::stdin()
                .read_to_end(&mut prompt)
                .map_err(|_| (2, "turn_failed".to_owned()))?;
            let _sig = InterruptGuard::install();
            let env_map = model_env().map_err(|r| (2, r))?;
            let pw = current_passwd().map_err(|_| (2, "turn_failed".to_owned()))?;
            if env_map.get("HOME").map(String::as_str) != Some(pw.dir.as_str()) {
                return Err((2, "turn_failed".to_owned()));
            }
            let out = run_agy_orchestrator_turn(&runner, "agy", model, &prompt, &env_map)
                .map_err(map_err)?;
            io::stdout()
                .write_all(&out)
                .map_err(|_| (1, "turn_failed".to_owned()))?;
            Ok(())
        }
    }
}

fn read_json_arg(raw: &str) -> Result<String, (u8, String)> {
    let path = Path::new(raw);
    if path.is_file() {
        fs::read_to_string(path).map_err(|e| (2, format!("cannot read {raw}: {e}")))
    } else {
        Ok(raw.to_owned())
    }
}

fn run_placement(cmd: &PlacementCommand) -> Result<(), (u8, String)> {
    match cmd {
        PlacementCommand::Admit {
            policy,
            claim,
            now,
            active,
            json,
        } => {
            let policy_s = read_json_arg(policy)?;
            let claim_s = read_json_arg(claim)?;
            let p_obj: LocalPlacementPolicy = parse_subscription_placement_policy(&policy_s)
                .map_err(|e| (2, format!("invalid policy JSON: {e}")))?;
            let c_obj: LocalPlacementClaim = serde_json::from_str(&claim_s)
                .map_err(|e| (2, format!("invalid claim JSON: {e}")))?;
            let decision = admit_subscription_placement(&p_obj, &c_obj, *now, *active)
                .map_err(|e| (2, e.message))?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string(&decision).map_err(|e| (1, e.to_string()))?
                );
            } else {
                println!("{}", decision.placement);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{create_private_dir_all, wait_helper_with_timeout};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::time::Duration;

    #[test]
    fn create_private_dir_all_does_not_chmod_existing_parents() {
        let tmp = tempfile::tempdir().unwrap();
        let existing = tmp.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        let nested = existing.join("a/b");
        create_private_dir_all(&nested).unwrap();
        assert_eq!(
            fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(existing.join("a"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn wait_helper_with_timeout_returns_helper_timeout_and_kills_group() {
        let tmp = tempfile::tempdir().unwrap();
        let lpid_f = tmp.path().join("leader.pid");
        let gpid_f = tmp.path().join("gc.pid");
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            &format!(
                "echo $$ > '{}'\n(sleep 30) &\necho $! > '{}'\nwait\n",
                lpid_f.display(),
                gpid_f.display()
            ),
        ])
        .process_group(0);
        let err = wait_helper_with_timeout(cmd, Duration::from_millis(300)).unwrap_err();
        assert_eq!(err, "helper_timeout");
        for f in [&lpid_f, &gpid_f] {
            let pid: libc::pid_t = fs::read_to_string(f).unwrap().trim().parse().unwrap();
            let mut dead = false;
            for _ in 0..40 {
                if is_process_dead_or_zombie(pid) {
                    dead = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            assert!(dead, "process {pid} still alive after helper_timeout");
        }
    }

    fn is_process_dead_or_zombie(pid: libc::pid_t) -> bool {
        let rc = unsafe { libc::kill(pid, 0) };
        if rc != 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        }
        #[cfg(target_os = "linux")]
        {
            match std::fs::read_to_string(format!("/proc/{pid}/status")) {
                Ok(status) => {
                    return status
                        .lines()
                        .find_map(|line| line.strip_prefix("State:"))
                        .map(str::trim_start)
                        .is_some_and(|code| code.starts_with('Z') || code.starts_with('X'));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
                Err(_) => {}
            }
        }
        false
    }
}
