//! Private turn binding validation, CLI binary/signer discovery, recovery budgets,
//! and process birth identity checks.

use std::{
    collections::HashMap,
    env,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_turn_policy::{parse_unique_json, python_json_dumps};

use crate::{
    RuntimeResult, TurnRuntimeError,
    fs_private::{current_uid, ensure_private_dir},
};

pub const RECOVERY_BUDGET_ENV: &str = "TIXOLOGY_RECOVERY_BUDGET_MS";
pub const RECOVERY_MAX_MS: u64 = 15_000;
const MAX_BINDING_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnBinding {
    pub project: String,
    pub ticket: String,
    pub claim: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
}

impl TurnBinding {
    pub fn core_value(&self) -> Value {
        json!({
            "project": self.project,
            "ticket": self.ticket,
            "claim": self.claim,
        })
    }

    pub fn full_value(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("project".to_string(), json!(self.project));
        obj.insert("ticket".to_string(), json!(self.ticket));
        obj.insert("claim".to_string(), json!(self.claim));
        if let Some(ref origin) = self.origin {
            obj.insert("origin".to_string(), json!(origin));
        }
        if let Some(ref signer) = self.signer {
            obj.insert("signer".to_string(), json!(signer));
        }
        if let Some(ref generation) = self.generation {
            obj.insert("generation".to_string(), json!(generation));
        }
        Value::Object(obj)
    }

    pub fn has_hex_generation(&self) -> bool {
        let is_hex64 = |opt: Option<&str>| {
            opt.is_some_and(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
        };
        is_hex64(Some(&self.claim))
            && is_hex64(self.signer.as_deref())
            && is_hex64(self.generation.as_deref())
    }
}

pub fn non_empty_field(obj: &serde_json::Map<String, Value>, key: &str) -> RuntimeResult<String> {
    match obj.get(key).and_then(Value::as_str) {
        Some(val) if !val.trim().is_empty() => Ok(val.to_string()),
        _ => Err(TurnRuntimeError::new(
            "missing_binding_field",
            format!("missing {key}"),
        )),
    }
}

pub fn read_binding(path: &Path, activity: bool) -> RuntimeResult<TurnBinding> {
    if !path.is_absolute() {
        return Err(TurnRuntimeError::new(
            "non_absolute_binding",
            "TIXOLOGY_TURN_BINDING must be an absolute path",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| TurnRuntimeError::new("invalid_binding", "binding path has no parent"))?;
    ensure_private_dir(parent)?;
    let source = fs::symlink_metadata(path)?;
    if !source.file_type().is_file() || source.uid() != current_uid() || source.mode() & 0o022 != 0
    {
        return Err(TurnRuntimeError::new(
            "insecure_binding",
            "turn binding must be a regular, user-owned file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path)?;
    let mut raw = Vec::new();
    (&mut file)
        .take((MAX_BINDING_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_BINDING_BYTES {
        return Err(TurnRuntimeError::new(
            "binding_too_large",
            "turn binding exceeds size limit",
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| TurnRuntimeError::new("invalid_binding", "turn binding is not UTF-8"))?;
    let val = parse_unique_json(text)?;
    let obj = val.as_object().ok_or_else(|| {
        TurnRuntimeError::new("invalid_binding", "turn binding must be an object")
    })?;

    let project = non_empty_field(obj, "project")?;
    let ticket = non_empty_field(obj, "ticket")?;
    let claim = non_empty_field(obj, "claim")?;
    let (origin, signer, generation) = if activity {
        let opt_field = |k: &str| -> RuntimeResult<Option<String>> {
            if obj.contains_key(k) {
                Ok(Some(non_empty_field(obj, k)?))
            } else {
                Ok(None)
            }
        };
        (
            opt_field("origin")?,
            opt_field("signer")?,
            opt_field("generation")?,
        )
    } else {
        (None, None, None)
    };
    Ok(TurnBinding {
        project,
        ticket,
        claim,
        origin,
        signer,
        generation,
    })
}

pub fn own_regular_private_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    meta.file_type().is_file() && meta.uid() == current_uid() && meta.mode() & 0o077 == 0
}

pub fn caller_budget_ms(env_map: &HashMap<String, String>) -> u64 {
    let Some(raw) = env_map.get(RECOVERY_BUDGET_ENV) else {
        return RECOVERY_MAX_MS;
    };
    let trimmed = raw.strip_prefix('+').unwrap_or(raw);
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let digits = trimmed.trim_start_matches('0');
        let normalized = if digits.is_empty() { "0" } else { digits };
        if normalized.len() <= 20
            && let Ok(val) = normalized.parse::<u64>()
        {
            return val.min(RECOVERY_MAX_MS);
        }
    }
    RECOVERY_MAX_MS
}

pub fn recovery_deadline(limit_ms: u64, env_map: &HashMap<String, String>) -> Instant {
    let ms = caller_budget_ms(env_map).min(limit_ms);
    Instant::now() + Duration::from_millis(ms)
}

pub fn recovery_env(
    deadline: Instant,
    base_env: &HashMap<String, String>,
) -> RuntimeResult<(HashMap<String, String>, Duration)> {
    let now = Instant::now();
    if now >= deadline {
        return Err(TurnRuntimeError::new(
            "timeout",
            "tix recovery budget exhausted",
        ));
    }
    let remaining = deadline - now;
    let slack = (remaining / 10).min(Duration::from_millis(100));
    let budget_ms = remaining
        .saturating_sub(slack)
        .as_millis()
        .min(RECOVERY_MAX_MS as u128);
    let mut env_out = base_env.clone();
    env_out.insert(RECOVERY_BUDGET_ENV.to_string(), budget_ms.to_string());
    Ok((env_out, remaining))
}

pub fn tix_binary(env_map: &HashMap<String, String>) -> RuntimeResult<String> {
    if let Some(explicit) = env_map.get("TIXOLOGY_TURN_BINARY") {
        let p = Path::new(explicit);
        if !explicit.is_empty() && p.is_absolute() {
            return Ok(explicit.clone());
        }
        return Err(TurnRuntimeError::new(
            "invalid_tix_binary",
            "an absolute tix binary path is required",
        ));
    }
    let search_path = env_map
        .get("PATH")
        .map(String::as_str)
        .unwrap_or("/usr/bin:/bin");
    for dir in env::split_paths(search_path) {
        let candidate = dir.join("tix");
        if candidate.is_absolute()
            && candidate
                .metadata()
                .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
        {
            return Ok(candidate.to_string_lossy().into_owned());
        }
    }
    if let Ok(exe) = env::current_exe()
        && exe.is_absolute()
        && let Some(name) = exe.file_name().and_then(|n| n.to_str())
        && (name == "tix" || name == "tixology")
    {
        return Ok(exe.to_string_lossy().into_owned());
    }
    Err(TurnRuntimeError::new(
        "missing_tix_binary",
        "an absolute tix binary path is required",
    ))
}

pub fn workspace_directory(env_map: &HashMap<String, String>) -> RuntimeResult<Option<PathBuf>> {
    let Some(raw) = env_map.get("TIXOLOGY_TURN_WORKSPACE") else {
        return Ok(None);
    };
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(TurnRuntimeError::new(
            "non_absolute_workspace",
            "the pinned workspace directory must be absolute",
        ));
    }
    Ok(Some(path))
}

pub fn identity_selection(
    project: Option<&str>,
    env_map: &HashMap<String, String>,
    deadline: Option<Instant>,
) -> RuntimeResult<Value> {
    let ws = workspace_directory(env_map)?;
    let profile = env_map.get("TIXOLOGY_PROFILE");
    let pointer = env_map.get("TIXOLOGY_IDENTITY_FILE");
    if ws.is_some() && (profile.is_some() || pointer.is_some()) {
        return Err(TurnRuntimeError::new(
            "conflicting_signer",
            "an explicit signer conflicts with the launcher's workspace pin",
        ));
    }
    if let Some(prof) = profile {
        if prof.trim().is_empty() {
            return Err(TurnRuntimeError::new(
                "invalid_profile",
                "TIXOLOGY_PROFILE must name a profile",
            ));
        }
        return Ok(json!(["profile", prof]));
    }
    let Some(ptr) = pointer else {
        return workspace_selection(project, env_map, deadline);
    };
    let ptr_path = Path::new(ptr);
    if !ptr_path.is_absolute() || !ptr_path.is_file() {
        return Err(TurnRuntimeError::new(
            "invalid_identity_file",
            "TIXOLOGY_IDENTITY_FILE must name an absolute file",
        ));
    }
    let raw = fs::read_to_string(ptr_path)?;
    let identity: Value = serde_json::from_str(&raw)?;
    let obj = identity.as_object().ok_or_else(|| {
        TurnRuntimeError::new(
            "invalid_identity_file",
            "identity pointer requires a profile and public_key",
        )
    })?;
    let prof = non_empty_field(obj, "profile")?;
    let pubkey = non_empty_field(obj, "public_key")?;
    Ok(json!(["pointer", ptr, prof, pubkey]))
}

/// Run a child command in its own process group with an absolute deadline.
/// On timeout (including when a grandchild keeps stdout/stderr open after the
/// direct child exits), kills the entire process group with `SIGKILL` and
/// returns a timeout error without blocking on thread joins.
pub fn run_command_with_deadline(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    deadline: Instant,
) -> RuntimeResult<Output> {
    if Instant::now() >= deadline {
        return Err(TurnRuntimeError::new("timeout", "command timed out"));
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn()?;
    let pgid = child.id() as libc::pid_t;
    let kill_group = |child: &mut std::process::Child| {
        if pgid > 0 {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    };
    let stdin_thread = if let Some(bytes) = stdin_bytes {
        let payload = bytes.to_vec();
        child.stdin.take().map(|mut stdin| {
            thread::spawn(move || {
                let _ = stdin.write_all(&payload);
            })
        })
    } else {
        None
    };
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = stdout_tx.send(buf);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = stderr_tx.send(buf);
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill_group(&mut child);
                    return Err(TurnRuntimeError::new("timeout", "command timed out"));
                }
                thread::sleep((deadline - now).min(Duration::from_millis(5)));
            }
            Err(err) => {
                kill_group(&mut child);
                return Err(err.into());
            }
        }
    };
    let rem_out = deadline.saturating_duration_since(Instant::now());
    let Ok(stdout) = stdout_rx.recv_timeout(rem_out) else {
        kill_group(&mut child);
        return Err(TurnRuntimeError::new("timeout", "command timed out"));
    };
    let rem_err = deadline.saturating_duration_since(Instant::now());
    let Ok(stderr) = stderr_rx.recv_timeout(rem_err) else {
        kill_group(&mut child);
        return Err(TurnRuntimeError::new("timeout", "command timed out"));
    };
    if Instant::now() >= deadline {
        kill_group(&mut child);
        return Err(TurnRuntimeError::new("timeout", "command timed out"));
    }
    drop(stdin_thread);
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

pub fn run_command_with_timeout(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> RuntimeResult<Output> {
    run_command_with_deadline(cmd, stdin_bytes, Instant::now() + timeout)
}

pub fn workspace_selection(
    project: Option<&str>,
    env_map: &HashMap<String, String>,
    deadline: Option<Instant>,
) -> RuntimeResult<Value> {
    let binary = tix_binary(env_map)?;
    let mut cmd_env = env_map.clone();
    let probe_deadline = match deadline {
        Some(dl) => {
            let bounded = dl.min(Instant::now() + Duration::from_secs(2));
            let (env_with_budget, _rem) = recovery_env(bounded, env_map)?;
            cmd_env = env_with_budget;
            bounded
        }
        None => {
            cmd_env.remove(RECOVERY_BUDGET_ENV);
            Instant::now() + Duration::from_secs(2)
        }
    };
    let mut cmd = Command::new(&binary);
    cmd.args(["credentials", "workspace"]).envs(&cmd_env);
    if let Some(dir) = workspace_directory(env_map)? {
        cmd.current_dir(dir);
    }
    let output = run_command_with_deadline(&mut cmd, None, probe_deadline)?;
    if !output.status.success() {
        return Err(TurnRuntimeError::new(
            "workspace_selection_failed",
            "could not select a bound Tixology workspace; run tix credentials workspace for details",
        ));
    }
    let ws: Value = serde_json::from_slice(&output.stdout)?;
    let obj = ws.as_object().ok_or_else(|| {
        TurnRuntimeError::new("invalid_workspace", "invalid Tixology worktree identity")
    })?;
    let origin = non_empty_field(obj, "origin")?;
    let ws_project = non_empty_field(obj, "project")?;
    let profile = non_empty_field(obj, "profile")?;
    let public_key = non_empty_field(obj, "public_key")?;
    if let Some(expected_project) = project
        && expected_project != ws_project
    {
        return Err(TurnRuntimeError::new(
            "project_mismatch",
            "the claim and worktree belong to different projects",
        ));
    }
    let selection = json!(["workspace", origin, ws_project, profile, public_key]);
    if workspace_directory(env_map)?.is_some() {
        let expected_py = python_json_dumps(&selection)?;
        let pin_matches = env_map
            .get("TIXOLOGY_TURN_WORKSPACE_PIN")
            .is_some_and(|pin| {
                pin == &expected_py || parse_unique_json(pin).ok().as_ref() == Some(&selection)
            });
        if !pin_matches {
            return Err(TurnRuntimeError::new(
                "workspace_identity_changed",
                "the workspace identity changed after launch",
            ));
        }
    }
    Ok(selection)
}

pub fn ps_binary() -> &'static str {
    if Path::new("/bin/ps").exists() {
        "/bin/ps"
    } else {
        "/usr/bin/ps"
    }
}

/// Return process UID + UTC lstart identity, `Some("")` if exited/zombie, or `None` if unknown.
pub fn process_start(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let mut cmd = Command::new(ps_binary());
    cmd.args([
        "-o",
        "stat=",
        "-o",
        "uid=",
        "-o",
        "lstart=",
        "-p",
        &pid.to_string(),
    ])
    .env("LC_ALL", "C")
    .env("TZ", "UTC");
    let output = run_command_with_timeout(&mut cmd, None, Duration::from_secs(2)).ok()?;
    let stdout = String::from_utf8(output.stdout).ok()?;
    let fields: Vec<&str> = stdout.split_whitespace().collect();
    if output.status.code() == Some(1)
        && fields.is_empty()
        && output.stderr.iter().all(|b| b.is_ascii_whitespace())
    {
        return Some(String::new());
    }
    if !output.status.success() || fields.is_empty() {
        return None;
    }
    if fields[0].starts_with('Z') {
        return Some(String::new());
    }
    if fields.len() != 7 || !fields[1].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(fields[1..].join(" "))
}

/// Verify that `target_pid` is an ancestor of the current process, owned by the
/// current user, non-zombie, and matches `expected_birth`.
pub fn under_host(target_pid: u32, expected_birth: &str) -> RuntimeResult<bool> {
    let mut cmd = Command::new(ps_binary());
    cmd.args(["-axo", "pid=,ppid=,uid=,stat=,lstart="])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    let output = run_command_with_timeout(&mut cmd, None, Duration::from_secs(2))?;
    if !output.status.success() {
        return Err(TurnRuntimeError::new(
            "ps_failed",
            "failed to inspect process ancestry",
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut table: HashMap<u32, (u32, u32, String)> = HashMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() == 9
            && let (Ok(pid), Ok(ppid), Ok(uid)) = (
                fields[0].parse::<u32>(),
                fields[1].parse::<u32>(),
                fields[2].parse::<u32>(),
            )
            && !fields[3].starts_with('Z')
        {
            let mut birth_parts = Vec::with_capacity(6);
            birth_parts.push(fields[2]);
            birth_parts.extend_from_slice(&fields[4..]);
            table.insert(pid, (ppid, uid, birth_parts.join(" ")));
        }
    }
    let uid_self = current_uid();
    let mut child = unsafe { libc::getppid() } as u32;
    while child > 1
        && let Some((parent, uid, birth)) = table.get(&child)
    {
        if *uid != uid_self {
            return Ok(false);
        }
        if child == target_pid {
            return Ok(birth == expected_birth);
        }
        if *parent == child {
            return Ok(false);
        }
        child = *parent;
    }
    Ok(false)
}

/// Return true when either raw enforcement selector exists in the OS environment
/// with non-UTF-8 bytes (so it would be omitted from `env_snapshot()`).
pub fn raw_env_has_non_utf8_enforcement() -> bool {
    ["TIXOLOGY_HOOK_ACTIVATION", "TIXOLOGY_HOOK_MANAGED_POLICY"]
        .into_iter()
        .any(|key| env::var_os(key).is_some_and(|v| v.to_str().is_none()))
}

pub fn env_snapshot() -> HashMap<String, String> {
    env::vars_os()
        .filter_map(|(k, v)| match (k.into_string(), v.into_string()) {
            (Ok(key), Ok(val)) => Some((key, val)),
            _ => None,
        })
        .collect()
}
