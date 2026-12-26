//! Preflight verification helpers for Codex stdio JSON-RPC, Antigravity hooks
//! and readiness probes, Claude Code auth status, and OpenCode loopback URLs.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};
use url::{Host, Url};

use crate::process::{ProcessRunner, ProcessSpec};

const MAX_PROBE_BYTES: usize = 2 * 1024 * 1024;

/// Validate that an OpenCode V2 server URL is strictly `http://127.0.0.1:<port>`
/// without userinfo, query, fragment, or extra path segments.
pub fn validate_opencode_server_url(raw: &str) -> Result<Url, PluginError> {
    let parsed = Url::parse(raw).map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_server_url",
            "OpenCode requires a valid http://127.0.0.1:<port> URL",
        )
    })?;
    if parsed.scheme() != "http"
        || parsed.host() != Some(Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
        || parsed.port().is_none_or(|p| p == 0)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_server_url",
            "OpenCode requires a password-protected 127.0.0.1 V2 server URL",
        ));
    }
    Ok(parsed)
}

/// Convert a local Codex `exec` command into an `app-server --listen stdio://`
/// probe command matching `integrations/agent-turn/scripts/codex_preflight.py`.
pub fn codex_invocation(host: &[String]) -> Result<(Vec<String>, Option<String>), PluginError> {
    if host.is_empty() {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "invalid_codex_command",
            "Codex host command must not be empty",
        ));
    }
    let mut config = Vec::new();
    let mut sandbox: Option<String> = None;
    let mut exec_seen = false;
    let mut prompt: Option<String> = None;
    let mut i = 1usize;
    while i < host.len() {
        let arg = &host[i];
        i += 1;
        if (arg == "exec" || arg == "e") && !exec_seen {
            exec_seen = true;
            continue;
        }
        if matches!(arg.as_str(), "resume" | "fork" | "review") {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "invalid_codex_command",
                "a fresh local Codex exec is required",
            ));
        }
        if arg == "--" || arg == "-" || !arg.starts_with('-') {
            prompt = if arg == "--" {
                let p = host.get(i).cloned();
                i += 1;
                p
            } else {
                Some(arg.clone())
            };
            if prompt.is_none() || i < host.len() {
                return Err(PluginError::new(
                    PluginErrorKind::PreflightFailed,
                    "invalid_codex_command",
                    "ambiguous Codex arguments",
                ));
            }
            break;
        }
        let (option, value_opt) = match arg.split_once('=') {
            Some((opt, val)) => (opt, Some(val)),
            None => (arg.as_str(), None),
        };
        match option {
            "-c" | "--config" | "--enable" | "--disable" => {
                let val = match value_opt {
                    Some(v) => v,
                    None => {
                        let next = host.get(i).map(String::as_str).unwrap_or("");
                        i += 1;
                        next
                    }
                };
                if val.is_empty() || val.starts_with('-') {
                    return Err(PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "invalid_codex_command",
                        "invalid Codex config argument",
                    ));
                }
                config.push(option.to_owned());
                config.push(val.to_owned());
            }
            "-s" | "--sandbox" => {
                let val = match value_opt {
                    Some(v) => v,
                    None => {
                        let next = host.get(i).map(String::as_str).unwrap_or("");
                        i += 1;
                        next
                    }
                };
                if sandbox.is_some() || !matches!(val, "workspace-write" | "read-only") {
                    return Err(PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "invalid_codex_command",
                        "a single bounded Codex sandbox is required",
                    ));
                }
                sandbox = Some(val.to_owned());
            }
            "-a" | "--ask-for-approval" | "-m" | "--model" | "--color" => {
                if value_opt.is_none() {
                    let next = host.get(i).map(String::as_str).unwrap_or("");
                    i += 1;
                    if next.is_empty() || next.starts_with('-') {
                        return Err(PluginError::new(
                            PluginErrorKind::PreflightFailed,
                            "invalid_codex_command",
                            "invalid Codex option",
                        ));
                    }
                }
            }
            "--strict-config" => config.push(arg.clone()),
            "--ephemeral" | "--json" | "--skip-git-repo-check" | "--ignore-rules" => {}
            _ => {
                return Err(PluginError::new(
                    PluginErrorKind::PreflightFailed,
                    "invalid_codex_command",
                    "unsupported Codex options",
                ));
            }
        }
    }
    if !exec_seen {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "invalid_codex_command",
            "a fresh local Codex exec is required",
        ));
    }
    if matches!(prompt.as_deref(), Some("") | Some("-")) {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "invalid_codex_command",
            "a managed Codex loop does not read a prompt from stdin",
        ));
    }
    if let Some(sb) = sandbox {
        config.push("-c".to_owned());
        config.push(format!(
            "sandbox_mode={}",
            serde_json::to_string(&sb).unwrap()
        ));
    }
    let mut cmd = vec![
        host[0].clone(),
        "app-server".to_owned(),
        "--listen".to_owned(),
        "stdio://".to_owned(),
    ];
    cmd.extend(config);
    Ok((cmd, prompt))
}

pub fn codex_probe_command(host: &[String]) -> Result<Vec<String>, PluginError> {
    let (cmd, prompt) = codex_invocation(host)?;
    if prompt.is_none() {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "invalid_codex_command",
            "a managed Codex loop requires an inline prompt",
        ));
    }
    Ok(cmd)
}

pub fn codex_manual_probe_command(host: &[String], cwd: &Path) -> Result<Vec<String>, PluginError> {
    if host.is_empty() {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "invalid_codex_command",
            "Codex host command must not be empty",
        ));
    }
    let canonical_cwd = fs::canonicalize(cwd).map_err(|_| {
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "invalid_workspace",
            "cannot canonicalize current workspace",
        )
    })?;
    let mut config = Vec::new();
    let mut i = 1usize;
    while i < host.len() {
        let arg = &host[i];
        i += 1;
        if arg == "--" {
            break;
        }
        let (option, value_opt) = match arg.split_once('=') {
            Some((opt, val)) => (opt, Some(val)),
            None => (arg.as_str(), None),
        };
        if matches!(
            option,
            "--cloud" | "--worktree" | "--dangerously-bypass-hook-trust"
        ) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "invalid_codex_command",
                "a bound intake requires local trusted workspace hooks",
            ));
        }
        if matches!(
            option,
            "-c" | "--config" | "--enable" | "--disable" | "-p" | "--profile" | "-C" | "--cd"
        ) {
            let val = match value_opt {
                Some(v) => v,
                None => {
                    let next = host.get(i).map(String::as_str).unwrap_or("");
                    i += 1;
                    next
                }
            };
            if val.is_empty() || val.starts_with('-') {
                return Err(PluginError::new(
                    PluginErrorKind::PreflightFailed,
                    "invalid_codex_command",
                    "invalid bound Codex option",
                ));
            }
            if option == "-C" || option == "--cd" {
                let target = fs::canonicalize(val).map_err(|_| {
                    PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "workspace_mismatch",
                        "Codex workspace differs from the assigned worktree",
                    )
                })?;
                if target != canonical_cwd {
                    return Err(PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "workspace_mismatch",
                        "Codex workspace differs from the assigned worktree",
                    ));
                }
            } else {
                config.push(option.to_owned());
                config.push(val.to_owned());
            }
        } else if option == "--strict-config" {
            config.push(arg.clone());
        }
    }
    let mut cmd = vec![host[0].clone()];
    cmd.extend(config);
    cmd.extend([
        "app-server".to_owned(),
        "--listen".to_owned(),
        "stdio://".to_owned(),
    ]);
    Ok(cmd)
}

fn kill_pg(pgid: u32) {
    if let Ok(pid) = i32::try_from(pgid)
        && pid > 0
    {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

/// Run a sequence of newline-delimited JSON-RPC requests against a Codex
/// `app-server --listen stdio://` subprocess under a strict process-group
/// deadline and bounded 2 MiB output cap.
pub fn run_codex_stdio_rpc(
    argv: &[String],
    env: &BTreeMap<String, String>,
    cwd: &Path,
    timeout: Duration,
    requests: &[(String, Option<Value>)],
) -> Result<Vec<Value>, PluginError> {
    if argv.is_empty() {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "empty_rpc_command",
            "Codex RPC command must not be empty",
        ));
    }
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    if !env.is_empty() {
        cmd.envs(env);
    }

    let mut child = cmd.spawn().map_err(|_| {
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "codex_rpc_unavailable",
            "Codex command executor is unavailable",
        )
    })?;
    let pgid = child.id();
    let stdin = child.stdin.take().ok_or_else(|| {
        kill_pg(pgid);
        let _ = child.wait();
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "codex_rpc_unavailable",
            "Codex stdin pipe unavailable",
        )
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        kill_pg(pgid);
        let _ = child.wait();
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "codex_rpc_unavailable",
            "Codex stdout pipe unavailable",
        )
    })?;

    let (line_tx, line_rx) = mpsc::channel::<Result<Vec<u8>, ()>>();
    let overflow = Arc::new(AtomicBool::new(false));
    let overflow_flag = overflow.clone();
    thread::spawn(move || {
        let mut reader = stdout;
        let mut pending = Vec::new();
        let mut received = 0usize;
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    received += n;
                    if received > MAX_PROBE_BYTES {
                        overflow_flag.store(true, Ordering::Release);
                        let _ = line_tx.send(Err(()));
                        break;
                    }
                    pending.extend_from_slice(&chunk[..n]);
                    while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                        let line = pending.drain(..=pos).collect::<Vec<u8>>();
                        if line_tx.send(Ok(line)).is_err() {
                            return;
                        }
                    }
                }
                Err(_) => break,
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let (write_tx, write_rx) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        let mut stream = stdin;
        while let Ok(bytes) = write_rx.recv() {
            if stream.write_all(&bytes).is_err() || stream.flush().is_err() {
                break;
            }
        }
        drop(stream);
    });
    let send_msg = |msg: &Value| -> Result<(), PluginError> {
        let mut bytes = serde_json::to_vec(msg).map_err(|_| {
            PluginError::new(
                PluginErrorKind::PreflightFailed,
                "codex_rpc_encode_error",
                "failed to serialize Codex RPC request",
            )
        })?;
        bytes.push(b'\n');
        write_tx.send(bytes).map_err(|_| {
            PluginError::new(
                PluginErrorKind::PreflightFailed,
                "codex_rpc_write_failed",
                "Codex command executor closed stdin",
            )
        })
    };

    let result = (|| -> Result<Vec<Value>, PluginError> {
        send_msg(&json!({
            "id": 0,
            "method": "initialize",
            "params": {
                "clientInfo": { "name": "tixology-signing-preflight", "version": "1" }
            }
        }))?;
        let _ = recv_rpc_result(&line_rx, 0, deadline, &overflow)?;
        send_msg(&json!({ "method": "initialized" }))?;

        let mut results = Vec::with_capacity(requests.len());
        for (idx, (method, params)) in requests.iter().enumerate() {
            let id = (idx + 1) as u64;
            let mut msg = json!({ "id": id, "method": method });
            if let Some(p) = params {
                msg["params"] = p.clone();
            }
            send_msg(&msg)?;
            results.push(recv_rpc_result(&line_rx, id, deadline, &overflow)?);
        }
        Ok(results)
    })();

    drop(write_tx);
    kill_pg(pgid);
    let _ = child.kill();
    let _ = child.wait();
    result
}

fn recv_rpc_result(
    rx: &mpsc::Receiver<Result<Vec<u8>, ()>>,
    expected_id: u64,
    deadline: Instant,
    overflow: &AtomicBool,
) -> Result<Value, PluginError> {
    loop {
        if overflow.load(Ordering::Acquire) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "codex_rpc_output_exceeded",
                "Codex RPC output exceeded 2 MiB limit",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "codex_probe_timeout",
                "Codex probe timed out",
            ));
        }
        match rx.recv_timeout(deadline - now) {
            Ok(Ok(line)) => {
                let parsed: Value = serde_json::from_slice(&line).map_err(|_| {
                    PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "codex_rpc_invalid_json",
                        "Codex command executor returned invalid JSON",
                    )
                })?;
                if parsed.get("id").and_then(Value::as_u64) == Some(expected_id)
                    && parsed.get("method").is_none()
                {
                    if let Some(res) = parsed.get("result") {
                        return Ok(res.clone());
                    }
                    return Err(PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "codex_rpc_error",
                        "Codex command executor did not return a result object",
                    ));
                }
            }
            Ok(Err(())) => {
                return Err(PluginError::new(
                    PluginErrorKind::PreflightFailed,
                    "codex_rpc_output_exceeded",
                    "Codex RPC output exceeded 2 MiB limit",
                ));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(PluginError::retryable(
                    PluginErrorKind::Timeout,
                    "codex_probe_timeout",
                    "Codex probe timed out",
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(PluginError::new(
                    PluginErrorKind::PreflightFailed,
                    "codex_rpc_disconnected",
                    "Codex command executor did not respond",
                ));
            }
        }
    }
}

/// Verify a Codex `hooks/list` RPC response for the canonical `agent-turn@tixology`
/// plugin matching `integrations/agent-turn/scripts/codex_preflight.py`.
pub fn verify_codex_worker_hooks_response(
    response: &Value,
    cwd: &Path,
    plugin_dir: &Path,
    exact_plugin: bool,
) -> Result<(), PluginError> {
    let fail = || {
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "codex_hooks_unavailable",
            "Codex worker hooks are unavailable; check agent-turn and review its hooks in Codex",
        )
    };
    let canonical_cwd = fs::canonicalize(cwd).map_err(|_| fail())?;
    let canonical_plugin = fs::canonicalize(plugin_dir).map_err(|_| fail())?;
    let entries = response
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(fail)?;
    if entries.len() != 1 {
        return Err(fail());
    }
    let entry = &entries[0];
    let entry_cwd = entry.get("cwd").and_then(Value::as_str).ok_or_else(fail)?;
    if fs::canonicalize(entry_cwd).map_err(|_| fail())? != canonical_cwd {
        return Err(fail());
    }
    if entry
        .get("errors")
        .and_then(Value::as_array)
        .is_none_or(|e| !e.is_empty())
    {
        return Err(fail());
    }
    let all_hooks = entry
        .get("hooks")
        .and_then(Value::as_array)
        .ok_or_else(fail)?;
    let hooks: Vec<&Value> = all_hooks
        .iter()
        .filter(|h| {
            h.get("source").and_then(Value::as_str) == Some("plugin")
                && h.get("pluginId").and_then(Value::as_str) == Some("agent-turn@tixology")
        })
        .collect();
    if hooks.is_empty() {
        return Err(fail());
    }
    let mut sources = BTreeSet::new();
    let mut actual_counts: BTreeMap<String, usize> = BTreeMap::new();
    for hook in hooks {
        if hook.get("enabled").and_then(Value::as_bool) != Some(true)
            || hook.get("trustStatus").and_then(Value::as_str) != Some("trusted")
        {
            return Err(fail());
        }
        let src_path = hook
            .get("sourcePath")
            .and_then(Value::as_str)
            .ok_or_else(fail)?;
        let canon = fs::canonicalize(src_path).map_err(|_| fail())?;
        sources.insert(canon);
        let ev = hook
            .get("eventName")
            .and_then(Value::as_str)
            .ok_or_else(fail)?
            .to_ascii_lowercase();
        *actual_counts.entry(ev).or_insert(0) += 1;
    }
    if sources.len() != 1 {
        return Err(fail());
    }
    let source = sources.into_iter().next().unwrap();
    let installed_dir = source
        .parent()
        .and_then(Path::parent)
        .ok_or_else(fail)?
        .to_path_buf();
    if source.file_name().and_then(|n| n.to_str()) != Some("hooks.json")
        || source
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            != Some("hooks")
        || (exact_plugin && installed_dir != canonical_plugin)
    {
        return Err(fail());
    }
    let manifest_bytes = fs::read(canonical_plugin.join("hooks/hooks.json")).map_err(|_| fail())?;
    if fs::read(&source).map_err(|_| fail())? != manifest_bytes {
        return Err(fail());
    }
    if fs::read(installed_dir.join("plugin.json")).map_err(|_| fail())?
        != fs::read(canonical_plugin.join("plugin.json")).map_err(|_| fail())?
    {
        return Err(fail());
    }
    let policy = crate::codex_releases_policy();
    for name in &policy.required_worker_hook_scripts {
        let rel = PathBuf::from("scripts").join(name);
        if fs::read(installed_dir.join(&rel)).map_err(|_| fail())?
            != fs::read(canonical_plugin.join(&rel)).map_err(|_| fail())?
        {
            return Err(fail());
        }
    }
    let manifest_json: Value = serde_json::from_slice(&manifest_bytes).map_err(|_| fail())?;
    let defs = manifest_json
        .get("hooks")
        .and_then(Value::as_object)
        .ok_or_else(fail)?;
    let mut expected_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (event, groups) in defs {
        let arr = groups.as_array().ok_or_else(fail)?;
        let count: usize = arr
            .iter()
            .filter_map(|g| g.get("hooks").and_then(Value::as_array).map(Vec::len))
            .sum();
        expected_counts.insert(event.to_ascii_lowercase(), count);
    }
    if actual_counts != expected_counts {
        return Err(fail());
    }
    Ok(())
}

/// Verify the installed Antigravity `agent-turn` plugin matches the repository
/// plugin directory (`hooks.json`, `plugin.json`, `scripts/*.py`, and executable bits).
pub fn verify_agy_installed_hooks(
    repo_plugin_dir: &Path,
    home_dir: &Path,
) -> Result<(), PluginError> {
    let fail = || {
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "agy_hooks_unavailable",
            "Antigravity worker hooks are unavailable or out of date; reinstall agent-turn in agy",
        )
    };
    let installed =
        fs::canonicalize(home_dir.join(".gemini/config/plugins/agent-turn")).map_err(|_| fail())?;
    if !installed.is_dir() {
        return Err(fail());
    }
    let config_path = home_dir.join(".gemini/config/config.json");
    if config_path.exists() {
        let data: Value = serde_json::from_slice(&fs::read(&config_path).map_err(|_| fail())?)
            .map_err(|_| fail())?;
        let obj = data.as_object().ok_or_else(fail)?;
        if let Some(plugins) = obj.get("plugins") {
            let p_obj = plugins.as_object().ok_or_else(fail)?;
            if let Some(entry) = p_obj.get("agent-turn") {
                let e_obj = entry.as_object().ok_or_else(fail)?;
                if e_obj
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .is_some_and(|enabled| !enabled)
                {
                    return Err(fail());
                }
            }
        }
    }
    let manifest_bytes = fs::read(repo_plugin_dir.join("hooks.json")).map_err(|_| fail())?;
    if fs::read(installed.join("hooks.json")).map_err(|_| fail())? != manifest_bytes {
        return Err(fail());
    }
    if fs::read(installed.join("plugin.json")).map_err(|_| fail())?
        != fs::read(repo_plugin_dir.join("plugin.json")).map_err(|_| fail())?
    {
        return Err(fail());
    }
    let mut source_scripts = Vec::new();
    for entry in fs::read_dir(repo_plugin_dir.join("scripts")).map_err(|_| fail())? {
        let path = entry.map_err(|_| fail())?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("py") {
            source_scripts.push(path);
        }
    }
    source_scripts.sort();
    if source_scripts.is_empty() {
        return Err(fail());
    }
    for src in source_scripts {
        let name = src.file_name().ok_or_else(fail)?;
        if fs::read(installed.join("scripts").join(name)).map_err(|_| fail())?
            != fs::read(&src).map_err(|_| fail())?
        {
            return Err(fail());
        }
    }
    let defs: Value = serde_json::from_slice(&manifest_bytes).map_err(|_| fail())?;
    let def_obj = defs.as_object().ok_or_else(fail)?;
    let has_pre_tool = def_obj.values().any(|group| {
        group
            .as_object()
            .and_then(|g| g.get("PreToolUse"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    });
    if !has_pre_tool {
        return Err(fail());
    }
    for group in def_obj.values() {
        let g_obj = group.as_object().ok_or_else(fail)?;
        for entries in g_obj.values() {
            let list = entries.as_array().ok_or_else(fail)?;
            for entry in list {
                let e_obj = entry.as_object().ok_or_else(fail)?;
                let handlers: Vec<&Value> = if let Some(nested) = e_obj.get("hooks") {
                    let arr = nested.as_array().ok_or_else(fail)?;
                    if arr.is_empty() {
                        return Err(fail());
                    }
                    arr.iter().collect()
                } else {
                    vec![entry]
                };
                for handler in handlers {
                    let cmd = handler
                        .get("command")
                        .and_then(Value::as_str)
                        .ok_or_else(fail)?;
                    let script = cmd.split_whitespace().next().ok_or_else(fail)?;
                    if script.starts_with("./") {
                        let target =
                            fs::canonicalize(installed.join(script)).map_err(|_| fail())?;
                        if !target.starts_with(&installed) {
                            return Err(fail());
                        }
                        let meta = fs::metadata(&target).map_err(|_| fail())?;
                        if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
                            return Err(fail());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Probe Claude Code authentication status (`<exe> auth status --json`)
/// matching `.devcontainer/tix-worker/harness.py`.
pub fn verify_claude_auth_status(
    runner: &dyn ProcessRunner,
    executable: &str,
    env: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<(), PluginError> {
    let mut spec = ProcessSpec::new(executable, timeout).args(["auth", "status", "--json"]);
    spec.env = env.clone();
    spec.clear_env = true;
    let out = runner.run(&spec)?;
    if out.exit_code != 0 {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "login_required",
            "Claude Code authentication status check failed",
        ));
    }
    let payload: Value = serde_json::from_slice(&out.stdout).map_err(|_| {
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "login_required",
            "Claude Code auth status returned invalid JSON",
        )
    })?;
    if payload.get("loggedIn").and_then(Value::as_bool) != Some(true)
        || payload.get("authMethod").and_then(Value::as_str) != Some("claude.ai")
        || payload.get("apiProvider").and_then(Value::as_str) != Some("firstParty")
    {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "login_required",
            "Claude Code requires an active first-party claude.ai session",
        ));
    }
    Ok(())
}

/// Probe Antigravity readiness (`--no-server --sandbox --mode plan --model <model>`)
/// matching `.devcontainer/tix-worker/harness.py`.
pub fn verify_agy_readiness_probe(
    runner: &dyn ProcessRunner,
    executable: &str,
    model: &str,
    env: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<(), PluginError> {
    if model.trim().is_empty() {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_model",
            "Antigravity readiness probe requires a configured model",
        ));
    }
    let settings = json!({
        "modelProvider": "",
        "useG1Credits": false,
        "agentMode": "",
    })
    .to_string();
    let print_timeout_secs = if timeout >= Duration::from_secs(60) {
        timeout.saturating_sub(Duration::from_secs(15)).as_secs()
    } else {
        45
    };
    let print_timeout = format!("{print_timeout_secs}s");
    let mut spec = ProcessSpec::new(executable, timeout).args([
        "--no-server",
        "--sandbox",
        "--mode",
        "plan",
        "--settings",
        &settings,
        "--model",
        model,
        "--output-format",
        "json",
        "--print-timeout",
        &print_timeout,
        "-p",
        "No tools. Reply with exactly READY.",
    ]);
    spec.env = env.clone();
    spec.clear_env = true;
    let out = runner.run(&spec)?;
    if out.exit_code != 0 {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "native_probe_failed",
            "Antigravity readiness probe exited non-zero",
        ));
    }
    let payload: Value = serde_json::from_slice(&out.stdout).map_err(|_| {
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "native_probe_failed",
            "Antigravity readiness probe returned invalid JSON",
        )
    })?;
    if payload.get("status").and_then(Value::as_str) != Some("SUCCESS")
        || payload.get("num_turns").and_then(Value::as_u64) != Some(1)
        || payload
            .get("response")
            .and_then(Value::as_str)
            .map(str::trim)
            != Some("READY")
    {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "native_probe_failed",
            "Antigravity readiness probe did not return READY",
        ));
    }
    Ok(())
}

/// Parse an Antigravity `stream-json` proposal response matching
/// `.devcontainer/tix-worker/harness.py::proposal_response`.
pub fn parse_agy_stream_proposal(raw: &[u8]) -> Result<Vec<u8>, PluginError> {
    let fail = || {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "turn_failed",
            "Antigravity stream-json response failed validation",
        )
    };
    let mut events = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_slice(trimmed).map_err(|_| fail())?;
        if !val.is_object() {
            return Err(fail());
        }
        events.push(val);
    }
    if events.len() < 4
        || events[0].get("event").and_then(Value::as_str) != Some("init")
        || events[events.len() - 1]
            .get("event")
            .and_then(Value::as_str)
            != Some("result")
    {
        return Err(fail());
    }
    for (idx, event) in events[1..events.len() - 1].iter().enumerate() {
        let step = event
            .get("step_update")
            .and_then(Value::as_object)
            .ok_or_else(fail)?;
        let expected = if idx == 0 {
            "user_input"
        } else {
            "agent_response"
        };
        if event.get("event").and_then(Value::as_str) != Some("step_update")
            || step.get("step_type").and_then(Value::as_str) != Some(expected)
            || !matches!(
                step.get("state").and_then(Value::as_str),
                Some("ACTIVE" | "DONE")
            )
        {
            return Err(fail());
        }
    }
    let first_state = events[1]
        .pointer("/step_update/state")
        .and_then(Value::as_str);
    let last_step_state = events[events.len() - 2]
        .pointer("/step_update/state")
        .and_then(Value::as_str);
    let payload = events[events.len() - 1]
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(fail)?;
    if first_state != Some("DONE")
        || last_step_state != Some("DONE")
        || payload.get("status").and_then(Value::as_str) != Some("SUCCESS")
        || payload.get("num_turns").and_then(Value::as_u64) != Some(1)
        || payload
            .get("finished_reason")
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
        || payload
            .get("denied_actions")
            .is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()))
    {
        return Err(fail());
    }
    let answer = payload
        .get("response")
        .and_then(Value::as_str)
        .ok_or_else(fail)?
        .trim()
        .as_bytes()
        .to_vec();
    if answer.is_empty() || answer.len() > 65_536 {
        return Err(fail());
    }
    Ok(answer)
}

pub const AGY_ORCHESTRATOR_MODEL: &str = "gemini-pro-orchestrator-neon";

/// Validate a Claude Opus model selection (`opus` or `claude-opus-<digits>[-<digits>]*`)
/// matching `.devcontainer/tix-worker/harness.py`.
pub fn validate_claude_opus_model(model: &str) -> Result<(), PluginError> {
    let invalid = || {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_model",
            "expected opus or an exact claude-opus-* model identifier",
        )
    };
    if model == "opus" {
        return Ok(());
    }
    let Some(rest) = model.strip_prefix("claude-opus-") else {
        return Err(invalid());
    };
    let valid = !rest.is_empty()
        && rest
            .split('-')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()));
    if valid { Ok(()) } else { Err(invalid()) }
}

/// Validate an Antigravity readiness model (`gemini-pro-orchestrator-neon` or
/// `gemini-4-neon-(low|medium|high|xhigh)`) matching `.devcontainer/tix-worker/harness.py`.
pub fn validate_agy_readiness_model(model: &str) -> Result<(), PluginError> {
    if model == AGY_ORCHESTRATOR_MODEL
        || matches!(
            model,
            "gemini-4-neon-low"
                | "gemini-4-neon-medium"
                | "gemini-4-neon-high"
                | "gemini-4-neon-xhigh"
        )
    {
        Ok(())
    } else {
        Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_model",
            "expected gemini-pro-orchestrator-neon or gemini-4-neon-{low,medium,high,xhigh}",
        ))
    }
}

/// Execute one isolated native Claude Code turn matching
/// `.devcontainer/tix-worker/harness.py::claude_turn`.
pub fn run_claude_native_turn(
    runner: &dyn ProcessRunner,
    executable: &str,
    model: &str,
    prompt: &[u8],
    env: &BTreeMap<String, String>,
) -> Result<Vec<u8>, PluginError> {
    validate_claude_opus_model(model)?;
    let cwd = tempfile::tempdir().map_err(|_| {
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "login_required",
            "failed to create isolated temporary working directory",
        )
    })?;
    let timeout = Duration::from_secs(90);

    let mut auth_spec = ProcessSpec::new(executable, timeout)
        .args(["auth", "status", "--json"])
        .clear_env(true)
        .cwd(cwd.path());
    auth_spec.env = env.clone();
    let auth_out = runner.run(&auth_spec).map_err(|err| {
        if err.code == "process_interrupted" {
            return err;
        }
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "login_required",
            "Claude Code authentication status check failed",
        )
    })?;
    let login_err = || {
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "login_required",
            "Claude Code requires an active first-party claude.ai session",
        )
    };
    if auth_out.exit_code != 0 {
        return Err(login_err());
    }
    let status: Value = serde_json::from_slice(&auth_out.stdout).map_err(|_| login_err())?;
    if status.get("loggedIn").and_then(Value::as_bool) != Some(true)
        || status.get("authMethod").and_then(Value::as_str) != Some("claude.ai")
        || status.get("apiProvider").and_then(Value::as_str) != Some("firstParty")
    {
        return Err(login_err());
    }

    let mut turn_spec = ProcessSpec::new(executable, timeout)
        .args([
            "--safe-mode",
            "--restricted",
            "--no-session-persistence",
            "--strict-mcp-config",
            "--tools",
            "",
            "--model",
            model,
            "--output-format",
            "json",
            "-p",
        ])
        .clear_env(true)
        .cwd(cwd.path())
        .stdin_bytes(prompt.to_vec());
    turn_spec.env = env.clone();
    let turn_fail = || {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "turn_failed",
            "Claude Code native turn failed",
        )
    };
    let turn_out = runner.run(&turn_spec).map_err(|err| {
        if err.code == "process_interrupted" {
            return err;
        }
        turn_fail()
    })?;
    if turn_out.exit_code != 0 {
        return Err(turn_fail());
    }
    let turn: Value = serde_json::from_slice(&turn_out.stdout).map_err(|_| turn_fail())?;
    let unexpected = || {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "unexpected_response",
            "Claude Code returned an unexpected turn payload",
        )
    };
    let usage = turn
        .get("modelUsage")
        .and_then(Value::as_object)
        .ok_or_else(unexpected)?;
    let answer = turn
        .get("result")
        .and_then(Value::as_str)
        .ok_or_else(unexpected)?;
    if turn.get("is_error").and_then(Value::as_bool) != Some(false) || usage.len() != 1 {
        return Err(unexpected());
    }
    let actual = usage.keys().next().ok_or_else(unexpected)?;
    let is_opus_version = actual.strip_prefix("claude-opus-").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .split('-')
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
    });
    if !is_opus_version || (model != "opus" && model != actual) {
        return Err(PluginError::new(
            PluginErrorKind::Lifecycle,
            "unexpected_model",
            "Claude Code reported an unexpected model",
        ));
    }
    Ok(answer.trim().as_bytes().to_vec())
}

/// Run an isolated Antigravity readiness probe inside a fresh temporary
/// directory matching `.devcontainer/tix-worker/harness.py::neon_ready`.
pub fn run_agy_readiness_probe(
    runner: &dyn ProcessRunner,
    executable: &str,
    model: &str,
    env: &BTreeMap<String, String>,
) -> Result<(), PluginError> {
    validate_agy_readiness_model(model)?;
    let probe_err = || {
        PluginError::new(
            PluginErrorKind::PreflightFailed,
            "native_probe_failed",
            "Antigravity readiness probe failed",
        )
    };
    let cwd = tempfile::tempdir().map_err(|_| probe_err())?;
    let settings = json!({
        "modelProvider": "",
        "useG1Credits": false,
        "agentMode": "",
    })
    .to_string();
    let mut spec = ProcessSpec::new(executable, Duration::from_secs(60))
        .args([
            "--no-server",
            "--sandbox",
            "--mode",
            "plan",
            "--settings",
            &settings,
            "--model",
            model,
            "--output-format",
            "json",
            "--print-timeout",
            "45s",
            "-p",
            "No tools. Reply with exactly READY.",
        ])
        .clear_env(true)
        .cwd(cwd.path());
    spec.env = env.clone();
    let out = runner.run(&spec).map_err(|err| {
        if err.code == "process_interrupted" {
            return err;
        }
        probe_err()
    })?;
    if out.exit_code != 0 {
        return Err(probe_err());
    }
    let payload: Value = serde_json::from_slice(&out.stdout).map_err(|_| probe_err())?;
    if payload.get("status").and_then(Value::as_str) != Some("SUCCESS")
        || payload.get("num_turns").and_then(Value::as_u64) != Some(1)
        || payload
            .get("response")
            .and_then(Value::as_str)
            .map(str::trim)
            != Some("READY")
    {
        return Err(probe_err());
    }
    Ok(())
}

/// Execute one isolated Antigravity Orchestrator proposal turn matching
/// `.devcontainer/tix-worker/harness.py::orchestrator_turn`.
pub fn run_agy_orchestrator_turn(
    runner: &dyn ProcessRunner,
    executable: &str,
    model: &str,
    prompt: &[u8],
    env: &BTreeMap<String, String>,
) -> Result<Vec<u8>, PluginError> {
    if model != AGY_ORCHESTRATOR_MODEL {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_model",
            "only gemini-pro-orchestrator-neon supports proposal turns",
        ));
    }
    let turn_err = || {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "turn_failed",
            "Antigravity orchestrator turn failed",
        )
    };
    let prompt_str = std::str::from_utf8(prompt).map_err(|_| turn_err())?;
    let mut input = serde_json::to_vec(&json!({
        "event": "user",
        "message": { "content": prompt_str },
    }))
    .map_err(|_| turn_err())?;
    input.push(b'\n');

    let cwd = tempfile::tempdir().map_err(|_| turn_err())?;
    let settings = json!({
        "modelProvider": "",
        "useG1Credits": false,
        "agentMode": "",
    })
    .to_string();
    let mut spec = ProcessSpec::new(executable, Duration::from_secs(135))
        .args([
            "--no-server",
            "--sandbox",
            "--disable-slash-commands",
            "--mode",
            "auto",
            "--settings",
            &settings,
            "--model",
            model,
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--print-timeout",
            "120s",
            "-p",
            "",
        ])
        .clear_env(true)
        .cwd(cwd.path())
        .stdin_bytes(input);
    spec.env = env.clone();
    let out = runner.run(&spec).map_err(|err| {
        if err.code == "process_interrupted" {
            return err;
        }
        turn_err()
    })?;
    if out.exit_code != 0 {
        return Err(turn_err());
    }
    parse_agy_stream_proposal(&out.stdout)
}

/// Deterministic failure classification for coding harness probes consumed by
/// Agent Doctor (`AAF-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessDoctorClass {
    Healthy,
    ExternalDependency,
    HarnessBug,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HarnessDoctorDiagnostic {
    pub harness: crate::HarnessKind,
    pub class: HarnessDoctorClass,
    pub probe_code: String,
    pub message: String,
}

fn redact_probe_detail(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let lower = cleaned.to_ascii_lowercase();
    let secret = lower.contains("-----begin ")
        || lower.contains("bearer ")
        || lower.contains("tixology_lease_token")
        || lower.contains("lease_token")
        || lower.contains("nsec1")
        || lower.contains("sk-")
        || lower.contains("ghp_")
        || lower.contains("gho_")
        || lower.contains("ghs_")
        || lower.contains("github_pat_")
        || cleaned.contains("AKIA")
        || cleaned.contains("ASIA")
        || cleaned.contains("/Users/")
        || cleaned.contains("/home/");
    if secret {
        "[REDACTED]".into()
    } else {
        cleaned.chars().take(256).collect()
    }
}

/// Classify a harness readiness probe result into `Healthy`,
/// `ExternalDependency` (auth/quota/429/5xx/network/keychain), or `HarnessBug`
/// (hook/schema/banner/model-mismatch/protocol error) with secret redaction.
pub fn classify_harness_probe_result(
    harness: crate::HarnessKind,
    probe_code: &str,
    http_status: Option<u16>,
    detail: &str,
) -> HarnessDoctorDiagnostic {
    let code_lower = probe_code.trim().to_ascii_lowercase();
    let detail_lower = detail.trim().to_ascii_lowercase();
    let class = if matches!(code_lower.as_str(), "ok" | "healthy" | "ready")
        && http_status.is_none_or(|s| (200..300).contains(&s))
    {
        HarnessDoctorClass::Healthy
    } else if http_status.is_some_and(|s| s == 429 || s >= 500)
        || code_lower.contains("rate_limit")
        || code_lower.contains("quota")
        || code_lower.contains("auth")
        || code_lower.contains("login")
        || code_lower.contains("keychain")
        || code_lower.contains("network")
        || code_lower.contains("timeout")
        || code_lower.contains("unavailable")
        || code_lower.contains("missing_secret")
        || detail_lower.contains("rate limit")
        || detail_lower.contains("quota exceeded")
        || detail_lower.contains("not logged in")
        || detail_lower.contains("keychain locked")
    {
        HarnessDoctorClass::ExternalDependency
    } else {
        HarnessDoctorClass::HarnessBug
    };
    HarnessDoctorDiagnostic {
        harness,
        class,
        probe_code: probe_code.chars().take(64).collect(),
        message: redact_probe_detail(detail),
    }
}

#[cfg(test)]
mod doctor_tests {
    use super::*;
    use crate::HarnessKind;

    #[test]
    fn classifies_harness_probe_results_and_redacts_secrets() {
        let ok = classify_harness_probe_result(HarnessKind::Claude, "ok", Some(200), "ready");
        assert_eq!(ok.class, HarnessDoctorClass::Healthy);

        let quota = classify_harness_probe_result(
            HarnessKind::Codex,
            "api_error",
            Some(429),
            "rate limit sk-proj-1234567890abcdef",
        );
        assert_eq!(quota.class, HarnessDoctorClass::ExternalDependency);
        assert_eq!(quota.message, "[REDACTED]");

        let auth = classify_harness_probe_result(
            HarnessKind::Claude,
            "claude_auth_expired",
            None,
            "not logged in",
        );
        assert_eq!(auth.class, HarnessDoctorClass::ExternalDependency);

        let bug = classify_harness_probe_result(
            HarnessKind::Agy,
            "version_banner_mismatch",
            None,
            "unexpected banner output at /Users/alice/bin/agy",
        );
        assert_eq!(bug.class, HarnessDoctorClass::HarnessBug);
        assert_eq!(bug.message, "[REDACTED]");

        let hook_bug = classify_harness_probe_result(
            HarnessKind::Codex,
            "hook_protocol_error",
            None,
            "Stop hook returned invalid JSON",
        );
        assert_eq!(hook_bug.class, HarnessDoctorClass::HarnessBug);
        assert_eq!(hook_bug.message, "Stop hook returned invalid JSON");
    }
}
