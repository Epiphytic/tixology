//! Locked, fsynced on-disk policy ledger, native path resolution, Git diff
//! footprint checks, and signed policy check RPC.

use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::{
    AccessKind, LedgerState, MAX_LEDGER_BYTES, MAX_PATHS, PolicyCheckResult, ToolAccess,
    classify_tool_event, evaluate_handoff_policy, execution_brief::is_lower_hex_40,
    execution_brief::is_lower_hex_64, parse_unique_json, validate_policy_response,
};

use crate::{
    RuntimeResult, TurnRuntimeError,
    binding::{
        TurnBinding, recovery_deadline, recovery_env, run_command_with_deadline,
        run_command_with_timeout, tix_binary,
    },
    fs_private::{
        ensure_private_dir, flock_exclusive_timeout, open_private_read, open_private_rw,
        write_private_atomic,
    },
};

const LOCK_TIMEOUT: Duration = Duration::from_secs(2);

/// Exclusive RAII guard around `<binding>.path-policy.json`.
pub struct PolicyLedger {
    path: PathBuf,
    _lock: File,
    pub state: LedgerState,
    original: String,
    dirty_allowed: bool,
}

impl PolicyLedger {
    pub fn open(
        path: &Path,
        session: &str,
        open_session: bool,
        clear: bool,
    ) -> RuntimeResult<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| TurnRuntimeError::new("invalid_ledger", "ledger path has no parent"))?;
        ensure_private_dir(parent)?;
        let lock_path = path.with_extension("lock");
        let lock_file = open_private_rw(&lock_path)?;
        flock_exclusive_timeout(&lock_file, LOCK_TIMEOUT)?;

        let (mut state, original) = match open_private_read(path, MAX_LEDGER_BYTES) {
            Ok(bytes) => {
                let text = std::str::from_utf8(&bytes).map_err(|_| {
                    TurnRuntimeError::new("invalid_ledger", "path policy receipt is not UTF-8")
                })?;
                let parsed_val = parse_unique_json(text)?;
                let parsed: LedgerState = serde_json::from_value(parsed_val)?;
                let canon = serde_json::to_string(&parsed)?;
                (parsed, canon)
            }
            Err(err) if err.code == "io_error" && !path.exists() => {
                (LedgerState::new(session), String::new())
            }
            Err(err) => return Err(err),
        };

        if state.session != session {
            if clear {
                state.reset_for_session(session.to_string(), true);
            } else if open_session {
                state.reset_for_session(session.to_string(), false);
            } else {
                return Err(TurnRuntimeError::new(
                    "session_changed",
                    "path policy session changed without an authorized reset",
                ));
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            _lock: lock_file,
            state,
            original,
            dirty_allowed: true,
        })
    }

    pub fn abort(mut self) {
        self.dirty_allowed = false;
    }

    pub fn commit(mut self) -> RuntimeResult<()> {
        self.flush_inner()
    }

    fn flush_inner(&mut self) -> RuntimeResult<()> {
        if !self.dirty_allowed {
            return Ok(());
        }
        self.dirty_allowed = false;
        self.state.check_delivery_limit()?;
        let payload = serde_json::to_string(&self.state)?;
        if payload.len() > MAX_LEDGER_BYTES {
            return Err(TurnRuntimeError::new(
                "ledger_full",
                "path policy receipt is full; start a new authorized session",
            ));
        }
        if payload != self.original || !self.path.exists() {
            write_private_atomic(&self.path, payload.as_bytes())?;
        }
        Ok(())
    }
}

fn lexical_abs(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
        }
    }
    out
}

/// Resolve both lexical and canonical destinations inside `root`, flagging escapes,
/// symlinks to outside targets, non-regular files, and hardlinks (`nlink != 1`).
pub fn resolve_path_candidates(
    root: &Path,
    cwd: &Path,
    paths: &[String],
) -> (BTreeSet<String>, bool) {
    let mut collected = BTreeSet::new();
    let mut unknown = false;
    for value in paths {
        if value.is_empty() || value.contains('\0') {
            unknown = true;
            continue;
        }
        let joined = cwd.join(value);
        let lexical = lexical_abs(&joined);
        let resolved = match canonicalize_allowing_missing(&joined) {
            Some(p) => p,
            None => {
                unknown = true;
                continue;
            }
        };
        let (Ok(lex_rel), Ok(res_rel)) = (lexical.strip_prefix(root), resolved.strip_prefix(root))
        else {
            unknown = true;
            continue;
        };
        let lex_empty = lex_rel.as_os_str().is_empty();
        let res_empty = res_rel.as_os_str().is_empty();
        if !lex_empty {
            collected.insert(lex_rel.to_string_lossy().into_owned());
        }
        if !res_empty {
            collected.insert(res_rel.to_string_lossy().into_owned());
        }
        match fs::metadata(&resolved) {
            Ok(meta) => {
                if !meta.file_type().is_file() || meta.nlink() != 1 {
                    unknown = true;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !resolved.parent().is_some_and(Path::is_dir) {
                    unknown = true;
                }
            }
            Err(_) => unknown = true,
        }
        if lex_empty || res_empty {
            unknown = true;
        }
    }
    (collected, unknown)
}

fn canonicalize_allowing_missing(path: &Path) -> Option<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 40;
    let mut pending: VecDeque<std::ffi::OsString> = VecDeque::new();
    let mut resolved = PathBuf::new();
    let mut hops = 0usize;

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => resolved.push(p.as_os_str()),
            Component::RootDir => resolved.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => pending.push_back("..".into()),
            Component::Normal(c) => pending.push_back(c.to_os_string()),
        }
    }
    if resolved.as_os_str().is_empty() {
        resolved = std::env::current_dir().ok()?;
    }

    while let Some(seg) = pending.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            resolved.pop();
            if resolved.as_os_str().is_empty() {
                resolved.push("/");
            }
            continue;
        }
        resolved.push(&seg);
        match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return None;
                }
                let target = fs::read_link(&resolved).ok()?;
                resolved.pop();
                let mut target_segs: Vec<std::ffi::OsString> = Vec::new();
                if target.is_absolute() {
                    resolved = PathBuf::new();
                }
                for tc in target.components() {
                    match tc {
                        Component::Prefix(p) => resolved.push(p.as_os_str()),
                        Component::RootDir => resolved.push(tc.as_os_str()),
                        Component::CurDir => {}
                        Component::ParentDir => target_segs.push("..".into()),
                        Component::Normal(c) => target_segs.push(c.to_os_string()),
                    }
                }
                for tseg in target_segs.into_iter().rev() {
                    pending.push_front(tseg);
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Ordinary missing component: keep appending remaining components
                // while resolving any future `..` lexically.
            }
            Err(_) => return None,
        }
    }
    Some(resolved)
}

pub fn git_bytes(root: &Path, args: &[&str]) -> RuntimeResult<Vec<u8>> {
    let mut cmd = Command::new("git");
    cmd.arg("--no-optional-locks")
        .arg("-C")
        .arg(root)
        .args(args);
    let output = run_command_with_timeout(&mut cmd, None, Duration::from_secs(2))?;
    if !output.status.success() {
        return Err(TurnRuntimeError::new("git_failed", "git command failed"));
    }
    Ok(output.stdout)
}

pub fn staged_access(root: &Path, cwd: &Path) -> ToolAccess {
    let Ok(top_raw) = git_bytes(cwd, &["rev-parse", "--show-toplevel"]) else {
        return ToolAccess {
            kind: AccessKind::Edit,
            paths: BTreeSet::new(),
            unknown: true,
        };
    };
    let top_str = String::from_utf8_lossy(&top_raw)
        .trim_end_matches('\n')
        .to_string();
    let Ok(top_canon) = fs::canonicalize(top_str) else {
        return ToolAccess {
            kind: AccessKind::Edit,
            paths: BTreeSet::new(),
            unknown: true,
        };
    };
    if top_canon != root {
        return ToolAccess {
            kind: AccessKind::Edit,
            paths: BTreeSet::new(),
            unknown: true,
        };
    }
    let Ok(raw) = git_bytes(
        root,
        &[
            "diff",
            "--cached",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--name-only",
            "-z",
            "--",
        ],
    ) else {
        return ToolAccess {
            kind: AccessKind::Edit,
            paths: BTreeSet::new(),
            unknown: true,
        };
    };
    let mut paths = BTreeSet::new();
    for chunk in raw.split(|&b| b == 0) {
        if !chunk.is_empty() {
            match std::str::from_utf8(chunk) {
                Ok(s) => {
                    paths.insert(s.to_string());
                }
                Err(_) => {
                    return ToolAccess {
                        kind: AccessKind::Edit,
                        paths: BTreeSet::new(),
                        unknown: true,
                    };
                }
            }
        }
    }
    ToolAccess {
        kind: AccessKind::Edit,
        paths,
        unknown: false,
    }
}

pub fn native_footprint(
    event: &Value,
    root: &Path,
    mapping: &HarnessMapping,
) -> Option<ToolAccess> {
    let raw = classify_tool_event(event, mapping)?;
    if raw.workdir_invalid {
        return Some(ToolAccess {
            kind: AccessKind::Edit,
            paths: BTreeSet::new(),
            unknown: true,
        });
    }
    let cwd = if let Some(ref wd) = raw.workdir {
        let resolved = match fs::canonicalize(root.join(wd)) {
            Ok(p) => p,
            Err(_) => {
                return Some(ToolAccess {
                    kind: AccessKind::Edit,
                    paths: BTreeSet::new(),
                    unknown: true,
                });
            }
        };
        if !resolved.starts_with(root) {
            return Some(ToolAccess {
                kind: AccessKind::Edit,
                paths: BTreeSet::new(),
                unknown: true,
            });
        }
        resolved
    } else {
        root.to_path_buf()
    };
    if raw.kind == AccessKind::Commit {
        return Some(staged_access(root, &cwd));
    }
    let (paths, uncertain) = resolve_path_candidates(root, &cwd, &raw.paths);
    Some(ToolAccess {
        kind: raw.kind,
        paths,
        unknown: raw.unknown || uncertain,
    })
}

pub fn changed_paths(
    root: &Path,
    base: &str,
    head: Option<&str>,
) -> RuntimeResult<BTreeSet<String>> {
    if !(is_lower_hex_40(base) || is_lower_hex_64(base)) {
        return Err(TurnRuntimeError::new(
            "invalid_commit",
            "handoff needs full Git commit IDs",
        ));
    }
    if let Some(h) = head
        && !(is_lower_hex_40(h) || is_lower_hex_64(h))
    {
        return Err(TurnRuntimeError::new(
            "invalid_commit",
            "handoff needs full Git commit IDs",
        ));
    }
    let mut args = vec![
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--name-only",
        "-z",
        base,
    ];
    if let Some(h) = head {
        args.push(h);
    }
    args.push("--");
    let mut raw = git_bytes(root, &args)?;
    if head.is_none() {
        raw.extend(git_bytes(
            root,
            &["ls-files", "--others", "--exclude-standard", "-z"],
        )?);
    }
    let mut out = BTreeSet::new();
    for chunk in raw.split(|&b| b == 0) {
        if !chunk.is_empty() {
            let s = std::str::from_utf8(chunk)
                .map_err(|_| TurnRuntimeError::new("invalid_path", "non-UTF8 changed path"))?;
            out.insert(s.to_string());
        }
    }
    if out.len() > MAX_PATHS {
        return Err(TurnRuntimeError::new(
            "handoff_too_large",
            "handoff path policy exceeds 256 changed paths",
        ));
    }
    Ok(out)
}

pub struct PolicyCheckParams<'a> {
    pub binding: &'a TurnBinding,
    pub revision: u64,
    pub env_map: &'a HashMap<String, String>,
    pub event_id: Option<&'a str>,
    pub include_declared_revision_paths: bool,
    pub deadline: Option<Instant>,
}

pub fn signed_policy_check(
    params: &PolicyCheckParams<'_>,
    access: AccessKind,
    paths: &BTreeSet<String>,
    unknown: bool,
) -> RuntimeResult<PolicyCheckResult> {
    let ticket = &params.binding.ticket;
    let ticket_ok = !ticket.is_empty()
        && ticket.len() <= 128
        && ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ticket_ok || paths.len() > MAX_PATHS {
        return Err(TurnRuntimeError::new(
            "invalid_policy_request",
            "invalid path policy request",
        ));
    }
    let binary = tix_binary(params.env_map)?;
    let mut args = Vec::new();
    if let Some(ref origin) = params.binding.origin {
        args.push("--origin".to_string());
        args.push(origin.clone());
    }
    args.push("--project".to_string());
    args.push(params.binding.project.clone());
    args.push("request".to_string());
    args.push("POST".to_string());
    args.push(format!("/tasks/{ticket}/policy/check"));
    args.push("--json".to_string());
    args.push("-".to_string());

    let sorted_paths: Vec<&String> = paths.iter().collect();
    let mut body = json!({
        "revision": params.revision,
        "generation": params.binding.generation,
        "access": access.as_str(),
        "paths": sorted_paths,
        "unknown": unknown,
    });
    if params.include_declared_revision_paths {
        body["include_declared_revision_paths"] = json!(true);
    }
    if let Some(evt) = params.event_id {
        body["event_id"] = json!(evt);
    }

    let dl = match params.deadline {
        Some(d) => d.min(recovery_deadline(4500, params.env_map)),
        None => recovery_deadline(4500, params.env_map),
    };
    let (cmd_env, _rem) = recovery_env(dl, params.env_map)?;
    let encoded_body = serde_json::to_vec(&body)?;
    let mut cmd = Command::new(&binary);
    cmd.args(&args).envs(&cmd_env);
    let output = run_command_with_deadline(&mut cmd, Some(&encoded_body), dl)?;
    if !output.status.success() {
        return Err(TurnRuntimeError::new(
            "policy_check_failed",
            "signed path policy check failed",
        ));
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| {
        TurnRuntimeError::new("invalid_policy_response", "policy response is not UTF-8")
    })?;
    let reply = parse_unique_json(text)?;
    validate_policy_response(
        &reply,
        &params.binding.project,
        ticket,
        params.revision,
        paths,
        params.include_declared_revision_paths,
    )
    .map_err(Into::into)
}

pub fn verify_handoff(
    ledger: &PolicyLedger,
    root: &Path,
    params: &PolicyCheckParams<'_>,
    head: Option<&str>,
    base: Option<&str>,
) -> RuntimeResult<()> {
    let base_ref =
        match base {
            Some(b) => b,
            None => ledger.state.base.as_deref().ok_or_else(|| {
                TurnRuntimeError::new("missing_base", "ledger missing base commit")
            })?,
        };
    let changed = changed_paths(root, base_ref, head)?;
    let policy = signed_policy_check(params, AccessKind::Edit, &changed, false)?;
    evaluate_handoff_policy(&ledger.state, &changed, &policy).map_err(Into::into)
}
