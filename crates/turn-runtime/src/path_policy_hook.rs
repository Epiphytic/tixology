//! Signed `path-policy-v1` hook enforcement for ordinary and managed leases.

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::{
    AccessKind, MAX_PATHS, PolicyRule, ToolAccess, evaluate_acknowledge, evaluate_restore,
    evaluate_tool_check, extract_tool_invocation, is_tix_read, parse_ack_token, parse_unique_json,
    seed_rules, shell_words,
};
use uuid::Uuid;

use crate::{
    HookResult, POLICY_DENY_MESSAGE, RuntimeResult, TurnRuntimeError,
    assignment::{
        ACTIVATION_ENV, binding_from_activation, event_workspace, load_activation, session_pin,
        validate_local,
    },
    binding::{TurnBinding, read_binding, tix_binary, under_host},
    fs_private::{read_private_json_object, write_private_atomic},
    intake::{CONTEXT_ENV, HOST_ENV, read_snapshot, record_session, session_id, session_receipt},
    ledger::{
        PolicyCheckParams, PolicyLedger, git_bytes, native_footprint, resolve_path_candidates,
        signed_policy_check, verify_handoff,
    },
};

pub const MANAGED_POLICY_ENV: &str = "TIXOLOGY_HOOK_MANAGED_POLICY";
pub const MANAGED_LIMIT: usize = 128 * 1024;
pub const MAX_EVENT_BYTES: usize = 2 * 1024 * 1024;

pub fn receipt_path(binding_path: &Path) -> PathBuf {
    binding_path.with_extension("path-policy.json")
}

pub fn initialize_policy_ledger(
    path: &Path,
    session: &str,
    workspace: &Path,
    payload: &Value,
) -> RuntimeResult<()> {
    let mut ledger = PolicyLedger::open(path, session, true, false)?;
    if ledger.state.base.is_none() {
        let head = git_bytes(workspace, &["rev-parse", "--verify", "HEAD"])?;
        let head_str = String::from_utf8_lossy(&head).trim().to_string();
        ledger.state.base = Some(head_str);
    }
    let mut rules = Vec::new();
    if let Some(raw_rules) = payload.get("rules").and_then(Value::as_array) {
        for r in raw_rules {
            if r.get("format").and_then(Value::as_str) == Some("policy-v1") {
                rules.push(serde_json::from_value::<PolicyRule>(r.clone())?);
            }
        }
    }
    seed_rules(&mut ledger.state, &rules)?;
    ledger.commit()
}

pub fn check_bound_handoff(
    binding_path: &Path,
    env_map: &HashMap<String, String>,
    head: Option<&str>,
    revision: Option<u64>,
) -> RuntimeResult<()> {
    let Some(context_str) = env_map.get(CONTEXT_ENV) else {
        return Ok(());
    };
    if context_str.is_empty() {
        return Ok(());
    }
    let (snapshot, _) = read_snapshot(Path::new(context_str))?;
    let path_check = snapshot
        .get("execution_brief")
        .and_then(|b| b.get("payload"))
        .and_then(|p| p.get("policy"))
        .and_then(|p| p.get("path_check"))
        .and_then(Value::as_str);
    if path_check != Some("path-policy-v1") {
        return Ok(());
    }
    let snap_rev = snapshot
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| TurnRuntimeError::new("missing_revision", "snapshot missing revision"))?;
    if let Some(expected) = revision
        && expected != snap_rev
    {
        return Err(TurnRuntimeError::new(
            "revision_mismatch",
            "handoff revision differs from the authorized path policy",
        ));
    }
    let binding = read_binding(binding_path, true)?;
    let session_file = if let Some(act_str) = env_map.get(ACTIVATION_ENV) {
        session_pin(Path::new(act_str))
    } else {
        session_receipt(binding_path)
    };
    let session = read_private_json_object(&session_file, MANAGED_LIMIT)?
        .get("session")
        .and_then(Value::as_str)
        .ok_or_else(|| TurnRuntimeError::new("missing_session", "session receipt missing session"))?
        .to_string();
    let ledger = PolicyLedger::open(&receipt_path(binding_path), &session, false, false)?;
    let params = PolicyCheckParams {
        binding: &binding,
        revision: snap_rev,
        env_map,
        event_id: None,
        include_declared_revision_paths: true,
        deadline: None,
    };
    let cwd = fs::canonicalize(std::env::current_dir()?)?;
    verify_handoff(&ledger, &cwd, &params, head, None)
}

struct Scope {
    session: String,
    ledger_path: PathBuf,
    workspace: PathBuf,
    binding: TurnBinding,
    revision: u64,
    event_id: Option<String>,
    activation: Option<Value>,
}

fn ordinary_scope(
    env_map: &HashMap<String, String>,
    event: &Value,
    mapping: &HarnessMapping,
) -> RuntimeResult<Option<Scope>> {
    let agy = env_map.get(HOST_ENV).map(String::as_str) == Some("agy");
    let ws = event_workspace(event, env_map)?;
    let Some(activation) = load_activation(env_map, false, ws.as_deref())? else {
        return Ok(None);
    };
    if activation.get("path_policy").and_then(Value::as_bool) != Some(true) {
        return Ok(None);
    }
    let source = if agy {
        None
    } else if event.get("hook_event_name").and_then(Value::as_str) == Some("SessionStart") {
        event.get("source").and_then(Value::as_str)
    } else {
        None
    };
    let allow_subagent =
        agy && event.get("hookEventName").and_then(Value::as_str) == Some("PreToolUse");
    let (session, _) = validate_local(
        &activation,
        event,
        env_map,
        mapping,
        false,
        source == Some("clear"),
        allow_subagent,
    )?;
    let binding_path = PathBuf::from(
        activation
            .get("binding_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let workspace = PathBuf::from(
        activation
            .get("workspace")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let binding = binding_from_activation(&activation)?;
    let revision = activation
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| TurnRuntimeError::new("missing_revision", "activation missing revision"))?;
    Ok(Some(Scope {
        session,
        ledger_path: receipt_path(&binding_path),
        workspace,
        binding,
        revision,
        event_id: None,
        activation: Some(activation),
    }))
}

fn managed_scope(env_map: &HashMap<String, String>, event: &Value) -> RuntimeResult<Scope> {
    let path =
        PathBuf::from(env_map.get(MANAGED_POLICY_ENV).ok_or_else(|| {
            TurnRuntimeError::new("missing_managed", "missing managed policy path")
        })?);
    let activation = read_private_json_object(&path, MANAGED_LIMIT)?;
    let root = fs::canonicalize(
        activation
            .get("workspace")
            .and_then(Value::as_str)
            .unwrap_or(""),
    )?;
    let session = event
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| session_id(s))
        .ok_or_else(|| {
            TurnRuntimeError::new("invalid_session", "workflow path hook missing session")
        })?
        .to_string();
    let cur_cwd = fs::canonicalize(std::env::current_dir()?)?;
    let evt_cwd = match event.get("cwd").and_then(Value::as_str) {
        Some(c) => fs::canonicalize(c)?,
        None => root.clone(),
    };
    let pid = activation
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .unwrap_or(0);
    let birth = activation
        .get("process_start")
        .and_then(Value::as_str)
        .unwrap_or("");
    if cur_cwd != root || evt_cwd != root || !under_host(pid, birth)? {
        return Err(TurnRuntimeError::new(
            "lease_mismatch",
            "workflow path hook does not belong to this lease",
        ));
    }
    let binding = binding_from_activation(&activation)?;
    let revision = activation
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            TurnRuntimeError::new("missing_revision", "managed policy missing revision")
        })?;
    let event_id = activation
        .get("event_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Ok(Scope {
        session,
        ledger_path: receipt_path(&path),
        workspace: root,
        binding,
        revision,
        event_id,
        activation: None,
    })
}

fn replace_session_pin(
    activation: &Value,
    session: &str,
    env_map: &HashMap<String, String>,
) -> RuntimeResult<()> {
    let act_path =
        Path::new(env_map.get(ACTIVATION_ENV).ok_or_else(|| {
            TurnRuntimeError::new("missing_activation", "missing activation env")
        })?);
    let pin = session_pin(act_path);
    let existing = read_private_json_object(&pin, MANAGED_LIMIT)
        .ok()
        .and_then(|v| {
            v.get("session")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        });
    if existing.as_deref() != Some(session) {
        let bytes = serde_json::to_vec(&json!({ "session": session }))?;
        write_private_atomic(&pin, &bytes)?;
    }
    let binding_path = Path::new(
        activation
            .get("binding_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let binding = binding_from_activation(activation)?;
    let host = activation.get("host").and_then(Value::as_str).unwrap_or("");
    let digest = activation
        .get("intake_snapshot")
        .and_then(Value::as_str)
        .unwrap_or("");
    let bb = json!({
        "generation": binding.generation,
        "revision": activation.get("revision"),
    });
    record_session(binding_path, host, &binding, session, digest, Some(bb))
}

fn check_signed_tool(
    words: &[String],
    ledger: &PolicyLedger,
    workspace: &Path,
    params: &PolicyCheckParams<'_>,
    host: Option<&str>,
) -> RuntimeResult<Option<Value>> {
    if words.len() == 3 && words[1] == "complete" {
        let declared_params = PolicyCheckParams {
            binding: params.binding,
            revision: params.revision,
            env_map: params.env_map,
            event_id: params.event_id,
            include_declared_revision_paths: true,
            deadline: params.deadline,
        };
        verify_handoff(ledger, workspace, &declared_params, None, None)?;
        return Ok(Some(json!({})));
    }
    if words.len() != 6 || words[1] != "request" || words[2] != "POST" || words[4] != "--json" {
        return Ok(None);
    }
    let route = &words[3];
    let body_path = &words[5];
    let suffix = match extract_signed_post_suffix(route) {
        Some(s) => s,
        None => return Ok(None),
    };
    if body_path == "-" {
        return Ok(None);
    }
    let (paths, uncertain) =
        resolve_path_candidates(workspace, workspace, std::slice::from_ref(body_path));
    let access = ToolAccess {
        kind: AccessKind::Read,
        paths,
        unknown: uncertain,
    };
    let reply = signed_policy_check(params, access.kind, &access.paths, access.unknown)?;
    let mut temp_state = ledger.state.clone();
    let ack_token = Uuid::new_v4().simple().to_string();
    let out = evaluate_tool_check(&mut temp_state, &access, None, &reply, &ack_token, host)?;
    if out != json!({}) {
        return Ok(Some(out));
    }
    if suffix == "policy/check" {
        return Ok(Some(json!({})));
    }
    let body_file = workspace.join(body_path);
    if uncertain || !fs::canonicalize(&body_file).is_ok_and(|p| p.starts_with(workspace)) {
        return Err(TurnRuntimeError::new(
            "invalid_body_path",
            "handoff JSON needs an exact local file",
        ));
    }
    let mut raw = Vec::new();
    fs::File::open(&body_file)?
        .take(96 * 1024 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > 96 * 1024 {
        return Err(TurnRuntimeError::new(
            "body_too_large",
            "handoff JSON exceeds request size",
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| TurnRuntimeError::new("invalid_body", "handoff JSON is not UTF-8"))?;
    let request = parse_unique_json(text)?;
    let declared_params = PolicyCheckParams {
        binding: params.binding,
        revision: params.revision,
        env_map: params.env_map,
        event_id: params.event_id,
        include_declared_revision_paths: true,
        deadline: params.deadline,
    };
    if suffix.starts_with("workflow/") {
        let artifact = request
            .get("artifact")
            .and_then(Value::as_object)
            .ok_or_else(|| TurnRuntimeError::new("missing_artifact", "missing artifact"))?;
        let head = artifact
            .get("head")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                TurnRuntimeError::new("missing_artifact_head", "artifact missing head")
            })?;
        let base = artifact
            .get("base")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                TurnRuntimeError::new("missing_artifact_base", "artifact missing base")
            })?;
        verify_handoff(ledger, workspace, &declared_params, Some(head), Some(base))?;
    } else {
        let head = request
            .get("artifact_head")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                TurnRuntimeError::new("missing_artifact_head", "missing artifact_head")
            })?;
        verify_handoff(ledger, workspace, &declared_params, Some(head), None)?;
    }
    Ok(Some(json!({})))
}

fn extract_signed_post_suffix(route: &str) -> Option<&str> {
    let rest = route.strip_prefix("/tasks/")?;
    let (_ticket, suffix) = rest.split_once('/')?;
    if suffix == "policy/check" || suffix == "detached-review/submit" {
        return Some(suffix);
    }
    if let Some(mid) = suffix
        .strip_prefix("workflow/attempts/")
        .and_then(|s| s.strip_suffix("/submit"))
        && !mid.is_empty()
        && mid.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(suffix);
    }
    None
}

pub fn handle_path_policy_event(
    event: &Value,
    env_map: &HashMap<String, String>,
    mapping: &HarnessMapping,
) -> RuntimeResult<Value> {
    let managed_role = env_map.contains_key(MANAGED_POLICY_ENV);
    let agy = !managed_role
        && (mapping.harness_id == "agy"
            || env_map.get(HOST_ENV).map(String::as_str) == Some("agy"));
    let event_key = if agy {
        "hookEventName"
    } else {
        "hook_event_name"
    };
    let name = event.get(event_key).and_then(Value::as_str).unwrap_or("");
    let source = if agy {
        None
    } else {
        event.get("source").and_then(Value::as_str)
    };
    let host = if agy { Some("agy") } else { None };
    if name == "SessionStart" && source == Some("startup") && !managed_role {
        return Ok(json!({}));
    }
    let scope = if managed_role {
        managed_scope(env_map, event)?
    } else {
        match ordinary_scope(env_map, event, mapping)? {
            Some(s) => s,
            None => return Ok(json!({})),
        }
    };
    if name == "SessionStart" && source == Some("startup") && managed_role {
        let managed_path = Path::new(env_map.get(MANAGED_POLICY_ENV).unwrap());
        let doc = read_private_json_object(managed_path, MANAGED_LIMIT)?;
        let payload = doc.get("payload").ok_or_else(|| {
            TurnRuntimeError::new("missing_payload", "managed policy missing payload")
        })?;
        initialize_policy_ledger(
            &scope.ledger_path,
            &scope.session,
            &scope.workspace,
            payload,
        )?;
        return Ok(json!({}));
    }
    let is_reset = name == "SessionStart" && matches!(source, Some("compact" | "clear"));
    if !scope.ledger_path.is_file() {
        return Err(TurnRuntimeError::new(
            "missing_ledger",
            "verified path policy startup has not established a session",
        ));
    }
    let mut ledger = PolicyLedger::open(
        &scope.ledger_path,
        &scope.session,
        false,
        is_reset && source == Some("clear"),
    )?;
    if is_reset {
        let tracked: BTreeSet<String> = ledger.state.tracked.iter().cloned().collect();
        if tracked.len() > MAX_PATHS {
            return Err(TurnRuntimeError::new(
                "reset_too_large",
                "path policy reset footprint exceeds its limit",
            ));
        }
        let params = PolicyCheckParams {
            binding: &scope.binding,
            revision: scope.revision,
            env_map,
            event_id: scope.event_id.as_deref(),
            include_declared_revision_paths: true,
            deadline: None,
        };
        let reply = signed_policy_check(&params, AccessKind::Edit, &tracked, false)?;
        let stamp = event
            .get("transcript_path")
            .and_then(Value::as_str)
            .and_then(|tp| fs::metadata(tp).ok())
            .filter(|m| m.is_file())
            .map(|m| {
                let mtime_ns: i64 = m
                    .mtime()
                    .saturating_mul(1_000_000_000)
                    .saturating_add(m.mtime_nsec());
                json!([m.ino(), m.len(), mtime_ns])
            });
        let event_id_key = json!([source, scope.session, event.get("turn_id"), stamp]);
        let res = evaluate_restore(&mut ledger.state, event_id_key, &reply)?;
        if source == Some("clear")
            && let Some(ref act) = scope.activation
        {
            replace_session_pin(act, &scope.session, env_map)?;
        }
        ledger.commit()?;
        return Ok(res);
    }
    if name != "PreToolUse" {
        return Ok(json!({}));
    }

    let inv = extract_tool_invocation(event, mapping);
    let params = PolicyCheckParams {
        binding: &scope.binding,
        revision: scope.revision,
        env_map,
        event_id: scope.event_id.as_deref(),
        include_declared_revision_paths: false,
        deadline: None,
    };
    if let Some(ref call) = inv
        && call.is_shell
        && let Some(ref command) = call.command
    {
        if parse_ack_token(command).is_some() {
            let empty = BTreeSet::new();
            let check = signed_policy_check(&params, AccessKind::Read, &empty, false)?;
            if !check.ready {
                return Err(TurnRuntimeError::new(
                    "policy_not_ready",
                    "signed path policy is not ready",
                ));
            }
            if let Some(out) = evaluate_acknowledge(&mut ledger.state, command, host) {
                ledger.commit()?;
                return Ok(out);
            }
        }
        let words = shell_words(command);
        let binary = tix_binary(env_map)?;
        if is_tix_read(&words, &binary) {
            return Ok(json!({}));
        }
        let at_root = match call.workdir.as_deref() {
            None | Some("") => true,
            Some(wd) => {
                fs::canonicalize(scope.workspace.join(wd)).ok().as_deref()
                    == Some(scope.workspace.as_path())
            }
        };
        if at_root
            && words.first().is_some_and(|w| w == "tix" || w == &binary)
            && let Some(out) = check_signed_tool(&words, &ledger, &scope.workspace, &params, host)?
        {
            return Ok(out);
        }
        if scope.activation.is_some() {
            let py_prefix = "python3 \"$TIXOLOGY_TURN_HOOK\" ";
            let rust_prefix = "tix turn update ";
            let rest = command
                .strip_prefix(py_prefix)
                .or_else(|| command.strip_prefix(rust_prefix));
            if let Some(r) = rest {
                let opts = shell_words(r);
                if opts.first().is_some_and(|op| {
                    matches!(
                        op.as_str(),
                        "prepare-review-handoff" | "prepare-completion" | "prepare-hold-handoff"
                    )
                }) {
                    return Ok(json!({}));
                }
            }
        }
    }

    let Some(access) = native_footprint(event, &scope.workspace, mapping) else {
        return Ok(json!({}));
    };
    let reply = signed_policy_check(&params, access.kind, &access.paths, access.unknown)?;
    let ack_token = Uuid::new_v4().simple().to_string();
    let evt_id = inv.as_ref().and_then(|i| i.tool_use_id.as_deref());
    let output = evaluate_tool_check(&mut ledger.state, &access, evt_id, &reply, &ack_token, host)?;
    ledger.commit()?;
    Ok(output)
}

/// Execute the `path-policy` hook with strict fail-closed semantics:
/// - `agy`: exit 0 with `{"decision":"deny","reason":...}`
/// - `claude` / `codex` / `opencode`: exit 2 with safe stderr message
pub fn run_path_policy_hook(
    stdin_bytes: &[u8],
    env_map: &HashMap<String, String>,
    mapping: &HarnessMapping,
) -> HookResult {
    let agy =
        mapping.harness_id == "agy" || env_map.get(HOST_ENV).map(String::as_str) == Some("agy");
    let fail = || {
        if agy {
            HookResult::agy_deny(POLICY_DENY_MESSAGE)
        } else {
            HookResult::fail(2, POLICY_DENY_MESSAGE)
        }
    };
    if crate::binding::raw_env_has_non_utf8_enforcement() {
        return fail();
    }
    if env_map.get(ACTIVATION_ENV).is_none_or(String::is_empty)
        && !env_map.contains_key(MANAGED_POLICY_ENV)
    {
        return HookResult::ok_empty();
    }
    if stdin_bytes.len() > MAX_EVENT_BYTES {
        return fail();
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(text) = std::str::from_utf8(stdin_bytes) else {
            return fail();
        };
        let Ok(event) = parse_unique_json(text) else {
            return fail();
        };
        match handle_path_policy_event(&event, env_map, mapping) {
            Ok(value) => HookResult::ok_json(value),
            Err(_) => fail(),
        }
    })) {
        Ok(res) => res,
        Err(_) => fail(),
    }
}
