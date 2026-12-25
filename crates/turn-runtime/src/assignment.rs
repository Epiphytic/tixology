//! Authorize registered host hooks for one supervised launch and lease.

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::execution_brief::is_lower_hex_64;
use uuid::Uuid;

use crate::{
    RuntimeResult, TurnRuntimeError,
    binding::{
        TurnBinding, identity_selection, process_start, read_binding, recovery_deadline,
        recovery_env, tix_binary, under_host,
    },
    fs_private::{hardlink_no_replace, read_private_json_object, write_private_exclusive},
    intake::{
        CONTEXT_ENV, DIGEST_ENV, HOST_ENV, RESUME_ENV, execution_content, require_startup,
        session_id, session_receipt,
    },
};

pub const ACTIVATION_ENV: &str = "TIXOLOGY_HOOK_ACTIVATION";
pub const SESSION_CAPABILITY_ENV: &str = "TIXOLOGY_MEMORY_SESSION";
pub const ATTEMPT_ENV: &str = "TIXOLOGY_AUTHORIZED_ATTEMPT";
pub const ASSIGNED_HOOK_FLAG: &str = "--assigned-hook";
pub const ACTIVATION_LIMIT: usize = 16 * 1024;
pub const SIGNER_SELECTORS: &[&str] = &[
    "TIXOLOGY_PROFILE",
    "TIXOLOGY_IDENTITY_FILE",
    "TIXOLOGY_TURN_WORKSPACE",
    "TIXOLOGY_TURN_WORKSPACE_PIN",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowAuthority {
    pub role: String,
    pub workflow_digest: String,
    pub lease_generation: u64,
    pub lease_event_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryProof {
    pub attempt: String,
    pub binding: TurnBinding,
    pub revision: u64,
    pub workflow: Option<WorkflowAuthority>,
}

pub fn logical_session_selector(env_map: &HashMap<String, String>) -> Option<String> {
    let supplied = env_map.get(SESSION_CAPABILITY_ENV)?;
    if is_lower_hex_64(supplied) {
        let bytes = hex::decode(supplied).ok()?;
        Some(hex::encode(Sha256::digest(bytes)))
    } else {
        None
    }
}

pub fn workflow_authority(snapshot: &Value) -> RuntimeResult<Option<WorkflowAuthority>> {
    let Some(val) = snapshot.get("assignment") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val.as_object().ok_or_else(|| {
        TurnRuntimeError::new("invalid_workflow", "invalid workflow role authority")
    })?;
    let role = obj
        .get("role")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TurnRuntimeError::new("invalid_workflow", "invalid workflow role authority")
        })?;
    let digest = obj
        .get("workflow_digest")
        .and_then(Value::as_str)
        .filter(|s| is_lower_hex_64(s))
        .ok_or_else(|| {
            TurnRuntimeError::new("invalid_workflow", "invalid workflow role authority")
        })?;
    let generation = obj
        .get("lease_generation")
        .and_then(Value::as_u64)
        .filter(|&g| g >= 1)
        .ok_or_else(|| {
            TurnRuntimeError::new("invalid_workflow", "invalid workflow role authority")
        })?;
    let event = obj
        .get("lease_event_id")
        .and_then(Value::as_str)
        .filter(|s| is_lower_hex_64(s))
        .ok_or_else(|| {
            TurnRuntimeError::new("invalid_workflow", "invalid workflow role authority")
        })?;
    Ok(Some(WorkflowAuthority {
        role: role.to_string(),
        workflow_digest: digest.to_string(),
        lease_generation: generation,
        lease_event_id: event.to_string(),
    }))
}

pub fn verify_workflow(
    current: &Value,
    expected: &WorkflowAuthority,
    revision: u64,
) -> RuntimeResult<()> {
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    let ok = current.get("work_revision").and_then(Value::as_u64) == Some(revision)
        && current
            .get("workflow")
            .and_then(Value::as_object)
            .and_then(|w| w.get("digest"))
            .and_then(Value::as_str)
            == Some(expected.workflow_digest.as_str())
        && current
            .get("steps")
            .and_then(Value::as_array)
            .is_some_and(|steps| {
                steps.iter().any(|step| {
                    step.get("role").and_then(Value::as_str) == Some(expected.role.as_str())
                        && step.get("lease_generation").and_then(Value::as_u64)
                            == Some(expected.lease_generation)
                        && step.get("lease_event_id").and_then(Value::as_str)
                            == Some(expected.lease_event_id.as_str())
                        && step.get("route").is_some_and(|r| !r.is_null() && r != "")
                        && step.get("unavailable").is_none_or(Value::is_null)
                        && step
                            .get("lease_expires_at")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            > now_us
                })
            });
    if !ok {
        return Err(TurnRuntimeError::new(
            "stale_workflow_role",
            "signed workflow role no longer matches assignment",
        ));
    }
    Ok(())
}

pub fn prepare_activation(
    env_map: &HashMap<String, String>,
    binding: &TurnBinding,
) -> RuntimeResult<(PathBuf, Value)> {
    if !binding.has_hex_generation() {
        return Err(TurnRuntimeError::new(
            "missing_generation",
            "managed hook activation requires a generation-bound claim. Upgrade the CLI and start a new launch",
        ));
    }
    let context_str = env_map
        .get(CONTEXT_ENV)
        .ok_or_else(|| TurnRuntimeError::new("missing_context", "missing claim context"))?;
    let context_path = Path::new(context_str);
    let raw = fs::read(context_path)?;
    let snapshot: Value = serde_json::from_slice(&raw)?;
    let revision = snapshot
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|&r| r >= 1)
        .ok_or_else(|| {
            TurnRuntimeError::new(
                "assignment_mismatch",
                "assignment differs from verified intake",
            )
        })?;
    if snapshot
        .get("task")
        .and_then(Value::as_object)
        .and_then(|t| t.get("id"))
        .and_then(Value::as_str)
        != Some(binding.ticket.as_str())
    {
        return Err(TurnRuntimeError::new(
            "assignment_mismatch",
            "assignment differs from verified intake",
        ));
    }
    let role = workflow_authority(&snapshot)?;
    let binding_str = env_map
        .get("TIXOLOGY_TURN_BINDING")
        .ok_or_else(|| TurnRuntimeError::new("missing_binding", "missing TIXOLOGY_TURN_BINDING"))?;
    let binding_path = PathBuf::from(binding_str);
    let host = env_map
        .get(HOST_ENV)
        .ok_or_else(|| TurnRuntimeError::new("missing_host", "missing TIXOLOGY_INTAKE_HOST"))?;
    let digest = env_map.get(DIGEST_ENV).ok_or_else(|| {
        TurnRuntimeError::new("missing_digest", "missing TIXOLOGY_INTAKE_SNAPSHOT")
    })?;
    let attempt = Uuid::new_v4().simple().to_string();
    let workspace = fs::canonicalize(std::env::current_dir()?)?
        .to_string_lossy()
        .into_owned();
    let binary = tix_binary(env_map)?;
    let mut selectors = serde_json::Map::new();
    for key in SIGNER_SELECTORS {
        selectors.insert(
            (*key).to_string(),
            match env_map.get(*key) {
                Some(v) => json!(v),
                None => Value::Null,
            },
        );
    }
    let selection = identity_selection(Some(&binding.project), env_map, None)?;
    let mut receipt = json!({
        "attempt": attempt,
        "binding": binding.full_value(),
        "binding_path": binding_str,
        "context": context_str,
        "context_sha256": hex::encode(Sha256::digest(&raw)),
        "revision": revision,
        "workflow": role,
        "host": host,
        "intake_snapshot": digest,
        "resume": env_map.get(RESUME_ENV).cloned().unwrap_or_default(),
        "workspace": workspace,
        "binary": binary,
        "signer_selectors": Value::Object(selectors),
        "selection": selection,
    });
    if snapshot.get("execution_brief").is_some() {
        execution_content(&snapshot, binding)?;
        if role.is_none() {
            receipt["brief_startup"] = json!(true);
        }
        let path_check = snapshot
            .get("execution_brief")
            .and_then(|b| b.get("payload"))
            .and_then(|p| p.get("policy"))
            .and_then(|p| p.get("path_check"))
            .and_then(Value::as_str);
        if path_check == Some("path-policy-v1") {
            if !matches!(host.as_str(), "claude" | "codex" | "agy") {
                return Err(TurnRuntimeError::new(
                    "unsupported_host",
                    "this assigned host cannot enforce signed path policy; use Codex, Claude Code, or Antigravity",
                ));
            }
            receipt["path_policy"] = json!(true);
        }
    }
    if matches!(host.as_str(), "codex" | "claude")
        && let Some(selector) = logical_session_selector(env_map)
    {
        receipt["notification_selector"] = json!(selector);
    }
    let target = binding_path.with_file_name(format!("activation-{attempt}.json"));
    Ok((target, receipt))
}

pub fn publish_activation(
    path: &Path,
    receipt: &Value,
    pid: u32,
    process_start_id: &str,
) -> RuntimeResult<()> {
    let mut obj = receipt.as_object().cloned().ok_or_else(|| {
        TurnRuntimeError::new("invalid_receipt", "activation receipt must be an object")
    })?;
    obj.insert("pid".to_string(), json!(pid));
    obj.insert("process_start".to_string(), json!(process_start_id));
    let bytes = serde_json::to_vec(&Value::Object(obj))?;
    write_private_exclusive(path, &bytes)
}

pub fn event_workspace(
    event: &Value,
    env_map: &HashMap<String, String>,
) -> RuntimeResult<Option<PathBuf>> {
    if env_map.get(HOST_ENV).map(String::as_str) != Some("agy") {
        return Ok(None);
    }
    let Some(obj) = event.as_object() else {
        return Ok(None);
    };
    let Some(cwd_val) = obj.get("cwd") else {
        return Ok(None);
    };
    let cwd_str = cwd_val.as_str().ok_or_else(|| {
        TurnRuntimeError::new(
            "invalid_cwd",
            "Antigravity hook event requires an absolute cwd",
        )
    })?;
    let path = PathBuf::from(cwd_str);
    if !path.is_absolute() {
        return Err(TurnRuntimeError::new(
            "invalid_cwd",
            "Antigravity hook event requires an absolute cwd",
        ));
    }
    Ok(Some(path))
}

pub fn load_activation(
    env_map: &HashMap<String, String>,
    current_host: bool,
    workspace: Option<&Path>,
) -> RuntimeResult<Option<Value>> {
    let Some(path_str) = env_map.get(ACTIVATION_ENV) else {
        return Ok(None);
    };
    if path_str.is_empty() {
        return Ok(None);
    }
    let activation = read_private_json_object(Path::new(path_str), ACTIVATION_LIMIT)?;
    let ws_canon = match workspace {
        Some(p) => fs::canonicalize(p)?,
        None => fs::canonicalize(std::env::current_dir()?)?,
    }
    .to_string_lossy()
    .into_owned();
    let binary = tix_binary(env_map)?;
    let mut expected_selectors = serde_json::Map::new();
    for key in SIGNER_SELECTORS {
        expected_selectors.insert(
            (*key).to_string(),
            match env_map.get(*key) {
                Some(v) => json!(v),
                None => Value::Null,
            },
        );
    }
    let checks = [
        (
            "binding_path",
            env_map.get("TIXOLOGY_TURN_BINDING").map(String::as_str),
        ),
        ("context", env_map.get(CONTEXT_ENV).map(String::as_str)),
        ("host", env_map.get(HOST_ENV).map(String::as_str)),
        (
            "intake_snapshot",
            env_map.get(DIGEST_ENV).map(String::as_str),
        ),
        (
            "resume",
            Some(env_map.get(RESUME_ENV).map(String::as_str).unwrap_or("")),
        ),
        ("workspace", Some(ws_canon.as_str())),
        ("binary", Some(binary.as_str())),
    ];
    for (k, expected) in checks {
        if activation.get(k).and_then(Value::as_str) != expected {
            return Err(TurnRuntimeError::new(
                "selector_mismatch",
                "assignment selectors or workspace changed",
            ));
        }
    }
    if activation.get("signer_selectors") != Some(&Value::Object(expected_selectors)) {
        return Err(TurnRuntimeError::new(
            "selector_mismatch",
            "assignment selectors or workspace changed",
        ));
    }
    let target_pid = activation
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| {
            TurnRuntimeError::new(
                "host_mismatch",
                "assignment does not belong to this host process",
            )
        })?;
    let expected_birth = activation
        .get("process_start")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TurnRuntimeError::new(
                "host_mismatch",
                "assignment does not belong to this host process",
            )
        })?;
    if current_host {
        if target_pid != std::process::id()
            || process_start(std::process::id()).as_deref() != Some(expected_birth)
        {
            return Err(TurnRuntimeError::new(
                "host_mismatch",
                "assignment does not belong to this host process",
            ));
        }
    } else if !under_host(target_pid, expected_birth)? {
        return Err(TurnRuntimeError::new(
            "host_mismatch",
            "assignment does not belong to this host process",
        ));
    }
    Ok(Some(activation))
}

pub fn session_pin(activation_path: &Path) -> PathBuf {
    activation_path.with_extension("session.json")
}

pub fn pin_session(pin_path: &Path, session: &str) -> RuntimeResult<bool> {
    let bytes = serde_json::to_vec(&json!({ "session": session }))?;
    if hardlink_no_replace(pin_path, &bytes)? {
        return Ok(true);
    }
    let existing = read_private_json_object(pin_path, ACTIVATION_LIMIT)?;
    if existing.get("session").and_then(Value::as_str) != Some(session) {
        return Err(TurnRuntimeError::new(
            "session_mismatch",
            "hook session differs from the authorized assignment",
        ));
    }
    Ok(false)
}

pub fn binding_from_activation(activation: &Value) -> RuntimeResult<TurnBinding> {
    let val = activation
        .get("binding")
        .ok_or_else(|| TurnRuntimeError::new("invalid_activation", "activation missing binding"))?;
    Ok(serde_json::from_value(val.clone())?)
}

pub fn delivery_proof(activation: &Value) -> RuntimeResult<DeliveryProof> {
    let attempt = activation
        .get("attempt")
        .and_then(Value::as_str)
        .ok_or_else(|| TurnRuntimeError::new("invalid_activation", "activation missing attempt"))?
        .to_string();
    let binding = binding_from_activation(activation)?;
    let revision = activation
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            TurnRuntimeError::new("invalid_activation", "activation missing revision")
        })?;
    let workflow = match activation.get("workflow") {
        Some(v) if !v.is_null() => Some(serde_json::from_value(v.clone())?),
        _ => None,
    };
    Ok(DeliveryProof {
        attempt,
        binding,
        revision,
        workflow,
    })
}

pub fn validate_local(
    activation: &Value,
    event: &Value,
    env_map: &HashMap<String, String>,
    mapping: &HarnessMapping,
    allow_open: bool,
    policy_reset: bool,
    allow_subagent: bool,
) -> RuntimeResult<(String, bool)> {
    let host = activation
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let event_key = if host == "agy" {
        "hookEventName"
    } else {
        mapping.event_field.as_str()
    };
    let session_key = if host == "agy" {
        "conversationId"
    } else {
        "session_id"
    };
    let mut session = event
        .get(session_key)
        .and_then(Value::as_str)
        .filter(|s| session_id(s))
        .ok_or_else(|| TurnRuntimeError::new("invalid_session", "invalid assignment session"))?
        .to_string();
    if host == "agy"
        && let Some(root_val) = event.get("rootConversationId")
    {
        let root_str = root_val.as_str().filter(|s| session_id(s)).ok_or_else(|| {
            TurnRuntimeError::new("invalid_session", "invalid assignment session")
        })?;
        if root_str != session {
            if !allow_subagent
                || event.get(event_key).and_then(Value::as_str) == Some("SessionStart")
            {
                return Err(TurnRuntimeError::new(
                    "session_mismatch",
                    "hook session differs from the authorized assignment",
                ));
            }
            session = root_str.to_string();
        }
    }
    if let Some(cwd_val) = event.get("cwd") {
        let cwd_str = cwd_val.as_str().ok_or_else(|| {
            TurnRuntimeError::new(
                "workspace_mismatch",
                "hook event differs from the assigned workspace",
            )
        })?;
        let cwd_path = Path::new(cwd_str);
        if !cwd_path.is_absolute()
            || fs::canonicalize(cwd_path)?.to_string_lossy()
                != activation
                    .get("workspace")
                    .and_then(Value::as_str)
                    .unwrap_or("")
        {
            return Err(TurnRuntimeError::new(
                "workspace_mismatch",
                "hook event differs from the assigned workspace",
            ));
        }
    }
    let binding_path = Path::new(
        activation
            .get("binding_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let binding = read_binding(binding_path, true)?;
    let expected_binding = binding_from_activation(activation)?;
    let ticket_ok = !binding.ticket.is_empty()
        && binding.ticket.len() <= 128
        && binding
            .ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if binding != expected_binding || !ticket_ok {
        return Err(TurnRuntimeError::new(
            "binding_changed",
            "assignment binding or generation changed",
        ));
    }
    let context_path = Path::new(
        activation
            .get("context")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let raw = fs::read(context_path)?;
    if hex::encode(Sha256::digest(&raw))
        != activation
            .get("context_sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
    {
        return Err(TurnRuntimeError::new(
            "intake_changed",
            "assignment intake changed",
        ));
    }
    let snapshot: Value = serde_json::from_slice(&raw)?;
    let expected_rev = activation.get("revision").and_then(Value::as_u64);
    let expected_wf: Option<WorkflowAuthority> = match activation.get("workflow") {
        Some(v) if !v.is_null() => Some(serde_json::from_value(v.clone())?),
        _ => None,
    };
    if snapshot.get("revision").and_then(Value::as_u64) != expected_rev
        || workflow_authority(&snapshot)? != expected_wf
    {
        return Err(TurnRuntimeError::new(
            "revision_changed",
            "assignment revision or role changed",
        ));
    }
    let event_name = event.get(event_key).and_then(Value::as_str);
    let source = event.get("source").and_then(Value::as_str);
    let resume = activation
        .get("resume")
        .and_then(Value::as_str)
        .unwrap_or("");
    let opening = allow_open && event_name == Some("SessionStart");
    let is_new = opening && (host == "agy" || source == Some("startup")) && resume.is_empty();
    let is_resumed = opening && resume == session && (host == "agy" || source == Some("resume"));
    if opening && !(is_new || is_resumed) {
        return Err(TurnRuntimeError::new(
            "unsupported_reset",
            "unsupported assigned session reset. Start a new assigned launch",
        ));
    }
    let pin_path = session_pin(Path::new(
        env_map
            .get(ACTIVATION_ENV)
            .map(String::as_str)
            .unwrap_or(""),
    ));
    match read_private_json_object(&pin_path, ACTIVATION_LIMIT) {
        Ok(pin_doc) => {
            if pin_doc.get("session").and_then(Value::as_str) != Some(session.as_str())
                && !policy_reset
            {
                return Err(TurnRuntimeError::new(
                    "session_mismatch",
                    "hook session differs from the authorized assignment",
                ));
            }
        }
        Err(_) if !pin_path.exists() => {
            if !(is_new || is_resumed) {
                return Err(TurnRuntimeError::new(
                    "missing_startup",
                    "assignment startup has not established a session",
                ));
            }
        }
        Err(err) => return Err(err),
    }
    if is_resumed {
        let prev = read_private_json_object(&session_receipt(binding_path), ACTIVATION_LIMIT)?;
        if prev.get("host").and_then(Value::as_str) != Some(host)
            || prev.get("session").and_then(Value::as_str) != Some(session.as_str())
            || prev.get("digest") != activation.get("intake_snapshot")
            || prev.get("binding") != Some(&binding.core_value())
        {
            return Err(TurnRuntimeError::new(
                "resume_mismatch",
                "resume receipt differs from this assignment",
            ));
        }
    }
    Ok((session, opening))
}

pub fn signed_read(
    proof: &DeliveryProof,
    env_map: &HashMap<String, String>,
    deadline: Instant,
    args: &[&str],
    body: Option<&Value>,
) -> RuntimeResult<Value> {
    let binary = tix_binary(env_map)?;
    let origin = proof
        .binding
        .origin
        .as_deref()
        .ok_or_else(|| TurnRuntimeError::new("missing_origin", "binding missing origin"))?;
    let (cmd_env, _rem) = recovery_env(deadline, env_map)?;
    let mut cmd = Command::new(&binary);
    cmd.args(["--origin", origin, "--project", &proof.binding.project])
        .args(args)
        .envs(&cmd_env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if body.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    if let Some(payload) = body
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(serde_json::to_string(payload)?.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(TurnRuntimeError::new(
            "signed_read_failed",
            "signed read failed",
        ));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub fn verify_current(
    proof: &DeliveryProof,
    binding_path: &Path,
    env_map: &HashMap<String, String>,
    deadline: Instant,
    brief_startup: bool,
) -> RuntimeResult<()> {
    let verify_gen = || -> RuntimeResult<()> {
        let status = signed_read(
            proof,
            env_map,
            deadline,
            &["status", &proof.binding.ticket],
            None,
        )?;
        let obj = status.as_object().ok_or_else(|| {
            TurnRuntimeError::new("invalid_status", "invalid signed assignment status")
        })?;
        if !obj.get("status").is_some_and(Value::is_string) {
            return Err(TurnRuntimeError::new(
                "invalid_status",
                "invalid signed assignment status",
            ));
        }
        if obj.get("id").and_then(Value::as_str) != Some(proof.binding.ticket.as_str())
            || obj.get("status").and_then(Value::as_str) != Some("claimed")
            || obj.get("claimant").and_then(Value::as_str) != proof.binding.signer.as_deref()
            || obj.get("generation").and_then(Value::as_str) != proof.binding.generation.as_deref()
        {
            return Err(TurnRuntimeError::new(
                "stale_assignment",
                "assignment generation is no longer current",
            ));
        }
        Ok(())
    };

    verify_gen()?;
    if !brief_startup {
        let route = format!("/tasks/{}/context/linked", proof.binding.ticket);
        let ctx = signed_read(proof, env_map, deadline, &["request", "GET", &route], None)?;
        let obj = ctx.as_object().ok_or_else(|| {
            TurnRuntimeError::new(
                "stale_assignment",
                "signed work revision no longer matches assignment",
            )
        })?;
        if obj.get("project").and_then(Value::as_str) != Some(proof.binding.project.as_str())
            || obj.get("revision").and_then(Value::as_u64) != Some(proof.revision)
            || !obj.get("pending_revision").is_some_and(Value::is_null)
        {
            return Err(TurnRuntimeError::new(
                "stale_assignment",
                "signed work revision no longer matches assignment",
            ));
        }
        if let Some(ref wf) = proof.workflow {
            let wf_status = signed_read(
                proof,
                env_map,
                deadline,
                &["workflow", "status", &proof.binding.ticket],
                None,
            )?;
            verify_workflow(&wf_status, wf, proof.revision)?;
        }
        verify_gen()?;
    }
    if read_binding(binding_path, true)? != proof.binding {
        return Err(TurnRuntimeError::new(
            "stale_assignment",
            "assignment generation is no longer current",
        ));
    }
    Ok(())
}

pub fn authorize(
    activation: &Value,
    event: &Value,
    env_map: &mut HashMap<String, String>,
    mapping: &HarnessMapping,
    deadline: Option<Instant>,
    brief_startup: bool,
    brief_prompt: bool,
) -> RuntimeResult<TurnBinding> {
    let (session, opening) =
        validate_local(activation, event, env_map, mapping, true, false, false)?;
    let proof = delivery_proof(activation)?;
    let verified_brief = activation.get("brief_startup").and_then(Value::as_bool) == Some(true);
    let binding_path = Path::new(
        activation
            .get("binding_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    if brief_prompt && verified_brief {
        require_startup(env_map)?;
    } else {
        let dl = match deadline {
            Some(d) => d.min(recovery_deadline(3000, env_map)),
            None => recovery_deadline(3000, env_map),
        };
        verify_current(
            &proof,
            binding_path,
            env_map,
            dl,
            verified_brief && opening && brief_startup,
        )?;
    }
    env_map.insert(ATTEMPT_ENV.to_string(), proof.attempt.clone());
    env_map.insert("TIXOLOGY_TRACE_RUN_ID".to_string(), proof.attempt.clone());
    if opening
        && let Some(act_path) = env_map.get(ACTIVATION_ENV).cloned()
        && pin_session(&session_pin(Path::new(&act_path)), &session)?
    {
        eprintln!(
            "{}",
            json!({
                "event": "assignment_authorized",
                "attempt": proof.attempt,
            })
        );
    }
    Ok(proof.binding)
}
