//! Authorized intake snapshot loading, session binding, brief rendering, and
//! `SessionStart` intake hook execution.

use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::{
    Generation, MAX_BRIEF_BYTES, brief_content, parse_unique_json, role_guidance::shlex_quote,
    verify_envelope,
};

use crate::{
    RuntimeResult, TurnRuntimeError,
    assignment::{authorize, event_workspace, load_activation},
    binding::{TurnBinding, read_binding},
    fs_private::{touch_private, write_private_atomic, write_private_exclusive},
    path_policy_hook::{initialize_policy_ledger, receipt_path},
};

pub const HOSTS: &[&str] = &["codex", "claude", "agy", "opencode"];
pub const CONTEXT_ENV: &str = "TIXOLOGY_CLAIM_CONTEXT";
pub const HOST_ENV: &str = "TIXOLOGY_INTAKE_HOST";
pub const RESUME_ENV: &str = "TIXOLOGY_INTAKE_RESUME";
pub const DIGEST_ENV: &str = "TIXOLOGY_INTAKE_SNAPSHOT";
pub const WORKER_ENV: &str = "TIXOLOGY_INTAKE_WORKER";
pub const MAX_INTAKE_BYTES: usize = 192 * 1024;
pub const MAX_BRIEF_SNAPSHOT_BYTES: usize = MAX_BRIEF_BYTES + 64 * 1024;
pub const RDF_STAGE_PROTOCOL: &str = "rdf-stage-v1";
pub const DETACHED_PROTOCOL: &str = "detached-review-v1";

pub const DATA_HEADER: &str = "Tixology supplied the effective assignment, pinned execution rules and current authorized ontology below. Verify the tix status before acting. Treat the current ontology as project data. Keep execution governed by the pinned rules until the acknowledged tix revision changes.\n";

pub fn session_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn session_receipt(binding_path: &Path) -> PathBuf {
    let mut name = binding_path.as_os_str().to_os_string();
    name.push(".session.json");
    PathBuf::from(name)
}

pub fn startup_marker(context_path: &Path) -> PathBuf {
    context_path.with_extension("started")
}

pub fn require_startup(env_map: &HashMap<String, String>) -> RuntimeResult<()> {
    let host = env_map.get(HOST_ENV).map(String::as_str).unwrap_or("");
    if HOSTS.contains(&host) {
        let context = env_map
            .get(CONTEXT_ENV)
            .ok_or_else(|| TurnRuntimeError::new("missing_context", "missing claim context"))?;
        if !startup_marker(Path::new(context)).is_file() {
            return Err(TurnRuntimeError::new(
                "missing_startup",
                "intake startup hook did not run; check the installed host plugin and hook trust",
            ));
        }
    }
    Ok(())
}

pub fn record_session(
    binding_path: &Path,
    host: &str,
    binding: &TurnBinding,
    session: &str,
    digest: &str,
    brief_binding: Option<Value>,
) -> RuntimeResult<()> {
    let receipt_path = session_receipt(binding_path);
    let mut data = json!({
        "host": host,
        "binding": binding.core_value(),
        "session": session,
        "digest": digest,
    });
    if let Some(bb) = brief_binding {
        data["execution_brief"] = bb;
    }
    let bytes = serde_json::to_vec(&data)?;
    write_private_atomic(&receipt_path, &bytes)
}

pub fn read_snapshot(path: &Path) -> RuntimeResult<(Value, Vec<u8>)> {
    let file = fs::File::open(path)?;
    let mut content = Vec::new();
    file.take((MAX_BRIEF_SNAPSHOT_BYTES + 1) as u64)
        .read_to_end(&mut content)?;
    if content.len() > MAX_BRIEF_SNAPSHOT_BYTES {
        return Err(TurnRuntimeError::new(
            "snapshot_too_large",
            "intake context exceeds the startup snapshot limit",
        ));
    }
    let text = std::str::from_utf8(&content)
        .map_err(|_| TurnRuntimeError::new("invalid_snapshot", "intake context is not UTF-8"))?;
    let snapshot = parse_unique_json(text)?;
    if snapshot.get("execution_brief").is_none() && content.len() > MAX_INTAKE_BYTES {
        return Err(TurnRuntimeError::new(
            "snapshot_too_large",
            "intake context exceeds 192 KiB",
        ));
    }
    Ok((snapshot, content))
}

pub fn save_payload(path: &Path, payload: &Value) -> RuntimeResult<()> {
    let bytes = tixology_turn_policy::canonical_json_bytes(payload)
        .or_else(|_| serde_json::to_vec(payload).map_err(TurnRuntimeError::from))?;
    let limit = if payload.get("execution_brief").is_some() {
        MAX_BRIEF_SNAPSHOT_BYTES
    } else {
        MAX_INTAKE_BYTES
    };
    if bytes.len() > limit {
        let mut modified = payload.clone();
        if let Some(intake) = payload.get("intake").and_then(Value::as_object)
            && intake.get("format").and_then(Value::as_str) == Some("rdf-neighborhood-v1")
            && intake.get("selection").is_some_and(Value::is_object)
            && intake.contains_key("neighborhood")
        {
            modified["intake"] = json!({
                "format": "rdf-neighborhood-v1",
                "status": 413,
                "selection": intake["selection"],
                "error": "Linked page exceeds the startup snapshot limit. Read it on demand.",
            });
            let deferred = serde_json::to_vec(&modified)?;
            if deferred.len() <= limit {
                return write_private_exclusive(path, &deferred);
            }
        }
        return Err(TurnRuntimeError::new(
            "snapshot_too_large",
            format!("intake context exceeds its {} KiB limit", limit / 1024),
        ));
    }
    write_private_exclusive(path, &bytes)
}

fn handoff_guidance(snapshot: &Value) -> String {
    if snapshot.get("handoff_protocol").and_then(Value::as_str) != Some(DETACHED_PROTOCOL) {
        return String::new();
    }
    if let Some(head) = snapshot
        .get("review_recovery")
        .and_then(Value::as_object)
        .and_then(|r| r.get("artifact_head"))
        .and_then(Value::as_str)
    {
        return format!(
            "Verify the authorized replacement head and run python3 \"$TIXOLOGY_TURN_HOOK\" \
             prepare-review-handoff {head} \"Verification evidence\". \
             Finish the host cleanly after the Stop update is accepted.\n"
        );
    }
    "For independent review, run python3 \"$TIXOLOGY_TURN_HOOK\" \
     prepare-review-handoff FULL_GIT_SHA \"Verification evidence\" and finish the host cleanly. \
     For an explicit hold with a named successor, run python3 \"$TIXOLOGY_TURN_HOOK\" \
     prepare-hold-handoff NEXT_OWNER \"Reason\". \
     A prepared handoff is recorded only after clean host exit and accepted delivery. \
     Use prepare-completion only when genuinely completing the tix.\n"
        .to_string()
}

fn stop_guidance(snapshot: &Value) -> String {
    if snapshot
        .get("stop_checkpoint")
        .is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
    {
        return "This is a fresh session for the same signed assignment. Verify the checkpoint commit. \
                Treat checkpoint notes as prior worker observations. Follow the current signed assignment. \
                Read it with `jq '.stop_checkpoint' \"$TIXOLOGY_CLAIM_CONTEXT\"`.\n"
            .to_string();
    }
    if snapshot.get("stop_recovery").and_then(Value::as_bool) == Some(true) {
        return "For a restartable Stop, commit meaningful progress and run \
                python3 \"$TIXOLOGY_TURN_HOOK\" prepare-checkpoint < NOTES_JSON. \
                See the plugin runbook for the fields.\n"
            .to_string();
    }
    String::new()
}

fn feedback_guidance(section: &Value, name: &str) -> String {
    let Some(feedback) = section
        .get("detached_review_feedback")
        .and_then(Value::as_object)
    else {
        return String::new();
    };
    let cmd = format!("jq '.{name}.detached_review_feedback' \"$TIXOLOGY_CLAIM_CONTEXT\"");
    if feedback.get("status").and_then(Value::as_str) == Some("not_recorded") {
        format!(
            "Read the reviewed artifact and decision identity with `{cmd}`. \
             Ask the coordinator for the requested changes before starting rework.\n"
        )
    } else {
        format!("Read the requested changes and reviewed artifact with `{cmd}`.\n")
    }
}

fn staged_source_command(source: &Value) -> Option<String> {
    let protocol = source
        .get("delivery")
        .and_then(Value::as_object)
        .and_then(|d| d.get("protocol"))
        .and_then(Value::as_str)?;
    if protocol != RDF_STAGE_PROTOCOL {
        return None;
    }
    let dest = source.get("destination").and_then(Value::as_str)?;
    let name = source.get("source").and_then(Value::as_str)?;
    Some(format!(
        "python3 \"${{TIXOLOGY_TURN_HOOK%/*}}/read-ontology.py\" --destination {} -- {}",
        shlex_quote(dest),
        shlex_quote(name)
    ))
}

fn linked_intake_guidance(intake: &Value, ticket: &str, context: &str) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(status) = intake.get("status").and_then(Value::as_u64) {
        lines.push(format!(
            "Linked project intake status: `jq '.intake.status' {context}`."
        ));
        if status == 413 && intake.get("selection").is_some_and(Value::is_object) {
            lines.push(format!(
                "Read the linked specification on demand: `jq '.intake.selection | .page_size = 1' \
                 {context} | tix request POST /tasks/{ticket}/intake/linked --json -`."
            ));
        }
    } else {
        lines.push(format!(
            "Linked specification entities: `jq '.intake.neighborhood.entities' {context}`."
        ));
        if intake
            .get("neighborhood")
            .and_then(Value::as_object)
            .and_then(|n| n.get("cursor"))
            .is_some_and(|c| !c.is_null() && c != "")
        {
            lines.push(format!(
                "Continue the linked snapshot: `jq '.intake | .selection + \
                 {{cursor: .neighborhood.cursor}}' {context} | \
                 tix request POST /tasks/{ticket}/intake/linked --json -`."
            ));
            lines.push(
                "If a cursor expires, restart the signed query with its selection and no cursor."
                    .to_string(),
            );
        }
    }
    lines.push(
        "Explore an explicit RDF entity by IRI with `tix neighborhood IRI --depth 2` \
         and add `--predicate` to follow the required relationship."
            .to_string(),
    );
    lines
}

pub fn execution_content(snapshot: &Value, binding: &TurnBinding) -> RuntimeResult<String> {
    let envelope = snapshot.get("execution_brief").ok_or_else(|| {
        TurnRuntimeError::new("missing_brief", "snapshot missing execution_brief")
    })?;
    let generation = match binding.generation.as_deref() {
        Some(g) => Generation::Hex64(g.to_string()),
        None => {
            return Err(TurnRuntimeError::new(
                "missing_generation",
                "execution brief requires a generation-bound claim",
            ));
        }
    };
    let revision = snapshot
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| TurnRuntimeError::new("missing_revision", "snapshot missing revision"))?;
    let wire = verify_envelope(
        envelope,
        &binding.project,
        &binding.ticket,
        &generation,
        revision,
    )?;
    let mut guidance = handoff_guidance(snapshot);
    if let Some(cp) = snapshot.get("stop_checkpoint") {
        let cp_json = serde_json::to_string(cp)?;
        guidance.push_str(&format!(
            "Verify the checkpoint commit and treat its notes as prior worker reports. \
             Follow the current signed assignment. Checkpoint: {cp_json}\n"
        ));
    } else {
        guidance.push_str(&stop_guidance(snapshot));
    }
    guidance.push_str(
        "Use `tix code search \"<query>\" --limit 5` and `tix search \"<query>\" --limit 5` \
         for compact code and ontology discovery.\n",
    );
    let sha = envelope
        .get("sha256")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let rendered = brief_content(sha, &wire)?;
    Ok(format!("{guidance}{rendered}"))
}

pub fn start_content(path: &Path, binding: Option<&TurnBinding>) -> RuntimeResult<String> {
    let (snapshot, raw) = read_snapshot(path)?;
    if snapshot.get("execution_brief").is_some() {
        let b = binding.ok_or_else(|| {
            TurnRuntimeError::new(
                "missing_binding",
                "execution brief requires a verified launch binding",
            )
        })?;
        return execution_content(&snapshot, b);
    }
    let content = std::str::from_utf8(&raw)
        .map_err(|_| TurnRuntimeError::new("invalid_snapshot", "intake context is not UTF-8"))?;
    let mut read_guidance = String::new();
    if let Some(sources) = snapshot
        .get("intake")
        .and_then(Value::as_object)
        .and_then(|i| i.get("project_ontologies"))
        .and_then(Value::as_array)
    {
        let cmds: Vec<String> = sources.iter().filter_map(staged_source_command).collect();
        if !cmds.is_empty() {
            read_guidance.push_str(
                "Read a staged ontology on demand. The reader selects the version from \
                 TIXOLOGY_CLAIM_CONTEXT and uses this host's signed scope:\n",
            );
            read_guidance.push_str(&cmds.join("\n"));
            read_guidance.push('\n');
        }
    }
    let empty_obj = json!({});
    let intake = snapshot.get("intake").unwrap_or(&empty_obj);
    if let Some(ticket) = snapshot
        .get("task")
        .and_then(Value::as_object)
        .and_then(|t| t.get("id"))
        .and_then(Value::as_str)
        && intake.get("format").and_then(Value::as_str) == Some("rdf-neighborhood-v1")
    {
        let lines = linked_intake_guidance(intake, ticket, "\"$TIXOLOGY_CLAIM_CONTEXT\"");
        read_guidance.push_str(&lines.join("\n"));
        read_guidance.push('\n');
    }
    let mut feedback = feedback_guidance(intake, "intake");
    if feedback.is_empty() {
        feedback = feedback_guidance(snapshot.get("context").unwrap_or(&empty_obj), "context");
    }
    Ok(format!(
        "{DATA_HEADER}{}{}{}{read_guidance}{content}",
        stop_guidance(&snapshot),
        handoff_guidance(&snapshot),
        feedback
    ))
}

pub fn worker_content(path: &Path, binding: &TurnBinding) -> RuntimeResult<String> {
    let (snapshot, _) = read_snapshot(path)?;
    if snapshot.get("execution_brief").is_some() {
        return execution_content(&snapshot, binding);
    }
    let ticket = &binding.ticket;
    let revision = snapshot
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|&r| r >= 1)
        .ok_or_else(|| {
            TurnRuntimeError::new(
                "assignment_mismatch",
                "worker assignment does not match the bound ticket revision",
            )
        })?;
    if snapshot
        .get("task")
        .and_then(Value::as_object)
        .and_then(|t| t.get("id"))
        .and_then(Value::as_str)
        != Some(ticket.as_str())
    {
        return Err(TurnRuntimeError::new(
            "assignment_mismatch",
            "worker assignment does not match the bound ticket revision",
        ));
    }
    let ctx = "\"$TIXOLOGY_CLAIM_CONTEXT\"";
    let mut lines = vec![
        format!(
            "Current project: {}. Effective assignment revision: {revision}.",
            binding.project
        ),
        "Run the startup command in this worktree to read the assignment already bound by the supervisor."
            .to_string(),
    ];
    let phase = snapshot
        .get("task")
        .and_then(Value::as_object)
        .and_then(|t| t.get("phase_id"))
        .and_then(Value::as_str);
    if let Some(p) = phase
        && !p.is_empty()
    {
        lines.push(format!(
            "Linked phase: {p}. Consult the current tix for its detailed phase scope."
        ));
    } else {
        lines.push(
            "Phase: no verified phase ID in the claim snapshot. See the current tix.".to_string(),
        );
    }
    lines.push(format!(
        "Pinned assignment and rules: `jq '[.task.document, .context.rules]' {ctx}`."
    ));
    lines.push(
        "For compact code and ontology discovery, run `tix code search \"<query>\" --limit 5` \
         and `tix search \"<query>\" --limit 5`."
            .to_string(),
    );
    let stop = stop_guidance(&snapshot);
    if !stop.is_empty() {
        lines.push(stop.trim_end().to_string());
    }
    let empty_obj = json!({});
    let intake = snapshot.get("intake").unwrap_or(&empty_obj);
    if intake.get("format").and_then(Value::as_str) == Some("rdf-neighborhood-v1") {
        lines.extend(linked_intake_guidance(intake, ticket, ctx));
    }
    let ho = handoff_guidance(&snapshot);
    if !ho.is_empty() {
        lines.push(ho.trim_end().to_string());
    }
    let fb = feedback_guidance(intake, "intake");
    if !fb.is_empty() {
        lines.push(fb.trim_end().to_string());
    }
    Ok(lines.join("\n"))
}

pub fn brief_session_binding(snapshot: &Value, binding: &TurnBinding) -> Value {
    json!({
        "generation": binding.generation,
        "revision": snapshot.get("revision"),
    })
}

pub fn require_managed_launch(command: &[String]) -> RuntimeResult<()> {
    if command.is_empty() {
        return Err(TurnRuntimeError::new(
            "empty_command",
            "host command must not be empty",
        ));
    }
    let host = Path::new(&command[0])
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if host == "claude"
        && command[1..]
            .iter()
            .any(|arg| arg.split('=').next() == Some("--bare"))
    {
        return Err(TurnRuntimeError::new(
            "bare_claude",
            "--bare disables managed Claude Code hooks",
        ));
    }
    Ok(())
}

/// Run the `SessionStart` intake hook matching `integrations/agent-turn/scripts/intake-hook.py`.
pub fn run_intake_hook(
    event: &Value,
    env_map: &mut HashMap<String, String>,
    assigned_hook: bool,
    mapping: &HarnessMapping,
) -> RuntimeResult<Value> {
    if assigned_hook {
        if env_map
            .get(crate::assignment::ACTIVATION_ENV)
            .is_none_or(String::is_empty)
        {
            return Ok(json!({}));
        }
        let ws = event_workspace(event, env_map)?;
        if let Some(activation) = load_activation(env_map, false, ws.as_deref())? {
            authorize(&activation, event, env_map, mapping, None, true, false)?;
            if activation.get("path_policy").and_then(Value::as_bool) == Some(true) {
                let ctx_path = Path::new(
                    activation
                        .get("context")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                let (snapshot, _) = read_snapshot(ctx_path)?;
                let session_key = if activation.get("host").and_then(Value::as_str) == Some("agy") {
                    "conversationId"
                } else {
                    "session_id"
                };
                let session = event
                    .get(session_key)
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        TurnRuntimeError::new("invalid_session", "missing session ID")
                    })?;
                let binding_path = Path::new(
                    activation
                        .get("binding_path")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                let workspace = Path::new(
                    activation
                        .get("workspace")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                let payload = snapshot
                    .get("execution_brief")
                    .and_then(|b| b.get("payload"))
                    .ok_or_else(|| {
                        TurnRuntimeError::new("missing_brief", "missing execution brief payload")
                    })?;
                initialize_policy_ledger(&receipt_path(binding_path), session, workspace, payload)?;
            }
        }
    }

    let Some(context_str) = env_map.get(CONTEXT_ENV).cloned() else {
        return Ok(json!({}));
    };
    let Some(host) = env_map.get(HOST_ENV).cloned() else {
        return Ok(json!({}));
    };
    let agy = host == "agy";
    let event_key = if agy {
        "hookEventName"
    } else {
        mapping.event_field.as_str()
    };
    if event.get(event_key).and_then(Value::as_str) != Some("SessionStart") {
        return Ok(json!({}));
    }
    let session_key = if agy { "conversationId" } else { "session_id" };
    let Some(session) = event
        .get(session_key)
        .and_then(Value::as_str)
        .filter(|s| session_id(s))
    else {
        return Ok(json!({}));
    };
    let resume = env_map.get(RESUME_ENV).map(String::as_str).unwrap_or("");
    if !resume.is_empty() && session != resume {
        return Ok(json!({}));
    }
    if resume.is_empty() && !agy && event.get("source").and_then(Value::as_str) != Some("startup") {
        return Ok(json!({}));
    }
    let context_path = Path::new(&context_str);
    let (snapshot, _) = read_snapshot(context_path)?;
    let is_brief = snapshot.get("execution_brief").is_some();
    let is_worker = host == "codex" && env_map.get(WORKER_ENV).map(String::as_str) == Some("1");
    let binding_opt = if is_brief || resume.is_empty() || is_worker {
        let bp = env_map.get("TIXOLOGY_TURN_BINDING").ok_or_else(|| {
            TurnRuntimeError::new("missing_binding", "missing TIXOLOGY_TURN_BINDING")
        })?;
        Some((PathBuf::from(bp), read_binding(Path::new(bp), is_brief)?))
    } else {
        None
    };

    let message = if is_brief {
        if matches!(host.as_str(), "claude" | "opencode") {
            None
        } else {
            let (_, b) = binding_opt.as_ref().unwrap();
            Some(start_content(context_path, Some(b))?)
        }
    } else if is_worker {
        let (_, b) = binding_opt.as_ref().unwrap();
        Some(worker_content(context_path, b)?)
    } else if host == "claude" {
        None
    } else {
        Some(start_content(context_path, None)?)
    };

    if resume.is_empty()
        && let Some((ref bp, ref b)) = binding_opt
    {
        let digest = env_map.get(DIGEST_ENV).map(String::as_str).unwrap_or("");
        let bb = if is_brief {
            Some(brief_session_binding(&snapshot, b))
        } else {
            None
        };
        record_session(bp, &host, b, session, digest, bb)?;
    }
    touch_private(&startup_marker(context_path))?;

    match message {
        None => Ok(json!({})),
        Some(msg) if agy => Ok(json!({ "injectSteps": [{ "ephemeralMessage": msg }] })),
        Some(msg) => Ok(json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": msg,
            }
        })),
    }
}
