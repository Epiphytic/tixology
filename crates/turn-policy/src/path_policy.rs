//! Pure signed `path-policy-v1` evaluation, obligation ledger state machine,
//! and externalized harness event resolution.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tixology_config_core::HarnessMapping;

use crate::{
    MAX_DELIVERIES, MAX_PATHS, PATH_POLICY_FORMAT,
    error::TurnPolicyError,
    tool_access::{AccessKind, ToolAccess, parse_ack_token},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub revision: u64,
    #[serde(default)]
    pub requirements: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCheckResult {
    pub format: String,
    pub project: String,
    pub ticket: String,
    pub revision: u64,
    pub ready: bool,
    pub unresolved_paths: bool,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub requirements: Vec<Value>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedHookEvent {
    pub harness_id: String,
    pub canonical_event: String,
    pub host_event: String,
    pub timeout_seconds: u32,
    pub supported: bool,
}

/// On-disk JSON ledger state compatible with `integrations/agent-turn/scripts/path_policy.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerState {
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    pub tracked: Vec<String>,
    pub announced: Vec<(String, u64)>,
    pub pending: Vec<(String, u64, Option<String>, String)>,
    #[serde(default)]
    pub reset: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commit_notice_paths: Vec<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl LedgerState {
    pub fn new(session: impl Into<String>) -> Self {
        Self {
            session: session.into(),
            base: None,
            tracked: Vec::new(),
            announced: Vec::new(),
            pending: Vec::new(),
            reset: None,
            commit_notice_paths: Vec::new(),
            extra: Map::new(),
        }
    }

    pub fn track(&mut self, paths: &BTreeSet<String>) -> Result<(), TurnPolicyError> {
        let mut tracked: BTreeSet<String> = self.tracked.iter().cloned().collect();
        for p in paths {
            tracked.insert(p.clone());
        }
        if tracked.len() > MAX_PATHS {
            return Err(TurnPolicyError::new(
                "ledger_paths_exceeded",
                "path policy session footprint exceeds 256 paths; start a new authorized session",
            ));
        }
        self.tracked = tracked.into_iter().collect();
        Ok(())
    }

    pub fn check_delivery_limit(&self) -> Result<(), TurnPolicyError> {
        if self.announced.len() > MAX_DELIVERIES {
            return Err(TurnPolicyError::new(
                "ledger_full",
                "path policy receipt is full; start a new authorized session",
            ));
        }
        Ok(())
    }

    pub fn reset_for_session(&mut self, session: String, clear_only: bool) {
        self.session = session;
        self.announced.clear();
        self.pending.clear();
        self.reset = None;
        self.commit_notice_paths.clear();
        if !clear_only {
            self.tracked.clear();
        }
    }
}

/// Resolve a host event name using the externalized `HarnessMapping`.
pub fn resolve_hook_event(
    mapping: &HarnessMapping,
    event: &Value,
) -> Result<NormalizedHookEvent, TurnPolicyError> {
    let host_event = event
        .get(&mapping.event_field)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            TurnPolicyError::new(
                "missing_event_field",
                format!("event missing field '{}'", mapping.event_field),
            )
        })?;
    for (canonical, spec) in &mapping.events {
        if spec.host_event == host_event {
            return Ok(NormalizedHookEvent {
                harness_id: mapping.harness_id.clone(),
                canonical_event: canonical.clone(),
                host_event: spec.host_event.clone(),
                timeout_seconds: spec.timeout_seconds,
                supported: spec.supported,
            });
        }
    }
    Err(TurnPolicyError::new(
        "unknown_host_event",
        "host event is not mapped for this harness",
    ))
}

pub fn record_key(rule: &PolicyRule) -> Result<(String, u64), TurnPolicyError> {
    if rule.id.is_empty() || rule.revision < 1 {
        return Err(TurnPolicyError::new(
            "invalid_rule_identity",
            "invalid signed rule identity",
        ));
    }
    Ok((rule.id.clone(), rule.revision))
}

pub fn unseen_rules<'a>(
    rules: &'a [PolicyRule],
    delivered: &BTreeSet<(String, u64)>,
    reset: bool,
) -> Result<Vec<&'a PolicyRule>, TurnPolicyError> {
    let mut out = Vec::new();
    for rule in rules {
        let key = record_key(rule)?;
        if reset || !delivered.contains(&key) {
            out.push(rule);
        }
    }
    Ok(out)
}

pub fn format_hook_output(
    reason: Option<&str>,
    context: Option<&str>,
    host: Option<&str>,
) -> Value {
    if host == Some("agy") {
        return match reason {
            Some(msg) => json!({ "decision": "deny", "reason": msg }),
            None => json!({}),
        };
    }
    if reason.is_none() && context.is_none() {
        return json!({});
    }
    let mut detail = Map::new();
    detail.insert("hookEventName".to_string(), json!("PreToolUse"));
    if let Some(msg) = reason {
        detail.insert("permissionDecision".to_string(), json!("deny"));
        detail.insert("permissionDecisionReason".to_string(), json!(msg));
    }
    if let Some(ctx) = context {
        detail.insert("additionalContext".to_string(), json!(ctx));
    }
    json!({ "hookSpecificOutput": detail })
}

pub fn mandatory_text(rules: &[&PolicyRule]) -> Result<String, TurnPolicyError> {
    let mut records = Vec::with_capacity(rules.len());
    for rule in rules {
        records.push(json!({
            "id": rule.id,
            "revision": rule.revision,
            "requirements": rule.requirements,
        }));
    }
    serde_json::to_string(&records).map_err(|_| {
        TurnPolicyError::new("serialization_error", "failed to encode policy obligations")
    })
}

/// Validate a signed `POST /tasks/{ticket}/policy/check` reply.
pub fn validate_policy_response(
    reply: &Value,
    project: &str,
    ticket: &str,
    revision: u64,
    requested_paths: &BTreeSet<String>,
    include_declared_revision_paths: bool,
) -> Result<PolicyCheckResult, TurnPolicyError> {
    let Some(obj) = reply.as_object() else {
        return Err(TurnPolicyError::new(
            "invalid_policy_response",
            "invalid signed path policy response",
        ));
    };
    let ok = obj.get("format").and_then(Value::as_str) == Some(PATH_POLICY_FORMAT)
        && obj.get("project").and_then(Value::as_str) == Some(project)
        && obj.get("ticket").and_then(Value::as_str) == Some(ticket)
        && obj.get("revision").and_then(Value::as_u64) == Some(revision)
        && obj.get("ready").is_some_and(Value::is_boolean)
        && obj.get("unresolved_paths").is_some_and(Value::is_boolean)
        && obj.get("requirements").is_some_and(Value::is_array)
        && obj.get("rules").is_some_and(Value::is_array)
        && obj.get("paths").is_some_and(Value::is_array);
    if !ok {
        return Err(TurnPolicyError::new(
            "invalid_policy_response",
            "invalid signed path policy response",
        ));
    }

    let parsed: PolicyCheckResult = serde_json::from_value(reply.clone()).map_err(|_| {
        TurnPolicyError::new(
            "invalid_policy_response",
            "invalid signed path policy response",
        )
    })?;
    let reply_paths: BTreeSet<&str> = parsed.paths.iter().map(String::as_str).collect();
    if !requested_paths
        .iter()
        .all(|p| reply_paths.contains(p.as_str()))
        || (!include_declared_revision_paths && requested_paths.len() != parsed.paths.len())
    {
        return Err(TurnPolicyError::new(
            "invalid_policy_response",
            "invalid signed path policy response",
        ));
    }
    Ok(parsed)
}

pub fn denied_reason(result: &PolicyCheckResult, kind: AccessKind) -> Option<&'static str> {
    if !result.ready {
        return Some("The signed Tixology policy has a conflict or requires a missing permission.");
    }
    if result.unresolved_paths {
        return Some(
            "Tixology path policy needs the exact affected paths. Use a tool with explicit file paths.",
        );
    }
    for req in &result.requirements {
        let Some(effect) = req.get("effect").and_then(Value::as_str) else {
            return Some("The signed Tixology policy contains an invalid requirement.");
        };
        let Some(req_kind) = req.get("kind").and_then(Value::as_str) else {
            return Some("The signed Tixology policy contains an invalid requirement.");
        };
        if req_kind == "permission" {
            let Some(action) = req.get("action").and_then(Value::as_str) else {
                return Some("The signed Tixology policy contains an invalid requirement.");
            };
            if effect == "forbid" {
                let forbidden = match kind {
                    AccessKind::Read => action == "read",
                    AccessKind::Edit | AccessKind::Test | AccessKind::Commit => {
                        matches!(action, "read" | "write" | "claim" | "complete" | "approve")
                    }
                };
                if forbidden {
                    return Some("Signed Tixology policy prohibits this access.");
                }
            }
        }
    }
    None
}

/// Evaluate an acknowledgment command against the pending policy ledger entries.
pub fn evaluate_acknowledge(
    ledger: &mut LedgerState,
    command: &str,
    host: Option<&str>,
) -> Option<Value> {
    let token = parse_ack_token(command)?;
    let before = ledger.pending.len();
    ledger.pending.retain(|entry| entry.3 != token);
    if ledger.pending.len() == before {
        Some(format_hook_output(
            Some("No current Tixology policy acknowledgment matches this command."),
            None,
            host,
        ))
    } else {
        Some(json!({}))
    }
}

/// Evaluate a single tool check against the signed policy result and ledger state.
pub fn evaluate_tool_check(
    ledger: &mut LedgerState,
    access: &ToolAccess,
    event_id: Option<&str>,
    result: &PolicyCheckResult,
    ack_token: &str,
    host: Option<&str>,
) -> Result<Value, TurnPolicyError> {
    if let Some(reason) = denied_reason(result, access.kind) {
        return Ok(format_hook_output(Some(reason), None, host));
    }
    if access.kind != AccessKind::Edit {
        return Ok(json!({}));
    }
    ledger.track(&access.paths)?;
    let delivered: BTreeSet<(String, u64)> = ledger.announced.iter().cloned().collect();
    let fresh = unseen_rules(&result.rules, &delivered, false)?;
    if !fresh.is_empty() {
        for rule in &fresh {
            let key = record_key(rule)?;
            ledger.announced.push(key.clone());
            ledger.pending.push((
                key.0,
                key.1,
                event_id.map(ToOwned::to_owned),
                ack_token.to_string(),
            ));
        }
        ledger.check_delivery_limit()?;
        let body = mandatory_text(&fresh)?;
        let message = format!(
            "New signed Tixology obligations apply before this edit. Read these rules and run the \
             acknowledgment command on its own before retrying the edit.\n\
             {body}\nprintf '%s\\n' 'tix-policy-ack:{ack_token}'"
        );
        return Ok(format_hook_output(Some(&message), None, host));
    }
    let applicable: BTreeSet<(String, u64)> = result
        .rules
        .iter()
        .map(record_key)
        .collect::<Result<_, _>>()?;
    if ledger
        .pending
        .iter()
        .any(|entry| applicable.contains(&(entry.0.clone(), entry.1)))
    {
        return Ok(format_hook_output(
            Some(
                "A delivered Tixology policy still needs the acknowledgment from the first denied edit.",
            ),
            None,
            host,
        ));
    }
    Ok(json!({}))
}

/// Restore signed policy obligations after session compaction or clear.
pub fn evaluate_restore(
    ledger: &mut LedgerState,
    event_key: Value,
    result: &PolicyCheckResult,
) -> Result<Value, TurnPolicyError> {
    if !result.ready {
        return Err(TurnPolicyError::new(
            "policy_not_ready",
            "signed policy cannot be restored for the current assignment",
        ));
    }
    if ledger.reset.as_ref() == Some(&event_key) {
        return Ok(json!({}));
    }
    let empty = BTreeSet::new();
    let rules = unseen_rules(&result.rules, &empty, true)?;
    ledger.announced = rules
        .iter()
        .map(|r| record_key(r))
        .collect::<Result<_, _>>()?;
    ledger.pending.clear();
    ledger.reset = Some(event_key);
    ledger.check_delivery_limit()?;
    if rules.is_empty() {
        Ok(json!({}))
    } else {
        let body = mandatory_text(&rules)?;
        Ok(json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": format!("Current signed Tixology obligations.\n{body}")
            }
        }))
    }
}

/// Seed ledger `announced` entries from an initial `execution-brief-v1` payload.
pub fn seed_rules(ledger: &mut LedgerState, rules: &[PolicyRule]) -> Result<(), TurnPolicyError> {
    let mut existing: BTreeSet<(String, u64)> = ledger.announced.iter().cloned().collect();
    for rule in rules {
        existing.insert(record_key(rule)?);
    }
    ledger.announced = existing.into_iter().collect();
    Ok(())
}

/// Verify handoff policy against changed paths, obligations, and `paired_file_edit` rules.
pub fn evaluate_handoff_policy(
    ledger: &LedgerState,
    changed: &BTreeSet<String>,
    policy: &PolicyCheckResult,
) -> Result<(), TurnPolicyError> {
    if let Some(reason) = denied_reason(policy, AccessKind::Edit) {
        return Err(TurnPolicyError::new("policy_denied", reason));
    }
    if changed.is_empty() {
        return Ok(());
    }
    let delivered: BTreeSet<(String, u64)> = ledger.announced.iter().cloned().collect();
    let has_unseen = !unseen_rules(&policy.rules, &delivered, false)?.is_empty();
    let applicable: BTreeSet<(String, u64)> = policy
        .rules
        .iter()
        .map(record_key)
        .collect::<Result<_, _>>()?;
    let has_pending = ledger
        .pending
        .iter()
        .any(|entry| applicable.contains(&(entry.0.clone(), entry.1)));
    if has_unseen || has_pending {
        return Err(TurnPolicyError::new(
            "pending_obligations",
            "review the current path obligations before handing off these changes",
        ));
    }
    for req in &policy.requirements {
        if req.get("kind").and_then(Value::as_str) == Some("paired_file_edit") {
            let file = req.get("file").and_then(Value::as_str).ok_or_else(|| {
                TurnPolicyError::new(
                    "invalid_policy_requirement",
                    "paired_file_edit requirement missing file",
                )
            })?;
            let required = req.get("effect").and_then(Value::as_str) == Some("require");
            let present = changed.contains(file);
            if present != required {
                return Err(TurnPolicyError::new(
                    "paired_file_edit_mismatch",
                    format!("signed path policy requires a different handoff for {file}"),
                ));
            }
        }
    }
    Ok(())
}
