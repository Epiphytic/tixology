//! Hourly build supervision and observer checks matching
//! `deploy/hourly-build-check/supervision.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use serde_json::{Map, Value, json};

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{atomic_write_private, flock_exclusive_nonblocking, read_private_json},
};

pub const LEASE_MARGIN_SECS: f64 = 45.0;
pub const COMMAND_WINDOW_SECS: f64 = 20.0 * 60.0;
pub const QUEUE_WINDOW_SECS: f64 = 8.0;
pub const VERIFICATION_VERSION: u64 = 3;
pub const BACKOFF_SECS: [f64; 4] = [300.0, 900.0, 1800.0, 3600.0];
const DEV_ORIGIN: &str = "https://tix.dev.epiphytic.org";
const DEV_PROJECT: &str = "tixology";
const BINDING_FIELDS: &[&str] = &[
    "origin",
    "project",
    "ticket",
    "signer",
    "generation",
    "claim",
];
const WORK_OPERATIONS: &[&str] = &["build", "edit", "test", "diagnostic"];
const CLAIM_ISSUES: &[&str] = &[
    "claim_unverified",
    "claim_mismatch",
    "lease_not_fresh",
    "claimed_without_host",
];

type ExactBinding = (String, String, String, String, String, String);

fn exact_binding(binding: Option<&Value>) -> Option<ExactBinding> {
    let obj = binding?.as_object()?;
    let get = |k: &str| {
        let s = obj.get(k)?.as_str()?;
        (!s.is_empty()).then(|| s.to_owned())
    };
    Some((
        get("origin")?,
        get("project")?,
        get("ticket")?,
        get("signer")?,
        get("generation")?,
        get("claim")?,
    ))
}

fn finite_time(val: Option<&Value>) -> Option<f64> {
    let v = val?.as_f64()?;
    (v.is_finite() && v >= 0.0 && v < (1u64 << 53) as f64).then_some(v)
}

fn live_identity(row: &Value) -> Option<(i64, f64)> {
    if row.get("host_state").and_then(Value::as_str) != Some("live") {
        return None;
    }
    let host = row.get("host")?.as_object()?;
    let pid = host.get("pid")?.as_i64()?;
    let birth = finite_time(host.get("birth"))?;
    (pid > 1).then_some((pid, birth))
}

fn is_valid_slot_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("slot-") else {
        return false;
    };
    !rest.is_empty() && !rest.starts_with('0') && rest.bytes().all(|b| b.is_ascii_digit())
}

fn valid_roster(val: Option<&Value>) -> Option<Vec<String>> {
    let arr = val?.as_array()?;
    if arr.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    for item in arr {
        let name = item.as_str()?;
        if !is_valid_slot_name(name) || !seen.insert(name.to_owned()) {
            return None;
        }
        out.push(name.to_owned());
    }
    Some(out)
}

fn valid_queue_counts(queue: &Map<String, Value>) -> bool {
    if queue.get("scope").and_then(Value::as_str) != Some("/task/") {
        return false;
    }
    let total = queue.get("total").and_then(Value::as_u64);
    let completed = queue.get("completed").and_then(Value::as_u64);
    let remaining = queue.get("remaining").and_then(Value::as_u64);
    matches!((total, completed, remaining), (Some(t), Some(c), Some(r)) if t == c.saturating_add(r))
}

fn complete_queue(queue: &Value, sampled_at: f64, now: f64) -> bool {
    let Some(obj) = queue.as_object() else {
        return false;
    };
    let Some(observed_at) = finite_time(obj.get("observed_at")) else {
        return false;
    };
    obj.get("state").and_then(Value::as_str) == Some("complete")
        && obj.get("source").and_then(Value::as_str) == Some("signed_queue_summary")
        && obj.get("origin").and_then(Value::as_str) == Some(DEV_ORIGIN)
        && obj.get("project").and_then(Value::as_str) == Some(DEV_PROJECT)
        && valid_queue_counts(obj)
        && obj.get("remaining").and_then(Value::as_u64) == Some(0)
        && observed_at <= sampled_at
        && sampled_at <= now
        && now <= observed_at + QUEUE_WINDOW_SECS
}

/// Exact parity with Python `deploy/hourly-build-check/supervision.py:classify`.
pub fn classify(
    row: &Value,
    now: f64,
    duplicates: &BTreeSet<String>,
    duplicate_pids: &BTreeSet<i64>,
) -> &'static str {
    let binding_val = row.get("binding");
    let binding = exact_binding(binding_val);
    let host_state = row.get("host_state").and_then(Value::as_str).unwrap_or("");
    let signed = row.get("signed").and_then(Value::as_object);
    let active = row
        .get("active_claim")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| binding_val.is_some_and(|v| !v.is_null() && v.is_object()));

    let has_other_active = row
        .get("other_active")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    if has_other_active || binding.as_ref().is_some_and(|b| duplicates.contains(&b.2)) {
        return "duplicate_claim";
    }
    let identity = live_identity(row);
    if let Some((pid, _)) = identity
        && duplicate_pids.contains(&pid)
    {
        return "duplicate_process";
    }
    if host_state == "unbound" {
        return "unbound_host_activity";
    }
    if host_state == "missing" {
        return "missing_slot";
    }
    if row.get("scope_verified").and_then(Value::as_bool) != Some(true) {
        return "scope_unverified";
    }
    if row.get("human_block").and_then(Value::as_bool) == Some(true) {
        return "human_blocked";
    }
    if let Some(role_work) = row.get("role_work").and_then(Value::as_str)
        && !role_work.is_empty()
    {
        return if role_work == "claim_review_pending" {
            "claim_review_pending"
        } else {
            "handoff_role_pending"
        };
    }
    if active {
        let Some(signed_obj) = signed else {
            return "claim_unverified";
        };
        let Some(b) = binding.as_ref() else {
            return "claim_mismatch";
        };
        let matches = signed_obj.get("id").and_then(Value::as_str) == Some(b.2.as_str())
            && signed_obj.get("claimant").and_then(Value::as_str) == Some(b.3.as_str())
            && row.get("owner").and_then(Value::as_str) == Some(b.3.as_str())
            && signed_obj.get("generation").and_then(Value::as_str) == Some(b.4.as_str())
            && signed_obj.get("status").and_then(Value::as_str) == Some("claimed");
        if !matches {
            return "claim_mismatch";
        }
        let Some(expires_at) = signed_obj.get("expires_at").and_then(Value::as_i64) else {
            return "lease_not_fresh";
        };
        if (expires_at as f64) < now + LEASE_MARGIN_SECS {
            return "lease_not_fresh";
        }
        let Some((_, birth)) = identity else {
            return if host_state == "dead" {
                "claimed_without_host"
            } else {
                "host_unverified"
            };
        };
        let op = row.get("operation").and_then(Value::as_str).unwrap_or("");
        let command_at = finite_time(row.get("command_at"));
        let cmd_ok = WORK_OPERATIONS.contains(&op)
            && command_at.is_some_and(|c| c >= (now - COMMAND_WINDOW_SECS).max(birth) && c <= now);
        if !cmd_ok {
            return "no_recent_command";
        }
        return if row.get("ready").and_then(Value::as_array).is_some() {
            "productive"
        } else {
            "queue_unknown"
        };
    }
    if !matches!(host_state, "idle" | "dead") {
        return "host_unverified";
    }
    let Some(ready) = row.get("ready").and_then(Value::as_array) else {
        return "queue_unknown";
    };
    if !ready.is_empty() {
        return "eligible_work_without_host";
    }
    "idle"
}

/// Assess a Python-format supervision snapshot. Rejects snapshots missing a
/// valid `configured_slots` roster or `slots` array.
pub fn assess(snapshot: &Value, now_opt: Option<f64>) -> PoolResult<Value> {
    let roster = valid_roster(snapshot.get("configured_slots")).ok_or_else(|| {
        PoolOpsError::new(
            "invalid_input",
            "snapshot missing valid configured_slots roster",
        )
    })?;
    let all_slots = snapshot
        .get("slots")
        .and_then(Value::as_array)
        .ok_or_else(|| PoolOpsError::new("invalid_input", "snapshot missing slots array"))?;
    let sampled_at = finite_time(snapshot.get("sampled_at")).ok_or_else(|| {
        PoolOpsError::new("invalid_input", "snapshot missing valid finite sampled_at")
    })?;
    let now = now_opt.unwrap_or(sampled_at);
    if let Some(q) = snapshot.get("queue")
        && !q.is_object()
    {
        return Err(PoolOpsError::new(
            "invalid_input",
            "snapshot queue must be an object",
        ));
    }
    if let Some(ri) = snapshot.get("role_issues") {
        let arr = ri.as_array().ok_or_else(|| {
            PoolOpsError::new("invalid_input", "snapshot role_issues must be an array")
        })?;
        if !arr
            .iter()
            .all(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "snapshot role_issues entries must be non-empty strings",
            ));
        }
    }
    if let Some(rq) = snapshot.get("role_queues") {
        let arr = rq.as_array().ok_or_else(|| {
            PoolOpsError::new("invalid_input", "snapshot role_queues must be an array")
        })?;
        for page in arr {
            let obj = page.as_object().ok_or_else(|| {
                PoolOpsError::new("invalid_input", "role_queues entry must be an object")
            })?;
            let role_ok = obj
                .get("role")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            let count_ok = obj.get("visible_count").is_some_and(Value::is_u64);
            let more_ok = obj.get("has_more").is_some_and(Value::is_boolean);
            if !role_ok || !count_ok || !more_ok {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "role_queues entry requires non-empty string role, non-negative integer visible_count, and boolean has_more",
                ));
            }
        }
    }
    if let Some(settled) = snapshot.get("settled") {
        let arr = settled.as_array().ok_or_else(|| {
            PoolOpsError::new("invalid_input", "snapshot settled must be an array")
        })?;
        if !arr.iter().all(Value::is_object) {
            return Err(PoolOpsError::new(
                "invalid_input",
                "snapshot settled entries must be objects",
            ));
        }
    }
    for row in all_slots {
        let row_obj = row.as_object().ok_or_else(|| {
            PoolOpsError::new("invalid_input", "snapshot slot row must be an object")
        })?;
        if row_obj
            .get("slot")
            .and_then(Value::as_str)
            .is_none_or(|s| s.is_empty())
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "snapshot slot row requires non-empty string slot",
            ));
        }
        if let Some(ac) = row_obj.get("active_claim")
            && !ac.is_boolean()
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "slot active_claim must be a boolean",
            ));
        }
        if let Some(b) = row_obj.get("binding")
            && !b.is_null()
            && !b.is_object()
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "slot binding must be an object or null",
            ));
        }
        if let Some(s) = row_obj.get("signed")
            && !s.is_null()
        {
            let sobj = s.as_object().ok_or_else(|| {
                PoolOpsError::new("invalid_input", "slot signed must be an object or null")
            })?;
            if let Some(exp) = sobj.get("expires_at")
                && !exp.is_null()
                && !exp.is_i64()
                && !exp.is_u64()
            {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "slot signed.expires_at must be an integer",
                ));
            }
        }
        if let Some(rw) = row_obj.get("role_work")
            && !rw.is_null()
            && !rw.is_string()
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "slot role_work must be a string or null",
            ));
        }
        if let Some(or) = row_obj.get("outstanding_roles") {
            let arr = or.as_array().ok_or_else(|| {
                PoolOpsError::new("invalid_input", "slot outstanding_roles must be an array")
            })?;
            if !arr.iter().all(Value::is_object) {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "slot outstanding_roles entries must be objects",
                ));
            }
        }
        if let Some(h) = row_obj.get("host")
            && !h.is_null()
        {
            let hobj = h.as_object().ok_or_else(|| {
                PoolOpsError::new("invalid_input", "slot host must be an object or null")
            })?;
            if let Some(pid) = hobj.get("pid")
                && !pid.is_null()
                && !pid.is_i64()
                && !pid.is_u64()
            {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "slot host.pid must be an integer",
                ));
            }
        }
        if let Some(hs) = row_obj.get("host_state")
            && !hs.is_null()
            && !hs.is_string()
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "slot host_state must be a string or null",
            ));
        }
        if let Some(sv) = row_obj.get("scope_verified")
            && !sv.is_null()
            && !sv.is_boolean()
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "slot scope_verified must be a boolean or null",
            ));
        }
        if let Some(hb) = row_obj.get("human_block")
            && !hb.is_null()
            && !hb.is_boolean()
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "slot human_block must be a boolean or null",
            ));
        }
        if let Some(r) = row_obj.get("ready")
            && !r.is_null()
        {
            let arr = r.as_array().ok_or_else(|| {
                PoolOpsError::new("invalid_input", "slot ready must be an array or null")
            })?;
            if !arr.iter().all(Value::is_string) {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "slot ready entries must be strings",
                ));
            }
        }
        if let Some(op) = row_obj.get("operation")
            && !op.is_null()
            && !op.is_string()
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "slot operation must be a string or null",
            ));
        }
        if let Some(ow) = row_obj.get("owner")
            && !ow.is_null()
            && !ow.is_string()
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "slot owner must be a string or null",
            ));
        }
        if let Some(oa) = row_obj.get("other_active") {
            let arr = oa.as_array().ok_or_else(|| {
                PoolOpsError::new("invalid_input", "slot other_active must be an array")
            })?;
            if !arr.iter().all(Value::is_string) {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "slot other_active entries must be strings",
                ));
            }
        }
    }

    let roster_set: BTreeSet<&str> = roster.iter().map(String::as_str).collect();
    let rows: Vec<&Value> = all_slots
        .iter()
        .filter(|r| {
            r.get("slot")
                .and_then(Value::as_str)
                .is_some_and(|s| roster_set.contains(s))
        })
        .collect();

    let mut row_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_slot: BTreeMap<&str, &Value> = BTreeMap::new();
    let mut ticket_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut pid_counts: BTreeMap<i64, usize> = BTreeMap::new();

    for row in &rows {
        if let Some(name) = row.get("slot").and_then(Value::as_str) {
            *row_counts.entry(name).or_insert(0) += 1;
            by_slot.insert(name, *row);
        }
        let active = row
            .get("active_claim")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let own_ticket = exact_binding(row.get("binding")).map(|b| b.2);
        if active && let Some(ref t) = own_ticket {
            *ticket_counts.entry(t.clone()).or_insert(0) += 1;
        }
        if let Some(others) = row.get("other_active").and_then(Value::as_array) {
            let uniq: BTreeSet<String> = others
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            for t in uniq {
                if own_ticket.as_deref() != Some(t.as_str()) {
                    *ticket_counts.entry(t).or_insert(0) += 1;
                }
            }
        }
        if let Some((pid, _)) = live_identity(row) {
            *pid_counts.entry(pid).or_insert(0) += 1;
        }
    }

    let dup_claims: BTreeSet<String> = ticket_counts
        .into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|(k, _)| k)
        .collect();
    let dup_pids: BTreeSet<i64> = pid_counts
        .into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|(k, _)| k)
        .collect();

    let queue = snapshot
        .get("queue")
        .cloned()
        .unwrap_or_else(|| json!({ "state": "unknown" }));
    let queue_complete = complete_queue(&queue, sampled_at, now);

    let mut issues: Vec<Value> = Vec::new();
    let mut slot_states = Map::new();
    let mut evidence: Vec<Value> = Vec::new();

    for slot in &roster {
        let count = row_counts.get(slot.as_str()).copied().unwrap_or(0);
        let row_opt = by_slot.get(slot.as_str()).copied();
        let state = if count == 1 {
            classify(row_opt.unwrap(), sampled_at, &dup_claims, &dup_pids)
        } else if count > 1 {
            "duplicate_slot"
        } else {
            "missing_slot"
        };
        slot_states.insert(slot.clone(), Value::String(state.to_owned()));
        if state == "productive" {
            let row = row_opt.unwrap();
            let signed = &row["signed"];
            let (pid, birth) = live_identity(row).unwrap();
            evidence.push(json!({
                "slot": slot,
                "ticket": signed["id"],
                "claimant": signed["claimant"],
                "generation": signed["generation"],
                "lease_valid": true,
                "lease_expires_at": signed["expires_at"],
                "host": { "pid": pid, "birth": birth },
                "operation": row["operation"],
                "command_at": row["command_at"],
            }));
        } else if state != "idle" || !queue_complete {
            let mut issue = Map::new();
            issue.insert("slot".into(), Value::String(slot.clone()));
            issue.insert("reason".into(), Value::String(state.to_owned()));
            if let Some(row) = row_opt {
                let active = row
                    .get("active_claim")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if exact_binding(row.get("binding")).is_some()
                    && (active || state == "handoff_role_pending")
                {
                    issue.insert("binding".into(), row["binding"].clone());
                }
                if state == "eligible_work_without_host"
                    && let Some(ready) = row.get("ready")
                {
                    issue.insert("eligible".into(), ready.clone());
                }
            }
            issues.push(Value::Object(issue));
        }
        if let Some(row) = row_opt
            && let Some(outstanding) = row.get("outstanding_roles").and_then(Value::as_array)
        {
            for b in outstanding {
                let exists = issues.iter().any(|it| {
                    it.get("binding") == Some(b)
                        && it.get("reason").and_then(Value::as_str) == Some("handoff_role_pending")
                });
                if !exists {
                    issues.push(json!({
                        "slot": slot,
                        "reason": "handoff_role_pending",
                        "binding": b,
                    }));
                }
            }
        }
    }

    if let Some(role_issues) = snapshot.get("role_issues").and_then(Value::as_array) {
        for role in role_issues {
            issues.push(json!({ "slot": role, "reason": "role_unverified" }));
        }
    }
    let role_queues = snapshot
        .get("role_queues")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut pending_roles = Vec::new();
    for page in &role_queues {
        let vis = page
            .get("visible_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let more = page
            .get("has_more")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if (vis > 0 || more)
            && let Some(role) = page.get("role").and_then(Value::as_str)
            && !pending_roles.contains(&role.to_owned())
        {
            pending_roles.push(role.to_owned());
        }
    }
    for role in pending_roles {
        issues.push(json!({ "slot": role, "reason": "role_queue_pending" }));
    }

    let productive = evidence.len();
    let mut state = "unresolved";
    if issues.is_empty() {
        if productive == roster.len() && !queue_complete {
            state = "productive";
        } else if productive == 0 && queue_complete {
            state = "queue_complete";
        } else {
            issues.push(json!({ "slot": "pool", "reason": "queue_observations_conflict" }));
        }
    }
    let mut eligible: BTreeSet<String> = BTreeSet::new();
    for row in &rows {
        if let Some(arr) = row.get("ready").and_then(Value::as_array) {
            for t in arr {
                if let Some(s) = t.as_str() {
                    eligible.insert(s.to_owned());
                }
            }
        }
    }
    let healthy = matches!(state, "productive" | "queue_complete");
    Ok(json!({
        "state": state,
        "healthy": healthy,
        "productivity": productive,
        "issues": issues,
        "slot_states": Value::Object(slot_states),
        "configured_slots": roster,
        "shortfall": roster.len() - productive,
        "eligible_count": eligible.len(),
        "evidence": evidence,
        "queue": queue,
        "role_queues": role_queues,
        "verification_version": VERIFICATION_VERSION,
        "sampled_at": sampled_at,
    }))
}

pub fn backoff_seconds(attempts: usize) -> f64 {
    BACKOFF_SECS[attempts.min(BACKOFF_SECS.len() - 1)]
}

fn issue_key(issue: &Value) -> (String, Option<ExactBinding>, String) {
    let slot = issue
        .get("slot")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let binding = exact_binding(issue.get("binding"));
    let reason = issue.get("reason").and_then(Value::as_str).unwrap_or("");
    let key_reason =
        if binding.is_none() || matches!(reason, "handoff_role_pending" | "claim_review_pending") {
            reason.to_owned()
        } else {
            String::new()
        };
    (slot, binding, key_reason)
}

/// Reconcile prior unresolved issues against a new snapshot + `assess()` result,
/// matching Python `deploy/hourly-build-check/supervision.py:reconcile`.
pub fn reconcile(prior: &[Value], snapshot: &Value, mut result: Value) -> Value {
    let mut pending: BTreeMap<(String, Option<ExactBinding>, String), Value> = prior
        .iter()
        .map(|item| (issue_key(item), item.clone()))
        .collect();
    let verified_roles: BTreeSet<String> = result["role_queues"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|p| p.get("role").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let failed_roles: BTreeSet<String> = snapshot
        .get("role_issues")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let pending_roles: BTreeSet<String> = result["issues"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|it| it.get("reason").and_then(Value::as_str) == Some("role_queue_pending"))
                .filter_map(|it| it.get("slot").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let mut receipts: BTreeMap<ExactBinding, BTreeSet<String>> = BTreeMap::new();
    if let Some(settled) = snapshot.get("settled").and_then(Value::as_array) {
        for r in settled {
            if let Some(b) = exact_binding(Some(r))
                && let Some(kind) = r.get("kind").and_then(Value::as_str)
                && matches!(
                    kind,
                    "completed"
                        | "released"
                        | "human_blocked"
                        | "successor_claimed"
                        | "successor_completed"
                )
            {
                receipts.entry(b).or_default().insert(kind.to_owned());
            }
        }
    }
    let configured: BTreeSet<String> = result["configured_slots"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let slot_states = result["slot_states"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let rows: Vec<&Value> = snapshot
        .get("slots")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|r| {
                    r.get("slot")
                        .and_then(Value::as_str)
                        .is_some_and(|s| configured.contains(s))
                })
                .collect()
        })
        .unwrap_or_default();
    let productive_rows: Vec<&Value> = rows
        .iter()
        .copied()
        .filter(|r| {
            r.get("slot")
                .and_then(Value::as_str)
                .and_then(|s| slot_states.get(s))
                .and_then(Value::as_str)
                == Some("productive")
        })
        .collect();

    let keys: Vec<_> = pending.keys().cloned().collect();
    for key in keys {
        let item = pending[&key].clone();
        let (ref slot, ref binding_opt, _) = key;
        let reason = item.get("reason").and_then(Value::as_str).unwrap_or("");
        let since = item.get("since").and_then(Value::as_f64).unwrap_or(0.0);
        let kinds = binding_opt
            .as_ref()
            .and_then(|b| receipts.get(b))
            .cloned()
            .unwrap_or_default();
        let cleared = if reason == "handoff_role_pending" {
            kinds.contains("completed")
                || kinds.contains("human_blocked")
                || kinds.contains("successor_completed")
        } else if reason == "claim_review_pending" && binding_opt.is_some() {
            let b = binding_opt.as_ref().unwrap();
            kinds.iter().any(|k| k != "successor_claimed")
                || productive_rows
                    .iter()
                    .any(|w| exact_binding(w.get("binding")).as_ref() == Some(b))
        } else if let Some(b) = binding_opt {
            kinds.iter().any(|k| k != "successor_claimed")
                || (kinds.contains("successor_claimed") && CLAIM_ISSUES.contains(&reason))
                || productive_rows.iter().any(|w| {
                    let cmd_at = finite_time(w.get("command_at")).unwrap_or(-1.0);
                    let wb = exact_binding(w.get("binding"));
                    let birth = live_identity(w).map(|(_, bi)| bi).unwrap_or(-1.0);
                    cmd_at >= since
                        && wb.as_ref().is_some_and(|x| {
                            x.0 == b.0
                                && x.1 == b.1
                                && x.2 == b.2
                                && (x == b || (x.4 != b.4 && birth >= since))
                        })
                })
        } else if let Some(elig) = item.get("eligible").and_then(Value::as_array) {
            let elig_set: BTreeSet<&str> = elig.iter().filter_map(Value::as_str).collect();
            productive_rows.iter().any(|w| {
                let cmd_at = finite_time(w.get("command_at")).unwrap_or(-1.0);
                cmd_at >= since
                    && exact_binding(w.get("binding"))
                        .is_some_and(|b| elig_set.contains(b.2.as_str()))
            }) || receipts.iter().any(|(b, ks)| {
                elig_set.contains(b.2.as_str()) && ks.iter().any(|k| k != "successor_claimed")
            })
        } else if reason == "role_queue_pending" {
            failed_roles.contains(slot)
                || (verified_roles.contains(slot) && !pending_roles.contains(slot))
        } else if reason == "role_unverified" {
            !failed_roles.contains(slot) && !failed_roles.contains("pool_process_scan")
        } else {
            let cur = slot_states.get(slot).and_then(Value::as_str).unwrap_or("");
            let st = result["state"].as_str().unwrap_or("");
            cur == "productive"
                || (st == "queue_complete" && cur == "idle")
                || (matches!(reason, "idle" | "human_blocked") && cur != reason)
                || (reason == "no_slot_evidence" && !rows.is_empty())
                || (reason == "queue_observations_conflict"
                    && matches!(st, "productive" | "queue_complete"))
        };
        if cleared {
            pending.remove(&key);
        }
    }

    let sampled_at = finite_time(snapshot.get("sampled_at")).unwrap_or(0.0);
    if let Some(cur_issues) = result["issues"].as_array() {
        for issue in cur_issues {
            let key = issue_key(issue);
            let since = pending
                .get(&key)
                .and_then(|p| p.get("since"))
                .and_then(Value::as_f64)
                .unwrap_or(sampled_at);
            let mut merged = issue.as_object().cloned().unwrap_or_default();
            merged.insert("since".into(), json!(since));
            pending.insert(key, Value::Object(merged));
        }
    }
    let next_issues: Vec<Value> = pending.into_values().collect();
    let has_pending = !next_issues.is_empty();
    result["issues"] = Value::Array(next_issues);
    if has_pending {
        result["state"] = Value::String("unresolved".into());
        result["healthy"] = Value::Bool(false);
    }
    result
}

pub fn run_cycle(state_dir: &Path, snapshot: &Value, now: f64) -> PoolResult<Value> {
    let _lock = flock_exclusive_nonblocking(&state_dir.join("supervisor.lock"))?;
    let state_path = state_dir.join("supervisor-state.json");
    let prior = match read_private_json(&state_path, Some(0o600), false, 1024 * 1024) {
        Ok(v) => v,
        Err(err) if err.code == "not_found" => json!({}),
        Err(err) => return Err(err),
    };
    let prior_issues: Vec<Value> = prior
        .get("issues")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let assessed = assess(snapshot, Some(now))?;
    let mut reconciled = reconcile(&prior_issues, snapshot, assessed);
    // Exact parity with Python supervision.py:cycle / kick_due:
    // On queue_complete, clear attempt and retry_after so the next outage starts at attempt 1 (300s).
    if reconciled["state"].as_str() == Some("queue_complete") {
        if let Some(obj) = reconciled.as_object_mut() {
            obj.remove("attempt");
            obj.remove("retry_after");
            obj.insert("due_kicks".into(), json!([]));
            obj.insert("updated_at".into(), json!(now));
        }
        let bytes = serde_json::to_vec(&reconciled)?;
        atomic_write_private(&state_path, &bytes, 0o600)?;
        return Ok(reconciled);
    }

    let prior_state = prior.get("state").and_then(Value::as_str).unwrap_or("");
    let prior_ver = prior
        .get("verification_version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let prior_sampled = prior
        .get("sampled_at")
        .and_then(Value::as_f64)
        .unwrap_or(f64::INFINITY);
    let prior_attempt = prior.get("attempt").and_then(Value::as_u64).unwrap_or(0) as usize;
    let prior_retry_after = prior
        .get("retry_after")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);

    let prior_healthy = matches!(prior_state, "productive" | "queue_complete");
    let has_issues = reconciled["issues"]
        .as_array()
        .is_some_and(|a| !a.is_empty());
    let new_shortfall = prior_healthy && reconciled["state"].as_str() == Some("unresolved");
    let invalid_queue_complete = prior_state == "queue_complete"
        && !complete_queue(
            prior.get("queue").unwrap_or(&Value::Null),
            prior_sampled,
            prior_sampled,
        );
    let kick_due = if prior_ver != VERIFICATION_VERSION
        || !prior_sampled.is_finite()
        || prior_sampled > now
        || invalid_queue_complete
    {
        true
    } else if prior_healthy {
        ((prior_sampled as i64) / 3600) < ((now as i64) / 3600)
    } else {
        now >= prior_retry_after
    };
    let due = new_shortfall || kick_due;
    if due {
        // Matches Python: attempt = prior.get("attempt", 0) + 1 if initial["issues"] else 1
        let next_attempt = if has_issues { prior_attempt + 1 } else { 1 };
        let retry_after = now + backoff_seconds(next_attempt - 1);
        reconciled["attempt"] = json!(next_attempt);
        reconciled["retry_after"] = json!(retry_after);
        reconciled["due_kicks"] = reconciled["issues"].clone();
    } else {
        reconciled["attempt"] = json!(prior_attempt);
        if let Some(ra) = prior.get("retry_after") {
            reconciled["retry_after"] = ra.clone();
        }
        reconciled["due_kicks"] = json!([]);
    }
    reconciled["updated_at"] = json!(now);
    let bytes = serde_json::to_vec(&reconciled)?;
    atomic_write_private(&state_path, &bytes, 0o600)?;
    Ok(reconciled)
}

pub fn kick_due(result: &Value, now: f64) -> bool {
    let Some(at) = finite_time(result.get("sampled_at")) else {
        return true;
    };
    if result.get("verification_version").and_then(Value::as_u64) != Some(VERIFICATION_VERSION)
        || at > now
    {
        return true;
    }
    let state = result.get("state").and_then(Value::as_str).unwrap_or("");
    if state == "queue_complete"
        && !complete_queue(result.get("queue").unwrap_or(&Value::Null), at, at)
    {
        return true;
    }
    if matches!(state, "productive" | "queue_complete") {
        return (at.floor() as i64).div_euclid(3600) < (now.floor() as i64).div_euclid(3600);
    }
    let retry_after = result
        .get("retry_after")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    now >= retry_after
}

// Keep BINDING_FIELDS referenced cleanly for schema documentation parity.
#[allow(dead_code)]
fn _binding_fields() -> &'static [&'static str] {
    BINDING_FIELDS
}
