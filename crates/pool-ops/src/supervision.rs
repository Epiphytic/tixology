//! Hourly build supervision and observer checks matching
//! `deploy/hourly-build-check/{supervision,observe,blocker_review}.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use serde_json::{Value, json};

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{
        atomic_write_private, flock_exclusive_nonblocking, now_unix_secs, read_private_json,
    },
};

pub const LEASE_MARGIN_SECS: f64 = 45.0;
pub const COMMAND_WINDOW_SECS: f64 = 20.0 * 60.0;
pub const BACKOFF_SECS: [f64; 4] = [300.0, 900.0, 1800.0, 3600.0];

pub fn classify_slot(
    row: &Value,
    now: f64,
    duplicate_claims: &BTreeSet<String>,
    duplicate_pids: &BTreeSet<i64>,
) -> Vec<String> {
    let mut issues = Vec::new();
    let slot = row.get("slot").and_then(Value::as_str).unwrap_or("unknown");
    let pid = row.get("pid").and_then(Value::as_i64);
    let alive = row.get("alive").and_then(Value::as_bool).unwrap_or(false);
    let claim_id = row.get("claim_id").and_then(Value::as_str).unwrap_or("");
    let lease_expires = row.get("lease_expires_at").and_then(Value::as_f64);

    if let Some(p) = pid
        && duplicate_pids.contains(&p)
    {
        issues.push(format!("duplicate_pid:{slot}:{p}"));
    }
    if !claim_id.is_empty() && duplicate_claims.contains(claim_id) {
        issues.push(format!("duplicate_claim:{slot}:{claim_id}"));
    }
    if !claim_id.is_empty() && !alive {
        issues.push(format!("dead_worker_holding_claim:{slot}"));
    }
    if let Some(exp) = lease_expires
        && !claim_id.is_empty()
        && exp <= now + LEASE_MARGIN_SECS
    {
        issues.push(format!("lease_near_or_past_expiry:{slot}"));
    }
    issues
}

pub fn assess(snapshot: &Value, now_opt: Option<f64>) -> PoolResult<Value> {
    let now = now_opt.unwrap_or_else(now_unix_secs);
    let slots = snapshot
        .get("slots")
        .and_then(Value::as_array)
        .ok_or_else(|| PoolOpsError::new("invalid_input", "snapshot missing slots array"))?;

    let mut claim_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut pid_counts: BTreeMap<i64, usize> = BTreeMap::new();
    for row in slots {
        if let Some(c) = row.get("claim_id").and_then(Value::as_str)
            && !c.is_empty()
        {
            *claim_counts.entry(c.to_owned()).or_insert(0) += 1;
        }
        if let Some(p) = row.get("pid").and_then(Value::as_i64)
            && p > 0
        {
            *pid_counts.entry(p).or_insert(0) += 1;
        }
    }
    let dup_claims: BTreeSet<String> = claim_counts
        .into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|(k, _)| k)
        .collect();
    let dup_pids: BTreeSet<i64> = pid_counts
        .into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|(k, _)| k)
        .collect();

    let mut issues = Vec::new();
    for row in slots {
        issues.extend(classify_slot(row, now, &dup_claims, &dup_pids));
    }
    if let Some(queue) = snapshot.get("queue").and_then(Value::as_object) {
        let ready = queue.get("ready").and_then(Value::as_u64).unwrap_or(0);
        let active = queue.get("active").and_then(Value::as_u64).unwrap_or(0);
        if ready > 0 && active == 0 {
            issues.push("ready_work_unclaimed".to_owned());
        }
    }
    issues.sort();
    issues.dedup();
    Ok(json!({
        "healthy": issues.is_empty(),
        "issues": issues,
        "sampled_at": now,
        "slot_count": slots.len(),
    }))
}

pub fn backoff_seconds(attempts: usize) -> f64 {
    BACKOFF_SECS[attempts.min(BACKOFF_SECS.len() - 1)]
}

pub fn reconcile_state(prior: &Value, current: &Value, now: f64) -> Value {
    let cur_issues: BTreeSet<String> = current
        .get("issues")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut tracked = prior
        .get("tracked")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut next_tracked = serde_json::Map::new();
    let mut due_kicks = Vec::new();

    for issue in cur_issues {
        let (attempts, next_kick_at) = if let Some(prev) = tracked.remove(&issue) {
            let a = prev.get("attempts").and_then(Value::as_u64).unwrap_or(0) as usize;
            let n = prev
                .get("next_kick_at")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            if now >= n {
                due_kicks.push(issue.clone());
                let next_a = a + 1;
                (next_a, now + backoff_seconds(next_a - 1))
            } else {
                (a, n)
            }
        } else {
            due_kicks.push(issue.clone());
            (1, now + backoff_seconds(0))
        };
        next_tracked.insert(
            issue,
            json!({
                "attempts": attempts,
                "next_kick_at": next_kick_at,
                "last_seen": now,
            }),
        );
    }

    json!({
        "healthy": current.get("healthy").and_then(Value::as_bool).unwrap_or(false),
        "tracked": Value::Object(next_tracked),
        "due_kicks": due_kicks,
        "updated_at": now,
    })
}

pub fn run_cycle(state_dir: &Path, snapshot: &Value, now: f64) -> PoolResult<Value> {
    let _lock = flock_exclusive_nonblocking(&state_dir.join("supervisor.lock"))?;
    let state_path = state_dir.join("supervisor-state.json");
    let prior = match read_private_json(&state_path, Some(0o600), false, 1024 * 1024) {
        Ok(v) => v,
        Err(err) if err.code == "not_found" => json!({}),
        Err(err) => return Err(err),
    };
    let current = assess(snapshot, Some(now))?;
    let reconciled = reconcile_state(&prior, &current, now);
    let bytes = serde_json::to_vec(&reconciled)?;
    atomic_write_private(&state_path, &bytes, 0o600)?;
    Ok(reconciled)
}
