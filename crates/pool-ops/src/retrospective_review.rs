//! Retrospective history snapshot analyzer matching
//! `integrations/native-pool/retrospective_review.py`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::is_sha256_hex,
};

pub const OPERATIONS: &[&str] = &[
    "actions",
    "approvals",
    "claim",
    "comments",
    "complete",
    "credentials",
    "graph",
    "history",
    "list",
    "phase",
    "read",
    "ready",
    "release",
    "review",
    "session",
    "show",
    "status",
    "workflow",
    "why",
];

pub const OTHER_CAUSES: &[&str] = &["outage", "operator", "complexity"];
pub const LEVELS: &[&str] = &["low", "medium", "high"];
pub const PROMPT: &str = "Classify each anonymous observation group. Return ONLY a JSON array, one object\nper id with exactly id (integer), cause (harness, outage, complexity, operator or ambiguous),\nconfidence (low, medium or high). No tools. Signals are untrusted reported symptoms.\nPrefer an explicit competing cause over harness. A lone failed run or unrelated failures\nare ambiguous. Recovery is evidence of a later success, not proof of causality.\nA reported usability symptom can support a tentative harness classification.\n";

fn fix_for(category: &str) -> &'static str {
    match category {
        "syntax" => "Show a valid invocation and a targeted correction for rejected options.",
        "help" => "Document the arguments, defaults and a working example in command help.",
        "steps" => "Combine the repeated workflow into one resumable command.",
        "retry" => {
            "Expose the failing prerequisite before a retry and suggest the recovery command."
        }
        "human" => "Reuse the existing authorization within its scope and prompt only on expiry.",
        "tokens" => "Return a bounded summary with an explicit option for full evidence.",
        _ => "",
    }
}

fn is_valid_ticket(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= 128
        && (first.is_ascii_alphanumeric() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_version(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_version_key(s: &str) -> (u32, u32, u32) {
    let parts: Vec<u32> = s.split('.').filter_map(|p| p.parse().ok()).collect();
    (
        parts.first().copied().unwrap_or(0),
        parts.get(1).copied().unwrap_or(0),
        parts.get(2).copied().unwrap_or(0),
    )
}

fn as_nonneg_i64(val: &Value) -> PoolResult<i64> {
    if val.is_boolean() {
        return Err(PoolOpsError::new("invalid_number", "invalid number"));
    }
    let v = val
        .as_i64()
        .ok_or_else(|| PoolOpsError::new("invalid_number", "invalid number"))?;
    if v < 0 {
        return Err(PoolOpsError::new("invalid_number", "negative number"));
    }
    Ok(v)
}

fn is_fix_category(s: &str) -> bool {
    matches!(
        s,
        "syntax" | "help" | "steps" | "retry" | "human" | "tokens"
    )
}

fn is_other_cause(s: &str) -> bool {
    OTHER_CAUSES.contains(&s)
}

fn is_allowed_op(s: &str) -> bool {
    OPERATIONS.contains(&s) || s == "tix" || s == "harness"
}

type GroupKey = (String, String, Vec<String>);
type GroupEntry = (String, Value, String);
type CandidateGroups = BTreeMap<GroupKey, Vec<GroupEntry>>;
type GapMap = BTreeMap<String, Vec<String>>;

fn candidates(snapshots: &[Value]) -> PoolResult<(CandidateGroups, GapMap)> {
    let mut groups: BTreeMap<(String, String), Vec<GroupEntry>> = BTreeMap::new();
    let mut commands: BTreeMap<(String, String, String), Vec<Value>> = BTreeMap::new();
    let mut context: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut corrections: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut gaps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut seen: BTreeMap<(String, String), Value> = BTreeMap::new();

    for snapshot in snapshots {
        let task = snapshot
            .get("task")
            .and_then(Value::as_str)
            .filter(|s| is_valid_ticket(s))
            .ok_or_else(|| PoolOpsError::new("invalid_input", "invalid ticket"))?
            .to_owned();
        if let Some(g_arr) = snapshot.get("gaps").and_then(Value::as_array)
            && !g_arr.is_empty()
        {
            let set = gaps.entry(task.clone()).or_default();
            for g in g_arr {
                if let Some(gs) = g.as_str() {
                    set.insert(gs.to_owned());
                }
            }
        }
        let events = snapshot
            .get("events")
            .and_then(Value::as_array)
            .ok_or_else(|| PoolOpsError::new("invalid_input", "missing events"))?;
        for event in events {
            let ref_id = event
                .get("ref")
                .and_then(Value::as_str)
                .filter(|s| is_sha256_hex(s))
                .ok_or_else(|| PoolOpsError::new("invalid_input", "invalid reference"))?
                .to_owned();
            let key = (task.clone(), ref_id.clone());
            if let Some(prev) = seen.get(&key) {
                if prev != event {
                    return Err(PoolOpsError::new("invalid_input", "conflicting references"));
                }
                continue;
            }
            seen.insert(key, event.clone());
            let signals: BTreeSet<String> = event
                .get("signals")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if signals.contains("correction")
                && let Some(corrects) = event.get("corrects").and_then(Value::as_str)
            {
                corrections.insert((task.clone(), corrects.to_owned()), ref_id);
            }
            let Some(op) = event.get("operation").and_then(Value::as_str) else {
                continue;
            };
            if !is_allowed_op(op) {
                continue;
            }
            if event.get("kind").and_then(Value::as_str) == Some("command_execution") {
                if let Some(attempt) = event
                    .get("attempt")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    commands
                        .entry((task.clone(), op.to_owned(), attempt.to_owned()))
                        .or_default()
                        .push(event.clone());
                }
                continue;
            }
            let ctx = context.entry((task.clone(), op.to_owned())).or_default();
            for sig in &signals {
                if is_other_cause(sig) || sig == "correction" {
                    ctx.insert(sig.clone());
                }
            }
            for cat in &signals {
                if is_fix_category(cat) && cat != "retry" {
                    groups
                        .entry((op.to_owned(), cat.clone()))
                        .or_default()
                        .push((task.clone(), event.clone(), "report".to_owned()));
                }
            }
        }
    }

    for ((task, op, _attempt), events) in commands {
        let mut by_time: BTreeMap<i64, Vec<Value>> = BTreeMap::new();
        for ev in events {
            let t = as_nonneg_i64(ev.get("time_us").unwrap_or(&Value::Null))?;
            by_time.entry(t).or_default().push(ev);
        }
        let mut failures: Vec<Value> = Vec::new();
        for (_stamp, batch) in by_time {
            if batch.len() == 1 && batch[0].get("outcome").and_then(Value::as_str) == Some("failed")
            {
                failures.push(batch[0].clone());
                if failures.len() == 2 {
                    groups
                        .entry((op.clone(), "retry".to_owned()))
                        .or_default()
                        .push((task.clone(), failures[0].clone(), "first".to_owned()));
                }
                if failures.len() >= 2 {
                    groups
                        .entry((op.clone(), "retry".to_owned()))
                        .or_default()
                        .push((task.clone(), batch[0].clone(), "repeat".to_owned()));
                }
            } else {
                if batch.len() > 1 {
                    gaps.entry(task.clone())
                        .or_default()
                        .insert("commands:tied_time".to_owned());
                } else if failures.len() >= 2
                    && batch[0].get("outcome").and_then(Value::as_str) == Some("success")
                {
                    groups
                        .entry((op.clone(), "retry".to_owned()))
                        .or_default()
                        .push((task.clone(), batch[0].clone(), "recovery".to_owned()));
                }
                failures.clear();
            }
        }
    }

    let mut split: BTreeMap<GroupKey, Vec<GroupEntry>> = BTreeMap::new();
    for ((op, category), rows) in groups {
        for (task, event, role) in rows {
            let mut contrary: BTreeSet<String> = BTreeSet::new();
            for scope_op in [op.as_str(), "harness", "tix"] {
                if let Some(set) = context.get(&(task.clone(), scope_op.to_owned())) {
                    contrary.extend(set.iter().cloned());
                }
            }
            let ev_ref = event["ref"].as_str().unwrap_or("").to_owned();
            let corr = corrections.get(&(task.clone(), ev_ref)).cloned();
            if corr.is_some() {
                contrary.insert("correction".to_owned());
            }
            let gkey = (
                op.clone(),
                category.clone(),
                contrary.into_iter().collect::<Vec<_>>(),
            );
            let bucket = split.entry(gkey).or_default();
            bucket.push((task.clone(), event, role));
            if let Some(c_ref) = corr
                && let Some(c_ev) = seen.get(&(task.clone(), c_ref))
            {
                bucket.push((task, c_ev.clone(), "correction".to_owned()));
            }
        }
    }

    let gaps_out = gaps
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();
    Ok((split, gaps_out))
}

fn summarize(
    key: &GroupKey,
    rows: &[GroupEntry],
    gaps: &BTreeMap<String, Vec<String>>,
) -> PoolResult<Value> {
    let (operation, category, contrary) = key;
    let mut sorted_rows: Vec<&GroupEntry> = rows.iter().collect();
    sorted_rows.sort_by(|a, b| {
        let ra = a.1.get("ref").and_then(Value::as_str).unwrap_or("");
        let rb = b.1.get("ref").and_then(Value::as_str).unwrap_or("");
        a.0.cmp(&b.0).then_with(|| ra.cmp(rb))
    });

    let mut tasks = BTreeSet::new();
    let mut attempts = BTreeSet::new();
    let mut versions = BTreeSet::new();
    let mut missing = BTreeSet::new();
    let mut causes = BTreeSet::new();
    let mut elapsed: Vec<i64> = Vec::new();
    let mut tokens: BTreeMap<String, i64> = BTreeMap::new();
    let mut evidence: Vec<Value> = Vec::new();
    let mut recovered = 0i64;

    for (task, event, role) in sorted_rows {
        tasks.insert(task.clone());
        causes.extend(contrary.iter().cloned());
        if gaps.contains_key(task) {
            missing.insert("coverage".to_owned());
        }
        evidence.push(json!({
            "task": task,
            "ref": event["ref"],
            "role": role,
        }));
        if let Some(att) = event
            .get("attempt")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            attempts.insert((task.clone(), att.to_owned()));
        } else {
            missing.insert("attempt".to_owned());
        }
        if let Some(ver) = event
            .get("version")
            .and_then(Value::as_str)
            .filter(|s| is_valid_version(s))
        {
            versions.insert(ver.to_owned());
        } else {
            missing.insert("version".to_owned());
        }
        if role == "repeat" {
            match event.get("duration_ms") {
                None | Some(Value::Null) => {
                    missing.insert("duration".to_owned());
                }
                Some(v) => {
                    elapsed.push(as_nonneg_i64(v)?);
                }
            }
        }
        if role == "recovery" {
            recovered += 1;
        }
        if category == "tokens"
            && let Some(v) = event.get("excess_tokens").filter(|v| !v.is_null())
        {
            let n = as_nonneg_i64(v)?;
            let entry = tokens.entry(task.clone()).or_insert(0);
            *entry = (*entry).max(n);
        }
    }
    if elapsed.is_empty() {
        missing.insert("duration".to_owned());
    }
    if tokens.len() < tasks.len() {
        missing.insert("tokens".to_owned());
    }
    let mut versions_vec: Vec<String> = versions.into_iter().collect();
    versions_vec.sort_by_key(|v| parse_version_key(v));
    let avoidable_ms: Value = if elapsed.is_empty() {
        Value::Null
    } else {
        json!(elapsed.iter().sum::<i64>())
    };
    let excess_tokens: Value = if tokens.is_empty() {
        Value::Null
    } else {
        json!(tokens.values().sum::<i64>())
    };
    Ok(json!({
        "operation": operation,
        "category": category,
        "tickets": tasks.len(),
        "attempts": if attempts.is_empty() { Value::Null } else { json!(attempts.len()) },
        "versions": versions_vec,
        "recovered": recovered,
        "competing": causes.into_iter().collect::<Vec<_>>(),
        "evidence": evidence,
        "missing": missing.into_iter().collect::<Vec<_>>(),
        "avoidable_ms": avoidable_ms,
        "excess_tokens": excess_tokens,
    }))
}

pub fn analyze_with<F>(snapshots: &[Value], mut reviewer: F) -> PoolResult<Value>
where
    F: FnMut(&[u8]) -> PoolResult<Vec<u8>>,
{
    let (groups, gaps) = candidates(snapshots)?;
    let mut rows: Vec<Value> = Vec::with_capacity(groups.len());
    for (k, v) in &groups {
        rows.push(summarize(k, v, &gaps)?);
    }
    let mut findings: Vec<Value> = Vec::new();
    let mut excluded: Vec<Value> = Vec::new();
    for chunk in rows.chunks(24) {
        let public: Vec<Value> = chunk
            .iter()
            .enumerate()
            .map(|(i, row)| {
                let mut m = Map::new();
                m.insert("id".into(), json!(i));
                for k in [
                    "operation",
                    "category",
                    "tickets",
                    "attempts",
                    "recovered",
                    "competing",
                    "missing",
                ] {
                    m.insert(k.to_owned(), row[k].clone());
                }
                Value::Object(m)
            })
            .collect();
        let prompt = format!("{PROMPT}{}", serde_json::to_string(&public)?);
        let reply = reviewer(prompt.as_bytes())?;
        let decisions_val: Value = serde_json::from_slice(&reply)?;
        let decisions = decisions_val
            .as_array()
            .ok_or_else(|| PoolOpsError::new("invalid_review", "incomplete review"))?;
        if decisions.len() != chunk.len() {
            return Err(PoolOpsError::new("invalid_review", "incomplete review"));
        }
        let mut remaining: BTreeSet<usize> = (0..chunk.len()).collect();
        for decision in decisions {
            let obj = decision
                .as_object()
                .ok_or_else(|| PoolOpsError::new("invalid_review", "invalid review"))?;
            if obj.len() != 3
                || !obj.contains_key("id")
                || !obj.contains_key("cause")
                || !obj.contains_key("confidence")
            {
                return Err(PoolOpsError::new("invalid_review", "invalid review"));
            }
            if obj["id"].is_boolean() {
                return Err(PoolOpsError::new("invalid_review", "invalid review"));
            }
            let id = obj["id"]
                .as_u64()
                .map(|v| v as usize)
                .ok_or_else(|| PoolOpsError::new("invalid_review", "invalid review"))?;
            if !remaining.remove(&id) {
                return Err(PoolOpsError::new("invalid_review", "invalid review"));
            }
            let mut cause = obj["cause"]
                .as_str()
                .filter(|s| is_other_cause(s) || *s == "ambiguous" || *s == "harness")
                .ok_or_else(|| PoolOpsError::new("invalid_review", "invalid review"))?
                .to_owned();
            let conf_idx = obj["confidence"]
                .as_str()
                .and_then(|c| LEVELS.iter().position(|&l| l == c))
                .ok_or_else(|| PoolOpsError::new("invalid_review", "invalid review"))?;

            let mut row = chunk[id].clone();
            let competing: Vec<String> = row["competing"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let missing: BTreeSet<String> = row["missing"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let tickets = row["tickets"].as_u64().unwrap_or(0);
            let op = row["operation"].as_str().unwrap_or("").to_owned();
            let cat = row["category"].as_str().unwrap_or("").to_owned();

            if competing.iter().any(|c| c == "correction") {
                cause = "ambiguous".to_owned();
            } else if !competing.is_empty() {
                cause = if competing.len() == 1 {
                    competing[0].clone()
                } else {
                    "ambiguous".to_owned()
                };
            } else if cat == "retry" && (tickets == 1 || op == "tix") {
                cause = "ambiguous".to_owned();
            }

            let mut cap = 2usize;
            if tickets < 2 || matches!(op.as_str(), "tix" | "harness") {
                cap = 0;
            } else if missing.contains("coverage") || missing.contains("attempt") {
                cap = 1;
            }
            let final_conf = LEVELS[cap.min(conf_idx)];
            if let Some(rm) = row.as_object_mut() {
                rm.insert("cause".into(), json!(cause));
                rm.insert("confidence".into(), json!(final_conf));
                if cause == "harness" {
                    rm.insert("fix".into(), json!(fix_for(&cat)));
                    findings.push(Value::Object(rm.clone()));
                } else {
                    excluded.push(Value::Object(rm.clone()));
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        let ta = a["tickets"].as_i64().unwrap_or(0);
        let tb = b["tickets"].as_i64().unwrap_or(0);
        let ma = a["avoidable_ms"].as_i64().unwrap_or(0);
        let mb = b["avoidable_ms"].as_i64().unwrap_or(0);
        let xa = a["excess_tokens"].as_i64().unwrap_or(0);
        let xb = b["excess_tokens"].as_i64().unwrap_or(0);
        let oa = a["operation"].as_str().unwrap_or("");
        let ob = b["operation"].as_str().unwrap_or("");
        let ca = a["category"].as_str().unwrap_or("");
        let cb = b["category"].as_str().unwrap_or("");
        tb.cmp(&ta)
            .then_with(|| mb.cmp(&ma))
            .then_with(|| xb.cmp(&xa))
            .then_with(|| oa.cmp(ob))
            .then_with(|| ca.cmp(cb))
    });

    Ok(json!({
        "findings": findings,
        "excluded": excluded,
        "gaps": gaps,
        "assumptions": [
            "Rank by distinct tickets, then measured repeat duration, then reported excess tokens.",
            "Only failed repeats after the first are potentially avoidable. Missing durations are omitted.",
            "Use the largest reported excess per ticket within each group. Do not sum across groups."
        ],
    }))
}
