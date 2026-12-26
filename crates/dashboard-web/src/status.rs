//! Pure-Rust/WASM projection for the per-project status dashboard.
//! Computes dwell time, total age, exact UTC ISO-8601 timestamps, In Process
//! vs Queued partitioning, priority/phase grouping, and deep links.

use std::collections::BTreeMap;

use serde_json::{Value, json};

pub const MAX_INPUT_BYTES: usize = 64 * 1024;

fn is_valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_in_process(status: &str) -> bool {
    matches!(
        status,
        "claimed" | "awaiting-review" | "reviewing" | "accepted"
    )
}

/// Howard Hinnant's civil-from-days algorithm for exact UTC ISO-8601 output.
pub fn format_iso_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub fn format_duration(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let minutes = secs / 60;
    if minutes < 60 {
        return format!("{minutes}m");
    }
    let hours = minutes / 60;
    let rem_minutes = minutes % 60;
    if hours < 24 {
        return if rem_minutes == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {rem_minutes}m")
        };
    }
    let days = hours / 24;
    let rem_hours = hours % 24;
    if rem_hours == 0 {
        format!("{days}d")
    } else {
        format!("{days}d {rem_hours}h")
    }
}

fn opt_iso(value: &Value) -> Value {
    match value.as_i64() {
        Some(secs) => Value::String(format_iso_utc(secs)),
        None => Value::Null,
    }
}

fn elapsed_pair(observed_at: i64, start: &Value) -> (Option<u64>, String) {
    let Some(ts) = start.as_i64() else {
        return (None, "unknown".to_owned());
    };
    let delta = observed_at.saturating_sub(ts).max(0) as u64;
    (Some(delta), format_duration(delta))
}

fn enrich_item(item: &Value, observed_at: i64) -> Value {
    let id = item["id"].as_str().unwrap_or("");
    let phase_id = item["phase_id"].as_str().filter(|s| is_valid_id(s));
    let (dwell_secs, dwell_label) = elapsed_pair(observed_at, &item["state_since"]);
    let (age_secs, age_label) = elapsed_pair(observed_at, &item["created_at"]);
    let latest_activity = if item["latest_activity"].is_object() {
        let mut act = item["latest_activity"].clone();
        act["recorded_at_iso"] = opt_iso(&item["latest_activity"]["recorded_at"]);
        act
    } else {
        Value::Null
    };
    let mut out = item.clone();
    out["dwell_secs"] = json!(dwell_secs);
    out["dwell_label"] = json!(dwell_label);
    out["age_secs"] = json!(age_secs);
    out["age_label"] = json!(age_label);
    out["state_since_iso"] = opt_iso(&item["state_since"]);
    out["created_at_iso"] = opt_iso(&item["created_at"]);
    out["lease_expires_iso"] = opt_iso(&item["lease_expires_at"]);
    out["deferred_until_iso"] = opt_iso(&item["deferred_until"]);
    out["latest_activity"] = latest_activity;
    out["deep_link"] = if is_valid_id(id) {
        json!(format!("#view=task&id={id}"))
    } else {
        Value::Null
    };
    out["phase_deep_link"] = match phase_id {
        Some(pid) => json!(format!("#view=phase&id={pid}")),
        None => Value::Null,
    };
    out
}

fn sort_items(items: &mut [Value]) {
    items.sort_by(|a, b| {
        let pa = a["priority"].as_i64().unwrap_or(100);
        let pb = b["priority"].as_i64().unwrap_or(100);
        pb.cmp(&pa)
            .then_with(|| {
                let pha = a["phase_id"].as_str();
                let phb = b["phase_id"].as_str();
                match (pha, phb) {
                    (Some(x), Some(y)) => x.cmp(y),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
            })
            .then_with(|| {
                let path_a = a["path"].as_str().unwrap_or("");
                let path_b = b["path"].as_str().unwrap_or("");
                path_a.cmp(path_b)
            })
    });
}

type GroupKey = (std::cmp::Reverse<i64>, bool, String);
type GroupEntry = (Option<String>, Vec<Value>);

fn group_items(items: &[Value]) -> Vec<Value> {
    // Key: (Reverse priority, has_no_phase bool, phase_id)
    let mut groups: BTreeMap<GroupKey, GroupEntry> = BTreeMap::new();
    for item in items {
        let prio = item["priority"].as_i64().unwrap_or(100);
        let phase_id = item["phase_id"]
            .as_str()
            .filter(|s| is_valid_id(s))
            .map(str::to_owned);
        let unphased = phase_id.is_none();
        let key_phase = phase_id.clone().unwrap_or_default();
        let entry = groups
            .entry((std::cmp::Reverse(prio), unphased, key_phase))
            .or_insert_with(|| (phase_id, Vec::new()));
        entry.1.push(item.clone());
    }
    groups
        .into_iter()
        .map(|((prio, _, _), (phase_id, group_items))| {
            let phase_deep_link = phase_id
                .as_deref()
                .map(|pid| format!("#view=phase&id={pid}"));
            let phase_label = phase_id.clone().unwrap_or_else(|| "Unphased".to_owned());
            json!({
                "priority": prio.0,
                "phase_id": phase_id,
                "phase_label": phase_label,
                "phase_deep_link": phase_deep_link,
                "items": group_items,
            })
        })
        .collect()
}

fn parse_input(raw_json: &str) -> Result<Value, &'static str> {
    if raw_json.len() > MAX_INPUT_BYTES {
        return Err("status payload exceeds 64 KiB limit");
    }
    serde_json::from_str(raw_json).map_err(|_| "invalid status JSON")
}

fn pct(completed: u64, total: u64) -> u64 {
    completed
        .saturating_mul(100)
        .checked_div(total)
        .unwrap_or(0)
}

pub fn project_status_board(raw_json: &str) -> Result<String, &'static str> {
    let raw = parse_input(raw_json)?;
    let observed_at = raw["observed_at"]
        .as_i64()
        .ok_or("missing observed_at timestamp")?;
    let mut in_process = Vec::new();
    let mut queued = Vec::new();
    if let Some(items) = raw["items"].as_array() {
        for item in items {
            let enriched = enrich_item(item, observed_at);
            if is_in_process(enriched["status"].as_str().unwrap_or("")) {
                in_process.push(enriched);
            } else {
                queued.push(enriched);
            }
        }
    }
    sort_items(&mut in_process);
    sort_items(&mut queued);
    let in_process_groups = group_items(&in_process);
    let queued_groups = group_items(&queued);
    let phases: Vec<Value> = raw["phases"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    let id = p["id"].as_str().filter(|s| is_valid_id(s))?;
                    let total = p["total"].as_u64().unwrap_or(0);
                    let completed = p["completed"].as_u64().unwrap_or(0);
                    let mut out = p.clone();
                    out["deep_link"] = json!(format!("#view=phase&id={id}"));
                    out["progress_percent"] = json!(pct(completed, total));
                    Some(out)
                })
                .collect()
        })
        .unwrap_or_default();

    let server_in_process = raw["counts"]["in_process"]
        .as_u64()
        .unwrap_or(in_process.len() as u64);
    let server_queued = raw["counts"]["queued"]
        .as_u64()
        .unwrap_or(queued.len() as u64);
    let server_total = raw["counts"]["total"]
        .as_u64()
        .or_else(|| raw["total"].as_u64())
        .unwrap_or(server_in_process + server_queued);

    let doctor = if raw["doctor"].is_object() {
        let mut d = raw["doctor"].clone();
        if d["observed_at"].as_i64().is_none() {
            d["observed_at"] = json!(observed_at);
        }
        project_doctor_status(&d.to_string())
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    } else {
        None
    };

    let mut board = json!({
        "version": raw["version"].as_u64().unwrap_or(1),
        "project": raw["project"],
        "scope": raw["scope"],
        "observed_at": observed_at,
        "observed_at_iso": format_iso_utc(observed_at),
        "total": server_total,
        "has_more": raw["has_more"].as_bool().unwrap_or(false),
        "counts": {
            "in_process": server_in_process,
            "queued": server_queued,
            "total": server_total,
        },
        "in_process": in_process,
        "queued": queued,
        "in_process_groups": in_process_groups,
        "queued_groups": queued_groups,
        "phases": phases,
    });
    if let Some(d) = doctor {
        board["doctor"] = d;
    }
    Ok(board.to_string())
}

pub fn project_task_detail(raw_json: &str) -> Result<String, &'static str> {
    let raw = parse_input(raw_json)?;
    let observed_at = raw["observed_at"]
        .as_i64()
        .ok_or("missing observed_at timestamp")?;
    let mut task = enrich_item(&raw["task"], observed_at);
    task["back_deep_link"] = json!("#view=overview");
    if task["review"].is_object() {
        let mut review = task["review"].clone();
        review["review_expires_iso"] = opt_iso(&review["review_expires_at"]);
        task["review"] = review;
    }
    let activity: Vec<Value> = raw["activity"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|entry| {
                    let mut out = entry.clone();
                    out["recorded_at_iso"] = opt_iso(&entry["recorded_at"]);
                    out
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({
        "version": raw["version"].as_u64().unwrap_or(1),
        "project": raw["project"],
        "scope": raw["scope"],
        "observed_at": observed_at,
        "observed_at_iso": format_iso_utc(observed_at),
        "task": task,
        "dependencies": raw["dependencies"],
        "activity": activity,
    })
    .to_string())
}

pub fn project_phase_detail(raw_json: &str) -> Result<String, &'static str> {
    let raw = parse_input(raw_json)?;
    let observed_at = raw["observed_at"]
        .as_i64()
        .ok_or("missing observed_at timestamp")?;
    let total = raw["counts"]["total"].as_u64().unwrap_or(0);
    let completed = raw["counts"]["completed"].as_u64().unwrap_or(0);
    let mut phase = raw["phase"].clone();
    phase["progress_percent"] = json!(pct(completed, total));
    phase["back_deep_link"] = json!("#view=overview");
    let waves: Vec<Value> = raw["waves"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|w| {
                    let wt = w["total"].as_u64().unwrap_or(0);
                    let wc = w["completed"].as_u64().unwrap_or(0);
                    let mut out = w.clone();
                    out["progress_percent"] = json!(pct(wc, wt));
                    out
                })
                .collect()
        })
        .unwrap_or_default();
    let mut in_process = Vec::new();
    let mut queued = Vec::new();
    if let Some(items) = raw["items"].as_array() {
        for item in items {
            let enriched = enrich_item(item, observed_at);
            if is_in_process(enriched["status"].as_str().unwrap_or("")) {
                in_process.push(enriched);
            } else {
                queued.push(enriched);
            }
        }
    }
    sort_items(&mut in_process);
    sort_items(&mut queued);
    Ok(json!({
        "version": raw["version"].as_u64().unwrap_or(1),
        "project": raw["project"],
        "scope": raw["scope"],
        "observed_at": observed_at,
        "observed_at_iso": format_iso_utc(observed_at),
        "phase": phase,
        "counts": raw["counts"],
        "waves": waves,
        "has_more": raw["has_more"].as_bool().unwrap_or(false),
        "in_process": in_process,
        "queued": queued,
    })
    .to_string())
}

pub fn parse_deep_link(fragment: &str) -> String {
    let stripped = fragment.strip_prefix('#').unwrap_or(fragment);
    if stripped.is_empty() || stripped.len() > 256 {
        return json!({"view": "overview"}).to_string();
    }
    let mut view = None;
    let mut id = None;
    for pair in stripped.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return json!({"view": "overview"}).to_string();
        };
        match k {
            "view" if view.is_none() => view = Some(v),
            "id" if id.is_none() => id = Some(v),
            _ => return json!({"view": "overview"}).to_string(),
        }
    }
    match (view, id) {
        (Some("task"), Some(task_id)) if is_valid_id(task_id) => {
            json!({"view": "task", "id": task_id}).to_string()
        }
        (Some("phase"), Some(phase_id)) if is_valid_id(phase_id) => {
            json!({"view": "phase", "id": phase_id}).to_string()
        }
        _ => json!({"view": "overview"}).to_string(),
    }
}

fn is_fleet_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn fleet_has_token_prefix(haystack: &str, prefix: &str, min_tail: usize) -> bool {
    let bytes = haystack.as_bytes();
    let plen = prefix.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(prefix) {
        let idx = start + rel;
        let left_ok = idx == 0 || !is_fleet_ident_byte(bytes[idx - 1]);
        if left_ok {
            let count = bytes[idx + plen..]
                .iter()
                .take_while(|b| is_fleet_ident_byte(**b))
                .count();
            if count >= min_tail {
                return true;
            }
        }
        start = idx + plen;
    }
    false
}

fn fleet_has_aws_key_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    for prefix in ["AKIA", "ASIA"] {
        let mut start = 0;
        while let Some(rel) = text[start..].find(prefix) {
            let idx = start + rel;
            let left_ok = idx == 0 || !is_fleet_ident_byte(bytes[idx - 1]);
            let end = idx + 20;
            if left_ok && end <= bytes.len() {
                let tail = &bytes[idx + 4..end];
                let right_ok = end == bytes.len() || !is_fleet_ident_byte(bytes[end]);
                if right_ok
                    && tail
                        .iter()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                {
                    return true;
                }
            }
            start = idx + 4;
        }
    }
    false
}

fn fleet_has_bare_64_hex(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let right_ok = i == bytes.len() || !bytes[i].is_ascii_alphanumeric();
            if left_ok && right_ok && i - start == 64 {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn fleet_has_labeled_hex(lower: &str) -> bool {
    for label in ["secret=", "secret:", "token=", "token:", "key=", "key:"] {
        if let Some(pos) = lower.find(label) {
            let after = lower[pos + label.len()..].trim_start();
            if after.bytes().take_while(|b| b.is_ascii_hexdigit()).count() >= 32 {
                return true;
            }
        }
    }
    false
}

fn sanitize_fleet_str(value: &Value, max_chars: usize) -> Value {
    let Some(raw) = value.as_str() else {
        return Value::Null;
    };
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let lower = cleaned.to_ascii_lowercase();
    let secret = lower.contains("-----begin ")
        || lower.contains("bearer ")
        || lower.contains("tixology_lease_token")
        || lower.contains("lease_token")
        || cleaned.contains("/Users/")
        || cleaned.contains("/home/")
        || fleet_has_token_prefix(&lower, "nsec1", 4)
        || fleet_has_token_prefix(&lower, "sk-", 16)
        || ["ghp_", "gho_", "ghs_", "ghr_", "ghu_", "github_pat_"]
            .iter()
            .any(|p| fleet_has_token_prefix(&lower, p, 4))
        || fleet_has_aws_key_id(&cleaned)
        || fleet_has_bare_64_hex(&lower)
        || fleet_has_labeled_hex(&lower);
    if secret {
        return json!("[REDACTED]");
    }
    json!(cleaned.chars().take(max_chars).collect::<String>())
}

fn opt_fleet_elapsed(observed_at: i64, start: &Value) -> (Option<u64>, String) {
    elapsed_pair(observed_at, start)
}

/// Strictly allowlisted, secret-scrubbed Fleet Orchestrator status projection
/// shared between CLI output and `dashboard-web` WASM (`AAF-05`).
pub fn project_fleet_status(raw_json: &str) -> Result<String, &'static str> {
    let raw = parse_input(raw_json)?;
    let observed_at = raw["observed_at"]
        .as_i64()
        .ok_or("missing observed_at timestamp")?;
    let drain_state_raw = raw["drain"]["state"].as_str().unwrap_or("active");
    let drain_state = match drain_state_raw {
        "draining" => "draining",
        "drained" => "drained",
        _ => "active",
    };
    let drain = json!({
        "state": drain_state,
        "reason": sanitize_fleet_str(&raw["drain"]["reason"], 256),
        "requested_at_iso": opt_iso(&raw["drain"]["requested_at"]),
        "deadline_iso": opt_iso(&raw["drain"]["deadline"]),
        "completed_at_iso": opt_iso(&raw["drain"]["completed_at"]),
    });

    let mut slot_counts = BTreeMap::<&'static str, u64>::new();
    for key in [
        "provisioned",
        "idle",
        "active",
        "draining",
        "quarantined",
        "revoking",
        "revoked",
    ] {
        slot_counts.insert(key, 0);
    }

    let mut slots = Vec::new();
    if let Some(arr) = raw["slots"].as_array() {
        for s in arr {
            let state = match s["state"].as_str().unwrap_or("idle") {
                "provisioned" => "provisioned",
                "idle" => "idle",
                "active" => "active",
                "draining" => "draining",
                "quarantined" => "quarantined",
                "revoking" => "revoking",
                "revoked" => "revoked",
                _ => "idle",
            };
            *slot_counts.entry(state).or_insert(0) += 1;
            let (dwell_secs, dwell_label) = opt_fleet_elapsed(observed_at, &s["started_at"]);
            let (hb_secs, hb_label) = opt_fleet_elapsed(observed_at, &s["last_heartbeat_at"]);
            let task_id = s["task_id"].as_str().filter(|t| is_valid_id(t));
            let task_deep_link = task_id.map(|id| format!("#view=task&id={id}"));
            slots.push(json!({
                "slot_id": sanitize_fleet_str(&s["slot_id"], 64),
                "role": sanitize_fleet_str(&s["role"], 64),
                "state": state,
                "task_id": task_id,
                "task_deep_link": task_deep_link,
                "preset": sanitize_fleet_str(&s["preset"], 64),
                "recovery_attempts": s["recovery_attempts"].as_u64().unwrap_or(0),
                "dwell_secs": dwell_secs,
                "dwell_label": dwell_label,
                "heartbeat_age_secs": hb_secs,
                "heartbeat_age_label": hb_label,
                "lease_expires_iso": opt_iso(&s["lease_expires_at"]),
                "quarantine_reason": sanitize_fleet_str(&s["quarantine_reason"], 256),
                "needs_worktree_reset": s["needs_worktree_reset"].as_bool().unwrap_or(false),
            }));
        }
    }
    slots.sort_by(|a, b| {
        a["slot_id"]
            .as_str()
            .unwrap_or("")
            .cmp(b["slot_id"].as_str().unwrap_or(""))
    });

    let qm = &raw["queue_metrics"];
    let queue_metrics = json!({
        "ready": qm["ready"].as_u64().unwrap_or(0),
        "claimed": qm["claimed"].as_u64().unwrap_or(0),
        "requeued_builder": qm["requeued_builder"].as_u64().unwrap_or(0),
        "requeued_review_fix": qm["requeued_review_fix"].as_u64().unwrap_or(0),
        "awaiting_review": qm["awaiting_review"].as_u64().unwrap_or(0),
        "accepted": qm["accepted"].as_u64().unwrap_or(0),
        "held": qm["held"].as_u64().unwrap_or(0),
        "pending_revocations": qm["pending_revocations"].as_u64().unwrap_or(0),
        "pending_release_notes": qm["pending_release_notes"].as_u64().unwrap_or(0),
    });

    let fallback_events: Vec<Value> = raw["fallback_events"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .take(64)
                .map(|e| {
                    json!({
                        "recorded_at_iso": opt_iso(&e["recorded_at"]),
                        "slot_id": sanitize_fleet_str(&e["slot_id"], 64),
                        "task_id": sanitize_fleet_str(&e["task_id"], 128),
                        "kind": sanitize_fleet_str(&e["kind"], 64),
                        "detail": sanitize_fleet_str(&e["detail"], 256),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(json!({
        "version": raw["version"].as_u64().unwrap_or(1),
        "observed_at": observed_at,
        "observed_at_iso": format_iso_utc(observed_at),
        "reconcile_epoch": raw["reconcile_epoch"].as_u64().unwrap_or(0),
        "drain": drain,
        "slot_counts": slot_counts,
        "slots": slots,
        "queue_metrics": queue_metrics,
        "fallback_events": fallback_events,
    })
    .to_string())
}

/// Strictly allowlisted, secret-scrubbed Agent Doctor health projection shared
/// between CLI output and `dashboard-web` WASM (`AAF-06`).
pub fn project_doctor_status(raw_json: &str) -> Result<String, &'static str> {
    let raw = parse_input(raw_json)?;
    let observed_at = raw["observed_at"]
        .as_i64()
        .ok_or("missing observed_at timestamp")?;
    let filed_findings: Vec<Value> = raw["filed_findings"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .take(32)
                .map(|f| {
                    let finding_id = f["finding_id"].as_str().filter(|id| is_valid_id(id));
                    json!({
                        "error_signature": sanitize_fleet_str(&f["error_signature"], 64),
                        "finding_id": finding_id,
                        "finding_deep_link": finding_id.map(|id| format!("#view=task&id={id}")),
                        "proposal_mode": sanitize_fleet_str(&f["proposal_mode"], 32),
                        "title": sanitize_fleet_str(&f["title"], 256),
                        "component": sanitize_fleet_str(&f["component"], 64),
                        "reason_code": sanitize_fleet_str(&f["reason_code"], 64),
                        "first_seen_iso": opt_iso(&f["first_seen_at"]),
                        "last_seen_iso": opt_iso(&f["last_seen_at"]),
                        "cooldown_until_iso": opt_iso(&f["cooldown_until"]),
                        "occurrences": f["occurrences"].as_u64().unwrap_or(0),
                        "dedup_hits": f["dedup_hits"].as_u64().unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let recent_runs: Vec<Value> = raw["recent_runs"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .take(16)
                .map(|r| {
                    let triggers: Vec<Value> = r["triggers"]
                        .as_array()
                        .map(|t| {
                            t.iter()
                                .take(16)
                                .map(|item| sanitize_fleet_str(item, 64))
                                .collect()
                        })
                        .unwrap_or_default();
                    json!({
                        "observed_at_iso": opt_iso(&r["observed_at"]),
                        "healthy": r["healthy"].as_bool().unwrap_or(false),
                        "triggers": triggers,
                        "external_count": r["external_count"].as_u64().unwrap_or(0),
                        "harness_bug_count": r["harness_bug_count"].as_u64().unwrap_or(0),
                        "backoff_secs": r["backoff_secs"].as_u64(),
                        "summary": sanitize_fleet_str(&r["summary"], 256),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let advisories: Vec<Value> = raw["advisories"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .take(16)
                .map(|a| {
                    json!({
                        "recorded_at_iso": opt_iso(&a["recorded_at"]),
                        "kind": sanitize_fleet_str(&a["kind"], 64),
                        "message": sanitize_fleet_str(&a["message"], 256),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(json!({
        "version": raw["version"].as_u64().unwrap_or(1),
        "observed_at": observed_at,
        "observed_at_iso": format_iso_utc(observed_at),
        "last_run_iso": opt_iso(&raw["last_run_at"]),
        "last_hourly_run_iso": opt_iso(&raw["last_hourly_run_at"]),
        "last_healthy": raw["last_healthy"].as_bool(),
        "consecutive_external_failures": raw["consecutive_external_failures"].as_u64().unwrap_or(0),
        "backoff_until_iso": opt_iso(&raw["backoff_until"]),
        "backoff_active": raw["backoff_active"].as_bool().unwrap_or(false),
        "filed_findings_count": raw["filed_findings_count"].as_u64().unwrap_or(filed_findings.len() as u64),
        "filed_findings": filed_findings,
        "recent_runs": recent_runs,
        "advisories": advisories,
        "pruned_worktrees_count": raw["pruned_worktrees_count"].as_u64().unwrap_or(0),
    })
    .to_string())
}

#[cfg(test)]
mod doctor_status_tests {
    use super::*;

    #[test]
    fn projects_doctor_status_and_redacts_secrets() {
        let now = 1_798_197_796_i64;
        let raw = json!({
            "version": 1,
            "observed_at": now,
            "last_run_at": now - 60,
            "last_hourly_run_at": now - 120,
            "last_healthy": false,
            "consecutive_external_failures": 2,
            "backoff_until": now + 900,
            "backoff_active": true,
            "filed_findings_count": 1,
            "filed_findings": [{
                "error_signature": "a".repeat(12),
                "finding_id": "finding-123",
                "proposal_mode": "suggest",
                "title": "Agent Doctor: hook_protocol_failure",
                "component": "hook",
                "reason_code": "hook_protocol_failure",
                "first_seen_at": now - 300,
                "last_seen_at": now - 60,
                "cooldown_until": now + 3600,
                "occurrences": 2,
                "dedup_hits": 1
            }],
            "recent_runs": [{
                "observed_at": now - 60,
                "healthy": false,
                "triggers": ["hourly_timer"],
                "external_count": 1,
                "harness_bug_count": 1,
                "backoff_secs": 900,
                "summary": "token=sk-proj-1234567890abcdef1234"
            }],
            "advisories": [{
                "recorded_at": now - 60,
                "kind": "external_backoff",
                "message": "failed at /Users/alice/secret"
            }],
            "pruned_worktrees_count": 1
        });
        let projected: Value =
            serde_json::from_str(&project_doctor_status(&raw.to_string()).unwrap()).unwrap();
        assert_eq!(projected["backoff_active"], true);
        assert_eq!(
            projected["filed_findings"][0]["finding_deep_link"],
            "#view=task&id=finding-123"
        );
        assert_eq!(projected["recent_runs"][0]["summary"], "[REDACTED]");
        assert_eq!(projected["advisories"][0]["message"], "[REDACTED]");
        assert_eq!(projected["pruned_worktrees_count"], 1);

        // N4: project_status_board passes through and redacts `board.doctor`.
        let board_raw = json!({
            "version": 1,
            "project": "demo",
            "scope": "/task/",
            "observed_at": now,
            "items": [],
            "doctor": raw,
        });
        let board_projected: Value =
            serde_json::from_str(&project_status_board(&board_raw.to_string()).unwrap()).unwrap();
        assert_eq!(board_projected["doctor"]["backoff_active"], true);
        assert_eq!(
            board_projected["doctor"]["recent_runs"][0]["summary"],
            "[REDACTED]"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_iso_utc_and_human_durations_accurately() {
        assert_eq!(format_iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_iso_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_iso_utc(1_709_164_800), "2024-02-29T00:00:00Z"); // leap day
        assert_eq!(format_iso_utc(1_798_197_796), "2026-12-25T11:23:16Z");

        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(60), "1m");
        assert_eq!(format_duration(125), "2m");
        assert_eq!(format_duration(3600), "1h");
        assert_eq!(format_duration(3600 * 2 + 60 * 15), "2h 15m");
        assert_eq!(format_duration(86400 * 3 + 3600 * 4), "3d 4h");
        assert_eq!(format_duration(86400 * 2), "2d");
    }

    #[test]
    fn projects_in_process_vs_queued_groups_dwell_age_and_deep_links() {
        let now = 1_798_197_796_i64;
        let raw = json!({
            "version": 1,
            "project": "demo",
            "scope": "/task/demo/",
            "observed_at": now,
            "total": 4,
            "has_more": false,
            "phases": [
                {"id": "phase-a", "path": "/task/demo/phase-a/", "stage": "building",
                 "total": 4, "in_process": 2, "queued": 2, "completed": 1, "blocked": 1}
            ],
            "items": [
                {
                    "id": "t-ready",
                    "path": "/task/demo/phase-a/ready/",
                    "title": "Ready item",
                    "priority": 200,
                    "status": "ready",
                    "phase_id": "phase-a",
                    "phase_path": "/task/demo/phase-a/",
                    "owner": null,
                    "created_at": now - 7200,
                    "state_since": now - 900,
                    "lease_expires_at": null,
                    "deferred_until": null,
                    "reason": null,
                    "blockers": [],
                    "description_excerpt": "Ready now",
                    "acceptance_summary": {"count": 2, "first": "Works"},
                    "latest_activity": null
                },
                {
                    "id": "t-claimed",
                    "path": "/task/demo/phase-a/claimed/",
                    "title": "Claimed item",
                    "priority": 200,
                    "status": "claimed",
                    "phase_id": "phase-a",
                    "phase_path": "/task/demo/phase-a/",
                    "owner": "worker-1",
                    "created_at": now - 90000,
                    "state_since": now - 3600 * 2 - 15 * 60,
                    "lease_expires_at": now + 600,
                    "deferred_until": null,
                    "reason": null,
                    "blockers": [],
                    "description_excerpt": "Building",
                    "acceptance_summary": null,
                    "latest_activity": {
                        "kind": "comment",
                        "recorded_at": now - 120,
                        "author": "worker-1",
                        "excerpt": "Halfway done"
                    }
                },
                {
                    "id": "t-review",
                    "path": "/task/demo/phase-b/review/",
                    "title": "Awaiting review item",
                    "priority": 180,
                    "status": "awaiting-review",
                    "phase_id": null,
                    "phase_path": null,
                    "owner": "reviewer-1",
                    "created_at": now - 3600,
                    "state_since": now - 300,
                    "lease_expires_at": null,
                    "deferred_until": null,
                    "reason": null,
                    "blockers": [],
                    "description_excerpt": "In review queue",
                    "acceptance_summary": null,
                    "latest_activity": null
                },
                {
                    "id": "t-blocked",
                    "path": "/task/demo/phase-a/blocked/",
                    "title": "Blocked item",
                    "priority": 100,
                    "status": "blocked",
                    "phase_id": "phase-a",
                    "phase_path": "/task/demo/phase-a/",
                    "owner": null,
                    "created_at": now - 500,
                    "state_since": now - 500,
                    "lease_expires_at": null,
                    "deferred_until": null,
                    "reason": null,
                    "blockers": [{"id": null, "title": "External prerequisite", "in_scope": false}],
                    "description_excerpt": "Blocked",
                    "acceptance_summary": null,
                    "latest_activity": null
                }
            ]
        });

        let projected: Value =
            serde_json::from_str(&project_status_board(&raw.to_string()).unwrap()).unwrap();
        assert_eq!(projected["counts"]["in_process"], 2);
        assert_eq!(projected["counts"]["queued"], 2);
        assert_eq!(projected["observed_at_iso"], "2026-12-25T11:23:16Z");

        let in_process = projected["in_process"].as_array().unwrap();
        assert_eq!(in_process.len(), 2);
        assert_eq!(in_process[0]["id"], "t-claimed");
        assert_eq!(in_process[0]["dwell_label"], "2h 15m");
        assert_eq!(in_process[0]["age_label"], "1d 1h");
        assert_eq!(in_process[0]["deep_link"], "#view=task&id=t-claimed");
        assert_eq!(in_process[0]["phase_deep_link"], "#view=phase&id=phase-a");
        assert_eq!(in_process[0]["created_at_iso"], "2026-12-24T10:23:16Z");
        assert_eq!(
            in_process[0]["latest_activity"]["recorded_at_iso"],
            "2026-12-25T11:21:16Z"
        );
        assert_eq!(in_process[1]["id"], "t-review");
        assert_eq!(in_process[1]["dwell_label"], "5m");

        let queued = projected["queued"].as_array().unwrap();
        assert_eq!(queued.len(), 2);
        assert_eq!(queued[0]["id"], "t-ready");
        assert_eq!(queued[0]["dwell_label"], "15m");
        assert_eq!(queued[0]["age_label"], "2h");
        assert_eq!(queued[1]["id"], "t-blocked");
        assert_eq!(queued[1]["dwell_label"], "8m");

        // Grouped by priority DESC then phase ASC (unphased last).
        let in_groups = projected["in_process_groups"].as_array().unwrap();
        assert_eq!(in_groups[0]["priority"], 200);
        assert_eq!(in_groups[0]["phase_id"], "phase-a");
        assert_eq!(in_groups[1]["priority"], 180);
        assert!(in_groups[1]["phase_id"].is_null());

        let phases = projected["phases"].as_array().unwrap();
        assert_eq!(phases[0]["deep_link"], "#view=phase&id=phase-a");
        assert_eq!(phases[0]["progress_percent"], 25);

        // Oversized input rejected.
        assert!(project_status_board(&" ".repeat(MAX_INPUT_BYTES + 1)).is_err());
    }

    #[test]
    fn parses_deep_links_strictly_and_rejects_invalid_ids() {
        assert_eq!(
            serde_json::from_str::<Value>(&parse_deep_link("#view=task&id=task-1")).unwrap(),
            json!({"view": "task", "id": "task-1"})
        );
        assert_eq!(
            serde_json::from_str::<Value>(&parse_deep_link("#view=phase&id=phase_a")).unwrap(),
            json!({"view": "phase", "id": "phase_a"})
        );
        assert_eq!(
            serde_json::from_str::<Value>(&parse_deep_link("#view=task&id=../bad")).unwrap(),
            json!({"view": "overview"})
        );
        assert_eq!(
            serde_json::from_str::<Value>(&parse_deep_link("#origin=https://evil.test")).unwrap(),
            json!({"view": "overview"})
        );
        assert_eq!(
            serde_json::from_str::<Value>(&parse_deep_link("")).unwrap(),
            json!({"view": "overview"})
        );
    }

    #[test]
    fn projects_task_and_phase_details_with_iso_timestamps() {
        let now = 1_798_197_796_i64;
        let task_raw = json!({
            "version": 1,
            "project": "demo",
            "scope": "/task/demo/",
            "observed_at": now,
            "task": {
                "id": "t-1", "path": "/task/demo/t-1/", "title": "Task 1",
                "priority": 150, "status": "claimed", "phase_id": "phase-a",
                "created_at": now - 3600, "state_since": now - 600,
                "lease_expires_at": now + 300, "deferred_until": null,
                "owner": "w1", "reason": null, "blockers": [],
                "description": "Full text", "acceptance_criteria": ["A", "B"],
                "review": null, "version": 2
            },
            "dependencies": {"blockers": [], "dependents": []},
            "activity": [
                {"turn_id": "u1", "author": "w1", "kind": "turn_update",
                 "recorded_at": now - 60, "comment": "Progress"}
            ]
        });
        let task_proj: Value =
            serde_json::from_str(&project_task_detail(&task_raw.to_string()).unwrap()).unwrap();
        assert_eq!(task_proj["task"]["dwell_label"], "10m");
        assert_eq!(task_proj["task"]["age_label"], "1h");
        assert_eq!(task_proj["task"]["back_deep_link"], "#view=overview");
        assert_eq!(
            task_proj["task"]["phase_deep_link"],
            "#view=phase&id=phase-a"
        );
        assert_eq!(
            task_proj["activity"][0]["recorded_at_iso"],
            "2026-12-25T11:22:16Z"
        );

        let phase_raw = json!({
            "version": 1,
            "project": "demo",
            "scope": "/task/demo/",
            "observed_at": now,
            "phase": {"id": "phase-a", "path": "/task/demo/phase-a/", "stage": "building"},
            "counts": {"total": 2, "in_process": 1, "queued": 0, "completed": 1, "by_status": {"claimed": 1, "completed": 1}},
            "waves": [{"priority": 200, "total": 2, "completed": 1}],
            "has_more": false,
            "items": [{
                "id": "t-1", "path": "/task/demo/phase-a/t-1/", "title": "Task 1",
                "priority": 200, "status": "claimed", "phase_id": "phase-a",
                "created_at": now - 120, "state_since": now - 30
            }]
        });
        let phase_proj: Value =
            serde_json::from_str(&project_phase_detail(&phase_raw.to_string()).unwrap()).unwrap();
        assert_eq!(phase_proj["phase"]["progress_percent"], 50);
        assert_eq!(phase_proj["phase"]["back_deep_link"], "#view=overview");
        assert_eq!(phase_proj["waves"][0]["progress_percent"], 50);
        assert_eq!(phase_proj["in_process"][0]["dwell_label"], "30s");
    }

    #[test]
    fn preserves_server_counts_and_renders_unknown_when_timestamps_missing() {
        let now = 1_798_197_796_i64;
        let raw = json!({
            "version": 1,
            "project": "demo",
            "scope": "/task/demo/",
            "observed_at": now,
            "total": 52,
            "has_more": true,
            "counts": {
                "in_process": 1,
                "queued": 51,
                "total": 52
            },
            "phases": [],
            "items": [{
                "id": "t-1", "path": "/task/demo/t-1/", "title": "Claimed",
                "priority": 50, "status": "claimed", "phase_id": null,
                "created_at": null, "state_since": null
            }]
        });
        let proj: Value =
            serde_json::from_str(&project_status_board(&raw.to_string()).unwrap()).unwrap();
        assert_eq!(proj["counts"]["in_process"], 1);
        assert_eq!(proj["counts"]["queued"], 51);
        assert_eq!(proj["counts"]["total"], 52);
        assert_eq!(proj["in_process"][0]["dwell_label"], "unknown");
        assert_eq!(proj["in_process"][0]["age_label"], "unknown");
    }

    #[test]
    fn projects_fleet_status_sanitizes_secrets_and_drops_sensitive_fields() {
        let now = 1_798_197_796_i64;
        let raw = json!({
            "version": 1,
            "observed_at": now,
            "reconcile_epoch": 7,
            "secret": "nsec1mustneverappear",
            "drain": {
                "state": "draining",
                "requested_at": now - 60,
                "deadline": now + 240,
                "reason": "maintenance\nrestart"
            },
            "slots": [
                {
                    "slot_id": "slot-2",
                    "role": "builder",
                    "state": "active",
                    "task_id": "task-123",
                    "preset": "builder-default",
                    "recovery_attempts": 1,
                    "started_at": now - 300,
                    "last_heartbeat_at": now - 30,
                    "lease_expires_at": now + 600,
                    "quarantine_reason": "ghp_secret_leak_attempt",
                    "worktree_path": "/Users/secret/path",
                    "lease_token": "tok-should-be-dropped",
                    "needs_worktree_reset": false
                },
                {
                    "slot_id": "slot-1",
                    "role": "builder",
                    "state": "idle",
                    "task_id": null,
                    "started_at": now - 10,
                    "last_heartbeat_at": now - 5,
                    "needs_worktree_reset": true
                }
            ],
            "queue_metrics": {
                "ready": 3,
                "claimed": 1,
                "requeued_builder": 0,
                "requeued_review_fix": 2,
                "awaiting_review": 1,
                "accepted": 1,
                "held": 0,
                "pending_revocations": 1,
                "pending_release_notes": 0
            },
            "fallback_events": [
                {
                    "recorded_at": now - 120,
                    "slot_id": "slot-2",
                    "task_id": "task-123",
                    "kind": "switch_fallback_preset",
                    "detail": "Bearer eyJhbGciOi"
                }
            ]
        });
        let encoded = project_fleet_status(&raw.to_string()).unwrap();
        assert!(!encoded.contains("nsec1mustneverappear"));
        assert!(!encoded.contains("ghp_secret_leak_attempt"));
        assert!(!encoded.contains("/Users/secret/path"));
        assert!(!encoded.contains("tok-should-be-dropped"));
        assert!(!encoded.contains("eyJhbGciOi"));

        let proj: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(proj["drain"]["state"], "draining");
        assert_eq!(proj["drain"]["reason"], "maintenance restart");
        assert_eq!(proj["drain"]["deadline_iso"], "2026-12-25T11:27:16Z");
        assert_eq!(proj["slot_counts"]["active"], 1);
        assert_eq!(proj["slot_counts"]["idle"], 1);
        let slots = proj["slots"].as_array().unwrap();
        assert_eq!(slots[0]["slot_id"], "slot-1");
        assert_eq!(slots[1]["slot_id"], "slot-2");
        assert_eq!(slots[1]["dwell_label"], "5m");
        assert_eq!(slots[1]["heartbeat_age_label"], "30s");
        assert_eq!(slots[1]["task_deep_link"], "#view=task&id=task-123");
        assert_eq!(slots[1]["quarantine_reason"], "[REDACTED]");
        assert_eq!(proj["fallback_events"][0]["detail"], "[REDACTED]");
        assert_eq!(sanitize_fleet_str(&json!("task-1"), 64), json!("task-1"));
        assert_eq!(
            sanitize_fleet_str(&json!("disk-full"), 64),
            json!("disk-full")
        );
        assert_eq!(
            sanitize_fleet_str(&json!("ghs_1234567890abcdef"), 64),
            json!("[REDACTED]")
        );
        assert_eq!(
            sanitize_fleet_str(&json!("gho_1234567890abcdef"), 64),
            json!("[REDACTED]")
        );
        assert_eq!(
            sanitize_fleet_str(&json!("AKIAIOSFODNN7EXAMPLE"), 64),
            json!("[REDACTED]")
        );
        assert_eq!(
            sanitize_fleet_str(&json!("sk-proj-1234567890abcdef"), 64),
            json!("[REDACTED]")
        );
        assert_eq!(
            sanitize_fleet_str(&json!("0123456789abcdef".repeat(4)), 128),
            json!("[REDACTED]")
        );
        assert_eq!(
            sanitize_fleet_str(&json!("/Users/alice/secret"), 64),
            json!("[REDACTED]")
        );
        assert_eq!(
            sanitize_fleet_str(&json!("/home/bob/state"), 64),
            json!("[REDACTED]")
        );
        assert!(project_fleet_status(&" ".repeat(MAX_INPUT_BYTES + 1)).is_err());
    }
}
