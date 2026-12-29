//! Shadow observation reconciliation and claim-freezing helpers.
//! Native Rust implementation matching `docs/ci-migration/{observations,claims}.py`
//! (retained for `qa/ticket_ci_hosts.py` / `.github/workflows/tix-shadow.yml`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use serde_json::{Value, json};

use crate::{
    error::{CiOpsError, CiResult},
    process::{
        canonical_json_bytes, is_safe_ci_id, is_sha1_hex, is_sha256_hex, parse_unique_json,
        python_compact_ascii_json, sha256_hex,
    },
};

pub const MAX_OBSERVATION_BYTES: usize = 64 * 1024 * 1024;
const SECOND_NS: i128 = 1_000_000_000;
const FIELDS: [&str; 8] = [
    "repository",
    "head",
    "tree",
    "plan_sha256",
    "ticket",
    "revision",
    "platform",
    "image",
];
const EVENTS: [&str; 3] = ["assigned", "started", "finished"];
const EVENT_CONTEXT: [&str; 11] = [
    "pair",
    "scenario",
    "row",
    "receipt",
    "offset_ms",
    "error_ms",
    "pool",
    "cache",
    "load",
    "concurrency",
    "evidence",
];
const COST_CONTEXT: [&str; 7] = [
    "rate",
    "currency",
    "rate_date",
    "fx_cad",
    "fx_source",
    "estimate",
    "uncertainty",
];

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// Parse strict `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ` UTC timestamp into nanoseconds.
pub fn parse_timestamp_ns(value: &str) -> CiResult<i128> {
    let b = value.as_bytes();
    if b.len() != 30
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'.'
        || b[29] != b'Z'
    {
        return Err(CiOpsError::new("invalid_input", "invalid ns timestamp"));
    }
    let parse_u = |range: std::ops::Range<usize>| -> CiResult<u32> {
        let s = &value[range];
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return Err(CiOpsError::new("invalid_input", "non-digit in timestamp"));
        }
        s.parse::<u32>()
            .map_err(|_| CiOpsError::new("invalid_input", "invalid timestamp field"))
    };
    let year = parse_u(0..4)? as i64;
    let month = parse_u(5..7)?;
    let day = parse_u(8..10)?;
    let hour = parse_u(11..13)? as i64;
    let min = parse_u(14..16)? as i64;
    let sec = parse_u(17..19)? as i64;
    let nanos = parse_u(20..29)? as i128;
    if year < 1
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return Err(CiOpsError::new("invalid_input", "timestamp out of range"));
    }
    let days = days_from_civil(year, month, day);
    let secs = (days * 86_400 + hour * 3600 + min * 60 + sec) as i128;
    Ok(secs * SECOND_NS + nanos)
}

type ObsKey = (String, i64, String);

fn parse_line(line: &str) -> CiResult<(ObsKey, Value, String)> {
    let val = parse_unique_json(line)?;
    if !val.is_object() {
        return Err(CiOpsError::new("invalid_input", "line must be object"));
    }
    let canonical = python_compact_ascii_json(&val)?;
    let run = val
        .get("run")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CiOpsError::new("invalid_input", "missing run"))?;
    let job = val
        .get("job")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CiOpsError::new("invalid_input", "missing job"))?;
    let attempt = val
        .get("attempt")
        .and_then(Value::as_i64)
        .filter(|v| *v > 0)
        .ok_or_else(|| CiOpsError::new("invalid_input", "invalid attempt"))?;
    Ok(((run.to_owned(), attempt, job.to_owned()), val, canonical))
}

fn measure(pin: &Value, rows: &BTreeMap<String, Value>) -> CiResult<(Option<f64>, Vec<i128>)> {
    let mut times: Vec<(i128, i128)> = Vec::new();
    let mut parents: Vec<Value> = Vec::new();
    let mut clock: Option<String> = None;

    for name in EVENTS {
        let Some(row) = rows.get(name) else {
            continue;
        };
        if name != EVENTS[times.len()] {
            return Err(CiOpsError::new("invalid_input", "out-of-order event"));
        }
        let row_parents = row
            .get("parents")
            .and_then(Value::as_array)
            .ok_or_else(|| CiOpsError::new("invalid_input", "missing parents"))?;
        if *row_parents != parents {
            return Err(CiOpsError::new("invalid_input", "parents mismatch"));
        }
        let expected_id = format!("{}:{name}", pin["job"].as_str().unwrap_or(""));
        if row.get("lane").and_then(Value::as_str) != Some("shadow")
            || row.get("event_id").and_then(Value::as_str) != Some(expected_id.as_str())
        {
            return Err(CiOpsError::new("invalid_input", "event lane/id mismatch"));
        }
        for f in FIELDS {
            if row.get(f) != pin.get(f) {
                return Err(CiOpsError::new(
                    "invalid_input",
                    format!("field {f} mismatch"),
                ));
            }
        }
        let outcome = row.get("outcome").and_then(Value::as_str).unwrap_or("");
        let ok = if name == "finished" {
            matches!(outcome, "success" | "cancelled" | "failure")
        } else {
            outcome == "pending"
        };
        if !ok {
            return Err(CiOpsError::new("invalid_input", "invalid outcome"));
        }
        let clk = row
            .get("clock")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CiOpsError::new("invalid_input", "missing clock"))?;
        if clock.as_deref().is_some_and(|c| c != clk) {
            return Err(CiOpsError::new("invalid_input", "clock changed"));
        }
        clock = Some(clk.to_owned());
        let wall = parse_timestamp_ns(row["utc"].as_str().unwrap_or(""))?;
        let mono = row
            .get("monotonic_ns")
            .and_then(Value::as_i64)
            .filter(|v| *v >= 0)
            .ok_or_else(|| CiOpsError::new("invalid_input", "invalid monotonic_ns"))?
            as i128;
        for &(ew, em) in &times {
            if wall < ew || mono < em || ((wall - ew) - (mono - em)).abs() > SECOND_NS / 10 {
                return Err(CiOpsError::new("invalid_input", "monotonic clock drift"));
            }
        }
        times.push((wall, mono));
        parents = vec![Value::String(expected_id)];
    }

    let mut quantity_out = None;
    if let Some(cost) = rows.get("cost") {
        if cost.get("unit").and_then(Value::as_str) != Some("slot_second")
            || cost.get("resource").and_then(Value::as_str) != Some("listener")
        {
            return Err(CiOpsError::new(
                "invalid_input",
                "invalid cost unit/resource",
            ));
        }
        let meter = cost
            .get("meter")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CiOpsError::new("invalid_input", "missing cost meter"))?;
        if clock.as_deref().is_some_and(|c| c != meter) {
            return Err(CiOpsError::new("invalid_input", "meter/clock mismatch"));
        }
        let q = cost
            .get("quantity")
            .ok_or_else(|| CiOpsError::new("invalid_input", "missing cost quantity"))?;
        let period = cost
            .get("period")
            .ok_or_else(|| CiOpsError::new("invalid_input", "missing cost period"))?;
        if q.is_null() {
            if !period.is_null() {
                return Err(CiOpsError::new(
                    "invalid_input",
                    "null quantity needs null period",
                ));
            }
        } else {
            let qv = q
                .as_f64()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .ok_or_else(|| CiOpsError::new("invalid_input", "invalid cost quantity"))?;
            let parr = period
                .as_array()
                .filter(|a| a.len() == 2)
                .ok_or_else(|| CiOpsError::new("invalid_input", "invalid cost period"))?;
            let start = parse_timestamp_ns(parr[0].as_str().unwrap_or(""))?;
            let stop = parse_timestamp_ns(parr[1].as_str().unwrap_or(""))?;
            let q_ns = (qv * SECOND_NS as f64).round() as i128;
            if stop < start || ((stop - start) - q_ns).abs() > SECOND_NS / 10 {
                return Err(CiOpsError::new("invalid_input", "cost period mismatch"));
            }
            if !times.is_empty() {
                let first_w = times[0].0;
                let last_w = times[times.len() - 1].0;
                let span_m = times[times.len() - 1].1 - times[0].1;
                if start != first_w || stop < last_w || q_ns < span_m {
                    return Err(CiOpsError::new(
                        "invalid_input",
                        "cost span smaller than events",
                    ));
                }
            }
            quantity_out = Some(qv);
        }
    }
    Ok((quantity_out, times.into_iter().map(|(_, m)| m).collect()))
}

/// Split JSONL bytes on `\r\n`, `\n`, or lone `\r`, matching Python `bytes.splitlines()`.
pub fn split_jsonl_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push(&bytes[start..i]);
            i += if bytes.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            start = i;
        } else if bytes[i] == b'\n' {
            out.push(&bytes[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        out.push(&bytes[start..]);
    }
    out
}

/// Reconcile unsigned listener event and cost JSONL byte lines against a frozen inventory.
/// Blank and non-UTF-8 lines in event/cost streams are counted as `malformed` without aborting.
pub fn reconcile_observations_bytes(
    inventory_lines: &[&[u8]],
    event_lines: &[&[u8]],
    cost_lines: &[&[u8]],
) -> CiResult<Value> {
    let mut pins: BTreeMap<ObsKey, Value> = BTreeMap::new();
    for raw_line in inventory_lines {
        let line = std::str::from_utf8(raw_line)
            .map_err(|_| CiOpsError::new("invalid_input", "inventory not utf8"))?;
        let (key, pin, _) = parse_line(line)?;
        if pins.contains_key(&key) || pin["revision"].as_i64().is_none_or(|v| v <= 0) {
            return Err(CiOpsError::new("invalid_input", "duplicate or invalid pin"));
        }
        for f in FIELDS {
            if f != "revision" && pin[f].as_str().is_none_or(|s| s.is_empty()) {
                return Err(CiOpsError::new("invalid_input", format!("invalid pin {f}")));
            }
        }
        if !is_sha1_hex(pin["head"].as_str().unwrap_or(""))
            || !is_sha1_hex(pin["tree"].as_str().unwrap_or(""))
            || !is_sha256_hex(pin["plan_sha256"].as_str().unwrap_or(""))
            || !pin["image"].as_str().is_some_and(|image| {
                image.strip_prefix("sha256:").is_some_and(is_sha256_hex)
                    || crate::ci_lock::matches_image_ref(image)
            })
        {
            return Err(CiOpsError::new("invalid_input", "invalid pin digest/image"));
        }
        pins.insert(key, pin);
    }
    if pins.is_empty() {
        return Err(CiOpsError::new("invalid_input", "empty inventory"));
    }

    let mut records: BTreeMap<ObsKey, BTreeMap<String, Value>> =
        pins.keys().map(|k| (k.clone(), BTreeMap::new())).collect();
    let mut seen: BTreeMap<(ObsKey, String), String> = BTreeMap::new();
    let mut invalid: BTreeSet<ObsKey> = BTreeSet::new();
    let mut malformed = 0usize;
    let mut unmatched = 0usize;

    for (source, lines, ctx_keys) in [
        ("event", event_lines, &EVENT_CONTEXT[..]),
        ("cost", cost_lines, &COST_CONTEXT[..]),
    ] {
        for raw_line in lines {
            let Ok(line) = std::str::from_utf8(raw_line) else {
                malformed += 1;
                continue;
            };
            let Ok((key, row, canonical)) = parse_line(line) else {
                malformed += 1;
                continue;
            };
            if !pins.contains_key(&key) {
                unmatched += 1;
                continue;
            }
            let name = if source == "event" {
                row.get("event").and_then(Value::as_str).unwrap_or("")
            } else {
                "cost"
            };
            let ctx_ok = row
                .as_object()
                .is_some_and(|obj| ctx_keys.iter().all(|k| obj.contains_key(*k)));
            let gap_ok = row
                .get("gap")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let event_ok = source != "event" || EVENTS.contains(&name);
            let dupe_conflict = seen
                .get(&(key.clone(), name.to_owned()))
                .is_some_and(|prev| prev != &canonical);
            if row.get("system").and_then(Value::as_str) != Some("tix")
                || row.get("version").and_then(Value::as_i64) != Some(1)
                || !ctx_ok
                || !gap_ok
                || !event_ok
                || dupe_conflict
            {
                invalid.insert(key);
                continue;
            }
            seen.insert((key.clone(), name.to_owned()), canonical);
            records.get_mut(&key).unwrap().insert(name.to_owned(), row);
        }
    }

    let mut outcomes: BTreeMap<String, usize> = BTreeMap::new();
    let mut partial = 0usize;
    let mut missing = 0usize;
    let mut known = 0usize;
    let mut startup: i128 = 0;
    let mut runner: i128 = 0;
    let mut slots: Vec<f64> = Vec::new();
    for (key, rows) in &records {
        if invalid.contains(key) {
            continue;
        }
        if rows.is_empty() {
            missing += 1;
            continue;
        }
        let Ok((qty, times)) = measure(&pins[key], rows) else {
            invalid.insert(key.clone());
            continue;
        };
        if let Some(q) = qty {
            slots.push(q);
            known += 1;
        }
        if times.len() == 3 {
            let out = rows["finished"]["outcome"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            *outcomes.entry(out).or_insert(0) += 1;
            startup += times[1] - times[0];
            runner += times[2] - times[1];
        } else {
            partial += 1;
        }
    }
    let complete_chains: usize = outcomes.values().sum();
    let raw_slots: f64 = slots.iter().sum();
    let known_slot_seconds: f64 = if raw_slots == 0.0 { 0.0 } else { raw_slots };
    Ok(json!({
        "expected": pins.len(),
        "missing": missing,
        "partial": partial,
        "invalid": invalid.len(),
        "malformed": malformed,
        "unmatched": unmatched,
        "outcomes": outcomes,
        "complete_chains": complete_chains,
        "unknown_slots": pins.len() - known,
        "known_slot_seconds": known_slot_seconds,
        "reservation_to_runner_seconds": (startup as f64) / (SECOND_NS as f64),
        "runner_seconds": (runner as f64) / (SECOND_NS as f64),
    }))
}

/// Reconcile unsigned listener event and cost JSONL records against a frozen inventory.
pub fn reconcile_observations(
    inventory_lines: &[&str],
    event_lines: &[&str],
    cost_lines: &[&str],
) -> CiResult<Value> {
    let inv: Vec<&[u8]> = inventory_lines.iter().map(|s| s.as_bytes()).collect();
    let ev: Vec<&[u8]> = event_lines.iter().map(|s| s.as_bytes()).collect();
    let co: Vec<&[u8]> = cost_lines.iter().map(|s| s.as_bytes()).collect();
    reconcile_observations_bytes(&inv, &ev, &co)
}

/// Freeze claimed attempts for one isolated Tix shadow request (`claims.py`).
pub fn collect_claims(
    get: &mut dyn FnMut(&str) -> CiResult<Value>,
    project: &str,
    ticket: &str,
    request_id: &str,
    page_size: usize,
) -> CiResult<Vec<Vec<u8>>> {
    if !is_safe_ci_id(project) || !is_safe_ci_id(ticket) || !is_sha256_hex(request_id) {
        return Err(CiOpsError::new(
            "invalid_input",
            "invalid claim coordinates",
        ));
    }
    let route = format!("/tasks/{ticket}/ci/requests/{request_id}");
    let mut request = get(&route)?;
    let req_obj = request
        .as_object_mut()
        .ok_or_else(|| CiOpsError::new("refused", "request must be object"))?;
    let popped = req_obj
        .remove("request_id")
        .and_then(|v| v.as_str().map(str::to_owned));
    let req_bytes = canonical_json_bytes(&request)?;
    if popped.as_deref() != Some(request_id) || sha256_hex(&req_bytes) != request_id {
        return Err(CiOpsError::new("refused", "request_id digest mismatch"));
    }
    if request["project"].as_str() != Some(project) || request["ticket"].as_str() != Some(ticket) {
        return Err(CiOpsError::new(
            "refused",
            "request project/ticket mismatch",
        ));
    }
    let plan = get(&format!("{route}/plan"))?;
    if sha256_hex(&canonical_json_bytes(&plan)?) != request["plan_sha256"].as_str().unwrap_or("") {
        return Err(CiOpsError::new("refused", "plan_sha256 mismatch"));
    }
    for k in ["repository", "head", "tree", "policy_sha256"] {
        if request[k] != plan[k] {
            return Err(CiOpsError::new(
                "refused",
                format!("request/plan {k} mismatch"),
            ));
        }
    }
    let selection = request["checks"]
        .as_array()
        .filter(|a| (1..=32).contains(&a.len()))
        .ok_or_else(|| CiOpsError::new("refused", "invalid selection checks"))?;
    let plan_checks = plan["checks"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "plan missing checks"))?;
    if selection.iter().any(|c| !plan_checks.contains(c)) {
        return Err(CiOpsError::new("refused", "selected check not in plan"));
    }
    let dispatch = get(&format!("{route}/dispatch"))?;
    let latest = dispatch["checks"]
        .as_array()
        .filter(|a| a.len() == selection.len())
        .ok_or_else(|| CiOpsError::new("refused", "dispatch checks length mismatch"))?;
    let mut operations = BTreeMap::new();
    for (ord, check) in latest.iter().enumerate() {
        let name = check["check_id"].as_str().unwrap_or("");
        let expected_op = format!("{request_id}.{ord}");
        if name != selection[ord]["check_id"].as_str().unwrap_or("")
            || operations
                .insert(name.to_owned(), expected_op.clone())
                .is_some()
            || check["operation_id"].as_str() != Some(expected_op.as_str())
        {
            return Err(CiOpsError::new("refused", "dispatch operation mismatch"));
        }
    }

    let mut cursor: i64 = 0;
    let mut pins = Vec::new();
    let mut progress: BTreeMap<String, (i64, String)> = BTreeMap::new();
    loop {
        let suffix = if cursor > 0 {
            format!("&after={cursor}")
        } else {
            String::new()
        };
        let page = get(&format!("{route}/attempts?limit={page_size}{suffix}"))?;
        let rows = page["attempts"]
            .as_array()
            .filter(|a| a.len() <= page_size)
            .ok_or_else(|| CiOpsError::new("refused", "invalid attempts page"))?;
        for row in rows {
            if row["listener_claimed"].as_i64() != Some(1) {
                return Err(CiOpsError::new("refused", "attempt not listener claimed"));
            }
            let name = row["check_id"].as_str().unwrap_or("");
            let num = row["attempt"].as_i64().unwrap_or(0);
            let prev = progress.get(name).map(|(n, _)| *n).unwrap_or(0);
            if prev + 1 != num || num > 3 {
                return Err(CiOpsError::new("refused", "attempt sequence invalid"));
            }
            let op = operations
                .get(name)
                .ok_or_else(|| CiOpsError::new("refused", "unknown check_id in attempt"))?;
            let job = sha256_hex(format!("ci-run:\"{op}\":{num}").as_bytes());
            if row["run_id"].as_str() != Some(job.as_str()) {
                return Err(CiOpsError::new("refused", "attempt run_id digest mismatch"));
            }
            progress.insert(name.to_owned(), (num, job.clone()));
            let pin = json!({
                "repository": request["repository"],
                "head": request["head"],
                "tree": request["tree"],
                "plan_sha256": request["plan_sha256"],
                "ticket": request["ticket"],
                "revision": request["revision"],
                "run": request_id,
                "image": plan["execution"]["image"],
                "platform": plan["execution"]["devcontainer"]["platform"],
                "attempt": num,
                "job": job,
            });
            pins.push(canonical_json_bytes(&pin)?);
        }
        if page["next_cursor"].is_null() {
            break;
        }
        let next = page["next_cursor"]
            .as_i64()
            .filter(|n| !rows.is_empty() && *n > cursor)
            .ok_or_else(|| CiOpsError::new("refused", "invalid attempts cursor"))?;
        cursor = next;
    }
    for check in latest {
        let name = check["check_id"].as_str().unwrap_or("");
        let got = progress.get(name).map(|(n, j)| (*n, j.as_str()));
        let exp = match (check["attempt"].as_i64(), check["run_id"].as_str()) {
            (Some(n), Some(j)) => Some((n, j)),
            _ => None,
        };
        if got != exp {
            return Err(CiOpsError::new("refused", "progress mismatch vs dispatch"));
        }
    }
    let dispatch_after = get(&format!("{route}/dispatch"))?;
    let identities = |st: &Value| -> CiResult<Vec<u8>> {
        let arr = st["checks"]
            .as_array()
            .ok_or_else(|| CiOpsError::new("refused", "missing dispatch checks"))?;
        let mut out = Vec::new();
        for c in arr {
            if matches!(c["state"].as_str(), Some("leased" | "running")) {
                return Err(CiOpsError::new("refused", "active attempt still running"));
            }
            out.push(json!([
                c["check_id"],
                c["operation_id"],
                c["attempt"],
                c["run_id"]
            ]));
        }
        canonical_json_bytes(&Value::Array(out))
    };
    if identities(&dispatch)? != identities(&dispatch_after)? {
        return Err(CiOpsError::new("refused", "dispatch changed during freeze"));
    }
    let pin_strs: Vec<String> = pins
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect();
    let pin_refs: Vec<&str> = pin_strs.iter().map(String::as_str).collect();
    let _ = reconcile_observations(&pin_refs, &[], &[])?;
    Ok(pins)
}

pub fn publish_claims(output_path: &Path, pins: &[Vec<u8>]) -> CiResult<String> {
    let mut data = Vec::new();
    for pin in pins {
        data.extend_from_slice(pin);
        data.push(b'\n');
    }
    let parent = output_path
        .parent()
        .ok_or_else(|| CiOpsError::new("invalid_input", "output has no parent"))?;
    let tmp = tempfile::tempdir_in(parent)?;
    let staged = tmp.path().join("inventory");
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = opts.open(&staged)?;
    file.write_all(&data)?;
    file.flush()?;
    drop(file);
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600))?;
    fs::hard_link(&staged, output_path)?;
    Ok(sha256_hex(&data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_jsonl_lines_handles_lf_crlf_and_lone_cr() {
        assert!(split_jsonl_lines(b"").is_empty());
        assert_eq!(split_jsonl_lines(b"a\nb\n"), vec![&b"a"[..], &b"b"[..]]);
        assert_eq!(split_jsonl_lines(b"a\r\nb\r\n"), vec![&b"a"[..], &b"b"[..]]);
        assert_eq!(
            split_jsonl_lines(b"a\rb\rc"),
            vec![&b"a"[..], &b"b"[..], &b"c"[..]]
        );
        assert_eq!(
            split_jsonl_lines(b"a\r\rb"),
            vec![&b"a"[..], &b""[..], &b"b"[..]]
        );
    }

    #[test]
    fn reconcile_outputs_positive_zero_when_no_costs() {
        let pin = json!({
            "run": "q", "attempt": 1, "job": "j", "repository": "repo",
            "head": "a".repeat(40), "tree": "b".repeat(40), "plan_sha256": "c".repeat(64),
            "ticket": "issue", "revision": 2, "platform": "linux/arm64",
            "image": format!("sha256:{}", "d".repeat(64)),
        });
        let inv = pin.to_string();
        let rec = reconcile_observations(&[inv.as_str()], &[], &[]).unwrap();
        let v = rec["known_slot_seconds"].as_f64().unwrap();
        assert_eq!(v, 0.0);
        assert!(v.is_sign_positive(), "expected +0.0, got {v:?}");
        assert_eq!(rec["known_slot_seconds"].to_string(), "0.0");
    }
}
