//! CI migration baseline timing, historical report, frozen source contract
//! inventory, and sanitized evidence verification/reporting.
//! Mirrors `docs/ci-migration/{baseline,report,inventory,evidence}.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::Duration,
};

use serde_json::{Map, Value, json};
use unsafe_libyaml::{
    yaml_event_delete, yaml_event_t, yaml_event_type_t, yaml_parser_delete, yaml_parser_initialize,
    yaml_parser_parse, yaml_parser_set_input_string, yaml_parser_t,
};

use crate::{
    error::{CiOpsError, CiResult},
    process::{ProcessOptions, is_sha1_hex, is_sha256_hex, run_with_deadline, sha256_hex},
};

pub const DEFAULT_INVENTORY_BASE: &str = "6e62997b184c2eb0d6d3aae79fa469e73e2b0d8a";

const OUTCOMES: [&str; 9] = [
    "success",
    "failure",
    "skipped",
    "cancelled",
    "timed_out",
    "neutral",
    "action_required",
    "startup_failure",
    "stale",
];

const ROWS: [&str; 16] = [
    "lint",
    "unit-tests",
    "lean",
    "parity",
    "profile",
    "install",
    "smoke",
    "conformance-native",
    "conformance-worker",
    "preview-native",
    "preview-worker",
    "handoffs",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
];

const PINNED_PATHS: [&str; 5] = [
    ".github/workflows",
    ".github/actions",
    ".github/scripts",
    ".github/ci/Dockerfile",
    "Cargo.lock",
];

const TARGET_MAP: [(&str, &str); 17] = [
    (
        "tix-shadow/qualify",
        "05 manual listener and scheduling qualification",
    ),
    (
        "ci-images/build",
        "06 privileged offline image test, registry push, digest and cleanup",
    ),
    (
        "macos-file-events/qualify",
        "06 macOS native event qualification",
    ),
    (
        "phase-checks/release-checks",
        "07 expand installer, RDF and terminal checks",
    ),
    (
        "phase-checks/workflow-handoffs",
        "07 expand observer checks",
    ),
    (
        "phase-checks/smoke",
        "07 exact diff selector, script fixtures and changed crates",
    ),
    (
        "phase-checks/quality",
        "07 isolated suite checks with logs, measurements and artifact export",
    ),
    (
        "prepare-release/prepare",
        "08 privileged release notes branch push and operator summary",
    ),
    (
        "release-checks/install",
        "07 disposable Linux installer, signed APT and keyring",
    ),
    (
        "release-checks/rdf-preflight",
        "07 native Linux and macOS RDF vectors",
    ),
    (
        "release-checks/codex-native",
        "07 isolated terminal qualification with staged CLI versions",
    ),
    (
        "release-preview/preview",
        "08 read-only notes validation at trusted PR head",
    ),
    (
        "release/select",
        "09 trusted version selection, tag and PR outputs",
    ),
    ("release/checks", "09 aggregate reusable phase verdicts"),
    (
        "release/build",
        "09 native target compile, smoke, attest and stage assets",
    ),
    (
        "release/publish",
        "09 bundle, attest and publish immutable release",
    ),
    (
        "workflow-handoffs/handoffs",
        "07 SQLite and local workerd restart tests",
    ),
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

/// Parse `YYYY-MM-DDTHH:MM:SSZ` to Unix seconds.
pub fn parse_utc_secs(s: &str) -> CiResult<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(CiOpsError::new(
            "invalid_input",
            format!("invalid UTC timestamp: {s}"),
        ));
    }
    let u = |r: std::ops::Range<usize>| -> CiResult<u32> {
        s[r].parse::<u32>()
            .map_err(|_| CiOpsError::new("invalid_input", format!("invalid timestamp field: {s}")))
    };
    let (y, m, d, hh, mm, ss) = (
        u(0..4)?,
        u(5..7)?,
        u(8..10)?,
        u(11..13)?,
        u(14..16)?,
        u(17..19)?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return Err(CiOpsError::new("invalid_input", "timestamp out of range"));
    }
    Ok(
        days_from_civil(y as i64, m, d) * 86_400
            + (hh as i64) * 3600
            + (mm as i64) * 60
            + ss as i64,
    )
}

pub fn seconds_between(start: Option<&str>, end: Option<&str>) -> Option<i64> {
    let (Some(s), Some(e)) = (start, end) else {
        return None;
    };
    if s.is_empty() || e.is_empty() || s > e {
        return None;
    }
    Some(parse_utc_secs(e).ok()? - parse_utc_secs(s).ok()?)
}

pub fn duration_seconds(row: &BTreeMap<String, String>) -> Option<i64> {
    let outcome = row.get("outcome").map(String::as_str).unwrap_or("");
    if outcome == "cancelled" && row.get("assigned").map(String::as_str) != Some("1") {
        return None;
    }
    if outcome == "skipped" {
        return None;
    }
    seconds_between(
        row.get("start").map(String::as_str),
        row.get("end").map(String::as_str),
    )
}

pub fn distribution(values: &[i64]) -> Value {
    if values.is_empty() {
        return json!([0, Value::Null, Value::Null, Value::Null]);
    }
    let mut data = values.to_vec();
    data.sort_unstable();
    let n = data.len();
    let median = if n % 2 == 1 {
        json!(data[n / 2])
    } else {
        let sum = data[n / 2 - 1] + data[n / 2];
        if sum % 2 == 0 {
            json!(sum / 2)
        } else {
            json!((sum as f64) / 2.0)
        }
    };
    let p95_idx = ((n * 95).div_ceil(100)).saturating_sub(1);
    json!([n, median, data[p95_idx], data[n - 1]])
}

/// Minimal RFC-4180 CSV parser returning header-keyed rows.
pub fn parse_csv(text: &str) -> CiResult<Vec<BTreeMap<String, String>>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            row.push(std::mem::take(&mut field));
        } else if ch == '\n' {
            row.push(std::mem::take(&mut field));
            if !(row.len() == 1 && row[0].is_empty()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else if ch != '\r' {
            field.push(ch);
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let headers = rows.remove(0);
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        if r.len() != headers.len() {
            return Err(CiOpsError::new(
                "invalid_input",
                "CSV column count mismatch",
            ));
        }
        let mut map = BTreeMap::new();
        for (h, v) in headers.iter().zip(r) {
            map.insert(h.clone(), v);
        }
        out.push(map);
    }
    Ok(out)
}

fn read_csv_file(path: &Path) -> CiResult<Vec<BTreeMap<String, String>>> {
    let text = fs::read_to_string(path)?;
    parse_csv(&text)
}

pub fn attach_cancellations(
    jobs: &mut [BTreeMap<String, String>],
    audit: &[BTreeMap<String, String>],
) -> CiResult<()> {
    let mut pending: BTreeMap<(String, String, String), &BTreeMap<String, String>> =
        BTreeMap::new();
    for row in audit {
        let key = (
            row.get("run").cloned().unwrap_or_default(),
            row.get("attempt").cloned().unwrap_or_default(),
            row.get("job").cloned().unwrap_or_default(),
        );
        if pending.insert(key, row).is_some() {
            return Err(CiOpsError::new(
                "invalid_input",
                "duplicate cancellation evidence",
            ));
        }
    }
    for job in jobs.iter_mut() {
        if job.get("outcome").map(String::as_str) != Some("cancelled") {
            continue;
        }
        let key = (
            job.get("run").cloned().unwrap_or_default(),
            job.get("attempt").cloned().unwrap_or_default(),
            job.get("job").cloned().unwrap_or_default(),
        );
        let row = pending
            .remove(&key)
            .ok_or_else(|| CiOpsError::new("invalid_input", "missing cancellation evidence"))?;
        let assigned = row.get("assigned").map(String::as_str).unwrap_or("");
        let steps = row.get("steps").map(String::as_str).unwrap_or("");
        if !matches!(assigned, "0" | "1")
            || steps.is_empty()
            || !steps.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(CiOpsError::new(
                "invalid_input",
                "invalid cancellation evidence",
            ));
        }
        let steps_n: u64 = steps.parse().unwrap();
        if (assigned == "1") != (steps_n > 0) {
            return Err(CiOpsError::new(
                "invalid_input",
                "ambiguous cancellation evidence",
            ));
        }
        job.insert("assigned".into(), assigned.to_owned());
    }
    if !pending.is_empty() {
        return Err(CiOpsError::new(
            "invalid_input",
            "unexpected cancellation evidence",
        ));
    }
    Ok(())
}

pub fn occupancy(rows: &[BTreeMap<String, String>]) -> (i64, i64, i64) {
    let mut events: BTreeMap<String, i64> = BTreeMap::new();
    for row in rows {
        if duration_seconds(row).is_some_and(|d| d > 0) {
            *events.entry(row["start"].clone()).or_insert(0) += 1;
            *events.entry(row["end"].clone()).or_insert(0) -= 1;
        }
    }
    let mut prev: Option<String> = None;
    let (mut busy, mut total, mut live, mut peak) = (0i64, 0i64, 0i64, 0i64);
    for (when, delta) in events {
        if live > 0
            && let Some(p) = prev.as_deref()
            && let Some(span) = seconds_between(Some(p), Some(&when))
        {
            busy += span;
            total += span * live;
        }
        live += delta;
        peak = peak.max(live);
        prev = Some(when);
    }
    (busy, total, peak)
}

pub fn critical_path(rows: &[BTreeMap<String, String>]) -> Option<Vec<String>> {
    let mut path = Vec::new();
    let mut prev: Option<&str> = None;
    for stage in ["select", "checks", "build", "publish"] {
        let group: Vec<&BTreeMap<String, String>> = rows
            .iter()
            .filter(|r| {
                r.get("stage").map(String::as_str) == Some(stage)
                    && r.get("outcome").map(String::as_str) != Some("skipped")
            })
            .collect();
        if group.is_empty()
            || group.iter().any(|r| {
                duration_seconds(r).is_none()
                    || r.get("outcome").map(String::as_str) != Some("success")
                    || prev.is_some_and(|p| r["start"].as_str() < p)
            })
        {
            return None;
        }
        let last = group.into_iter().max_by(|a, b| {
            (a["end"].as_str(), a["job"].as_str()).cmp(&(b["end"].as_str(), b["job"].as_str()))
        })?;
        prev = Some(last["end"].as_str());
        path.push(last["job"].clone());
    }
    Some(path)
}

pub fn executions(
    attempts: &[BTreeMap<String, String>],
    jobs: &[BTreeMap<String, String>],
) -> CiResult<(Vec<BTreeMap<String, String>>, usize)> {
    let starts: BTreeMap<(&str, &str), &str> = attempts
        .iter()
        .map(|a| {
            (
                (a["run"].as_str(), a["attempt"].as_str()),
                a["start"].as_str(),
            )
        })
        .collect();
    let mut sorted: Vec<&BTreeMap<String, String>> = jobs.iter().collect();
    sorted.sort_by_key(|j| {
        (
            j["run"].as_str(),
            j["attempt"].parse::<u64>().unwrap_or(0),
            j["job"].as_str(),
        )
    });
    type ExecutionKey<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
    );
    let mut producers: BTreeMap<ExecutionKey<'_>, u64> = BTreeMap::new();
    let mut actual = Vec::new();
    let mut carried = 0usize;
    for job in sorted {
        if job["outcome"] == "skipped" {
            continue;
        }
        let att_n = job["attempt"].parse::<u64>().unwrap_or(0);
        let key = (
            job["run"].as_str(),
            job["stage"].as_str(),
            job["row"].as_str(),
            job["pool"].as_str(),
            job["start"].as_str(),
            job["end"].as_str(),
            job["outcome"].as_str(),
        );
        let a_start = starts
            .get(&(job["run"].as_str(), job["attempt"].as_str()))
            .copied()
            .unwrap_or("");
        if !job["start"].is_empty() && !a_start.is_empty() && job["start"].as_str() < a_start {
            if let Some(&prev_att) = producers.get(&key)
                && prev_att < att_n
            {
                carried += 1;
                continue;
            }
            return Err(CiOpsError::new(
                "invalid_input",
                format!("no earlier producer for retained job {}", job["job"]),
            ));
        }
        producers.insert(key, att_n);
        actual.push(job.clone());
    }
    Ok((actual, carried))
}

/// Summarize checked-in historical baseline CSVs (replacing retired `report.py`).
pub fn historical_report(repo_root: &Path) -> CiResult<Value> {
    let hist = repo_root.join("docs/ci-migration/historical");
    let attempts = read_csv_file(&hist.join("attempts.csv"))?;
    let mut jobs = read_csv_file(&hist.join("jobs.csv"))?;
    let cancellations = read_csv_file(&hist.join("cancellations.csv"))?;
    attach_cancellations(&mut jobs, &cancellations)?;
    let mut groups: BTreeMap<(&str, &str), Vec<BTreeMap<String, String>>> = BTreeMap::new();
    for j in &jobs {
        groups
            .entry((j["run"].as_str(), j["attempt"].as_str()))
            .or_default()
            .push(j.clone());
    }
    let unique_jobs: BTreeSet<&str> = jobs.iter().map(|j| j["job"].as_str()).collect();
    let mut excluded: BTreeMap<String, usize> = BTreeMap::new();
    for j in &jobs {
        if duration_seconds(j).is_none() {
            *excluded.entry(j["outcome"].clone()).or_insert(0) += 1;
        }
    }
    let (actual, _) = executions(&attempts, &jobs)?;
    let mut lanes = Map::new();
    for lane in ["pr", "release"] {
        let batch: Vec<&BTreeMap<String, String>> =
            attempts.iter().filter(|a| a["lane"] == lane).collect();
        let mut final_map: BTreeMap<&str, &BTreeMap<String, String>> = BTreeMap::new();
        for a in &batch {
            final_map.insert(a["run"].as_str(), a);
        }
        let mut outcome_counts: BTreeMap<String, usize> = BTreeMap::new();
        for a in &batch {
            *outcome_counts.entry(a["outcome"].clone()).or_insert(0) += 1;
        }
        let mut billable_ms: BTreeMap<String, usize> = BTreeMap::new();
        for a in final_map.values() {
            *billable_ms.entry(a["billable_ms"].clone()).or_insert(0) += 1;
        }
        let statuses: BTreeSet<String> = final_map.values().map(|a| a["outcome"].clone()).collect();
        let mut outcome_durations = Map::new();
        for status in statuses {
            let secs: Vec<i64> = final_map
                .values()
                .filter(|a| a["outcome"] == status)
                .filter_map(|a| seconds_between(Some(&a["created"]), Some(&a["end"])))
                .collect();
            outcome_durations.insert(status, distribution(&secs));
        }
        let mut pools_out = Map::new();
        let lane_rows: Vec<BTreeMap<String, String>> = actual
            .iter()
            .filter(|j| final_map.contains_key(j["run"].as_str()))
            .cloned()
            .collect();
        let pool_names: BTreeSet<String> = lane_rows.iter().map(|r| r["pool"].clone()).collect();
        for p in pool_names {
            let subset: Vec<BTreeMap<String, String>> = lane_rows
                .iter()
                .filter(|r| r["pool"] == p)
                .cloned()
                .collect();
            let (busy, total, peak) = occupancy(&subset);
            let waits: Vec<i64> = subset
                .iter()
                .filter(|r| duration_seconds(r).is_some())
                .filter_map(|r| seconds_between(Some(&r["created"]), Some(&r["start"])))
                .collect();
            pools_out.insert(
                p,
                json!({
                    "occupancy": [busy, total, peak],
                    "combined_wait": distribution(&waits),
                }),
            );
        }
        lanes.insert(
            lane.into(),
            json!({
                "attempts": batch.len(),
                "outcomes": outcome_counts,
                "billable_ms": billable_ms,
                "outcome_durations": Value::Object(outcome_durations),
                "pools": Value::Object(pools_out),
            }),
        );
    }
    let mut critical_paths = Map::new();
    for run in ["51494735589", "51505053660"] {
        let mut rows = groups.get(&(run, "1")).cloned().unwrap_or_default();
        rows.sort_by(|a, b| a["end"].cmp(&b["end"]));
        let path = critical_path(&rows);
        let path_set: BTreeSet<&str> = path
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect();
        let detail_rows: Vec<Value> = rows
            .iter()
            .filter(|r| r["outcome"] == "failure" || path_set.contains(r["job"].as_str()))
            .map(|r| {
                json!({
                    "job": r["job"],
                    "stage": r["stage"],
                    "row": r["row"],
                    "start": r["start"],
                    "end": r["end"],
                    "duration_s": duration_seconds(r),
                })
            })
            .collect();
        critical_paths.insert(
            run.into(),
            json!({
                "path": path,
                "rows": detail_rows,
            }),
        );
    }
    Ok(json!({
        "jobs": jobs.len(),
        "unique_jobs": unique_jobs.len(),
        "excluded_durations": excluded,
        "lanes": Value::Object(lanes),
        "critical_paths": Value::Object(critical_paths),
    }))
}

/// Classify a GitHub Actions job row matching `baseline.py::job_row`.
pub fn classify_job_row(job: &Value) -> CiResult<Value> {
    let outcome = job["conclusion"].as_str().unwrap_or("");
    if !OUTCOMES.contains(&outcome) {
        return Err(CiOpsError::new("invalid_input", "unrecognized outcome"));
    }
    let labels: BTreeSet<String> = job["labels"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("invalid_input", "missing labels"))?
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
        .collect();
    let pool = ["linux-arm64", "linux-x64", "macos-arm64", "macos-x64"]
        .into_iter()
        .find(|p| p.split('-').all(|tok| labels.contains(tok)))
        .unwrap_or("unknown");
    let name = job["name"].as_str().unwrap_or("");
    let stage_tok = name.split(' ').next().unwrap_or("");
    let stage = if matches!(stage_tok, "select" | "build" | "publish") {
        stage_tok
    } else {
        "checks"
    };
    let leaf = name.rsplit(" / ").next().unwrap_or(name);
    let (kind, params) = leaf.split_once(" (").unwrap_or((leaf, ""));
    let raw_key = params.split(',').next().unwrap_or("").trim_end_matches(')');
    let key = if raw_key.is_empty() { kind } else { raw_key };
    let is_codex = kind == "codex-native" && key.starts_with("0.") && key.split('.').count() == 3;
    let final_row = if ROWS.contains(&key) || is_codex {
        key
    } else {
        "other"
    };
    Ok(json!({
        "run": job.get("run_id").or_else(|| job.get("id")),
        "attempt": job["run_attempt"],
        "outcome": outcome,
        "created": job["created_at"],
        "job": job["id"],
        "pool": pool,
        "stage": stage,
        "row": final_row,
        "start": job["started_at"],
        "end": job["completed_at"],
    }))
}

/// Parse a decimal string into scaled integer units (`10^-9`) for exact billing checks.
fn parse_decimal_scaled(s: &str) -> CiResult<i128> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(CiOpsError::new("invalid_input", "empty decimal"));
    }
    let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (true, r)
    } else {
        (false, trimmed)
    };
    let (int_part, frac_part) = rest.split_once('.').unwrap_or((rest, ""));
    if int_part.is_empty() && frac_part.is_empty() {
        return Err(CiOpsError::new("invalid_input", "invalid decimal"));
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
        || frac_part.len() > 9
    {
        return Err(CiOpsError::new("invalid_input", "invalid decimal digits"));
    }
    let ip: i128 = if int_part.is_empty() {
        0
    } else {
        int_part
            .parse()
            .map_err(|_| CiOpsError::new("invalid_input", "decimal overflow"))?
    };
    let scale = 1_000_000_000i128;
    let mut fp_str = frac_part.to_owned();
    while fp_str.len() < 9 {
        fp_str.push('0');
    }
    let fp: i128 = fp_str
        .parse()
        .map_err(|_| CiOpsError::new("invalid_input", "decimal fraction overflow"))?;
    let val = ip * scale + fp;
    Ok(if neg { -val } else { val })
}

pub fn verify_billing(rows: &[BTreeMap<String, String>]) -> CiResult<()> {
    for row in rows {
        let gross = parse_decimal_scaled(&row["gross_usd"])?;
        let disc = parse_decimal_scaled(&row["discount_usd"])?;
        let net = parse_decimal_scaled(&row["net_usd"])?;
        if ((gross - disc) - net).abs() > 100 {
            return Err(CiOpsError::new(
                "invalid_input",
                format!(
                    "billing arithmetic mismatch on {} {}",
                    row["date"], row["sku"]
                ),
            ));
        }
    }
    Ok(())
}

pub fn verify_case_study_telemetry(
    telemetry_rows: &[BTreeMap<String, String>],
    historical_jobs: &[BTreeMap<String, String>],
) -> CiResult<()> {
    let hmap: BTreeMap<(&str, &str, &str), &BTreeMap<String, String>> = historical_jobs
        .iter()
        .map(|r| {
            (
                (r["run"].as_str(), r["attempt"].as_str(), r["job"].as_str()),
                r,
            )
        })
        .collect();
    let mut seen = BTreeSet::new();
    for row in telemetry_rows {
        let key = (
            row["run"].as_str(),
            row["attempt"].as_str(),
            row["job"].as_str(),
        );
        if !seen.insert(key) {
            return Err(CiOpsError::new("invalid_input", "duplicate telemetry job"));
        }
        let hjob = hmap
            .get(&key)
            .ok_or_else(|| CiOpsError::new("invalid_input", "missing historical job"))?;
        if row["pool"] != hjob["pool"] {
            return Err(CiOpsError::new("invalid_input", "telemetry pool mismatch"));
        }
        let admitted: f64 = row["admitted_epoch"]
            .parse()
            .map_err(|_| CiOpsError::new("invalid_input", "bad admitted_epoch"))?;
        let retired: f64 = row["retired_epoch"]
            .parse()
            .map_err(|_| CiOpsError::new("invalid_input", "bad retired_epoch"))?;
        let step0_s = parse_utc_secs(&row["step0_start"])? as f64;
        let start_s = parse_utc_secs(&hjob["start"])? as f64;
        let end_s = parse_utc_secs(&hjob["end"])? as f64;
        for (label, field, expected) in [
            (
                "admit_minus_start_s",
                &row["admit_minus_start_s"],
                admitted - start_s,
            ),
            (
                "step0_minus_admit_s",
                &row["step0_minus_admit_s"],
                step0_s - admitted,
            ),
            (
                "retire_minus_end_s",
                &row["retire_minus_end_s"],
                retired - end_s,
            ),
        ] {
            let recorded: f64 = field
                .parse()
                .map_err(|_| CiOpsError::new("invalid_input", format!("bad {label}")))?;
            if (recorded - expected).abs() > 0.02 {
                return Err(CiOpsError::new(
                    "invalid_input",
                    format!("delta mismatch for {label}"),
                ));
            }
        }
    }
    Ok(())
}

fn git_str(repo_root: &Path, args: &[&str]) -> CiResult<String> {
    let mut full = vec!["-C".to_owned(), repo_root.to_string_lossy().into_owned()];
    full.extend(args.iter().map(|s| (*s).to_owned()));
    let out = run_with_deadline(
        "git",
        &full,
        &ProcessOptions {
            timeout: Duration::from_secs(30),
            ..Default::default()
        },
        None,
    )?;
    if out.status != 0 || out.timed_out {
        return Err(CiOpsError::new("refused", format!("git {args:?} failed")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn verify_pins(repo_root: &Path, pins_path: &Path) -> CiResult<()> {
    let raw = fs::read_to_string(pins_path)?;
    let pins: Value = serde_json::from_str(&raw)?;
    let commits = pins["commits"]
        .as_object()
        .ok_or_else(|| CiOpsError::new("invalid_input", "pins missing commits"))?;
    for (sha, info) in commits {
        if !is_sha1_hex(sha) {
            return Err(CiOpsError::new(
                "invalid_input",
                "invalid commit sha in pins",
            ));
        }
        let commit_spec = format!("{sha}^{{commit}}");
        let resolved = git_str(
            repo_root,
            &["rev-parse", "--verify", "--end-of-options", &commit_spec],
        )?
        .trim()
        .to_owned();
        if resolved != *sha {
            return Err(CiOpsError::new(
                "invalid_input",
                format!("commit mismatch: {sha}"),
            ));
        }
        let tree_spec = format!("{sha}^{{tree}}");
        let tree = git_str(
            repo_root,
            &["rev-parse", "--verify", "--end-of-options", &tree_spec],
        )?
        .trim()
        .to_owned();
        if Some(tree.as_str()) != info["tree"].as_str() {
            return Err(CiOpsError::new(
                "invalid_input",
                format!("tree mismatch for {sha}"),
            ));
        }
        let mut ls_args = vec!["ls-tree", "-r", sha, "--"];
        ls_args.extend(PINNED_PATHS);
        let ls = git_str(repo_root, &ls_args)?;
        let mut actual_blobs = Map::new();
        for line in ls.lines() {
            let Some((meta, path)) = line.split_once('\t') else {
                continue;
            };
            let parts: Vec<&str> = meta.split(' ').collect();
            if parts.len() == 3 {
                actual_blobs.insert(
                    path.to_owned(),
                    json!({ "mode": parts[0], "type": parts[1], "oid": parts[2] }),
                );
            }
        }
        if Some(&actual_blobs) != info["files"].as_object() {
            return Err(CiOpsError::new(
                "invalid_input",
                format!("pinned file map mismatch for {sha}"),
            ));
        }
    }
    for (section, key) in [
        (&pins["runners"]["bel_ci"], "job_limits"),
        (&pins["runners"]["bel_ci"], "runner_version"),
        (&pins["toolchains"], "mutable_packages"),
        (&pins["cost_rates"], "rates"),
    ] {
        let gap_ok = section
            .get("gap")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !section.get(key).is_none_or(Value::is_null) || !gap_ok {
            return Err(CiOpsError::new(
                "invalid_input",
                format!("missing explicit gap for {key}"),
            ));
        }
    }
    Ok(())
}

pub fn verify_digests(
    evidence_dir: &Path,
    manifest_path: &Path,
) -> CiResult<BTreeMap<String, String>> {
    let manifest = fs::read_to_string(manifest_path)?;
    let mut expected = BTreeMap::new();
    for line in manifest.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix('|') else {
            continue;
        };
        let Some(rest) = rest.strip_suffix('|') else {
            continue;
        };
        let cols: Vec<&str> = rest.split('|').map(str::trim).collect();
        if cols.len() != 2 {
            continue;
        }
        let Some(name) = cols[0].strip_prefix('`').and_then(|s| s.strip_suffix('`')) else {
            continue;
        };
        let Some(digest) = cols[1].strip_prefix('`').and_then(|s| s.strip_suffix('`')) else {
            continue;
        };
        if is_sha256_hex(digest)
            && expected
                .insert(name.to_owned(), digest.to_owned())
                .is_some()
        {
            return Err(CiOpsError::new(
                "invalid_input",
                format!("duplicate digest for {name}"),
            ));
        }
    }
    if expected.is_empty() {
        return Err(CiOpsError::new(
            "invalid_input",
            "no SHA-256 entries in manifest",
        ));
    }
    let mut actual_files = BTreeMap::new();
    for entry in fs::read_dir(evidence_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        actual_files.insert(name, entry.path());
    }
    let exp_keys: BTreeSet<&str> = expected.keys().map(String::as_str).collect();
    let act_keys: BTreeSet<&str> = actual_files.keys().map(String::as_str).collect();
    if exp_keys != act_keys {
        return Err(CiOpsError::new(
            "invalid_input",
            "evidence file set mismatch",
        ));
    }
    let mut verified = BTreeMap::new();
    for (name, exp_sha) in expected {
        let bytes = fs::read(&actual_files[&name])?;
        let got = sha256_hex(&bytes);
        if got != exp_sha {
            return Err(CiOpsError::new(
                "invalid_input",
                format!("SHA-256 mismatch for {name}: got {got}, expected {exp_sha}"),
            ));
        }
        verified.insert(name, got);
    }
    Ok(verified)
}

/// Run the full offline evidence report against checked-in `docs/ci-migration/evidence/`.
pub fn evidence_report(repo_root: &Path) -> CiResult<Value> {
    let ev_dir = repo_root.join("docs/ci-migration/evidence");
    let telemetry = read_csv_file(&ev_dir.join("case_study_telemetry.csv"))?;
    let hist_jobs = read_csv_file(&repo_root.join("docs/ci-migration/historical/jobs.csv"))?;
    verify_case_study_telemetry(&telemetry, &hist_jobs)?;

    let attempts = read_csv_file(&ev_dir.join("live_attempts.csv"))?;
    let jobs = read_csv_file(&ev_dir.join("live_jobs.csv"))?;
    let (actual, carried) = executions(&attempts, &jobs)?;

    let billing = read_csv_file(&ev_dir.join("billing_2026_12.csv"))?;
    verify_billing(&billing)?;
    verify_pins(repo_root, &ev_dir.join("pins.json"))?;
    let digests = verify_digests(&ev_dir, &repo_root.join("docs/ci-migration/evidence.md"))?;

    let admit_c: Vec<f64> = telemetry
        .iter()
        .filter_map(|r| r["admit_minus_start_s"].parse::<f64>().ok())
        .collect();
    let step0_c: Vec<f64> = telemetry
        .iter()
        .filter_map(|r| r["step0_minus_admit_s"].parse::<f64>().ok())
        .collect();
    let retire_c: Vec<f64> = telemetry
        .iter()
        .filter_map(|r| r["retire_minus_end_s"].parse::<f64>().ok())
        .collect();
    let min_max_fmt = |vals: &[f64], digits: usize| -> Value {
        if vals.is_empty() {
            return Value::Null;
        }
        let mn = vals.iter().copied().fold(f64::INFINITY, f64::min);
        let mx = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        json!(format!("{mn:.digits$}..{mx:.digits$}"))
    };
    let mut live_attempt_pool_totals = Vec::new();
    for att in &attempts {
        let mut totals: BTreeMap<String, i64> = BTreeMap::new();
        for j in &actual {
            if j["run"] == att["run"]
                && j["attempt"] == att["attempt"]
                && let Some(d) = duration_seconds(j)
            {
                *totals.entry(j["pool"].clone()).or_insert(0) += d;
            }
        }
        let total_s: i64 = totals.values().sum();
        live_attempt_pool_totals.push(json!({
            "run": att["run"],
            "attempt": att["attempt"],
            "outcome": att["outcome"],
            "pools": totals,
            "total_s": total_s,
        }));
    }
    let admit_l: Vec<f64> = jobs
        .iter()
        .filter(|j| !j["admit_minus_start_s"].is_empty())
        .filter_map(|j| j["admit_minus_start_s"].parse::<f64>().ok())
        .collect();
    let linux_arm64 = telemetry
        .iter()
        .filter(|r| r["pool"] == "linux-arm64")
        .count();
    let macos_arm64 = telemetry
        .iter()
        .filter(|r| r["pool"] == "macos-arm64")
        .count();
    let storage_dec18_24: i128 = billing
        .iter()
        .filter(|r| {
            r["sku"] == "Actions storage"
                && r["date"]
                    .get(..10)
                    .is_some_and(|d| ("2026-12-18"..="2026-12-24").contains(&d))
        })
        .filter_map(|r| parse_decimal_scaled(&r["quantity"]).ok())
        .sum();
    Ok(json!({
        "ok": true,
        "case_study_telemetry": telemetry.len(),
        "case_study_pools": { "linux-arm64": linux_arm64, "macos-arm64": macos_arm64 },
        "case_study_deltas": {
            "admit": min_max_fmt(&admit_c, 2),
            "step0": min_max_fmt(&step0_c, 2),
            "retire": min_max_fmt(&retire_c, 2),
        },
        "live_attempts": attempts.len(),
        "live_jobs": jobs.len(),
        "live_executions": actual.len(),
        "carried_excluded": carried,
        "live_attempt_pool_totals": live_attempt_pool_totals,
        "live_admissions": {
            "count": admit_l.len(),
            "range": min_max_fmt(&admit_l, 3),
        },
        "billing_rows": billing.len(),
        "storage_dec18_24_scaled": storage_dec18_24.to_string(),
        "verified_digests": digests,
    }))
}

/// Minimal `unsafe-libyaml` loader preserving scalars as strings (matching `yaml.BaseLoader`).
pub fn parse_yaml_base(input: &str) -> CiResult<Value> {
    struct Guard(*mut yaml_parser_t);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe {
                yaml_parser_delete(self.0);
                drop(Box::from_raw(self.0));
            }
        }
    }
    unsafe {
        let mut parser = Box::new(std::mem::zeroed::<yaml_parser_t>());
        if !yaml_parser_initialize(&mut *parser).ok {
            return Err(CiOpsError::new(
                "invalid_yaml",
                "yaml_parser_initialize failed",
            ));
        }
        let guard = Guard(Box::into_raw(parser));
        yaml_parser_set_input_string(guard.0, input.as_ptr(), input.len() as u64);

        enum Frame {
            Seq(Vec<Value>),
            Map {
                map: Map<String, Value>,
                pending_key: Option<String>,
            },
        }
        let mut stack: Vec<Frame> = Vec::new();
        let mut root: Option<Value> = None;
        let mut event: yaml_event_t = std::mem::zeroed();
        loop {
            if !yaml_parser_parse(guard.0, &mut event).ok {
                return Err(CiOpsError::new("invalid_yaml", "YAML parse error"));
            }
            let ty = event.type_;
            let push_val =
                |stack: &mut Vec<Frame>, root: &mut Option<Value>, v: Value| -> CiResult<()> {
                    match stack.last_mut() {
                        None => {
                            *root = Some(v);
                            Ok(())
                        }
                        Some(Frame::Seq(vec)) => {
                            vec.push(v);
                            Ok(())
                        }
                        Some(Frame::Map { map, pending_key }) => {
                            if let Some(k) = pending_key.take() {
                                map.insert(k, v);
                                Ok(())
                            } else {
                                let s = match v {
                                    Value::String(s) => s,
                                    other => other.to_string(),
                                };
                                *pending_key = Some(s);
                                Ok(())
                            }
                        }
                    }
                };
            let res = match ty {
                yaml_event_type_t::YAML_STREAM_END_EVENT => {
                    yaml_event_delete(&mut event);
                    break;
                }
                yaml_event_type_t::YAML_STREAM_START_EVENT
                | yaml_event_type_t::YAML_DOCUMENT_START_EVENT
                | yaml_event_type_t::YAML_DOCUMENT_END_EVENT => Ok(()),
                yaml_event_type_t::YAML_SCALAR_EVENT => {
                    let s = &event.data.scalar;
                    let bytes = std::slice::from_raw_parts(s.value, s.length as usize);
                    let txt = String::from_utf8_lossy(bytes).into_owned();
                    // Match Python yaml.BaseLoader: all scalars (including empty plain scalars) are strings.
                    push_val(&mut stack, &mut root, Value::String(txt))
                }
                yaml_event_type_t::YAML_SEQUENCE_START_EVENT => {
                    stack.push(Frame::Seq(Vec::new()));
                    Ok(())
                }
                yaml_event_type_t::YAML_SEQUENCE_END_EVENT => match stack.pop() {
                    Some(Frame::Seq(v)) => push_val(&mut stack, &mut root, Value::Array(v)),
                    _ => Err(CiOpsError::new("invalid_yaml", "unbalanced sequence")),
                },
                yaml_event_type_t::YAML_MAPPING_START_EVENT => {
                    stack.push(Frame::Map {
                        map: Map::new(),
                        pending_key: None,
                    });
                    Ok(())
                }
                yaml_event_type_t::YAML_MAPPING_END_EVENT => match stack.pop() {
                    Some(Frame::Map {
                        map,
                        pending_key: None,
                    }) => push_val(&mut stack, &mut root, Value::Object(map)),
                    _ => Err(CiOpsError::new("invalid_yaml", "unbalanced mapping")),
                },
                _ => Ok(()),
            };
            yaml_event_delete(&mut event);
            res?;
        }
        Ok(root.unwrap_or(Value::Null))
    }
}

/// Expand a GitHub Actions matrix matching `inventory.py::expand`.
pub fn expand_matrix(matrix: &Value) -> CiResult<Vec<Value>> {
    if matrix.is_null() {
        return Ok(vec![json!({})]);
    }
    let obj = matrix
        .as_object()
        .ok_or_else(|| CiOpsError::new("invalid_input", "matrix must be object"))?;
    if obj.is_empty() {
        return Ok(vec![json!({})]);
    }
    if obj.len() == 1
        && let Some(inc) = obj.get("include").and_then(Value::as_array)
    {
        return Ok(inc.clone());
    }
    if obj.contains_key("include") || obj.contains_key("exclude") {
        return Err(CiOpsError::new(
            "invalid_input",
            "review changed matrix semantics",
        ));
    }
    let mut product: Vec<Map<String, Value>> = vec![Map::new()];
    for (k, v) in obj {
        let vals = v
            .as_array()
            .ok_or_else(|| CiOpsError::new("invalid_input", "matrix axis must be array"))?;
        let mut next = Vec::with_capacity(product.len() * vals.len());
        for row in &product {
            for item in vals {
                let mut r = row.clone();
                r.insert(k.clone(), item.clone());
                next.push(r);
            }
        }
        product = next;
    }
    Ok(product.into_iter().map(Value::Object).collect())
}

/// Export the reviewed source contract at `git_ref` without executing workflow code (`inventory.py`).
pub fn source_inventory(repo_root: &Path, git_ref: &str) -> CiResult<Value> {
    let target_map: BTreeMap<&str, &str> = TARGET_MAP.into_iter().collect();
    let rev_spec = format!("{git_ref}^{{commit}}");
    let sha = git_str(
        repo_root,
        &["rev-parse", "--verify", "--end-of-options", &rev_spec],
    )?
    .trim()
    .to_owned();
    let tree_raw = git_str(repo_root, &["ls-tree", "-rz", "--full-tree", &sha])?;
    let mut inputs = Map::new();
    let mut workflows = Map::new();
    let mut actions = Map::new();
    for record in tree_raw.split('\0') {
        if record.is_empty() {
            continue;
        }
        let Some((meta, path)) = record.split_once('\t') else {
            continue;
        };
        inputs.insert(path.to_owned(), Value::String(meta.to_owned()));
        if path.starts_with(".github/workflows/")
            && (path.ends_with(".yml") || path.ends_with(".yaml"))
        {
            let stem = Path::new(path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let blob = git_str(repo_root, &["cat-file", "blob", &format!("{sha}:{path}")])?;
            workflows.insert(stem.to_owned(), parse_yaml_base(&blob)?);
        }
        if path.starts_with(".github/actions/")
            && (path.ends_with("/action.yml") || path.ends_with("/action.yaml"))
        {
            let name = path.split('/').nth(2).unwrap_or("");
            let blob = git_str(repo_root, &["cat-file", "blob", &format!("{sha}:{path}")])?;
            actions.insert(name.to_owned(), parse_yaml_base(&blob)?);
        }
    }
    let mut jobs = Map::new();
    for (wf, spec) in &workflows {
        let Some(wf_jobs) = spec.get("jobs").and_then(Value::as_object) else {
            continue;
        };
        for (key, job) in wf_jobs {
            let name = format!("{wf}/{key}");
            let target = target_map
                .get(name.as_str())
                .ok_or_else(|| CiOpsError::new("invalid_input", format!("unmapped job {name}")))?;
            let matrix = job
                .get("strategy")
                .and_then(|s| s.get("matrix"))
                .unwrap_or(&Value::Null);
            let rows = expand_matrix(matrix)?;
            let perms = job
                .get("permissions")
                .or_else(|| spec.get("permissions"))
                .cloned()
                .unwrap_or_else(|| Value::String("repository default".into()));
            let calls = job
                .get("uses")
                .and_then(Value::as_str)
                .and_then(|u| Path::new(u).file_stem().and_then(|s| s.to_str()))
                .map(|s| Value::String(s.to_owned()))
                .unwrap_or(Value::Null);
            jobs.insert(
                name,
                json!({
                    "target": *target,
                    "rows": rows,
                    "permissions": perms,
                    "calls": calls,
                }),
            );
        }
    }
    let mut expected: BTreeSet<String> = target_map.keys().map(|s| (*s).to_owned()).collect();
    if !workflows.contains_key("tix-shadow") {
        expected.remove("tix-shadow/qualify");
    }
    let actual: BTreeSet<String> = jobs.keys().cloned().collect();
    if actual != expected {
        return Err(CiOpsError::new("invalid_input", "review removed jobs"));
    }
    Ok(json!({
        "revision": sha,
        "workflows": Value::Object(workflows),
        "actions": Value::Object(actions),
        "jobs": Value::Object(jobs),
        "inputs": Value::Object(inputs),
    }))
}

// ---------------------------------------------------------------------------
// Evidence & Baseline Exporters (mirroring `evidence.py` and `baseline.py`)
// ---------------------------------------------------------------------------

pub const LIVE_SPECS: [(i64, i64); 3] =
    [(51585022772, 769), (51590943472, 772), (51592902277, 774)];
pub const PINNED_COMMITS: [&str; 3] = [
    "d39cfb5387ab2cc3895eca726dbf9bb5b8f67023",
    "6e62997b184c2eb0d6d3aae79fa469e73e2b0d8a",
    "9364ce76bb4c81d827d8e2d71e71e262a5422dd4",
];
pub const ATTEMPT_FIELDS: [&str; 14] = [
    "run",
    "attempt",
    "outcome",
    "created",
    "head",
    "start",
    "end",
    "pr",
    "merged_at",
    "published_at",
    "timing_duration_ms",
    "timing_macos_jobs",
    "timing_billable_ms",
    "samples_sha256",
];
pub const JOB_FIELDS: [&str; 16] = [
    "run",
    "attempt",
    "outcome",
    "created",
    "job",
    "pool",
    "stage",
    "row",
    "start",
    "end",
    "assigned",
    "steps",
    "queued_polls",
    "first_queued_utc",
    "last_queued_utc",
    "admit_minus_start_s",
];
pub const BILLING_FIELDS: [&str; 7] = [
    "date",
    "sku",
    "unit",
    "quantity",
    "gross_usd",
    "discount_usd",
    "net_usd",
];
pub const TELEMETRY_FIELDS: [&str; 10] = [
    "run",
    "attempt",
    "job",
    "pool",
    "admitted_epoch",
    "retired_epoch",
    "step0_start",
    "admit_minus_start_s",
    "step0_minus_admit_s",
    "retire_minus_end_s",
];
const BASELINE_ATTEMPT_FIELDS: [&str; 8] = [
    "run", "attempt", "outcome", "created", "lane", "head", "start", "end",
];
const BASELINE_ATTEMPT_FIELDS_FULL: [&str; 9] = [
    "run",
    "attempt",
    "outcome",
    "created",
    "lane",
    "head",
    "start",
    "end",
    "billable_ms",
];
const BASELINE_JOB_FIELDS: [&str; 10] = [
    "run", "attempt", "outcome", "created", "job", "pool", "stage", "row", "start", "end",
];
const BASELINE_CANCEL_FIELDS: [&str; 5] = ["run", "attempt", "job", "assigned", "steps"];

/// Trait for fetching JSON from GitHub REST API endpoints (`gh api <endpoint>`).
pub trait GhApiClient {
    fn get_json(&mut self, endpoint: &str) -> CiResult<Value>;
}

fn live_pool_for(platform: &str) -> CiResult<&'static str> {
    match platform {
        "Linux/X64" => Ok("linux-x64"),
        "Linux/ARM64" => Ok("linux-arm64"),
        "macOS/ARM64" => Ok("macos-arm64"),
        "" => Ok("unknown"),
        _ => Err(CiOpsError::new("invalid_input", "unknown platform pool")),
    }
}

fn billing_unit_for(sku: &str) -> Option<&'static str> {
    match sku {
        "Actions Linux" | "Actions Linux ARM" | "Actions macOS 3-core" => Some("Minutes"),
        "Actions storage" => Some("GigabyteHours"),
        _ => None,
    }
}

fn nonneg_int(val: &Value) -> CiResult<i64> {
    if val.is_boolean() || val.is_f64() {
        return Err(CiOpsError::new("invalid_input", "invalid count"));
    }
    let n = val
        .as_i64()
        .ok_or_else(|| CiOpsError::new("invalid_input", "invalid count"))?;
    if n < 0 {
        return Err(CiOpsError::new("invalid_input", "invalid count"));
    }
    Ok(n)
}

fn strict_utc_timestamp(val: &Value) -> CiResult<String> {
    if val.is_null() {
        return Ok(String::new());
    }
    let s = val
        .as_str()
        .ok_or_else(|| CiOpsError::new("invalid_input", "invalid timestamp"))?;
    let _ = parse_utc_secs(s)?;
    Ok(s.to_owned())
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + i64::from(m <= 2), m, d)
}

fn format_utc_secs(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let sod = epoch.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Parse ISO-8601 timestamp with timezone (`Z` or `±HH:MM`) and normalize to UTC `YYYY-MM-DDTHH:MM:SSZ`.
pub fn sample_utc(val: &Value) -> CiResult<String> {
    let raw = val
        .as_str()
        .ok_or_else(|| CiOpsError::new("invalid_input", "invalid sample timestamp"))?;
    let (dt_part, tz_offset_secs) = if let Some(prefix) = raw.strip_suffix('Z') {
        (prefix, 0i64)
    } else if raw.len() >= 16 && raw.is_ascii() {
        let split_at = raw.len() - 6;
        let tail = &raw[split_at..];
        let b = tail.as_bytes();
        if (b[0] == b'+' || b[0] == b'-') && b[3] == b':' {
            let sign = if b[0] == b'+' { 1i64 } else { -1i64 };
            let th: i64 = tail[1..3]
                .parse()
                .map_err(|_| CiOpsError::new("invalid_input", "invalid timezone offset"))?;
            let tm: i64 = tail[4..6]
                .parse()
                .map_err(|_| CiOpsError::new("invalid_input", "invalid timezone offset"))?;
            if th > 23 || tm > 59 {
                return Err(CiOpsError::new("invalid_input", "invalid timezone offset"));
            }
            (&raw[..split_at], sign * (th * 3600 + tm * 60))
        } else {
            return Err(CiOpsError::new(
                "invalid_input",
                "missing timezone on sample timestamp",
            ));
        }
    } else {
        return Err(CiOpsError::new("invalid_input", "invalid sample timestamp"));
    };
    let main_part = match dt_part.split_once('.') {
        Some((m, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|c| c.is_ascii_digit()) {
                return Err(CiOpsError::new("invalid_input", "invalid sample timestamp"));
            }
            m
        }
        None => dt_part,
    };
    let normalized = format!("{main_part}Z");
    let local_epoch = parse_utc_secs(&normalized)?;
    Ok(format_utc_secs(local_epoch - tz_offset_secs))
}

fn nonneg_decimal_str(val: &Value) -> CiResult<String> {
    if val.is_boolean() || val.is_null() {
        return Err(CiOpsError::new("invalid_input", "invalid amount"));
    }
    let text = match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                return Err(CiOpsError::new("invalid_input", "nonfinite amount"));
            }
            n.to_string()
        }
        _ => return Err(CiOpsError::new("invalid_input", "invalid amount")),
    };
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(CiOpsError::new(
            "invalid_input",
            "negative or nonfinite amount",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "nan" || lower == "inf" || lower == "infinity" || lower == "+inf" {
        return Err(CiOpsError::new("invalid_input", "nonfinite amount"));
    }
    let body = lower.strip_prefix('+').unwrap_or(&lower);
    let (mantissa, exp) = body.split_once('e').unwrap_or((body, "0"));
    if exp.is_empty()
        || !exp
            .strip_prefix(['+', '-'])
            .unwrap_or(exp)
            .bytes()
            .all(|b| b.is_ascii_digit())
    {
        return Err(CiOpsError::new("invalid_input", "invalid amount"));
    }
    let (ip, fp) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if (ip.is_empty() && fp.is_empty())
        || !ip.bytes().all(|b| b.is_ascii_digit())
        || !fp.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CiOpsError::new("invalid_input", "invalid amount"));
    }
    Ok(text)
}

fn is_codex_version(key: &str) -> bool {
    let parts: Vec<&str> = key.split('.').collect();
    parts.len() == 3
        && parts[0] == "0"
        && (1..=3).contains(&parts[1].len())
        && parts[1].bytes().all(|b| b.is_ascii_digit())
        && parts[2].len() == 1
        && parts[2].bytes().all(|b| b.is_ascii_digit())
}

fn classify_name(name: &str) -> CiResult<(String, String)> {
    if name.is_empty() {
        return Err(CiOpsError::new("invalid_input", "missing job name"));
    }
    let stage_tok = name.split(' ').next().unwrap_or("");
    let stage = if matches!(stage_tok, "select" | "build" | "publish") {
        stage_tok
    } else {
        "checks"
    };
    let leaf = name.rsplit(" / ").next().unwrap_or(name);
    let (kind, params) = leaf.split_once(" (").unwrap_or((leaf, ""));
    let raw_key = params.split(',').next().unwrap_or("").trim_end_matches(')');
    let key = if raw_key.is_empty() { kind } else { raw_key };
    let final_row = if ROWS.contains(&key) || (kind == "codex-native" && is_codex_version(key)) {
        key
    } else {
        "other"
    };
    Ok((stage.to_owned(), final_row.to_owned()))
}

/// Sanitize and validate a live release job row matching `evidence.py::live_job_row`.
pub fn live_job_row(run: i64, attempt: i64, job: &Value) -> CiResult<BTreeMap<String, String>> {
    let conclusion = job["conclusion"].as_str().unwrap_or("");
    if !OUTCOMES.contains(&conclusion) {
        return Err(CiOpsError::new("invalid_input", "unrecognized outcome"));
    }
    let platform = job
        .get("platform")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("invalid_input", "unknown platform pool"))?;
    let pool = live_pool_for(platform)?;
    let steps_arr = job
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("invalid_input", "missing step evidence"))?;
    let assigned_flag = job
        .get("assigned_runner_present")
        .and_then(Value::as_bool)
        .ok_or_else(|| CiOpsError::new("invalid_input", "invalid assignment flag"))?;
    let assigned = i64::from(assigned_flag);
    let steps = steps_arr.len();
    if assigned_flag != (steps > 0) {
        return Err(CiOpsError::new(
            "invalid_input",
            "ambiguous runner/step evidence",
        ));
    }
    let mut queued = Vec::new();
    match job.get("observed_queued") {
        None => {}
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| CiOpsError::new("invalid_input", "invalid queued polls"))?;
            for item in arr {
                queued.push(sample_utc(item)?);
            }
        }
    }
    queued.sort();
    let admit_text = match job.get("admit_minus_start_s") {
        None | Some(Value::Null) => String::new(),
        Some(v) => {
            if v.is_boolean() {
                return Err(CiOpsError::new("invalid_input", "invalid admission delta"));
            }
            let f = v
                .as_f64()
                .ok_or_else(|| CiOpsError::new("invalid_input", "invalid admission delta"))?;
            format!("{f:.3}")
        }
    };
    let name = job
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("invalid_input", "missing job name"))?;
    let (stage, row_key) = classify_name(name)?;
    let job_id = nonneg_int(&job["id"])?;
    let run_n = if run < 0 {
        return Err(CiOpsError::new("invalid_input", "invalid count"));
    } else {
        run
    };
    let att_n = if attempt < 0 {
        return Err(CiOpsError::new("invalid_input", "invalid count"));
    } else {
        attempt
    };
    let mut out = BTreeMap::new();
    out.insert("run".into(), run_n.to_string());
    out.insert("attempt".into(), att_n.to_string());
    out.insert("outcome".into(), conclusion.to_owned());
    out.insert("created".into(), strict_utc_timestamp(&job["created_at"])?);
    out.insert("job".into(), job_id.to_string());
    out.insert("pool".into(), pool.to_owned());
    out.insert("stage".into(), stage);
    out.insert("row".into(), row_key);
    out.insert("start".into(), strict_utc_timestamp(&job["started_at"])?);
    out.insert("end".into(), strict_utc_timestamp(&job["completed_at"])?);
    out.insert("assigned".into(), assigned.to_string());
    out.insert("steps".into(), steps.to_string());
    out.insert("queued_polls".into(), queued.len().to_string());
    out.insert(
        "first_queued_utc".into(),
        queued.first().cloned().unwrap_or_default(),
    );
    out.insert(
        "last_queued_utc".into(),
        queued.last().cloned().unwrap_or_default(),
    );
    out.insert("admit_minus_start_s".into(), admit_text);
    Ok(out)
}

/// Sanitize and validate a billing usage item matching `evidence.py::billing_row`.
pub fn billing_row(item: &Value) -> CiResult<BTreeMap<String, String>> {
    let sku = item.get("sku").and_then(Value::as_str).unwrap_or("");
    let unit = item.get("unitType").and_then(Value::as_str).unwrap_or("");
    if billing_unit_for(sku) != Some(unit) {
        return Err(CiOpsError::new(
            "invalid_input",
            "unrecognized billing sku/unit",
        ));
    }
    let mut out = BTreeMap::new();
    out.insert("date".into(), strict_utc_timestamp(&item["date"])?);
    out.insert("sku".into(), sku.to_owned());
    out.insert("unit".into(), unit.to_owned());
    out.insert("quantity".into(), nonneg_decimal_str(&item["quantity"])?);
    out.insert(
        "gross_usd".into(),
        nonneg_decimal_str(&item["grossAmount"])?,
    );
    out.insert(
        "discount_usd".into(),
        nonneg_decimal_str(&item["discountAmount"])?,
    );
    out.insert("net_usd".into(), nonneg_decimal_str(&item["netAmount"])?);
    Ok(out)
}

/// Compute a case-study telemetry row matching `evidence.py::telemetry_row`.
pub fn telemetry_row(
    record: &Value,
    historical_job: &BTreeMap<String, String>,
) -> CiResult<BTreeMap<String, String>> {
    let admitted = record["admitted_epoch"]
        .as_f64()
        .or_else(|| {
            record["admitted_epoch"]
                .as_str()
                .and_then(|s| s.parse().ok())
        })
        .ok_or_else(|| CiOpsError::new("invalid_input", "invalid admitted_epoch"))?;
    let retired = record["retired_epoch"]
        .as_f64()
        .or_else(|| {
            record["retired_epoch"]
                .as_str()
                .and_then(|s| s.parse().ok())
        })
        .ok_or_else(|| CiOpsError::new("invalid_input", "invalid retired_epoch"))?;
    let step0 = strict_utc_timestamp(&record["step0_start"])?;
    if retired < admitted {
        return Err(CiOpsError::new("invalid_input", "retired before admitted"));
    }
    let start_s = parse_utc_secs(&historical_job["start"])? as f64;
    let end_s = parse_utc_secs(&historical_job["end"])? as f64;
    let step0_s = parse_utc_secs(&step0)? as f64;
    let mut out = BTreeMap::new();
    out.insert("run".into(), historical_job["run"].clone());
    out.insert("attempt".into(), historical_job["attempt"].clone());
    out.insert("job".into(), historical_job["job"].clone());
    out.insert("pool".into(), historical_job["pool"].clone());
    out.insert(
        "admitted_epoch".into(),
        match &record["admitted_epoch"] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        },
    );
    out.insert(
        "retired_epoch".into(),
        match &record["retired_epoch"] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        },
    );
    out.insert("step0_start".into(), step0);
    out.insert(
        "admit_minus_start_s".into(),
        format!("{:.2}", admitted - start_s),
    );
    out.insert(
        "step0_minus_admit_s".into(),
        format!("{:.2}", step0_s - admitted),
    );
    out.insert(
        "retire_minus_end_s".into(),
        format!("{:.2}", retired - end_s),
    );
    Ok(out)
}

/// Sanitize a cancelled job row matching `baseline.py::cancellation_row`.
pub fn cancellation_row(job: &Value) -> CiResult<BTreeMap<String, String>> {
    let steps = job
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("invalid_input", "missing step evidence"))?;
    let assigned = match job.get("runner_id") {
        None | Some(Value::Null) => false,
        Some(v) => nonneg_int(v)? > 0,
    };
    if assigned == steps.is_empty() {
        return Err(CiOpsError::new(
            "invalid_input",
            "ambiguous cancellation evidence",
        ));
    }
    let mut out = BTreeMap::new();
    out.insert("run".into(), nonneg_int(&job["run_id"])?.to_string());
    out.insert(
        "attempt".into(),
        nonneg_int(&job["run_attempt"])?.to_string(),
    );
    out.insert("job".into(), nonneg_int(&job["id"])?.to_string());
    out.insert("assigned".into(), i64::from(assigned).to_string());
    out.insert("steps".into(), steps.len().to_string());
    Ok(out)
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_owned()
    }
}

pub fn write_csv(
    path: &Path,
    fields: &[&str],
    rows: &[BTreeMap<String, String>],
    create_new: bool,
) -> CiResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut buf = String::new();
    buf.push_str(&fields.join(","));
    buf.push('\n');
    for row in rows {
        let cols: Vec<String> = fields
            .iter()
            .map(|f| csv_escape(row.get(*f).map(String::as_str).unwrap_or("")))
            .collect();
        buf.push_str(&cols.join(","));
        buf.push('\n');
    }
    if create_new {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        std::io::Write::write_all(&mut f, buf.as_bytes())?;
    } else {
        fs::write(path, buf.as_bytes())?;
    }
    Ok(())
}

/// Export sanitized live release attempts and jobs matching `evidence.py::export_live`.
pub fn export_live(
    source_dir: &Path,
    dest_dir: &Path,
    gh: &mut dyn GhApiClient,
) -> CiResult<Value> {
    let release = gh.get_json("repos/Epiphytic/tixology/releases/tags/v1.51.0")?;
    let mut attempts_out = Vec::new();
    let mut jobs_out = Vec::new();
    for (run_id, pr_num) in LIVE_SPECS {
        let prefix = format!("{run_id}-");
        let mut matches = Vec::new();
        for entry in fs::read_dir(source_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&prefix) && name.ends_with(".json") {
                matches.push(entry.path());
            }
        }
        matches.sort();
        if matches.len() != 1 {
            return Err(CiOpsError::new(
                "invalid_input",
                format!(
                    "expected one snapshot json for {run_id}, found {}",
                    matches.len()
                ),
            ));
        }
        let snapshot: Value = serde_json::from_slice(&fs::read(&matches[0])?)?;
        let pr = gh.get_json(&format!("repos/Epiphytic/tixology/pulls/{pr_num}"))?;
        let timing = &snapshot["timing"];
        let macos = timing
            .get("billable")
            .and_then(Value::as_object)
            .and_then(|b| b.get("MACOS"));
        let run_attempt = nonneg_int(&snapshot["run_attempt"])?;
        for att in 1..=run_attempt {
            let meta = gh.get_json(&format!(
                "repos/Epiphytic/tixology/actions/runs/{run_id}/attempts/{att}"
            ))?;
            if meta["head_sha"] != snapshot["head_sha"] {
                return Err(CiOpsError::new(
                    "invalid_input",
                    format!("head mismatch for {run_id}/{att}"),
                ));
            }
            let is_final = att == run_attempt;
            let published = if is_final && meta["conclusion"].as_str() == Some("success") {
                strict_utc_timestamp(&release["published_at"])?
            } else {
                String::new()
            };
            let mut arow = BTreeMap::new();
            arow.insert("run".into(), run_id.to_string());
            arow.insert("attempt".into(), att.to_string());
            arow.insert(
                "outcome".into(),
                meta["conclusion"].as_str().unwrap_or("").to_owned(),
            );
            arow.insert("created".into(), strict_utc_timestamp(&meta["created_at"])?);
            arow.insert(
                "head".into(),
                meta["head_sha"].as_str().unwrap_or("").to_owned(),
            );
            arow.insert(
                "start".into(),
                strict_utc_timestamp(&meta["run_started_at"])?,
            );
            arow.insert("end".into(), strict_utc_timestamp(&meta["updated_at"])?);
            arow.insert("pr".into(), pr_num.to_string());
            arow.insert("merged_at".into(), strict_utc_timestamp(&pr["merged_at"])?);
            arow.insert("published_at".into(), published);
            arow.insert(
                "timing_duration_ms".into(),
                if is_final {
                    nonneg_int(&timing["run_duration_ms"])?.to_string()
                } else {
                    String::new()
                },
            );
            arow.insert(
                "timing_macos_jobs".into(),
                if is_final {
                    nonneg_int(macos.and_then(|m| m.get("jobs")).unwrap_or(&Value::from(0)))?
                        .to_string()
                } else {
                    String::new()
                },
            );
            arow.insert(
                "timing_billable_ms".into(),
                if is_final {
                    nonneg_int(
                        macos
                            .and_then(|m| m.get("total_ms"))
                            .unwrap_or(&Value::from(0)),
                    )?
                    .to_string()
                } else {
                    String::new()
                },
            );
            arow.insert(
                "samples_sha256".into(),
                snapshot["samples_sha256"].as_str().unwrap_or("").to_owned(),
            );
            attempts_out.push(arow);
            if let Some(jobs) = snapshot["jobs"].as_array() {
                for job in jobs {
                    if job["attempt"].as_i64() == Some(att) {
                        jobs_out.push(live_job_row(run_id, att, job)?);
                    }
                }
            }
        }
    }
    write_csv(
        &dest_dir.join("live_attempts.csv"),
        &ATTEMPT_FIELDS,
        &attempts_out,
        false,
    )?;
    write_csv(
        &dest_dir.join("live_jobs.csv"),
        &JOB_FIELDS,
        &jobs_out,
        false,
    )?;
    Ok(json!({
        "ok": true,
        "live_attempts": attempts_out.len(),
        "live_jobs": jobs_out.len(),
    }))
}

/// Export sanitized December 2026 Actions billing rows matching `evidence.py::export_billing`.
pub fn export_billing(dest_dir: &Path, gh: &mut dyn GhApiClient) -> CiResult<Value> {
    let data = gh.get_json("orgs/Epiphytic/settings/billing/usage?year=2026&month=12")?;
    let items = data
        .get("usageItems")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("invalid_input", "billing response missing usageItems"))?;
    let mut rows = Vec::new();
    for item in items {
        if item.get("repositoryName").and_then(Value::as_str) == Some("tixology")
            && item.get("product").and_then(Value::as_str) == Some("actions")
        {
            rows.push(billing_row(item)?);
        }
    }
    rows.sort_by(|a, b| {
        (a["date"].as_str(), a["sku"].as_str()).cmp(&(b["date"].as_str(), b["sku"].as_str()))
    });
    write_csv(
        &dest_dir.join("billing_2026_12.csv"),
        &BILLING_FIELDS,
        &rows,
        false,
    )?;
    Ok(json!({
        "ok": true,
        "billing_rows": rows.len(),
    }))
}

fn capture_between(text: &str, prefix: &str, stop: impl Fn(char) -> bool) -> Option<String> {
    let start = text.find(prefix)? + prefix.len();
    let rest = &text[start..];
    let end = rest.find(stop).unwrap_or(rest.len());
    (end > 0).then(|| rest[..end].to_owned())
}

fn extract_pinned_tools(repo_root: &Path, sha: &str) -> CiResult<Value> {
    let dockerfile = git_str(
        repo_root,
        &["show", &format!("{sha}:.github/ci/Dockerfile")],
    )?;
    let runner_rust = git_str(
        repo_root,
        &["show", &format!("{sha}:.github/scripts/runner-rust.sh")],
    )?;
    let runner_gh = git_str(
        repo_root,
        &["show", &format!("{sha}:.github/scripts/runner-gh.sh")],
    )?;
    let mut images = Vec::new();
    for line in dockerfile.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("FROM ") {
            let tok = rest.split_whitespace().next().unwrap_or("");
            if let Some((_, d)) = tok.split_once("@sha256:")
                && is_sha256_hex(d)
            {
                images.push(tok.to_owned());
            }
        }
    }
    let is_ver = |c: char| !c.is_ascii_digit() && c != '.';
    let rust_tc = capture_between(&runner_rust, "--default-toolchain ", is_ver);
    let gh_cli = capture_between(&runner_gh, "archive=gh_", |c| c == '_');
    let wrangler = capture_between(&dockerfile, "wrangler@", is_ver);
    let rdflib = capture_between(&dockerfile, "rdflib==", is_ver);
    let worker_build = capture_between(&dockerfile, "worker-build --version ", is_ver);
    let lean4 = capture_between(&dockerfile, "lean4/releases/download/v", |c| c == '/');
    let sccache = capture_between(&dockerfile, "sccache/releases/download/v", |c| c == '/');
    Ok(json!({
        "dockerfile_base_images": images,
        "rust_toolchain": rust_tc,
        "gh_cli": gh_cli,
        "wrangler": wrangler,
        "rdflib": rdflib,
        "worker_build": worker_build,
        "lean4": lean4,
        "sccache": sccache,
    }))
}

/// Export pinned Git commits, toolchains, release assets, and runner config matching `evidence.py::export_pins`.
pub fn export_pins(
    repo_root: &Path,
    dest_dir: &Path,
    supervisor_path: Option<&Path>,
    gh: &mut dyn GhApiClient,
) -> CiResult<Value> {
    let mut commits = Map::new();
    for sha in PINNED_COMMITS {
        let tree_spec = format!("{sha}^{{tree}}");
        let tree = git_str(
            repo_root,
            &["rev-parse", "--verify", "--end-of-options", &tree_spec],
        )?
        .trim()
        .to_owned();
        let mut ls_args = vec!["ls-tree", "-r", sha, "--"];
        ls_args.extend(PINNED_PATHS);
        let ls = git_str(repo_root, &ls_args)?;
        let mut files = Map::new();
        for line in ls.lines() {
            let Some((meta, path)) = line.split_once('\t') else {
                continue;
            };
            let parts: Vec<&str> = meta.split(' ').collect();
            if parts.len() == 3 {
                files.insert(
                    path.to_owned(),
                    json!({ "mode": parts[0], "type": parts[1], "oid": parts[2] }),
                );
            }
        }
        commits.insert(
            sha.to_owned(),
            json!({ "tree": tree, "files": Value::Object(files) }),
        );
    }
    let release = gh.get_json("repos/Epiphytic/tixology/releases/tags/v1.51.0")?;
    let mut assets: Vec<Value> = release["assets"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("invalid_input", "release missing assets"))?
        .iter()
        .map(|a| {
            Ok(json!({
                "name": a["name"],
                "size": nonneg_int(&a["size"])?,
                "digest": a["digest"],
            }))
        })
        .collect::<CiResult<Vec<_>>>()?;
    assets.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

    let sup_file = match supervisor_path {
        Some(p) => p.to_path_buf(),
        None => {
            let home = std::env::var_os("HOME").ok_or_else(|| {
                CiOpsError::new("invalid_input", "HOME unset and --supervisor missing")
            })?;
            Path::new(&home).join(".local/state/epiphytic-ci/supervisor.json")
        }
    };
    let sup: Value = serde_json::from_slice(&fs::read(&sup_file)?)?;
    let tools_151 = extract_pinned_tools(repo_root, "9364ce76bb4c81d827d8e2d71e71e262a5422dd4")?;
    let captured_utc = format_utc_secs(crate::process::now_unix_secs());
    let pins = json!({
        "schema_version": 1,
        "captured_utc": captured_utc,
        "commits": Value::Object(commits),
        "toolchains": {
            "v1_51_0": tools_151,
            "mutable_packages": Value::Null,
            "gap": "Live apt-get and npm installs during job execution were not frozen as lock digests.",
        },
        "release_v1_51_0": {
            "tag": release["tag_name"],
            "target_commitish": release["target_commitish"],
            "created_at": strict_utc_timestamp(&release["created_at"])?,
            "published_at": strict_utc_timestamp(&release["published_at"])?,
            "assets": assets,
        },
        "runners": {
            "laptop_ci": {
                "architecture": sup["architecture"],
                "platform": sup["platform"],
                "supervisor_cpu_count": nonneg_int(&sup["cpu_count"])?,
                "supervisor_memory_mib": nonneg_int(&sup["memory_mib"])?,
                "job_limits": sup["job_limits"],
                "max_ready_listeners": nonneg_int(&sup["max_ready_listeners"])?,
                "poll_seconds": nonneg_int(&sup["poll_seconds"])?,
                "discovery_seconds": nonneg_int(&sup["discovery_seconds"])?,
                "runner_version": sup["runner_release"]["version"],
                "runner_sha256": sup["runner_release"]["sha256"],
                "tart_version": sup["tart_actual_version"],
            },
            "bel_ci": {
                "job_limits": Value::Null,
                "runner_version": Value::Null,
                "gap": "Organization runner API returned HTTP 403 and bel-ci supervisor config is not readable from this host.",
            },
        },
        "cost_rates": {
            "rates": Value::Null,
            "gap": "Approved hardware depreciation, power meters, maintenance, reserved capacity, and CAD FX rates are not supplied.",
        },
    });
    fs::create_dir_all(dest_dir)?;
    let bytes = format!("{}\n", serde_json::to_string_pretty(&pins)?);
    fs::write(dest_dir.join("pins.json"), bytes.as_bytes())?;
    Ok(json!({
        "ok": true,
        "commits": PINNED_COMMITS.len(),
        "assets": assets.len(),
    }))
}

fn baseline_job_csv_row(job: &Value) -> CiResult<BTreeMap<String, String>> {
    let val = classify_job_row(job)?;
    let mut out = BTreeMap::new();
    for field in BASELINE_JOB_FIELDS {
        let cell = match &val[field] {
            Value::Null => String::new(),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        out.insert(field.to_owned(), cell);
    }
    Ok(out)
}

/// Collect historical baseline attempts, jobs, and cancellations matching `baseline.py::export`.
pub fn export_baseline(
    repo_root: &Path,
    dest_dir: &Path,
    gh: &mut dyn GhApiClient,
) -> CiResult<Value> {
    if dest_dir.exists() {
        return Err(CiOpsError::new(
            "invalid_input",
            "baseline destination directory already exists",
        ));
    }
    let mig_dir = repo_root.join("docs/ci-migration");
    let mut specs = Vec::new();
    for (lane, fname) in [("release", "runs.tsv"), ("pr", "prs.tsv")] {
        let text = fs::read_to_string(mig_dir.join(fname))?;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut it = trimmed.split_whitespace();
            let run: i64 = it
                .next()
                .ok_or_else(|| CiOpsError::new("invalid_input", "bad runs/prs manifest"))?
                .parse()
                .map_err(|_| CiOpsError::new("invalid_input", "bad run id"))?;
            let count: i64 = it
                .next()
                .ok_or_else(|| CiOpsError::new("invalid_input", "bad runs/prs manifest"))?
                .parse()
                .map_err(|_| CiOpsError::new("invalid_input", "bad attempt count"))?;
            specs.push((lane, run, count));
        }
    }

    let mut attempts_out = Vec::new();
    let mut jobs_out = Vec::new();
    let mut cancels_out = Vec::new();
    for (lane, run, count) in specs {
        let timing = gh.get_json(&format!(
            "repos/Epiphytic/tixology/actions/runs/{run}/timing"
        ))?;
        for idx in 1..=count {
            let path = format!("repos/Epiphytic/tixology/actions/runs/{run}/attempts/{idx}");
            let item = gh.get_json(&path)?;
            let head = item["head_sha"].as_str().unwrap_or("");
            if item["id"].as_i64() != Some(run)
                || item["run_attempt"].as_i64() != Some(idx)
                || !is_sha1_hex(head)
            {
                return Err(CiOpsError::new("invalid_input", "attempt mismatch"));
            }
            let conclusion = item["conclusion"].as_str().unwrap_or("");
            if !OUTCOMES.contains(&conclusion) {
                return Err(CiOpsError::new("invalid_input", "unrecognized outcome"));
            }
            let billable = if idx == count
                && let Some(bill_map) = timing.get("billable").and_then(Value::as_object)
                && !bill_map.is_empty()
            {
                let mut sum = 0i64;
                for v in bill_map.values() {
                    sum += nonneg_int(&v["total_ms"])?;
                }
                sum.to_string()
            } else {
                String::new()
            };
            let mut arow = BTreeMap::new();
            arow.insert("run".into(), run.to_string());
            arow.insert("attempt".into(), idx.to_string());
            arow.insert("outcome".into(), conclusion.to_owned());
            arow.insert("created".into(), strict_utc_timestamp(&item["created_at"])?);
            arow.insert("lane".into(), lane.to_owned());
            arow.insert("head".into(), head.to_owned());
            arow.insert(
                "start".into(),
                strict_utc_timestamp(&item["run_started_at"])?,
            );
            arow.insert("end".into(), strict_utc_timestamp(&item["updated_at"])?);
            arow.insert("billable_ms".into(), billable);
            attempts_out.push(arow);

            let batch = gh.get_json(&format!("{path}/jobs?per_page=100"))?;
            let total = nonneg_int(&batch["total_count"])? as usize;
            let jobs = batch["jobs"]
                .as_array()
                .ok_or_else(|| CiOpsError::new("invalid_input", "missing jobs array"))?;
            if total != jobs.len() {
                return Err(CiOpsError::new("invalid_input", "truncated jobs"));
            }
            for job in jobs {
                if job["run_id"].as_i64() != Some(run) || job["run_attempt"].as_i64() != Some(idx) {
                    return Err(CiOpsError::new("invalid_input", "job mismatch"));
                }
                jobs_out.push(baseline_job_csv_row(job)?);
                if job["conclusion"].as_str() == Some("cancelled") {
                    cancels_out.push(cancellation_row(job)?);
                }
            }
        }
    }

    fs::create_dir(dest_dir)?;
    let _ = BASELINE_ATTEMPT_FIELDS;
    write_csv(
        &dest_dir.join("attempts.csv"),
        &BASELINE_ATTEMPT_FIELDS_FULL,
        &attempts_out,
        true,
    )?;
    write_csv(
        &dest_dir.join("jobs.csv"),
        &BASELINE_JOB_FIELDS,
        &jobs_out,
        true,
    )?;
    write_csv(
        &dest_dir.join("cancellations.csv"),
        &BASELINE_CANCEL_FIELDS,
        &cancels_out,
        true,
    )?;
    Ok(json!({
        "ok": true,
        "attempts": attempts_out.len(),
        "jobs": jobs_out.len(),
        "cancellations": cancels_out.len(),
    }))
}
