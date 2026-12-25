//! Durable Object SQL write-budget query builder, alert evaluation, and
//! sticky suppression logic. Native replacement for the retired `deploy/cloudflare/write_budget.py`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

use crate::credentials::validate_hex_id;

pub const BILLING_UNAVAILABLE_MSG: &str =
    "unavailable (analytics only, no billing permission assumed)";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteBudgetUsage {
    pub start: i64,
    pub end: i64,
    pub asof: i64,
    pub environment: String,
    pub namespace: String,
    pub name: String,
    pub account: u64,
    pub today: u64,
    pub project: u64,
    pub project_today: u64,
    pub rate: u64,
    pub last_bucket_unix: Option<i64>,
    pub near_publication: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteBudgetReport {
    pub usage: WriteBudgetUsage,
    pub allowance: u64,
    pub estimated_overage_usd: Option<u64>,
    pub projected_overage_usd: Option<u64>,
    pub projected_rows: Option<u64>,
    pub alerts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AlertSuppressionState {
    pub scope: Vec<String>,
    pub seen: Vec<String>,
}

pub fn validate_iso8601_timestamp(ts: &str) -> Result<&str, PluginError> {
    let invalid = || {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_timestamp",
            "expected a strict RFC3339/ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)",
        )
    };
    let bytes = ts.as_bytes();
    if bytes.len() < 20 || bytes.len() > 35 {
        return Err(invalid());
    }
    let is_digits = |s: &[u8]| s.iter().all(|b| b.is_ascii_digit());
    if !is_digits(&bytes[0..4])
        || bytes[4] != b'-'
        || !is_digits(&bytes[5..7])
        || bytes[7] != b'-'
        || !is_digits(&bytes[8..10])
        || bytes[10] != b'T'
        || !is_digits(&bytes[11..13])
        || bytes[13] != b':'
        || !is_digits(&bytes[14..16])
        || bytes[16] != b':'
        || !is_digits(&bytes[17..19])
    {
        return Err(invalid());
    }
    let parse2 = |slice: &[u8]| -> u32 { (slice[0] - b'0') as u32 * 10 + (slice[1] - b'0') as u32 };
    let month = parse2(&bytes[5..7]);
    let day = parse2(&bytes[8..10]);
    let hour = parse2(&bytes[11..13]);
    let minute = parse2(&bytes[14..16]);
    let second = parse2(&bytes[17..19]);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid());
    }
    let mut rest = &bytes[19..];
    if rest.starts_with(b".") {
        rest = &rest[1..];
        let frac_len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 || frac_len > 9 {
            return Err(invalid());
        }
        rest = &rest[frac_len..];
    }
    match rest {
        b"Z" => Ok(ts),
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2]
            if [*h1, *h2, *m1, *m2].iter().all(|b| b.is_ascii_digit()) =>
        {
            let _ = sign;
            let oh = parse2(&[*h1, *h2]);
            let om = parse2(&[*m1, *m2]);
            if oh <= 23 && om <= 59 {
                Ok(ts)
            } else {
                Err(invalid())
            }
        }
        _ => Err(invalid()),
    }
}

pub fn build_graphql_query(
    start_iso: &str,
    asof_iso: &str,
    recent_iso: &str,
    namespace: &str,
    name: &str,
) -> Result<String, PluginError> {
    validate_iso8601_timestamp(start_iso)?;
    validate_iso8601_timestamp(asof_iso)?;
    validate_iso8601_timestamp(recent_iso)?;
    validate_hex_id(namespace)?;
    let ns_json = serde_json::to_string(namespace).map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_namespace",
            "failed to serialize namespace",
        )
    })?;
    let name_json = serde_json::to_string(name).map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_project_name",
            "failed to serialize project name",
        )
    })?;
    let scope = format!(",namespaceId:{ns_json},name:{name_json}");
    let series = |alias: &str, since: &str, dimensions: &str, filters: &str| {
        format!(
            "{alias}:durableObjectsPeriodicGroups(limit:100,filter:{{datetime_geq:\"{since}\",datetime_lt:\"{asof_iso}\"{filters}}}){{dimensions{{{dimensions}}} sum{{rowsWritten}}}}"
        )
    };
    Ok(format!(
        "query($account:String!){{viewer{{accounts(filter:{{accountTag:$account}}){{{}{}{}}}}}}}",
        series("allDays", start_iso, "date", ""),
        series("projectDays", start_iso, "date", &scope),
        series("recent", recent_iso, "datetimeFiveMinutes", &scope),
    ))
}

fn overage_usd(rows: u64, allowance: u64) -> u64 {
    rows.saturating_sub(allowance).saturating_add(999_999) / 1_000_000
}

pub fn evaluate_write_budget(
    usage: WriteBudgetUsage,
    now: i64,
    allowance: u64,
    thresholds: &[u64],
    hourly: u64,
) -> Result<WriteBudgetReport, PluginError> {
    if !(usage.start < usage.asof
        && usage.asof < usage.end
        && allowance > 0
        && hourly > 0
        && !thresholds.is_empty()
        && thresholds.iter().all(|&t| t > 0 && t <= 100)
        && usage.project_today <= usage.project
        && usage.project <= usage.account
        && usage.project_today <= usage.today
        && usage.today <= usage.account)
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_write_budget_input",
            "invalid billing period, usage counters, or alert thresholds",
        ));
    }

    if now < usage.asof || now - usage.asof > 1800 {
        return Ok(WriteBudgetReport {
            usage,
            allowance,
            estimated_overage_usd: None,
            projected_overage_usd: None,
            projected_rows: None,
            alerts: vec!["stale".to_owned()],
        });
    }

    let idle = match usage.last_bucket_unix {
        None => true,
        Some(ts) => now - ts > 1800,
    };

    let mut uniq_thresholds: Vec<u64> = thresholds.to_vec();
    uniq_thresholds.sort_unstable();
    uniq_thresholds.dedup();

    let mut alerts = Vec::new();
    for t in uniq_thresholds {
        if (usage.account as u128) * 100 >= (t as u128) * (allowance as u128) {
            alerts.push(format!("threshold-{t}"));
        }
    }
    if idle {
        alerts.push("idle-or-stale".to_owned());
    }

    let elapsed = (usage.asof - usage.start) as u128;
    let period = (usage.end - usage.start) as u128;
    let projected_rows = if elapsed < 3600 {
        None
    } else {
        let proj = ((usage.account as u128) * period).div_ceil(elapsed);
        let proj_u64 = u64::try_from(proj).unwrap_or(u64::MAX);
        if proj_u64 > allowance {
            alerts.push("projected".to_owned());
        }
        Some(proj_u64)
    };

    if usage.rate >= hourly {
        alerts.push(if usage.near_publication > 0 {
            "rate-near-publication".to_owned()
        } else {
            "rate".to_owned()
        });
    }

    Ok(WriteBudgetReport {
        estimated_overage_usd: Some(overage_usd(usage.account, allowance)),
        projected_overage_usd: projected_rows.map(|p| overage_usd(p, allowance)),
        projected_rows,
        usage,
        allowance,
        alerts,
    })
}

pub fn select_new_alerts(
    report: &WriteBudgetReport,
    previous: Option<&AlertSuppressionState>,
) -> (Vec<String>, AlertSuppressionState) {
    let scope = vec![
        report.usage.start.to_string(),
        report.usage.end.to_string(),
        report.usage.environment.clone(),
        report.usage.name.clone(),
        report.usage.namespace.clone(),
        report.allowance.to_string(),
    ];
    let seen: BTreeSet<String> = match previous {
        Some(prev) if prev.scope == scope => prev.seen.iter().cloned().collect(),
        _ => BTreeSet::new(),
    };
    let current: BTreeSet<String> = report.alerts.iter().cloned().collect();
    let new_alerts: Vec<String> = current.difference(&seen).cloned().collect();

    let mut next_seen: BTreeSet<String> = seen
        .into_iter()
        .filter(|a| a.starts_with("threshold-"))
        .collect();
    next_seen.extend(current);

    (
        new_alerts,
        AlertSuppressionState {
            scope,
            seen: next_seen.into_iter().collect(),
        },
    )
}

fn encode_json_ensure_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// Compute the state filename SHA-256 matching Python `write_budget.py`:
/// `sha256(json.dumps([account, env, namespace, project]))` with `", "` separators
/// and `ensure_ascii=True`.
pub fn python_state_key(
    account_id: &str,
    environment: &str,
    namespace: &str,
    project: &str,
) -> String {
    let encoded = format!(
        "[{}, {}, {}, {}]",
        encode_json_ensure_ascii(account_id),
        encode_json_ensure_ascii(environment),
        encode_json_ensure_ascii(namespace),
        encode_json_ensure_ascii(project),
    );
    hex::encode(Sha256::digest(encoded.as_bytes()))
}

/// Parse an alert suppression state file written by either `write_budget.py`
/// (integer `start`/`end`/`allowance` in `scope`) or Rust (stringified `scope`).
pub fn parse_suppression_state_compat(raw: &[u8]) -> Result<AlertSuppressionState, PluginError> {
    let err = || {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_suppression_state",
            "unreadable suppression state",
        )
    };
    let val: serde_json::Value = serde_json::from_slice(raw).map_err(|_| err())?;
    let obj = val.as_object().ok_or_else(err)?;
    let seen_arr = obj.get("seen").and_then(|v| v.as_array()).ok_or_else(err)?;
    let mut seen = Vec::with_capacity(seen_arr.len());
    for item in seen_arr {
        let s = item.as_str().ok_or_else(err)?;
        seen.push(s.to_owned());
    }
    let scope = match obj.get("scope").and_then(|v| v.as_array()) {
        Some(arr) => arr
            .iter()
            .filter_map(|v| match v {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        None => Vec::new(),
    };
    Ok(AlertSuppressionState { scope, seen })
}

/// Serialize suppression state in the exact JSON shape written by `write_budget.py`.
pub fn serialize_python_suppression_state(
    usage: &WriteBudgetUsage,
    allowance: u64,
    state: &AlertSuppressionState,
) -> serde_json::Value {
    serde_json::json!({
        "scope": [
            usage.start,
            usage.end,
            usage.environment,
            usage.name,
            usage.namespace,
            allowance
        ],
        "seen": state.seen
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphqlParsedUsage {
    pub usage: WriteBudgetUsage,
    pub last_bucket: Option<String>,
}

fn is_python_truthy(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        serde_json::Value::String(s) => !s.is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(m) => !m.is_empty(),
    }
}

/// Parse and validate a Cloudflare GraphQL Durable Object analytics payload
/// with exact parity to `deploy/cloudflare/write_budget.py::collect`.
#[allow(clippy::too_many_arguments)]
pub fn parse_graphql_response(
    payload: &[u8],
    start: i64,
    end: i64,
    asof: i64,
    environment: &str,
    namespace: &str,
    project: &str,
    today_ymd: &str,
    publish_times: &[i64],
    parse_iso_unix: impl Fn(&str) -> Result<i64, PluginError>,
) -> Result<GraphqlParsedUsage, PluginError> {
    let invalid = |msg: &str| PluginError::new(PluginErrorKind::InvalidConfig, "invalid_row", msg);
    let decoded: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|_| invalid("analytics response is not valid JSON"))?;
    let obj = decoded
        .as_object()
        .ok_or_else(|| invalid("analytics response must be a JSON object"))?;
    if obj.get("errors").is_some_and(is_python_truthy)
        || !obj.get("data").is_some_and(is_python_truthy)
    {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "analytics_unavailable",
            "analytics unavailable, check Account Analytics Read permission and query window",
        ));
    }
    let accounts = obj
        .get("data")
        .and_then(|d| d.get("viewer"))
        .and_then(|v| v.get("accounts"))
        .and_then(|a| a.as_array())
        .ok_or_else(|| invalid("missing viewer.accounts array"))?;
    if accounts.len() != 1 {
        return Err(invalid("expected exactly one account in viewer.accounts"));
    }
    let account_obj = accounts[0]
        .as_object()
        .ok_or_else(|| invalid("account entry must be an object"))?;

    let totals = |key: &str, dimension: &str| -> Result<BTreeMap<String, u64>, PluginError> {
        let rows = account_obj
            .get(key)
            .and_then(|v| v.as_array())
            .ok_or_else(|| invalid("missing analytics series"))?;
        if rows.len() >= 100 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "possible_truncation",
                "possible truncation",
            ));
        }
        let mut values = BTreeMap::new();
        for row in rows {
            let count_val = row
                .get("sum")
                .and_then(|s| s.get("rowsWritten"))
                .ok_or_else(|| invalid("invalid analytics row"))?;
            let count = count_val
                .as_u64()
                .ok_or_else(|| invalid("invalid analytics row"))?;
            if count_val.is_boolean() || count_val.is_f64() {
                return Err(invalid("invalid analytics row"));
            }
            let when = row
                .get("dimensions")
                .and_then(|d| d.get(dimension))
                .and_then(|w| w.as_str())
                .ok_or_else(|| invalid("invalid analytics row"))?;
            if values.insert(when.to_owned(), count).is_some() {
                return Err(invalid("invalid analytics row"));
            }
        }
        Ok(values)
    };

    let days = totals("allDays", "date")?;
    let project_days = totals("projectDays", "date")?;
    let recent = totals("recent", "datetimeFiveMinutes")?;

    let last_bucket = recent.keys().next_back().cloned();
    let last_bucket_unix = match &last_bucket {
        Some(ts) => Some(parse_iso_unix(ts)?),
        None => None,
    };
    let mut near_publication = 0u64;
    for (when, count) in &recent {
        let bucket_ts = parse_iso_unix(when)?;
        if publish_times
            .iter()
            .any(|&t| bucket_ts - 600 <= t && t < bucket_ts + 900)
        {
            near_publication = near_publication.saturating_add(*count);
        }
    }

    let account = days.values().copied().fold(0u64, u64::saturating_add);
    let today = days.get(today_ymd).copied().unwrap_or(0);
    let project_total = project_days
        .values()
        .copied()
        .fold(0u64, u64::saturating_add);
    let project_today = project_days.get(today_ymd).copied().unwrap_or(0);
    let rate = recent.values().copied().fold(0u64, u64::saturating_add);

    Ok(GraphqlParsedUsage {
        usage: WriteBudgetUsage {
            start,
            end,
            asof,
            environment: environment.to_owned(),
            namespace: namespace.to_owned(),
            name: project.to_owned(),
            account,
            today,
            project: project_total,
            project_today,
            rate,
            last_bucket_unix,
            near_publication,
        },
        last_bucket,
    })
}
