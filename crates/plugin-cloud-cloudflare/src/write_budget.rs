//! Durable Object SQL write-budget query builder, alert evaluation, and
//! sticky suppression logic. Mirrors `deploy/cloudflare/write_budget.py`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

use crate::credentials::validate_hex_id;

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
