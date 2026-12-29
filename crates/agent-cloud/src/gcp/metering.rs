//! Offline checks for a GCP billing export.

use std::borrow::Cow;

use serde::Serialize;
use serde_json::Value;

use super::parse_utc_timestamp_ms;

/// Match production IDs case-insensitively. Match the `prj-p-` and
/// `prj-p<digits>-` prefixes, or any `production` or `prd` substring.
/// Match any `prod` substring unless it starts `product`, `products`,
/// `producer`, `producers`, or `productive` with no ASCII letter after the word.
pub fn is_prod_project_id(project_id: &str) -> bool {
    let lower = project_id.to_ascii_lowercase();
    lower.strip_prefix("prj-p").is_some_and(|suffix| {
        suffix
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .starts_with('-')
    }) || lower.contains("production")
        || lower.contains("prd")
        || lower.match_indices("prod").any(|(start, _)| {
            !["product", "products", "producer", "producers", "productive"]
                .iter()
                .any(|word| {
                    lower[start..].strip_prefix(word).is_some_and(|rest| {
                        !rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                    })
                })
        })
}

pub fn validate_bq_table_id(table: &str) -> Result<(&str, &str, &str), &'static str> {
    let mut parts = table.split('.');
    let (Some(project), Some(dataset), Some(name), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("invalid_billing_export_table");
    };
    if is_prod_project_id(project) {
        return Err("prod_project_refused");
    }
    let identifier = |part: &str| {
        (1..=1024).contains(&part.len())
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    if !super::http::project_id(project)
        || project.contains("placeholder")
        || !identifier(dataset)
        || !identifier(name)
    {
        return Err("invalid_billing_export_table");
    }
    Ok((project, dataset, name))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MeterStatus {
    Ok,
    Stale,
    CapExceeded,
    Mismatch,
    NoData,
}

#[derive(Clone, Debug)]
pub struct MeterCheckOptions {
    pub expected_project: String,
    pub expected_billing_account: Option<String>,
    pub expected_currency: String,
    pub spend_cap_micros: u64,
    pub max_lag_seconds: u64,
    pub now_ms: u64,
}

impl Default for MeterCheckOptions {
    fn default() -> Self {
        Self {
            expected_project: String::new(),
            expected_billing_account: None,
            expected_currency: "USD".into(),
            spend_cap_micros: 0,
            max_lag_seconds: 6 * 3600,
            now_ms: 0,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MeterEvaluation {
    pub ok: bool,
    pub status: MeterStatus,
    pub project_id: String,
    pub billing_account_id: Option<String>,
    pub currency: String,
    pub row_count: usize,
    pub managed_row_count: usize,
    pub gross_cost_micros: u64,
    pub credits_micros: i128,
    pub net_cost_micros: i128,
    pub managed_gross_micros: u64,
    pub spend_cap_micros: u64,
    pub latest_export_time_ms: Option<u64>,
    pub lag_seconds: Option<u64>,
    pub max_lag_seconds: u64,
    pub warnings: Vec<&'static str>,
    pub errors: Vec<&'static str>,
}

impl MeterEvaluation {
    fn finish(mut self, status: MeterStatus, error: Option<&'static str>) -> Self {
        self.status = status;
        self.ok = status == MeterStatus::Ok;
        self.errors.extend(error);
        self
    }
}

pub fn is_valid_currency_code(code: &str) -> bool {
    code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase())
}

pub fn evaluate_bq_export_json(
    raw: &str,
    opts: &MeterCheckOptions,
) -> Result<MeterEvaluation, String> {
    // Validate JSON before preserving number lexemes that serde_json would round to f64.
    serde_json::from_str::<Value>(raw).map_err(|_| "invalid billing export JSON")?;
    let value: Value =
        serde_json::from_str(&quote_numbers(raw)).map_err(|_| "invalid billing export JSON")?;
    let rows = value
        .as_array()
        .or_else(|| value.get("rows")?.as_array())
        .ok_or("billing export must contain a rows array")?;
    let mut evaluation = MeterEvaluation {
        ok: false,
        status: MeterStatus::NoData,
        project_id: opts.expected_project.clone(),
        billing_account_id: None,
        currency: opts.expected_currency.clone(),
        row_count: rows.len(),
        managed_row_count: 0,
        gross_cost_micros: 0,
        credits_micros: 0,
        net_cost_micros: 0,
        managed_gross_micros: 0,
        spend_cap_micros: opts.spend_cap_micros,
        latest_export_time_ms: None,
        lag_seconds: None,
        max_lag_seconds: opts.max_lag_seconds,
        warnings: Vec::new(),
        errors: Vec::new(),
    };
    if is_prod_project_id(&opts.expected_project)
        || rows.iter().any(|row| {
            [row.pointer("/project/id"), row.get("project_id")]
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(is_prod_project_id)
        })
    {
        return Ok(evaluation.finish(MeterStatus::Mismatch, Some("prod project refused")));
    }
    if !super::http::project_id(&opts.expected_project)
        || opts.expected_project.contains("placeholder")
        || !is_valid_currency_code(&opts.expected_currency)
    {
        return Ok(evaluation.finish(
            MeterStatus::Mismatch,
            Some("invalid dev project or currency"),
        ));
    }
    if rows.is_empty() {
        return Ok(evaluation.finish(MeterStatus::NoData, Some("billing export has no data")));
    }
    let mut missing_time = false;
    let mut negative_cost_adjustments: i128 = 0;
    let mut saw_negative_cost = false;
    for row in rows {
        let projects = [row.pointer("/project/id"), row.get("project_id")];
        if projects.iter().all(|project| project.is_none())
            || projects
                .into_iter()
                .flatten()
                .any(|project| project != &opts.expected_project)
        {
            return Ok(evaluation.finish(MeterStatus::Mismatch, Some("billing project mismatch")));
        }
        let account = row["billing_account_id"].as_str().filter(|account| {
            !account.is_empty()
                && account.len() <= 64
                && account
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
        let Some(account) = account else {
            return Ok(evaluation.finish(
                MeterStatus::Mismatch,
                Some("missing or invalid billing account"),
            ));
        };
        if opts
            .expected_billing_account
            .as_deref()
            .or(evaluation.billing_account_id.as_deref())
            .is_some_and(|expected| account != expected)
        {
            return Ok(evaluation.finish(MeterStatus::Mismatch, Some("billing account mismatch")));
        }
        if row["currency"].as_str() != Some(opts.expected_currency.as_str()) {
            return Ok(evaluation.finish(MeterStatus::Mismatch, Some("billing currency mismatch")));
        }
        evaluation.billing_account_id = Some(account.into());
        let (negative, amount) = row["cost"]
            .as_str()
            .and_then(|value| scaled_decimal(value, 6, !value.starts_with('-')))
            .ok_or("invalid billing cost")?;
        if negative {
            saw_negative_cost = true;
            negative_cost_adjustments = negative_cost_adjustments
                .checked_sub(i128::from(amount))
                .ok_or("billing cost overflow")?;
        } else {
            evaluation.gross_cost_micros = add_cost(evaluation.gross_cost_micros, amount)?;
        }
        if row["labels"].as_array().is_some_and(|labels| {
            labels
                .iter()
                .any(|label| label["key"] == "tix-managed" && label["value"] == "true")
        }) {
            evaluation.managed_row_count += 1;
            if !negative {
                evaluation.managed_gross_micros =
                    add_cost(evaluation.managed_gross_micros, amount)?;
            }
        }
        if let Some(credits) = row.get("credits").filter(|credits| !credits.is_null()) {
            for credit in credits.as_array().ok_or("invalid billing credits")? {
                let (negative, magnitude) = credit["amount"]
                    .as_str()
                    .and_then(|amount| scaled_decimal(amount, 6, !amount.starts_with('-')))
                    .ok_or("invalid billing credit amount")?;
                let sign = if negative { -1 } else { 1 };
                evaluation.credits_micros = evaluation
                    .credits_micros
                    .checked_add(sign * i128::from(magnitude))
                    .ok_or("billing credit overflow")?;
            }
        }
        if let Some(time) = row["export_time"].as_str().and_then(parse_utc_timestamp_ms) {
            if time > opts.now_ms.saturating_add(300_000) {
                return Ok(evaluation.finish(
                    MeterStatus::Mismatch,
                    Some("billing export time is in the future"),
                ));
            }
            evaluation.latest_export_time_ms = evaluation.latest_export_time_ms.max(Some(time));
        } else {
            missing_time = true;
        }
    }
    evaluation.net_cost_micros = i128::from(evaluation.gross_cost_micros)
        .checked_add(evaluation.credits_micros)
        .and_then(|v| v.checked_add(negative_cost_adjustments))
        .ok_or("net billing cost overflow")?;
    if saw_negative_cost {
        evaluation
            .warnings
            .push("negative billing adjustment rows excluded from gross spend cap");
    }
    let lag_ms = evaluation
        .latest_export_time_ms
        .map(|time| opts.now_ms.saturating_sub(time));
    evaluation.lag_seconds = lag_ms.map(|lag| lag.div_ceil(1000));
    if evaluation.gross_cost_micros > opts.spend_cap_micros || opts.spend_cap_micros == 0 {
        return Ok(evaluation.finish(
            MeterStatus::CapExceeded,
            Some("gross cost exceeds the approved spending cap or the cap is zero"),
        ));
    }
    if missing_time || lag_ms.is_none_or(|lag| lag > opts.max_lag_seconds.saturating_mul(1000)) {
        evaluation
            .warnings
            .push("billing exports can lag by about four hours");
        return Ok(evaluation.finish(
            MeterStatus::Stale,
            Some("billing export time is missing, invalid, or stale"),
        ));
    }
    Ok(evaluation.finish(MeterStatus::Ok, None))
}

fn add_cost(total: u64, amount: u64) -> Result<u64, &'static str> {
    total.checked_add(amount).ok_or("billing cost overflow")
}

pub(super) fn scaled_decimal(value: &str, scale: i64, round_up: bool) -> Option<(bool, u64)> {
    let negative = value.starts_with('-');
    let unsigned = value.strip_prefix('-').unwrap_or(value);
    let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().ok()?),
        None => (unsigned, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty()
        || (fraction.is_empty() && mantissa.contains('.'))
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let digits = format!("{whole}{fraction}");
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return Some((negative, 0));
    }
    let split = i64::try_from(whole.len())
        .ok()?
        .saturating_sub(i64::try_from(digits.len() - significant.len()).ok()?)
        .saturating_add(exponent)
        .saturating_add(scale);
    if split <= 0 {
        return Some((negative, u64::from(round_up)));
    }
    if split > 20 {
        return None;
    }
    let split = usize::try_from(split).ok()?;
    let (integer, remainder) = significant.split_at(split.min(significant.len()));
    let mut amount = integer.parse::<u64>().ok()?;
    for _ in significant.len()..split {
        amount = amount.checked_mul(10)?;
    }
    if round_up && remainder.bytes().any(|byte| byte != b'0') {
        amount = amount.checked_add(1)?;
    }
    Some((negative, amount))
}

fn quote_numbers(raw: &str) -> Cow<'_, str> {
    let mut result = String::new();
    let mut start = 0;
    let mut bytes = raw.bytes().enumerate().peekable();
    while let Some((index, byte)) = bytes.next() {
        match byte {
            b'"' => {
                while let Some((_, byte)) = bytes.next() {
                    match byte {
                        b'"' => break,
                        b'\\' => {
                            bytes.next();
                        }
                        _ => {}
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                while bytes
                    .peek()
                    .is_some_and(|(_, byte)| b"0123456789.eE+-".contains(byte))
                {
                    bytes.next();
                }
                let end = bytes.peek().map_or(raw.len(), |(index, _)| *index);
                result.push_str(&raw[start..index]);
                result.push('"');
                result.push_str(&raw[index..end]);
                result.push('"');
                start = end;
            }
            _ => {}
        }
    }
    if start == 0 {
        Cow::Borrowed(raw)
    } else {
        result.push_str(&raw[start..]);
        Cow::Owned(result)
    }
}
