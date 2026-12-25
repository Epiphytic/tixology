//! In-toto `Statement/v1` builder with deterministic 8192-byte `error_tail`
//! truncation matching `.devcontainer/tix-ci/driver.py` and
//! `.devcontainer/tix-ci/release/statement.py`.

use serde_json::{Map, Value, json};

use crate::{
    ci_lock,
    error::{CiOpsError, CiResult},
};

pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const TIX_CHECK_PREDICATE_TYPE: &str = "https://tixology.org/check/v1";
pub const MAX_STATEMENT_BYTES: usize = 8192;

fn format_utc_seconds(seconds: i64) -> CiResult<String> {
    if seconds < 0 {
        return Err(CiOpsError::new("invalid_input", "negative unix timestamp"));
    }
    let days = seconds.div_euclid(86_400);
    let secs_of_day = seconds.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    Ok(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

pub fn signal_name(sig: &Value) -> Option<String> {
    if let Some(name) = sig.as_str() {
        return Some(name.to_owned());
    }
    let code = sig.as_i64()?;
    let name = match code {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        6 => "SIGABRT",
        9 => "SIGKILL",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        _ => return Some(format!("SIG{code}")),
    };
    Some(name.to_owned())
}

pub fn build_statement(
    offer: &Value,
    out: &Value,
    proof: &Value,
    start_secs: i64,
    stop_secs: i64,
) -> CiResult<Value> {
    let assignment = offer
        .get("assignment")
        .and_then(Value::as_object)
        .ok_or_else(|| CiOpsError::new("refused", "missing assignment in offer"))?;
    let request = offer
        .get("request")
        .and_then(Value::as_object)
        .ok_or_else(|| CiOpsError::new("refused", "missing request in offer"))?;
    let execution = offer
        .get("execution")
        .and_then(Value::as_object)
        .ok_or_else(|| CiOpsError::new("refused", "missing execution in offer"))?;
    let check_id = assignment
        .get("binding")
        .and_then(|b| b.get("check"))
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "missing binding check_id"))?;
    let checks = request
        .get("checks")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("refused", "missing request checks"))?;
    let matching: Vec<&Value> = checks
        .iter()
        .filter(|c| c.get("check_id").and_then(Value::as_str) == Some(check_id))
        .collect();
    if matching.len() != 1 {
        return Err(CiOpsError::new(
            "refused",
            "assignment check does not uniquely match request checks",
        ));
    }
    let check = matching[0];
    let archive = proof
        .get("archive")
        .and_then(Value::as_object)
        .ok_or_else(|| CiOpsError::new("refused", "missing archive proof"))?;
    let result_code = out
        .get("result")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "missing result code"))?;

    let mut predicate = Map::new();
    for (k, v) in request {
        if !matches!(k.as_str(), "state" | "version" | "checks") {
            predicate.insert(k.clone(), v.clone());
        }
    }
    predicate.insert(
        "request_sha256".into(),
        assignment
            .get("request_sha256")
            .cloned()
            .unwrap_or(Value::Null),
    );
    predicate.insert("check".into(), check.clone());
    predicate.insert(
        "run_id".into(),
        assignment.get("run").cloned().unwrap_or(Value::Null),
    );
    predicate.insert(
        "attempt".into(),
        offer.get("attempt").cloned().unwrap_or(Value::Null),
    );
    predicate.insert(
        "listener".into(),
        assignment.get("actor").cloned().unwrap_or(Value::Null),
    );
    predicate.insert(
        "generation".into(),
        assignment.get("generation").cloned().unwrap_or(Value::Null),
    );
    predicate.insert(
        "container".into(),
        out.get("container").cloned().unwrap_or(Value::Null),
    );
    predicate.insert(
        "image".into(),
        assignment
            .get("binding")
            .and_then(|b| b.get("image"))
            .cloned()
            .unwrap_or(Value::Null),
    );
    predicate.insert(
        "devcontainer".into(),
        execution
            .get("devcontainer")
            .cloned()
            .unwrap_or(Value::Null),
    );
    predicate.insert(
        "started_at".into(),
        Value::String(format_utc_seconds(start_secs)?),
    );
    predicate.insert(
        "stopped_at".into(),
        Value::String(format_utc_seconds(stop_secs)?),
    );
    predicate.insert(
        "exit_code".into(),
        out.get("exit_code").cloned().unwrap_or(Value::Null),
    );
    predicate.insert(
        "signal".into(),
        out.get("signal")
            .and_then(signal_name)
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    predicate.insert("result_code".into(), Value::String(result_code.to_owned()));
    predicate.insert("archive".into(), Value::Object(archive.clone()));
    let mut error_tail = proof
        .get("error_tail")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut truncated = proof
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut summary = format!("Command {result_code}");
    let mut review_val = Value::Null;

    if check.get("kind").and_then(Value::as_str) == Some("pr_review") {
        let actor = assignment.get("actor").and_then(Value::as_str);
        if check.get("reviewer").and_then(Value::as_str) != actor
            || archive.get("complete").and_then(Value::as_bool) != Some(true)
        {
            return Err(CiOpsError::new(
                "refused",
                "invalid pr_review statement scope",
            ));
        }
        let review = out
            .get("review")
            .and_then(Value::as_object)
            .ok_or_else(|| CiOpsError::new("refused", "missing review payload"))?;
        let verdict = review
            .get("verdict")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "missing review verdict"))?;
        if verdict == "execution_failure" {
            if !matches!(
                result_code,
                "cancelled" | "timeout" | "infrastructure_error"
            ) {
                return Err(CiOpsError::new(
                    "refused",
                    "execution_failure requires cancelled, timeout, or infrastructure_error",
                ));
            }
        } else {
            let observed = review.get("observed").and_then(Value::as_object);
            for k in ["harness", "harness_version", "model"] {
                if observed.and_then(|o| o.get(k)) != check.get(k) {
                    return Err(CiOpsError::new(
                        "refused",
                        "review observed metadata differs from pinned check",
                    ));
                }
            }
            if out.get("exit_code").and_then(Value::as_i64) != Some(0)
                || out.get("signal").and_then(signal_name).is_some()
            {
                return Err(CiOpsError::new(
                    "refused",
                    "completed review requires exit code 0 and no signal",
                ));
            }
            if verdict == "approved" {
                if result_code != "passed"
                    || review.get("blocking").and_then(Value::as_i64) != Some(0)
                {
                    return Err(CiOpsError::new(
                        "refused",
                        "approved verdict requires passed result and zero blocking findings",
                    ));
                }
            } else if !matches!(verdict, "changes_requested" | "inconclusive")
                || result_code != "failed"
            {
                return Err(CiOpsError::new(
                    "refused",
                    "non-approved review verdict requires failed result",
                ));
            }
        }
        let out_summary = out
            .get("summary")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "missing review summary"))?;
        if out_summary.is_empty() || out_summary.len() > 1024 {
            return Err(CiOpsError::new("refused", "invalid review summary length"));
        }
        summary = out_summary.to_owned();
        review_val = Value::Object(review.clone());
    }

    predicate.insert("summary".into(), Value::String(summary));
    predicate.insert("review".into(), review_val);
    predicate.insert("error_tail".into(), Value::Array(error_tail.clone()));
    predicate.insert("truncated".into(), Value::Bool(truncated));

    let subject_name = archive.get("manifest").cloned().unwrap_or(Value::Null);
    let subject_sha = archive.get("sha256").cloned().unwrap_or(Value::Null);
    let mut document = json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "predicateType": TIX_CHECK_PREDICATE_TYPE,
        "subject": [{
            "name": subject_name,
            "digest": { "sha256": subject_sha }
        }],
        "predicate": Value::Object(predicate),
    });

    while ci_lock::encode(&document)?.len() > MAX_STATEMENT_BYTES {
        if error_tail.is_empty() {
            return Err(CiOpsError::new(
                "refused",
                "statement exceeds 8192 bytes even with empty error_tail",
            ));
        }
        error_tail.remove(0);
        truncated = true;
        if let Some(pred) = document.get_mut("predicate").and_then(Value::as_object_mut) {
            pred.insert("error_tail".into(), Value::Array(error_tail.clone()));
            pred.insert("truncated".into(), Value::Bool(truncated));
        }
    }

    Ok(document)
}
