//! GitHub PR event admission, stale request supersession, attempt cancellation,
//! and shadow gate reporting. Mirrors `.github/scripts/{tix_event,tix_shadow,tix_shadow_gate,pr_smoke}.py`.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::{
    error::{CiOpsError, CiResult},
    process::{
        canonical_json_sha256, is_safe_ci_id, is_safe_repo_name, is_sha1_hex, now_unix_secs,
        parse_unique_json, sha256_hex, verify_webhook_signature,
    },
};

pub const MAX_EVENT_BODY_BYTES: usize = 25 * 1024 * 1024;

/// Trait abstracting GitHub REST GET calls for testability and bridge reuse.
pub trait GithubApi {
    fn get(&mut self, path: &str) -> CiResult<Value>;
}

/// Trait abstracting `tix --project <p> ci ...` operations.
pub trait TixCiClient {
    fn request_ci(&mut self, args: &[String]) -> CiResult<Value>;
}

pub fn check_pull(target: &Value, pr: &Value) -> CiResult<()> {
    let expected_pr = target
        .get("pr")
        .and_then(Value::as_i64)
        .ok_or_else(|| CiOpsError::new("refused", "target missing pr"))?;
    let expected_repo_id = target
        .get("repository_id")
        .and_then(Value::as_i64)
        .ok_or_else(|| CiOpsError::new("refused", "target missing repository_id"))?;
    let expected_repo = target
        .get("repository")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "target missing repository"))?;
    if pr.get("state").and_then(Value::as_str) != Some("open")
        || pr.get("number").and_then(Value::as_i64) != Some(expected_pr)
    {
        return Err(CiOpsError::new(
            "refused",
            "pull request is not open or mismatches pin",
        ));
    }
    for side in ["head", "base"] {
        let obj = pr
            .get(side)
            .ok_or_else(|| CiOpsError::new("refused", "pull request missing ref"))?;
        let repo = obj
            .get("repo")
            .ok_or_else(|| CiOpsError::new("refused", "pull request ref missing repo"))?;
        if repo.get("id").and_then(Value::as_i64) != Some(expected_repo_id)
            || repo.get("full_name").and_then(Value::as_str) != Some(expected_repo)
            || obj.get("sha").and_then(Value::as_str) != target.get(side).and_then(Value::as_str)
        {
            return Err(CiOpsError::new(
                "refused",
                "pull request ref mismatches pin",
            ));
        }
    }
    Ok(())
}

fn live_check(target: &Value, github: &mut dyn GithubApi) -> CiResult<()> {
    let tip = github.get("git/ref/heads/main")?;
    let obj = tip
        .get("object")
        .ok_or_else(|| CiOpsError::new("refused", "main ref missing object"))?;
    if obj.get("type").and_then(Value::as_str) != Some("commit")
        || obj.get("sha").and_then(Value::as_str) != target.get("base").and_then(Value::as_str)
    {
        return Err(CiOpsError::new(
            "refused",
            "main branch moved past pinned base",
        ));
    }
    let pr_num = target
        .get("pr")
        .and_then(Value::as_i64)
        .ok_or_else(|| CiOpsError::new("refused", "target missing pr"))?;
    let pr = github.get(&format!("pulls/{pr_num}"))?;
    check_pull(target, &pr)?;
    if pr
        .get("base")
        .and_then(|b| b.get("ref"))
        .and_then(Value::as_str)
        != Some("main")
    {
        return Err(CiOpsError::new(
            "refused",
            "pull request base ref is not main",
        ));
    }
    Ok(())
}

pub fn validate_approved(
    pin: &Value,
    plan: &Value,
    now_secs: i64,
) -> CiResult<(Value, Vec<String>)> {
    let pin_obj = pin
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "pin must be an object"))?;
    let expected_pin_keys: BTreeSet<&str> = [
        "project",
        "ticket",
        "revision",
        "plan_sha256",
        "repository_id",
        "pr",
        "base",
        "expires_at",
    ]
    .into_iter()
    .collect();
    let actual_pin_keys: BTreeSet<&str> = pin_obj.keys().map(String::as_str).collect();
    if actual_pin_keys != expected_pin_keys {
        return Err(CiOpsError::new(
            "refused",
            "pin keys do not match exact contract",
        ));
    }
    for name in ["pr", "repository_id", "revision", "expires_at"] {
        let val = pin_obj
            .get(name)
            .and_then(Value::as_i64)
            .ok_or_else(|| CiOpsError::new("refused", "pin integer field invalid"))?;
        if val <= 0 {
            return Err(CiOpsError::new(
                "refused",
                "pin integer field must be positive",
            ));
        }
    }
    let expires_at = pin_obj["expires_at"].as_i64().unwrap();
    if now_secs >= expires_at {
        return Err(CiOpsError::new("refused", "admission pin has expired"));
    }
    let plan_obj = plan
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "plan must be an object"))?;
    let base_plan_keys: BTreeSet<&str> = [
        "repository",
        "head",
        "tree",
        "checks",
        "execution",
        "execution_sha256",
        "policy_sha256",
    ]
    .into_iter()
    .collect();
    let actual_plan_keys: BTreeSet<&str> = plan_obj.keys().map(String::as_str).collect();
    let valid_plan_keys = actual_plan_keys == base_plan_keys
        || (actual_plan_keys.len() == base_plan_keys.len() + 1
            && base_plan_keys.is_subset(&actual_plan_keys)
            && plan_obj
                .get("optional_checks")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty()));
    if !valid_plan_keys {
        return Err(CiOpsError::new(
            "refused",
            "plan keys do not match exact contract",
        ));
    }
    let plan_digest = canonical_json_sha256(plan)?;
    if Some(plan_digest.as_str()) != pin_obj["plan_sha256"].as_str() {
        return Err(CiOpsError::new("refused", "plan digest does not match pin"));
    }
    let has_approval = plan_obj["execution"].get("approval").is_some_and(|v| {
        !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
    });
    if !has_approval {
        return Err(CiOpsError::new("refused", "plan execution lacks approval"));
    }
    let repo = plan_obj["repository"].as_str().unwrap_or("");
    if !is_safe_repo_name(repo) {
        return Err(CiOpsError::new("refused", "invalid repository name"));
    }
    for (val, label) in [
        (pin_obj["base"].as_str().unwrap_or(""), "base"),
        (plan_obj["head"].as_str().unwrap_or(""), "head"),
        (plan_obj["tree"].as_str().unwrap_or(""), "tree"),
    ] {
        if !is_sha1_hex(val) {
            return Err(CiOpsError::new(
                "refused",
                format!("invalid {label} commit SHA"),
            ));
        }
    }
    let checks = plan_obj["checks"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "plan checks must be an array"))?;
    if checks.is_empty() || checks.len() > 32 {
        return Err(CiOpsError::new(
            "refused",
            "plan check count must be 1..=32",
        ));
    }
    let mut ids = Vec::with_capacity(checks.len());
    let mut seen = BTreeSet::new();
    for check in checks {
        if check.get("kind").and_then(Value::as_str) != Some("command") {
            return Err(CiOpsError::new(
                "refused",
                "only command checks are supported",
            ));
        }
        let cid = check
            .get("check_id")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "check missing check_id"))?;
        if !is_safe_ci_id(cid) || !seen.insert(cid) {
            return Err(CiOpsError::new("refused", "invalid or duplicate check_id"));
        }
        ids.push(cid.to_owned());
    }
    let project = pin_obj["project"].as_str().unwrap_or("");
    let ticket = pin_obj["ticket"].as_str().unwrap_or("");
    if !is_safe_ci_id(project) || !is_safe_ci_id(ticket) {
        return Err(CiOpsError::new("refused", "invalid project or ticket id"));
    }
    let mut target = pin_obj.clone();
    target.insert("head".into(), plan_obj["head"].clone());
    target.insert("repository".into(), plan_obj["repository"].clone());
    Ok((Value::Object(target), ids))
}

pub fn build_snapshot(pin: &Value, plan: &Value) -> CiResult<Value> {
    let mut frozen = Map::new();
    for k in ["project", "ticket", "revision", "plan_sha256"] {
        frozen.insert(
            k.into(),
            pin.get(k)
                .cloned()
                .ok_or_else(|| CiOpsError::new("refused", "pin missing snapshot field"))?,
        );
    }
    for k in ["repository", "tree", "head", "checks", "policy_sha256"] {
        frozen.insert(
            k.into(),
            plan.get(k)
                .cloned()
                .ok_or_else(|| CiOpsError::new("refused", "plan missing snapshot field"))?,
        );
    }
    frozen.insert("state".into(), Value::String("ready_for_ci".into()));
    frozen.insert("version".into(), json!(1));
    let req_id = canonical_json_sha256(&Value::Object(frozen.clone()))?;
    frozen.insert("request_id".into(), Value::String(req_id));
    Ok(Value::Object(frozen))
}

pub fn is_stale(target: &Value, github: &mut dyn GithubApi) -> CiResult<bool> {
    let pr_num = target["pr"].as_i64().unwrap_or(0);
    let pr = github.get(&format!("pulls/{pr_num}"))?;
    let state = pr.get("state").and_then(Value::as_str).unwrap_or("");
    if pr.get("number").and_then(Value::as_i64) != Some(pr_num)
        || !matches!(state, "open" | "closed")
    {
        return Err(CiOpsError::new("refused", "invalid PR response"));
    }
    let expected_repo_id = target["repository_id"].as_i64();
    let expected_repo = target["repository"].as_str();
    for side in ["head", "base"] {
        let obj = pr
            .get(side)
            .ok_or_else(|| CiOpsError::new("refused", "PR missing ref"))?;
        let repo = obj
            .get("repo")
            .ok_or_else(|| CiOpsError::new("refused", "PR ref missing repo"))?;
        if repo.get("id").and_then(Value::as_i64) != expected_repo_id
            || repo.get("full_name").and_then(Value::as_str) != expected_repo
            || !obj
                .get("sha")
                .and_then(Value::as_str)
                .is_some_and(is_sha1_hex)
        {
            return Err(CiOpsError::new("refused", "PR repo or SHA invalid"));
        }
    }
    let base_ref = pr["base"].get("ref").and_then(Value::as_str).unwrap_or("");
    if base_ref.is_empty() {
        return Err(CiOpsError::new("refused", "PR base ref missing"));
    }
    Ok(state == "closed"
        || base_ref != "main"
        || pr["head"].get("sha") != target.get("head")
        || pr["base"].get("sha") != target.get("base"))
}

fn inspect_dispatch(
    frozen: &Value,
    ids: &[String],
    plan: &Value,
    ticket: &str,
    key: &str,
    tix: &mut dyn TixCiClient,
) -> CiResult<Value> {
    let observed = tix.request_ci(&["inspect".into(), ticket.into(), key.into()])?;
    if canonical_json_sha256(&observed["request"])? != canonical_json_sha256(frozen)? {
        return Err(CiOpsError::new(
            "refused",
            "dispatch request mismatches snapshot",
        ));
    }
    let status = observed
        .get("dispatch")
        .cloned()
        .ok_or_else(|| CiOpsError::new("refused", "missing dispatch object"))?;
    let state = status.get("state").and_then(Value::as_str).unwrap_or("");
    if !matches!(
        state,
        "blocked" | "waiting_for_listener" | "passed" | "superseded"
    ) {
        return Err(CiOpsError::new("refused", "invalid dispatch state"));
    }
    if let Some(sup_at) = status.get("superseded_at")
        && (sup_at.as_i64().is_none_or(|v| v <= 0) || state != "superseded")
    {
        return Err(CiOpsError::new(
            "refused",
            "invalid superseded_at timestamp",
        ));
    }
    let optional_checks: BTreeSet<&str> = plan
        .get("optional_checks")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let checks = status
        .get("checks")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("refused", "missing dispatch checks"))?;
    if checks.len() != ids.len() {
        return Err(CiOpsError::new("refused", "dispatch check count mismatch"));
    }
    for (ordinal, row) in checks.iter().enumerate() {
        let op = format!("{key}.{ordinal}");
        let expected_required = i64::from(!optional_checks.contains(ids[ordinal].as_str()));
        if row.get("operation_id").and_then(Value::as_str) != Some(op.as_str())
            || row.get("check_id").and_then(Value::as_str) != Some(ids[ordinal].as_str())
            || row.get("required").and_then(Value::as_i64) != Some(expected_required)
            || !matches!(
                row.get("retry_authorized").and_then(Value::as_i64),
                Some(0 | 1)
            )
        {
            return Err(CiOpsError::new(
                "refused",
                "dispatch check metadata mismatch",
            ));
        }
        let cstate = row.get("state").and_then(Value::as_str).unwrap_or("");
        if cstate == "queued" {
            if !row.get("attempt").is_some_and(Value::is_null)
                || !row.get("run_id").is_some_and(Value::is_null)
            {
                return Err(CiOpsError::new(
                    "refused",
                    "queued check must have null attempt/run_id",
                ));
            }
            continue;
        }
        if !matches!(
            cstate,
            "leased"
                | "running"
                | "expired"
                | "cancelled"
                | "passed"
                | "failed"
                | "infrastructure_error"
                | "timeout"
        ) {
            return Err(CiOpsError::new("refused", "invalid check state"));
        }
        let attempt = row
            .get("attempt")
            .and_then(Value::as_i64)
            .ok_or_else(|| CiOpsError::new("refused", "check missing attempt"))?;
        if !(1..=3).contains(&attempt) {
            return Err(CiOpsError::new("refused", "check attempt out of bounds"));
        }
        let expected_run = sha256_hex(format!("ci-run:\"{op}\":{attempt}").as_bytes());
        if row.get("run_id").and_then(Value::as_str) != Some(expected_run.as_str()) {
            return Err(CiOpsError::new("refused", "check run_id digest mismatch"));
        }
    }
    Ok(status)
}

fn confirm(
    pin: &Value,
    frozen: &Value,
    target: &Value,
    github: &mut dyn GithubApi,
    tix: &mut dyn TixCiClient,
) -> CiResult<()> {
    let observed = tix.request_ci(&[
        "inspect".into(),
        pin["ticket"].as_str().unwrap_or("").into(),
        frozen["request_id"].as_str().unwrap_or("").into(),
    ])?;
    let state = observed
        .get("dispatch")
        .and_then(|d| d.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if state == "superseded" {
        return Err(CiOpsError::new(
            "superseded",
            "Superseded request. Check ticket revision and plan before resubmitting.",
        ));
    }
    if canonical_json_sha256(&observed["request"])? != canonical_json_sha256(frozen)?
        || !matches!(state, "waiting_for_listener" | "blocked" | "passed")
    {
        return Err(CiOpsError::new("refused", "confirm dispatch mismatch"));
    }
    live_check(target, github)
}

/// Admit an authenticated GitHub PR webhook delivery against a pinned approved plan.
#[allow(clippy::too_many_arguments)]
pub fn admit(
    pin: &Value,
    plan: &Value,
    secret: &[u8],
    signature: &str,
    raw: &[u8],
    github: &mut dyn GithubApi,
    tix: &mut dyn TixCiClient,
    now_secs: i64,
) -> CiResult<String> {
    if raw.is_empty() || raw.len() > MAX_EVENT_BODY_BYTES {
        return Err(CiOpsError::new("refused", "invalid webhook body size"));
    }
    if !verify_webhook_signature(secret, raw, signature) {
        return Err(CiOpsError::new(
            "invalid_signature",
            "webhook signature mismatch",
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| CiOpsError::new("invalid_json", "webhook body is not valid UTF-8"))?;
    let event = parse_unique_json(text)?;
    let action = event.get("action").and_then(Value::as_str).unwrap_or("");
    if !matches!(action, "opened" | "synchronize" | "reopened") {
        return Err(CiOpsError::new("refused", "unsupported PR webhook action"));
    }
    let (target, ids) = validate_approved(pin, plan, now_secs)?;
    if event
        .get("repository")
        .and_then(|r| r.get("id"))
        .and_then(Value::as_i64)
        != pin.get("repository_id").and_then(Value::as_i64)
        || event
            .get("repository")
            .and_then(|r| r.get("full_name"))
            .and_then(Value::as_str)
            != plan.get("repository").and_then(Value::as_str)
        || event.get("number").and_then(Value::as_i64) != pin.get("pr").and_then(Value::as_i64)
    {
        return Err(CiOpsError::new(
            "refused",
            "webhook repository or PR mismatch",
        ));
    }
    let pr = event
        .get("pull_request")
        .ok_or_else(|| CiOpsError::new("refused", "webhook missing pull_request"))?;
    if pr
        .get("head")
        .and_then(|h| h.get("sha"))
        .and_then(Value::as_str)
        != plan.get("head").and_then(Value::as_str)
    {
        return Err(CiOpsError::new(
            "awaiting_plan",
            "Different head. Check the live PR and obtain approval for its current plan.",
        ));
    }
    check_pull(&target, pr)?;
    if pr
        .get("base")
        .and_then(|b| b.get("ref"))
        .and_then(Value::as_str)
        != Some("main")
    {
        return Err(CiOpsError::new(
            "refused",
            "pull request base ref is not main",
        ));
    }
    let head = plan["head"].as_str().unwrap_or("");
    let commit = github.get(&format!("git/commits/{head}"))?;
    if commit.get("sha").and_then(Value::as_str) != Some(head)
        || commit
            .get("tree")
            .and_then(|t| t.get("sha"))
            .and_then(Value::as_str)
            != plan.get("tree").and_then(Value::as_str)
    {
        return Err(CiOpsError::new(
            "refused",
            "commit tree does not match approved plan",
        ));
    }
    live_check(&target, github)?;

    let mut op_pin = pin.as_object().cloned().unwrap_or_default();
    op_pin.remove("expires_at");
    let operation = format!("pr-v1-{}", canonical_json_sha256(&Value::Object(op_pin))?);

    let mut args = vec![
        "request".into(),
        pin["ticket"].as_str().unwrap_or("").into(),
        "--revision".into(),
        pin["revision"].as_i64().unwrap_or(0).to_string(),
        "--plan-sha256".into(),
        pin["plan_sha256"].as_str().unwrap_or("").into(),
        "--operation-key".into(),
        operation,
    ];
    for check in &ids {
        args.push("--check".into());
        args.push(check.clone());
    }
    if now_secs >= pin["expires_at"].as_i64().unwrap_or(0) {
        return Err(CiOpsError::new(
            "refused",
            "admission pin expired before request",
        ));
    }
    let req = tix.request_ci(&args)?;
    let frozen = build_snapshot(pin, plan)?;
    if canonical_json_sha256(&req)? != canonical_json_sha256(&frozen)? {
        return Err(CiOpsError::new(
            "refused",
            "submitted request differs from snapshot",
        ));
    }
    let req_id = frozen["request_id"].as_str().unwrap_or("").to_owned();
    match confirm(pin, &frozen, &target, github, tix) {
        Ok(()) => Ok(req_id),
        Err(err) if err.code == "superseded" => Err(err),
        Err(_) => Err(CiOpsError::new(
            "unconfirmed",
            format!("Inspect request {req_id} and cancel any stale runs."),
        )),
    }
}

/// Durably supersede a stale PR request, re-inspecting on lost replies.
pub fn supersede_stale(
    pin: &Value,
    plan: &Value,
    key: &str,
    github: &mut dyn GithubApi,
    tix: &mut dyn TixCiClient,
    now_secs: i64,
) -> CiResult<Vec<String>> {
    let (target, ids) = validate_approved(pin, plan, now_secs)?;
    let frozen = build_snapshot(pin, plan)?;
    if frozen["request_id"].as_str() != Some(key) {
        return Err(CiOpsError::new(
            "refused",
            "request key does not match snapshot",
        ));
    }
    let ticket = pin["ticket"].as_str().unwrap_or("");
    let is_durable = |s: &Value| {
        s.get("state").and_then(Value::as_str) == Some("superseded")
            && s.get("superseded_at")
                .and_then(Value::as_i64)
                .is_some_and(|v| v > 0)
    };
    let mut status = inspect_dispatch(&frozen, &ids, plan, ticket, key, tix)?;
    let prior_cancelled: BTreeSet<String> = status["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c.get("state").and_then(Value::as_str) == Some("cancelled"))
        .filter_map(|c| c.get("run_id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    if !is_stale(&target, github)? {
        return Err(CiOpsError::new("refused", "pull request is not stale"));
    }
    if !is_durable(&status) {
        if now_secs + 60 >= pin["expires_at"].as_i64().unwrap_or(0) {
            return Err(CiOpsError::new("refused", "pin too close to expiry"));
        }
        // Lost reply can follow a committed supersession; re-inspect before deciding.
        let _ = tix.request_ci(&["supersede".into(), ticket.into(), key.into()]);
        status = inspect_dispatch(&frozen, &ids, plan, ticket, key, tix)?;
    }
    if !is_durable(&status) {
        return Err(CiOpsError::new(
            "unconfirmed",
            format!("Inspect {key}. Supersession unconfirmed."),
        ));
    }
    let pending: Vec<&str> = status["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| {
            matches!(
                c.get("state").and_then(Value::as_str),
                Some("leased" | "running" | "expired")
            )
        })
        .filter_map(|c| c.get("check_id").and_then(Value::as_str))
        .collect();
    if !pending.is_empty() {
        return Err(CiOpsError::new(
            "unconfirmed",
            format!(
                "Inspect {key}. Reconcile active checks {}.",
                pending.join(", ")
            ),
        ));
    }
    Ok(status["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c.get("state").and_then(Value::as_str) == Some("cancelled"))
        .filter_map(|c| c.get("run_id").and_then(Value::as_str))
        .filter(|rid| !prior_cancelled.contains(*rid))
        .map(str::to_owned)
        .collect())
}

/// Cancel active attempts belonging to a stale PR request, re-inspecting on lost replies.
pub fn cancel_stale(
    pin: &Value,
    plan: &Value,
    key: &str,
    github: &mut dyn GithubApi,
    tix: &mut dyn TixCiClient,
    now_secs: i64,
) -> CiResult<Vec<String>> {
    let (target, ids) = validate_approved(pin, plan, now_secs)?;
    let frozen = build_snapshot(pin, plan)?;
    if frozen["request_id"].as_str() != Some(key) {
        return Err(CiOpsError::new(
            "refused",
            "request key does not match snapshot",
        ));
    }
    let ticket = pin["ticket"].as_str().unwrap_or("");
    let mut status = inspect_dispatch(&frozen, &ids, plan, ticket, key, tix)?;
    if !is_stale(&target, github)? {
        return Err(CiOpsError::new("refused", "pull request is not stale"));
    }
    let mut cancelled = Vec::new();
    for index in 0..ids.len() {
        let row = status["checks"][index].clone();
        let state = row.get("state").and_then(Value::as_str).unwrap_or("");
        if !matches!(state, "leased" | "running" | "expired") {
            continue;
        }
        let job = row["run_id"].as_str().unwrap_or("").to_owned();
        if !is_stale(&target, github)?
            || now_unix_secs() + 60 >= pin["expires_at"].as_i64().unwrap_or(0)
        {
            return Err(CiOpsError::new(
                "refused",
                "PR no longer stale or pin expiring",
            ));
        }
        let _ = tix.request_ci(&["cancel".into(), ticket.into(), key.into(), job.clone()]);
        status = inspect_dispatch(&frozen, &ids, plan, ticket, key, tix)?;
        let observed = &status["checks"][index];
        let obs_state = observed.get("state").and_then(Value::as_str).unwrap_or("");
        if observed.get("run_id").and_then(Value::as_str) == Some(job.as_str())
            && matches!(
                obs_state,
                "passed" | "failed" | "timeout" | "infrastructure_error"
            )
        {
            continue;
        }
        if observed.get("run_id").and_then(Value::as_str) != Some(job.as_str())
            || obs_state != "cancelled"
        {
            return Err(CiOpsError::new(
                "unconfirmed",
                format!("Inspect {key} attempt {job}. Cancellation unconfirmed."),
            ));
        }
        cancelled.push(job);
    }
    status = inspect_dispatch(&frozen, &ids, plan, ticket, key, tix)?;
    let dispatch_superseded = status.get("state").and_then(Value::as_str) == Some("superseded");
    let pending: Vec<&str> = status["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| {
            let cs = c.get("state").and_then(Value::as_str).unwrap_or("");
            matches!(cs, "leased" | "running" | "expired")
                || (!dispatch_superseded
                    && (cs == "queued"
                        || c.get("retry_authorized").and_then(Value::as_i64) == Some(1)
                        || (matches!(cs, "infrastructure_error" | "timeout")
                            && c.get("attempt").and_then(Value::as_i64).unwrap_or(3) < 3)))
        })
        .filter_map(|c| c.get("check_id").and_then(Value::as_str))
        .collect();
    if !pending.is_empty() {
        return Err(CiOpsError::new(
            "unconfirmed",
            format!(
                "Inspect {key}. Reconcile outstanding checks {}.",
                pending.join(", ")
            ),
        ));
    }
    Ok(cancelled)
}

/// Evaluate a shadow gate status summarizing required vs optional check outcomes.
pub fn evaluate_shadow_gate(checks: &[Value], min_pass_rate: f64) -> Value {
    let mut total_required = 0usize;
    let mut passed_required = 0usize;
    let mut failed_required = Vec::new();
    for check in checks {
        let required = check.get("required").and_then(Value::as_i64).unwrap_or(1) != 0;
        if !required {
            continue;
        }
        total_required += 1;
        let state = check
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if state == "passed" {
            passed_required += 1;
        } else {
            failed_required.push(
                check
                    .get("check_id")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
            );
        }
    }
    let rate = if total_required == 0 {
        1.0
    } else {
        (passed_required as f64) / (total_required as f64)
    };
    json!({
        "passed": failed_required.is_empty() && rate >= min_pass_rate,
        "total_required": total_required,
        "passed_required": passed_required,
        "pass_rate": rate,
        "failed_checks": failed_required,
        "conclusion": "neutral",
    })
}

/// Validate a shadow reporter pin matching `.github/scripts/tix_shadow.py`.
pub fn validate_shadow_pin(pin: &Value) -> CiResult<()> {
    let obj = pin
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "shadow pin must be an object"))?;
    let expected: BTreeSet<&str> = [
        "repository",
        "repository_id",
        "app",
        "pr",
        "base",
        "head",
        "tree",
        "project",
        "ticket",
        "revision",
        "request_id",
        "run_id",
        "check_id",
    ]
    .into_iter()
    .collect();
    let actual: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    if actual != expected {
        return Err(CiOpsError::new("refused", "shadow pin fields mismatch"));
    }
    if !obj["repository"].as_str().is_some_and(is_safe_repo_name) {
        return Err(CiOpsError::new("refused", "invalid shadow pin repository"));
    }
    for k in ["base", "head", "tree"] {
        if !obj[k].as_str().is_some_and(is_sha1_hex) {
            return Err(CiOpsError::new(
                "refused",
                format!("invalid shadow pin {k}"),
            ));
        }
    }
    for k in ["app", "pr", "revision", "repository_id"] {
        if obj[k].as_i64().is_none_or(|v| v <= 0) {
            return Err(CiOpsError::new(
                "refused",
                format!("invalid shadow pin {k}"),
            ));
        }
    }
    for k in ["ticket", "project", "request_id", "run_id", "check_id"] {
        if !obj[k].as_str().is_some_and(is_safe_ci_id) {
            return Err(CiOpsError::new(
                "refused",
                format!("invalid shadow pin {k}"),
            ));
        }
    }
    Ok(())
}
