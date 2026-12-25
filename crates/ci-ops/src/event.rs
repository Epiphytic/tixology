//! GitHub PR event admission, stale request supersession, attempt cancellation,
//! and shadow gate reporting. Mirrors `.github/scripts/{tix_event,tix_shadow,tix_shadow_gate,pr_smoke}.py`.

use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use serde_json::{Map, Value, json};

use crate::{
    error::{CiOpsError, CiResult},
    process::{
        canonical_json_sha256, ensure_private_dir, fsync_dir, is_safe_ci_id, is_safe_repo_name,
        is_sha1_hex, is_sha256_hex, now_unix_secs, open_private_read, parse_unique_json,
        sha256_hex, verify_webhook_signature,
    },
};

pub const MAX_EVENT_BODY_BYTES: usize = 25 * 1024 * 1024;
pub const SHADOW_PREFIX: &str = "Tix shadow / ";

/// Trait abstracting GitHub REST GET calls for testability and bridge reuse.
pub trait GithubApi {
    fn get(&mut self, path: &str) -> CiResult<Value>;
}

/// Trait extending `GithubApi` with POST support for shadow gate check-run publication.
pub trait GithubCheckApi: GithubApi {
    fn post(&mut self, path: &str, body: &Value) -> CiResult<Value>;
}

/// Trait abstracting `tix --project <p> ci ...` operations for shadow verification.
pub trait TixShadowRunner {
    fn run_ci_json(&mut self, project: &str, args: &[String], cwd: &Path) -> CiResult<Value>;
    fn run_ci_logs_raw(&mut self, project: &str, args: &[String], cwd: &Path) -> CiResult<Vec<u8>>;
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

pub fn inspect_dispatch(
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
/// Fails closed when `checks` is empty, contains no required checks, or
/// `min_pass_rate` is non-finite or outside `[0.0, 1.0]`.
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
    let valid_threshold = min_pass_rate.is_finite() && (0.0..=1.0).contains(&min_pass_rate);
    let rate = if total_required == 0 {
        0.0
    } else {
        (passed_required as f64) / (total_required as f64)
    };
    let passed = total_required > 0
        && valid_threshold
        && failed_required.is_empty()
        && rate >= min_pass_rate;
    json!({
        "passed": passed,
        "total_required": total_required,
        "passed_required": passed_required,
        "pass_rate": rate,
        "failed_checks": failed_required,
        "conclusion": "neutral",
    })
}

/// Ensure shadow check names are unique, prefixed with `SHADOW_PREFIX`, and
/// disjoint from GitHub live check names and protected contexts.
pub fn validate_identities(
    required_checks: &[Value],
    existing_check_names: &[String],
    protected_contexts: &[String],
) -> CiResult<()> {
    if required_checks.is_empty() {
        return Err(CiOpsError::new(
            "refused",
            "required_checks must be a non-empty array",
        ));
    }
    let mut check_ids = BTreeSet::new();
    let mut gh_names = BTreeSet::new();
    let mut shadow_names = BTreeSet::new();
    for item in required_checks {
        let cid = item
            .get("check_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CiOpsError::new("refused", "missing or empty check_id"))?;
        let gh_name = item
            .get("github_check_name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CiOpsError::new("refused", "missing or empty github_check_name"))?;
        let sh_name = item
            .get("shadow_check_name")
            .and_then(Value::as_str)
            .filter(|s| s.starts_with(SHADOW_PREFIX))
            .ok_or_else(|| {
                CiOpsError::new(
                    "refused",
                    "shadow_check_name must start with 'Tix shadow / '",
                )
            })?;
        if !check_ids.insert(cid) || !gh_names.insert(gh_name) || !shadow_names.insert(sh_name) {
            return Err(CiOpsError::new(
                "refused",
                "duplicate check_id, github_check_name, or shadow_check_name",
            ));
        }
    }
    if !shadow_names.is_disjoint(&gh_names) {
        return Err(CiOpsError::new(
            "refused",
            "shadow check names overlap github_check_names",
        ));
    }
    let existing: BTreeSet<&str> = existing_check_names.iter().map(String::as_str).collect();
    if !shadow_names.is_disjoint(&existing) {
        return Err(CiOpsError::new(
            "refused",
            "shadow check names overlap existing check names",
        ));
    }
    let protected: BTreeSet<&str> = protected_contexts.iter().map(String::as_str).collect();
    if !shadow_names.is_disjoint(&protected) {
        return Err(CiOpsError::new(
            "refused",
            "shadow check names overlap protected contexts",
        ));
    }
    Ok(())
}

/// Validate the trusted multi-pool shadow gate pin matching `tix_shadow_gate.py`.
pub fn validate_gate_pin(pin: &Value) -> CiResult<()> {
    let obj = pin
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "gate pin must be an object"))?;
    let expected: BTreeSet<&str> = [
        "repository",
        "repository_id",
        "app",
        "target_kind",
        "gate_name",
        "pr",
        "base",
        "head",
        "tree",
        "project",
        "enforce_head_current",
        "pools",
        "upstream_dependencies",
        "protected_contexts",
    ]
    .into_iter()
    .collect();
    let actual: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    if actual != expected {
        return Err(CiOpsError::new("refused", "gate pin fields mismatch"));
    }
    if !obj["repository"].as_str().is_some_and(is_safe_repo_name) {
        return Err(CiOpsError::new("refused", "invalid gate pin repository"));
    }
    for k in ["repository_id", "app"] {
        if obj[k].as_i64().is_none_or(|v| v <= 0) {
            return Err(CiOpsError::new("refused", format!("invalid gate pin {k}")));
        }
    }
    let target_kind = obj["target_kind"].as_str().unwrap_or("");
    if !matches!(target_kind, "pull_request" | "main_push") {
        return Err(CiOpsError::new("refused", "invalid target_kind"));
    }
    let gate_name = obj["gate_name"]
        .as_str()
        .filter(|s| s.starts_with(SHADOW_PREFIX))
        .ok_or_else(|| CiOpsError::new("refused", "gate_name must start with 'Tix shadow / '"))?;
    if target_kind == "pull_request" {
        if obj["pr"].as_i64().is_none_or(|v| v <= 0) {
            return Err(CiOpsError::new("refused", "pull_request pin requires pr"));
        }
    } else if !obj["pr"].is_null() {
        return Err(CiOpsError::new("refused", "main_push pin requires pr=null"));
    }
    for k in ["base", "head", "tree"] {
        if !obj[k].as_str().is_some_and(is_sha1_hex) {
            return Err(CiOpsError::new("refused", format!("invalid gate pin {k}")));
        }
    }
    let project = obj["project"]
        .as_str()
        .filter(|s| is_safe_ci_id(s))
        .ok_or_else(|| CiOpsError::new("refused", "invalid gate pin project"))?;
    if obj["enforce_head_current"].as_bool().is_none() {
        return Err(CiOpsError::new(
            "refused",
            "enforce_head_current must be boolean",
        ));
    }
    let protected = obj["protected_contexts"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| CiOpsError::new("refused", "protected_contexts must be non-empty array"))?;
    for ctx in protected {
        let name = ctx
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CiOpsError::new("refused", "invalid protected context"))?;
        if name == gate_name {
            return Err(CiOpsError::new(
                "refused",
                "gate_name must not appear in protected_contexts",
            ));
        }
    }
    let deps = obj["upstream_dependencies"]
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "upstream_dependencies must be object"))?;
    for (dep, status) in deps {
        if dep.is_empty() || status.as_str().is_none_or(|s| s.is_empty()) {
            return Err(CiOpsError::new(
                "refused",
                "invalid upstream dependency entry",
            ));
        }
    }
    let pools = obj["pools"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| CiOpsError::new("refused", "pools must be non-empty array"))?;
    let expected_pool_keys: BTreeSet<&str> = [
        "pool_id",
        "project",
        "ticket",
        "revision",
        "request_id",
        "plan_sha256",
        "checks",
    ]
    .into_iter()
    .collect();
    let mut seen_pools = BTreeSet::new();
    let mut seen_checks = BTreeSet::new();
    for pool in pools {
        let pobj = pool
            .as_object()
            .ok_or_else(|| CiOpsError::new("refused", "pool must be object"))?;
        let pkeys: BTreeSet<&str> = pobj.keys().map(String::as_str).collect();
        if pkeys != expected_pool_keys {
            return Err(CiOpsError::new("refused", "pool fields mismatch"));
        }
        let pid = pobj["pool_id"]
            .as_str()
            .filter(|s| is_safe_ci_id(s))
            .ok_or_else(|| CiOpsError::new("refused", "invalid pool_id"))?;
        if !seen_pools.insert(pid) {
            return Err(CiOpsError::new("refused", "duplicate pool_id"));
        }
        if pobj["project"].as_str() != Some(project) {
            return Err(CiOpsError::new("refused", "pool project mismatch"));
        }
        if !pobj["ticket"].as_str().is_some_and(is_safe_ci_id) {
            return Err(CiOpsError::new("refused", "invalid pool ticket"));
        }
        if pobj["revision"].as_i64().is_none_or(|v| v <= 0) {
            return Err(CiOpsError::new("refused", "invalid pool revision"));
        }
        for k in ["request_id", "plan_sha256"] {
            if !pobj[k].as_str().is_some_and(is_sha256_hex) {
                return Err(CiOpsError::new("refused", format!("invalid pool {k}")));
            }
        }
        let checks = pobj["checks"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| CiOpsError::new("refused", "pool checks must be non-empty array"))?;
        for c in checks {
            let cid = c
                .as_str()
                .filter(|s| is_safe_ci_id(s))
                .ok_or_else(|| CiOpsError::new("refused", "invalid pool check_id"))?;
            if !seen_checks.insert(cid) {
                return Err(CiOpsError::new("refused", "duplicate pool check_id"));
            }
        }
    }
    Ok(())
}

/// Deterministic SHA-256 identity of a gate pin.
pub fn gate_identity(pin: &Value) -> CiResult<String> {
    canonical_json_sha256(pin)
}

fn check_live_gate_target(pin: &Value, github: &mut dyn GithubApi) -> CiResult<()> {
    if pin["target_kind"].as_str() == Some("pull_request") {
        let pr_num = pin["pr"]
            .as_i64()
            .ok_or_else(|| CiOpsError::new("refused", "missing pr"))?;
        let pr = github.get(&format!("pulls/{pr_num}"))?;
        check_pull(pin, &pr)?;
        if pr
            .get("base")
            .and_then(|b| b.get("ref"))
            .and_then(Value::as_str)
            != Some("main")
        {
            return Err(CiOpsError::new("refused", "PR base ref is not main"));
        }
    }
    let head = pin["head"].as_str().unwrap_or("");
    let commit = github.get(&format!("git/commits/{head}"))?;
    if commit.get("sha").and_then(Value::as_str) != Some(head)
        || commit
            .get("tree")
            .and_then(|t| t.get("sha"))
            .and_then(Value::as_str)
            != pin["tree"].as_str()
    {
        return Err(CiOpsError::new("refused", "commit tree mismatch"));
    }
    if pin["target_kind"].as_str() == Some("main_push")
        && pin["enforce_head_current"].as_bool() == Some(true)
    {
        let tip = github.get("git/ref/heads/main")?;
        let obj = tip
            .get("object")
            .ok_or_else(|| CiOpsError::new("refused", "main ref missing object"))?;
        if obj.get("type").and_then(Value::as_str) != Some("commit")
            || obj.get("sha").and_then(Value::as_str) != Some(head)
        {
            return Err(CiOpsError::new("refused", "main tip moved past pin head"));
        }
    }
    Ok(())
}

fn list_check_runs(pin: &Value, github: &mut dyn GithubApi) -> CiResult<Vec<Value>> {
    let head = pin["head"].as_str().unwrap_or("");
    let mut rows = Vec::new();
    let mut page = 1usize;
    let mut expected_total = None;
    loop {
        let listing = github.get(&format!(
            "commits/{head}/check-runs?filter=all&per_page=100&page={page}"
        ))?;
        let total = listing
            .get("total_count")
            .and_then(Value::as_u64)
            .ok_or_else(|| CiOpsError::new("refused", "invalid check-runs total_count"))?
            as usize;
        if let Some(exp) = expected_total {
            if total != exp {
                return Err(CiOpsError::new(
                    "refused",
                    "check-runs total_count changed during pagination",
                ));
            }
        } else {
            expected_total = Some(total);
        }
        let batch = listing
            .get("check_runs")
            .and_then(Value::as_array)
            .ok_or_else(|| CiOpsError::new("refused", "invalid check_runs array"))?;
        rows.extend(batch.iter().cloned());
        let exp = expected_total.unwrap();
        if rows.len() >= exp {
            if rows.len() != exp {
                return Err(CiOpsError::new("refused", "check-runs count mismatch"));
            }
            return Ok(rows);
        }
        if batch.is_empty() {
            return Err(CiOpsError::new("refused", "truncated check-runs page"));
        }
        page += 1;
        if page > 100 {
            return Err(CiOpsError::new("refused", "check-runs pagination limit"));
        }
    }
}

/// Fail-closed multi-pool evaluation matching `tix_shadow_gate.evaluate_pools`.
pub fn evaluate_pools(
    pin: &Value,
    pool_verifiers: &mut dyn FnMut(&str) -> CiResult<Value>,
) -> CiResult<Value> {
    validate_gate_pin(pin)?;
    let failed_deps: Vec<String> = pin["upstream_dependencies"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, v)| v.as_str() != Some("passed"))
        .map(|(k, _)| k.clone())
        .collect();

    let mut passed_checks = 0usize;
    let mut failed_checks = 0usize;
    let mut optional_failed_checks = 0usize;
    let mut pool_states = Map::new();

    for pool in pin["pools"].as_array().unwrap() {
        let pool_id = pool["pool_id"].as_str().unwrap();
        let result = pool_verifiers(pool_id)?;
        if result.get("pool_id").and_then(Value::as_str) != Some(pool_id)
            || result.get("request_id") != pool.get("request_id")
            || result.get("repository") != pin.get("repository")
            || result.get("head") != pin.get("head")
            || result.get("tree") != pin.get("tree")
        {
            return Err(CiOpsError::new("refused", "pool result identity mismatch"));
        }
        let dispatch_state = result
            .get("dispatch_state")
            .and_then(Value::as_str)
            .unwrap_or("");
        if dispatch_state == "superseded"
            || result.get("superseded_at").is_some_and(|v| !v.is_null())
        {
            return Err(CiOpsError::new("refused", "pool dispatch is superseded"));
        }
        if !matches!(dispatch_state, "passed" | "blocked") {
            return Err(CiOpsError::new("refused", "invalid pool dispatch_state"));
        }
        let checks_map = result
            .get("checks")
            .and_then(Value::as_object)
            .ok_or_else(|| CiOpsError::new("refused", "pool result missing checks"))?;
        let expected_ids: BTreeSet<&str> = pool["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let actual_ids: BTreeSet<&str> = checks_map.keys().map(String::as_str).collect();
        if actual_ids != expected_ids {
            return Err(CiOpsError::new("refused", "pool checks mismatch"));
        }

        let mut required_states = Vec::new();
        for cid in pool["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
        {
            let entry = &checks_map[cid];
            let state = entry.get("state").and_then(Value::as_str).unwrap_or("");
            if !matches!(state, "passed" | "failed") {
                return Err(CiOpsError::new("refused", "non-terminal check state"));
            }
            if entry.get("archive_complete").and_then(Value::as_bool) != Some(true) {
                return Err(CiOpsError::new("refused", "incomplete check archive"));
            }
            let retry_ok = match entry.get("retry_authorized") {
                Some(Value::Bool(false)) => true,
                Some(Value::Number(n)) => n.as_i64() == Some(0),
                _ => false,
            };
            if !retry_ok {
                return Err(CiOpsError::new(
                    "refused",
                    "retry_authorized must be 0/false",
                ));
            }
            let is_required = match entry.get("required") {
                None => true,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(CiOpsError::new("refused", "check required must be boolean"));
                }
            };
            if is_required {
                required_states.push(state);
            }
            if state == "passed" {
                passed_checks += 1;
            } else if is_required {
                failed_checks += 1;
            } else {
                optional_failed_checks += 1;
            }
        }
        if required_states.is_empty() {
            return Err(CiOpsError::new("refused", "pool has no required checks"));
        }
        let all_req_passed = required_states.iter().all(|s| *s == "passed");
        if (dispatch_state == "passed") != all_req_passed {
            return Err(CiOpsError::new(
                "refused",
                "pool dispatch_state disagrees with required check outcomes",
            ));
        }
        pool_states.insert(pool_id.to_owned(), Value::String(dispatch_state.to_owned()));
    }

    let verdict = if !failed_deps.is_empty() || failed_checks > 0 {
        "failed"
    } else if passed_checks > 0 {
        "passed"
    } else {
        return Err(CiOpsError::new("refused", "no passing checks observed"));
    };

    Ok(json!({
        "verdict": verdict,
        "passed_checks": passed_checks,
        "failed_checks": failed_checks,
        "optional_failed_checks": optional_failed_checks,
        "failed_dependencies": failed_deps,
        "pool_states": Value::Object(pool_states),
    }))
}

/// Fail-closed evaluation across live GitHub refs, dependencies, and all pools.
pub fn evaluate_gate(
    pin: &Value,
    pool_verifiers: &mut dyn FnMut(&str) -> CiResult<Value>,
    github: &mut dyn GithubApi,
    identity: Option<&str>,
    protected_contexts: &[String],
) -> CiResult<Value> {
    validate_gate_pin(pin)?;
    check_live_gate_target(pin, github)?;
    let rows = list_check_runs(pin, github)?;

    let gate_name = pin["gate_name"].as_str().unwrap();
    let app_id = pin["app"].as_i64().unwrap();
    let mut existing_non_self = BTreeSet::new();
    let mut self_matches = Vec::new();
    for row in &rows {
        let same_name = row.get("name").and_then(Value::as_str) == Some(gate_name);
        let same_ext =
            identity.is_some() && row.get("external_id").and_then(Value::as_str) == identity;
        let same_app = row
            .get("app")
            .and_then(|a| a.get("id"))
            .and_then(Value::as_i64)
            == Some(app_id);
        if same_name && same_ext && same_app {
            self_matches.push(row.clone());
        } else if let Some(n) = row.get("name").and_then(Value::as_str) {
            existing_non_self.insert(n.to_owned());
        }
    }
    if self_matches.len() > 1 {
        return Err(CiOpsError::new(
            "refused",
            "duplicate self shadow check runs",
        ));
    }
    let mut protected: BTreeSet<&str> = pin["protected_contexts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for c in protected_contexts {
        protected.insert(c.as_str());
    }
    if protected.contains(gate_name) || existing_non_self.contains(gate_name) {
        return Err(CiOpsError::new(
            "refused",
            "gate_name collides with protected or existing check context",
        ));
    }
    let mut result = evaluate_pools(pin, pool_verifiers)?;
    result["self_matches"] = Value::Array(self_matches);
    Ok(result)
}

/// Verify all pools fail-closed and publish one neutral shadow gate check run.
pub fn publish_gate(
    pin: &Value,
    pool_verifiers: &mut dyn FnMut(&str) -> CiResult<Value>,
    github: &mut dyn GithubCheckApi,
    state_dir: &Path,
    protected_contexts: &[String],
) -> CiResult<i64> {
    ensure_private_dir(state_dir)?;
    validate_gate_pin(pin)?;
    let identity = gate_identity(pin)?;
    let evaluation = evaluate_gate(
        pin,
        pool_verifiers,
        github,
        Some(&identity),
        protected_contexts,
    )?;
    let verdict = evaluation["verdict"].as_str().unwrap_or("failed");
    let passed = evaluation["passed_checks"].as_u64().unwrap_or(0);
    let failed = evaluation["failed_checks"].as_u64().unwrap_or(0);
    let opt_failed = evaluation["optional_failed_checks"].as_u64().unwrap_or(0);
    let opt_note = if opt_failed > 0 {
        format!(" ({opt_failed} optional failed)")
    } else {
        String::new()
    };
    let deps_failed = evaluation["failed_dependencies"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    let pool_count = pin["pools"].as_array().map(Vec::len).unwrap_or(0);
    let summary = if deps_failed > 0 {
        format!(
            "Upstream dependency blocked gate pass ({deps_failed} non-passing). Checks: {passed} passed, {failed} failed{opt_note}."
        )
    } else {
        format!(
            "Informational Tix shadow gate across {pool_count} pool(s): {passed} passed, {failed} failed{opt_note}."
        )
    };
    let body = json!({
        "name": pin["gate_name"],
        "external_id": identity,
        "head_sha": pin["head"],
        "status": "completed",
        "conclusion": "neutral",
        "output": {
            "title": format!("Shadow gate {verdict}"),
            "summary": summary,
        },
    });
    check_live_gate_target(pin, github)?;
    let self_matches = evaluation["self_matches"].as_array().unwrap();
    let result = if let Some(existing) = self_matches.first() {
        existing.clone()
    } else {
        let marker_path = state_dir.join(&identity);
        let marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&marker_path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    CiOpsError::new("refused", "unresolved previous gate delivery")
                } else {
                    CiOpsError::from(e)
                }
            })?;
        marker.sync_all()?;
        drop(marker);
        fsync_dir(state_dir)?;
        github.post("check-runs", &body)?
    };

    if result
        .get("app")
        .and_then(|a| a.get("id"))
        .and_then(Value::as_i64)
        != pin["app"].as_i64()
    {
        return Err(CiOpsError::new("refused", "check-run app id mismatch"));
    }
    for k in ["name", "external_id", "head_sha", "status", "conclusion"] {
        if result.get(k) != body.get(k) {
            return Err(CiOpsError::new(
                "refused",
                format!("check-run {k} mismatch"),
            ));
        }
    }
    for k in ["title", "summary"] {
        if result.get("output").and_then(|o| o.get(k)) != body["output"].get(k) {
            return Err(CiOpsError::new(
                "refused",
                format!("check-run output.{k} mismatch"),
            ));
        }
    }
    result
        .get("id")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
        .ok_or_else(|| CiOpsError::new("refused", "invalid check-run id"))
}

/// Independently verify one command attempt via `tix ci` matching `tix_shadow.verify_attempt`.
pub fn verify_attempt(
    pin: &Value,
    trust_path: &Path,
    runner: &mut dyn TixShadowRunner,
    now_ms: i64,
) -> CiResult<String> {
    let data = open_private_read(trust_path, 65_535)?;
    let record_text = std::str::from_utf8(&data)
        .map_err(|_| CiOpsError::new("refused", "trust record is not valid UTF-8"))?;
    let record: Value = serde_json::from_str(record_text)?;
    let admitted = record
        .get("admitted_at_ms")
        .and_then(Value::as_i64)
        .ok_or_else(|| CiOpsError::new("refused", "trust record missing admitted_at_ms"))?;
    if admitted > now_ms {
        return Err(CiOpsError::new("refused", "trust admitted_at_ms in future"));
    }
    let project = pin["project"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "pin missing project"))?;
    let ticket = pin["ticket"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "pin missing ticket"))?;
    let request_id = pin["request_id"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "pin missing request_id"))?;
    let run_id = pin["run_id"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "pin missing run_id"))?;
    let check_id = pin["check_id"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "pin missing check_id"))?;
    let parent = trust_path
        .parent()
        .ok_or_else(|| CiOpsError::new("refused", "trust path has no parent"))?;

    let tmp = tempfile::tempdir_in(parent)?;
    let copy_path = tmp.path().join("assignment.json");
    fs::write(&copy_path, &data)?;
    let verify_args = vec![
        "verify".to_owned(),
        ticket.to_owned(),
        request_id.to_owned(),
        run_id.to_owned(),
        "--trust".to_owned(),
        copy_path.to_string_lossy().into_owned(),
    ];
    let result = runner.run_ci_json(project, &verify_args, parent)?;
    drop(tmp);

    if result.get("verification").and_then(Value::as_str) != Some("signature_and_assignment") {
        return Err(CiOpsError::new("refused", "verification mode mismatch"));
    }
    let run = result
        .get("run")
        .ok_or_else(|| CiOpsError::new("refused", "missing verified run"))?;
    for key in [
        "project",
        "ticket",
        "revision",
        "repository",
        "head",
        "tree",
        "request_id",
        "run_id",
    ] {
        if run.get(key) != pin.get(key) {
            return Err(CiOpsError::new(
                "refused",
                format!("verified run {key} mismatch"),
            ));
        }
    }
    if run
        .get("check")
        .and_then(|c| c.get("kind"))
        .and_then(Value::as_str)
        != Some("command")
        || run
            .get("check")
            .and_then(|c| c.get("check_id"))
            .and_then(Value::as_str)
            != Some(check_id)
    {
        return Err(CiOpsError::new("refused", "verified run check mismatch"));
    }
    let outcome = run
        .get("result_code")
        .and_then(Value::as_str)
        .filter(|s| matches!(*s, "passed" | "failed"))
        .ok_or_else(|| CiOpsError::new("refused", "invalid verified result_code"))?;
    if run
        .get("archive")
        .and_then(|a| a.get("complete"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err(CiOpsError::new("refused", "verified archive incomplete"));
    }
    let sig = run.get("signal");
    if sig.is_none() || sig == Some(&Value::Null) {
        let code = run
            .get("exit_code")
            .and_then(Value::as_i64)
            .ok_or_else(|| CiOpsError::new("refused", "missing integer exit_code"))?;
        if (code == 0) != (outcome == "passed") {
            return Err(CiOpsError::new("refused", "exit_code/outcome mismatch"));
        }
    } else if outcome != "failed"
        || run.get("exit_code") != Some(&Value::Null)
        || sig.and_then(Value::as_str).is_none_or(|s| s.is_empty())
    {
        return Err(CiOpsError::new("refused", "signal/outcome mismatch"));
    }

    let inspect_run_args = vec![
        "inspect".to_owned(),
        ticket.to_owned(),
        request_id.to_owned(),
        run_id.to_owned(),
    ];
    let server = runner.run_ci_json(project, &inspect_run_args, parent)?;
    if server.get("run") != Some(run)
        || server.get("verified_outcome").and_then(Value::as_str) != Some(outcome)
        || server
            .get("archive_key_version")
            .and_then(Value::as_i64)
            .is_none_or(|v| v <= 0)
    {
        return Err(CiOpsError::new("refused", "server run metadata mismatch"));
    }

    let logs_args = vec![
        "logs".to_owned(),
        ticket.to_owned(),
        request_id.to_owned(),
        run_id.to_owned(),
        "--raw".to_owned(),
    ];
    let _ = runner.run_ci_logs_raw(project, &logs_args, parent)?;

    let dispatch_args = vec![
        "inspect".to_owned(),
        ticket.to_owned(),
        request_id.to_owned(),
    ];
    let dispatch_resp = runner.run_ci_json(project, &dispatch_args, parent)?;
    let dispatch = dispatch_resp
        .get("dispatch")
        .ok_or_else(|| CiOpsError::new("refused", "missing dispatch"))?;
    let dstate = dispatch.get("state").and_then(Value::as_str).unwrap_or("");
    if !matches!(dstate, "passed" | "blocked" | "waiting_for_listener") {
        return Err(CiOpsError::new("refused", "invalid dispatch state"));
    }
    let checks = dispatch
        .get("checks")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("refused", "missing dispatch checks"))?;
    let selected: Vec<&Value> = checks
        .iter()
        .filter(|r| r.get("check_id").and_then(Value::as_str) == Some(check_id))
        .collect();
    if selected.len() != 1 {
        return Err(CiOpsError::new("refused", "dispatch check missing"));
    }
    let row = selected[0];
    let retry_ok = match row.get("retry_authorized") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => true,
        Some(Value::Number(n)) => n.as_i64() == Some(0),
        _ => false,
    };
    if row.get("state").and_then(Value::as_str) != Some(outcome)
        || row.get("run_id").and_then(Value::as_str) != Some(run_id)
        || row.get("attempt") != run.get("attempt")
        || !retry_ok
    {
        return Err(CiOpsError::new("refused", "dispatch check state mismatch"));
    }

    let after_bytes = open_private_read(trust_path, 65_535)?;
    let after_text = std::str::from_utf8(&after_bytes)
        .map_err(|_| CiOpsError::new("refused", "trust record changed to invalid UTF-8"))?;
    let after_record: Value = serde_json::from_str(after_text)?;
    if after_record != record {
        return Err(CiOpsError::new(
            "refused",
            "trust record modified during verification",
        ));
    }
    Ok(outcome.to_owned())
}

/// Independently inspect a pool request and verify every check receipt and log archive.
pub fn verify_pool(
    pool: &Value,
    trust_dir: &Path,
    runner: &mut dyn TixShadowRunner,
    now_ms: i64,
) -> CiResult<Value> {
    let project = pool
        .get("project")
        .and_then(Value::as_str)
        .filter(|s| is_safe_ci_id(s))
        .ok_or_else(|| CiOpsError::new("refused", "invalid pool project"))?;
    let ticket = pool
        .get("ticket")
        .and_then(Value::as_str)
        .filter(|s| is_safe_ci_id(s))
        .ok_or_else(|| CiOpsError::new("refused", "invalid pool ticket"))?;
    let request_id = pool
        .get("request_id")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_hex(s))
        .ok_or_else(|| CiOpsError::new("refused", "invalid pool request_id"))?;
    let pool_id = pool
        .get("pool_id")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "missing pool_id"))?;
    let pool_checks = pool
        .get("checks")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("refused", "missing pool checks"))?;

    let inspect_args = vec![
        "inspect".to_owned(),
        ticket.to_owned(),
        request_id.to_owned(),
    ];
    let inspected = runner.run_ci_json(project, &inspect_args, trust_dir)?;
    let req = inspected
        .get("request")
        .ok_or_else(|| CiOpsError::new("refused", "inspect missing request"))?;
    let dispatch = inspected
        .get("dispatch")
        .ok_or_else(|| CiOpsError::new("refused", "inspect missing dispatch"))?;
    for key in ["project", "ticket", "revision", "request_id", "plan_sha256"] {
        if req.get(key) != pool.get(key) {
            return Err(CiOpsError::new(
                "refused",
                format!("inspected request {key} mismatch"),
            ));
        }
    }
    let dstate = dispatch.get("state").and_then(Value::as_str).unwrap_or("");
    if dstate == "superseded" || dispatch.get("superseded_at").is_some() {
        return Err(CiOpsError::new("refused", "pool dispatch is superseded"));
    }
    if !matches!(dstate, "passed" | "blocked") {
        return Err(CiOpsError::new("refused", "non-terminal dispatch state"));
    }
    let dchecks = dispatch
        .get("checks")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("refused", "missing dispatch checks"))?;
    let mut by_id = serde_json::Map::new();
    for row in dchecks {
        let cid = row
            .get("check_id")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "dispatch check missing check_id"))?;
        if by_id.insert(cid.to_owned(), row.clone()).is_some() {
            return Err(CiOpsError::new("refused", "duplicate dispatch check_id"));
        }
    }
    let expected_ids: BTreeSet<&str> = pool_checks.iter().filter_map(Value::as_str).collect();
    let actual_ids: BTreeSet<&str> = by_id.keys().map(String::as_str).collect();
    if actual_ids != expected_ids {
        return Err(CiOpsError::new("refused", "pool checks mismatch dispatch"));
    }

    let mut checks_out = Map::new();
    for cid in pool_checks.iter().filter_map(Value::as_str) {
        let row = &by_id[cid];
        let state = row.get("state").and_then(Value::as_str).unwrap_or("");
        if !matches!(state, "passed" | "failed")
            || row.get("retry_authorized").and_then(Value::as_i64) != Some(0)
        {
            return Err(CiOpsError::new(
                "refused",
                "check not terminal or retry authorized",
            ));
        }
        let req_flag = match row.get("required") {
            None => 1,
            Some(v) => v
                .as_i64()
                .filter(|n| matches!(*n, 0 | 1))
                .ok_or_else(|| CiOpsError::new("refused", "invalid required flag"))?,
        };
        let run_id = row
            .get("run_id")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "missing run_id"))?;
        let trust_path = trust_dir.join(format!("{run_id}.json"));
        let attempt_pin = json!({
            "project": req["project"],
            "ticket": req["ticket"],
            "revision": req["revision"],
            "repository": req["repository"],
            "head": req["head"],
            "tree": req["tree"],
            "request_id": req["request_id"],
            "run_id": run_id,
            "check_id": cid,
        });
        let outcome = verify_attempt(&attempt_pin, &trust_path, runner, now_ms)?;
        if outcome != state {
            return Err(CiOpsError::new("refused", "verified outcome mismatch"));
        }
        checks_out.insert(
            cid.to_owned(),
            json!({
                "state": outcome,
                "archive_complete": true,
                "retry_authorized": 0,
                "required": req_flag != 0,
            }),
        );
    }

    Ok(json!({
        "pool_id": pool_id,
        "request_id": req["request_id"],
        "repository": req["repository"],
        "head": req["head"],
        "tree": req["tree"],
        "dispatch_state": dstate,
        "checks": Value::Object(checks_out),
    }))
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
