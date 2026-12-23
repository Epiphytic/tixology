use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_identity::evidence::checks::{self, Check, Devcontainer, Outcome, Verdict};

use super::{Context, Decimal, Output, git};
use crate::{
    Method, Request, ci_commands::Trust, ci_sign::private_operator_file, failure, validate_id,
};

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Policy {
    profile_required: bool,
    request: Option<checks::Request>,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Approval {
    plan_sha256: String,
    policy_sha256: String,
    #[serde(deserialize_with = "unique_runs")]
    runs: BTreeMap<String, Trust>,
}

fn unique_runs<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, Trust>, D::Error> {
    struct Runs;

    impl<'de> Visitor<'de> for Runs {
        type Value = BTreeMap<String, Trust>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("one trusted assignment per unique run ID")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut input: M) -> Result<Self::Value, M::Error> {
            let mut runs = BTreeMap::new();
            while let Some((id, assignment)) = input.next_entry()? {
                if runs.insert(id, assignment).is_some() {
                    return Err(serde::de::Error::custom("duplicate trusted run ID"));
                }
            }
            Ok(runs)
        }
    }

    deserializer.deserialize_map(Runs)
}

pub(super) struct Gate<'a> {
    route: String,
    policy: Policy,
    profiled: Option<Profiled<'a>>,
}

struct Profiled<'a> {
    trust_path: &'a Path,
    trust: Approval,
    dispatch: String,
    selected: BTreeMap<String, (String, i32)>,
    required: BTreeSet<String>,
}

fn refused() -> crate::CliError {
    failure("conditional merge requires current verified exact-head CI and PR review evidence")
}

fn get(query: &impl Fn(Request) -> Output<Value>, route: String) -> Output<Value> {
    query(Request::new(Method::GET, route, None))
}

fn policy(query: &impl Fn(Request) -> Output<Value>, route: &str) -> Output<Policy> {
    serde_json::from_value(get(query, route.into())?).map_err(|_| refused())
}

fn approval(path: &Path) -> Output<Approval> {
    let mut bytes = Vec::new();
    private_operator_file(path)
        .map_err(|_| refused())?
        .take(256 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refused())?;
    if bytes.len() > 256 * 1024 {
        return Err(refused());
    }
    serde_json::from_slice(&bytes).map_err(|_| refused())
}

fn digest(value: &[u8]) -> String {
    format!("{:x}", Sha256::digest(value))
}

fn exact_opus(harness: &str, model: &str) -> bool {
    // Neon remains unavailable until its effective native identity is established.
    harness == "claude-code"
        && model.strip_prefix("claude-opus-").is_some_and(|suffix| {
            let mut components = suffix.split('-');
            components.clone().count() >= 2
                && components
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

fn required_checks(
    request: &checks::Request,
    plan: &Value,
    pr: i32,
    base: &str,
    diff: &str,
) -> Output<BTreeSet<String>> {
    let planned: Vec<Check> =
        serde_json::from_value(plan["checks"].clone()).map_err(|_| refused())?;
    let optional: BTreeSet<String> = match plan.get("optional_checks") {
        Some(value) => serde_json::from_value(value.clone()).map_err(|_| refused())?,
        None => BTreeSet::new(),
    };
    if planned.is_empty()
        || planned.len() > 32
        || planned.iter().map(Check::id).collect::<BTreeSet<_>>().len() != planned.len()
        || optional
            .iter()
            .any(|id| !planned.iter().any(|check| check.id() == id))
        || !request.checks.iter().all(|check| planned.contains(check))
    {
        return Err(refused());
    }
    let mut names = BTreeSet::new();
    let mut reviews = 0;
    for check in planned
        .iter()
        .filter(|check| !optional.contains(check.id()))
    {
        if !request.checks.contains(check) {
            return Err(refused());
        }
        if let Check::PrReview {
            pr: number,
            base: reviewed_base,
            diff_sha256,
            harness,
            model,
            ..
        } = check
        {
            let accounts = &plan["review_accounts"][check.id()];
            let author = accounts["author"]
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or_else(refused)?;
            let reviewer = accounts["reviewer"]
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or_else(refused)?;
            if *number != pr
                || reviewed_base != base
                || diff_sha256 != diff
                || !exact_opus(harness, model)
                || author.eq_ignore_ascii_case(reviewer)
            {
                return Err(refused());
            }
            reviews += 1;
        }
        names.insert(check.id().to_owned());
    }
    if reviews == 0 {
        return Err(refused());
    }
    Ok(names)
}

fn selected_runs(
    status: &Value,
    names: &BTreeSet<String>,
) -> Output<BTreeMap<String, (String, i32)>> {
    if status["state"] != "passed" {
        return Err(refused());
    }
    let mut selected = BTreeMap::new();
    let mut checks = BTreeSet::new();
    let mut runs = BTreeSet::new();
    for check in status["checks"].as_array().ok_or_else(refused)? {
        let id = check["check_id"].as_str().ok_or_else(refused)?;
        let required = match check["required"].as_i64() {
            Some(1) => true,
            Some(0) => false,
            _ => check["required"].as_bool().ok_or_else(refused)?,
        };
        if !checks.insert(id) || required != names.contains(id) {
            return Err(refused());
        }
        if required {
            if check["state"] != "passed" {
                return Err(refused());
            }
            let run = check["run_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or_else(refused)?;
            validate_id(run).map_err(|_| refused())?;
            let attempt = check["attempt"]
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or_else(refused)?;
            if !runs.insert(run) {
                return Err(refused());
            }
            selected.insert(id.into(), (run.into(), attempt));
        }
    }
    if selected.len() != names.len() {
        return Err(refused());
    }
    Ok(selected)
}

/// Fetch every page through the authenticated archive endpoint. The server
/// rechecks each page against the retained manifest pinned by the receipt.
fn require_archive(
    query: &impl Fn(Request) -> Output<Value>,
    route: &str,
    review: bool,
) -> Output<()> {
    const MAX_CHUNKS: u64 = 8192;
    const LIMIT: u64 = 4;
    let mut offset = 0;
    loop {
        let page = get(query, format!("{route}/logs?after={offset}&limit={LIMIT}"))?;
        let chunks = page["chunks"].as_array().ok_or_else(refused)?;
        if page["complete"] != true
            || chunks.len() as u64 > LIMIT
            || offset + chunks.len() as u64 > MAX_CHUNKS
        {
            return Err(refused());
        }
        for (index, chunk) in chunks.iter().enumerate() {
            let valid_data = chunk["data"]
                .as_str()
                .and_then(|data| STANDARD.decode(data).ok())
                .is_some_and(|bytes| (1..=64 * 1024).contains(&bytes.len()));
            if chunk["position"].as_u64() != Some(offset + index as u64)
                || !matches!(
                    chunk["stream"].as_str(),
                    Some("stdout" | "stderr" | "tool" | "diagnostic")
                )
                || !valid_data
            {
                return Err(refused());
            }
        }
        match page.get("next_cursor") {
            Some(Value::Null) if !review || offset + chunks.len() as u64 > 0 => return Ok(()),
            Some(next)
                if !chunks.is_empty() && next.as_u64() == Some(offset + chunks.len() as u64) =>
            {
                offset += chunks.len() as u64;
                if offset >= MAX_CHUNKS {
                    return Err(refused());
                }
            }
            _ => return Err(refused()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify<'a>(
    query: &impl Fn(Request) -> Output<Value>,
    project: &str,
    ticket: &str,
    pr: &Decimal,
    context: &Context,
    tree: &str,
    repo: &Path,
    trust_path: Option<&'a Path>,
) -> Output<Gate<'a>> {
    let route = format!("/tasks/{ticket}/ci/requests/merge-policy");
    let policy = policy(query, &route)?;
    let mut gate = Gate {
        route,
        policy,
        profiled: None,
    };
    if !gate.policy.profile_required {
        if trust_path.is_some() {
            return Err(refused());
        }
        return Ok(gate);
    }
    let trust_path = trust_path.ok_or_else(refused)?;
    let trust = approval(trust_path)?;
    let request = gate.policy.request.as_ref().ok_or_else(refused)?;
    let request_digest = request.digest().map_err(|_| refused())?;
    let repository = format!(
        "{}/{}",
        context.integration_target.owner, context.integration_target.repository
    );
    if request.project != project
        || request.ticket != ticket
        || i64::from(request.revision) != context.work_revision
        || request.head != context.head
        || request.tree != tree
        || !request.repository.eq_ignore_ascii_case(&repository)
        || request.plan_sha256 != trust.plan_sha256
        || request.policy_sha256 != trust.policy_sha256
    {
        return Err(refused());
    }
    validate_id(&request.request_id).map_err(|_| refused())?;
    let request_route = format!("/tasks/{ticket}/ci/requests/{}", request.request_id);
    let mut plan = get(query, format!("{request_route}/plan"))?;
    plan.sort_all_objects();
    let execution = plan["execution"].as_object().ok_or_else(refused)?;
    let devcontainer: Devcontainer =
        serde_json::from_value(execution.get("devcontainer").cloned().ok_or_else(refused)?)
            .map_err(|_| refused())?;
    if digest(&serde_json::to_vec(&plan).map_err(|_| refused())?) != request.plan_sha256
        || plan["policy_sha256"] != request.policy_sha256
        || plan["repository"] != request.repository
        || plan["head"] != request.head
        || plan["tree"] != request.tree
    {
        return Err(refused());
    }
    let diff = git::LocalGit::open(repo)
        .and_then(|local| local.reviewed_diff_sha256(&context.base, &context.head))
        .map_err(|_| refused())?;
    let pr = pr.as_str().parse::<i32>().map_err(|_| refused())?;
    let required = required_checks(request, &plan, pr, &context.base, &diff)?;
    let dispatch = format!("{request_route}/dispatch");
    let selected = selected_runs(&get(query, dispatch.clone())?, &required)?;
    if selected.len() != trust.runs.len() {
        return Err(refused());
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| refused())?
        .as_millis();
    for (check_id, (run_id, attempt)) in &selected {
        let trusted = trust.runs.get(run_id).ok_or_else(refused)?;
        if &trusted.check_id != check_id
            || trusted.attempt != *attempt
            || u128::from(trusted.admitted_at_ms) > now_ms
            || execution.get("error_tail_limit").and_then(Value::as_u64)
                != Some(trusted.error_tail_limit as u64)
        {
            return Err(refused());
        }
        let receipt_route = format!("{request_route}/runs/{run_id}");
        let receipt = get(query, receipt_route.clone())?;
        if receipt["run_id"] != *run_id
            || receipt["check_id"] != *check_id
            || receipt["attempt"] != *attempt
            || receipt["verified_outcome"] != "passed"
            || !receipt["archive_key_version"]
                .as_u64()
                .is_some_and(|version| (1..=u64::from(u32::MAX)).contains(&version))
        {
            return Err(refused());
        }
        let envelope = serde_json::to_vec(&receipt["envelope"]).map_err(|_| refused())?;
        let verified = trusted.authenticate(request, run_id, &envelope)?;
        let run = verified.run();
        if run.request_sha256 != request_digest
            || run.result_code != Outcome::Passed
            || run.exit_code != Some(0)
            || run.signal.is_some()
            || !run.archive.complete
            || receipt["archive_name"] != run.archive.manifest
            || receipt["archive_sha256"] != run.archive.sha256
            || execution["image"] != run.image
            || run.devcontainer != devcontainer
        {
            return Err(refused());
        }
        if matches!(run.check, Check::PrReview { .. })
            && (!trusted.independent_reviewer
                || !run.review.as_ref().is_some_and(|review| {
                    review.verdict == Verdict::Approved
                        && review.blocking == 0
                        && review.observed.is_some()
                }))
        {
            return Err(refused());
        }
        require_archive(
            query,
            &receipt_route,
            matches!(run.check, Check::PrReview { .. }),
        )?;
    }
    gate.profiled = Some(Profiled {
        trust_path,
        trust,
        dispatch,
        selected,
        required,
    });
    Ok(gate)
}

impl Gate<'_> {
    pub(super) fn profiled(&self) -> bool {
        self.profiled.is_some()
    }

    pub(super) fn recheck(&self, query: &impl Fn(Request) -> Output<Value>) -> Output<()> {
        if let Some(current) = &self.profiled
            && (approval(current.trust_path)? != current.trust
                || selected_runs(&get(query, current.dispatch.clone())?, &current.required)?
                    != current.selected)
        {
            return Err(refused());
        }
        if policy(query, &self.route)? != self.policy {
            return Err(refused());
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_an_exact_required_review_pins_a_profiled_merge() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../../../docs/checks/examples.json")).unwrap();
        let request: checks::Request = serde_json::from_value(fixture["request"].clone()).unwrap();
        let mut plan = json!({"checks":request.checks,"review_accounts":{
            "review":{"author":"github/1","reviewer":"github/2"}
        }});
        let base = "b".repeat(40);
        let diff = "1".repeat(64);
        assert!(required_checks(&request, &plan, 7, &base, &diff).is_ok());
        assert!(required_checks(&request, &plan, 8, &base, &diff).is_err());
        assert!(required_checks(&request, &plan, 7, &"f".repeat(40), &diff).is_err());
        assert!(required_checks(&request, &plan, 7, &base, &"f".repeat(64)).is_err());
        let mut neon_request = request.clone();
        let neon = neon_request.checks.last_mut().unwrap();
        if let Check::PrReview { harness, model, .. } = neon {
            *harness = "antigravity".into();
            *model = "neon".into();
        }
        let mut neon_plan = plan.clone();
        neon_plan["checks"] = json!(neon_request.checks);
        assert!(required_checks(&neon_request, &neon_plan, 7, &base, &diff).is_err());
        plan["optional_checks"] = json!(["review"]);
        assert!(required_checks(&request, &plan, 7, &base, &diff).is_err());
        plan["optional_checks"] = json!([]);
        plan["review_accounts"]["review"]["reviewer"] = json!("GITHUB/1");
        assert!(required_checks(&request, &plan, 7, &base, &diff).is_err());
    }

    #[test]
    fn archive_must_be_complete_and_cover_each_ordered_chunk() {
        use std::cell::Cell;
        let count = Cell::new(0);
        let first = json!({"complete":true,"next_cursor":1,"chunks":[
            {"position":0,"stream":"stdout","data":"eA=="}
        ]});
        let second = json!({"complete":true,"next_cursor":null,"chunks":[
            {"position":1,"stream":"diagnostic","data":"eQ=="}
        ]});
        assert!(
            require_archive(
                &|_| {
                    let page = count.get();
                    count.set(page + 1);
                    Ok(if page == 0 {
                        first.clone()
                    } else {
                        second.clone()
                    })
                },
                "/fixture",
                true
            )
            .is_ok()
        );
        assert_eq!(count.get(), 2);
        for invalid in [
            json!({"complete":false,"next_cursor":null,"chunks":[]}),
            json!({"complete":true,"next_cursor":null,"chunks":[]}),
            json!({"complete":true,"next_cursor":1,"chunks":[]}),
            json!({"complete":true,"next_cursor":null,"chunks":[{"position":1,"stream":"stdout","data":"eA=="}]}),
        ] {
            assert!(require_archive(&|_| Ok(invalid.clone()), "/fixture", true).is_err());
        }
    }

    #[test]
    fn current_dispatch_must_supply_one_verified_candidate_for_each_required_check() {
        let status = json!({"state":"passed","checks":[
            {"required":1,"state":"passed","run_id":"run-1","attempt":1,"check_id":"unit"},
            {"required":1,"state":"passed","run_id":"run-2","attempt":2,"check_id":"review"},
        ]});
        let required = BTreeSet::from(["unit".into(), "review".into()]);
        assert!(selected_runs(&status, &required).is_ok());
        for state in ["cancelled", "expired", "failed"] {
            let mut rejected = status.clone();
            rejected["checks"][1]["state"] = json!(state);
            assert!(selected_runs(&rejected, &required).is_err());
        }
        let mut conflict = status;
        conflict["checks"][1]["run_id"] = json!("run-1");
        assert!(selected_runs(&conflict, &required).is_err());
    }
    #[test]
    fn operator_trust_rejects_conflicting_entries_for_the_same_run() {
        let run = json!({
            "check_id":"review","request_sha256":"r","attempt":1,"listener_key":"k","generation":1,
            "image":"sha256:i","devcontainer":{"repository":"o/r","commit":"c","version":"v","platform":"p"},
            "issued_at_ms":1,"expires_at_ms":3,"admitted_at_ms":2,
            "independent_reviewer":true,"error_tail_limit":10
        });
        let trust = format!(r#"{{"plan_sha256":"p","policy_sha256":"q","runs":{{"id":{run}}}}}"#);
        assert!(serde_json::from_str::<Approval>(&trust).is_ok());
        let duplicate = format!(
            r#"{{"plan_sha256":"p","policy_sha256":"q","runs":{{"id":{run},"id":{run}}}}}"#
        );
        assert!(serde_json::from_str::<Approval>(&duplicate).is_err());
    }

    #[derive(Clone, Copy)]
    enum Changed {
        TrustFile,
        SelectedRun,
        Policy,
    }

    fn reject_changed_snapshot(change: Changed) {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let trust_path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("operator.json");
        let mut trust_data = json!({"plan_sha256":"plan","policy_sha256":"policy","runs":{}});
        std::fs::write(&trust_path, trust_data.to_string()).unwrap();
        std::fs::set_permissions(&trust_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let fixture: Value =
            serde_json::from_str(include_str!("../../../../../docs/checks/examples.json")).unwrap();
        let mut policy_reply = json!({"profile_required":true,"request":fixture["request"]});
        let mut dispatch_reply = json!({"state":"passed","checks":[
            {"required":1,"state":"passed","run_id":"run-1","attempt":1,"check_id":"review"}
        ]});
        let policy_route = "/fixture/requests/merge-policy";
        let dispatch_route = "/fixture/requests/req-1/dispatch";
        let mock_query = |request: Request, policy: &Value, dispatch: &Value| {
            assert!(matches!(request.method, Method::GET));
            match request.route.as_str() {
                route if route == policy_route => Ok(policy.clone()),
                route if route == dispatch_route => Ok(dispatch.clone()),
                route => panic!("unexpected query {route}"),
            }
        };
        let initial = |request| mock_query(request, &policy_reply, &dispatch_reply);
        let required = BTreeSet::from(["review".into()]);
        let gate = Gate {
            route: policy_route.into(),
            policy: policy(&initial, policy_route).unwrap(),
            profiled: Some(Profiled {
                trust_path: &trust_path,
                trust: approval(&trust_path).unwrap(),
                dispatch: dispatch_route.into(),
                selected: selected_runs(&get(&initial, dispatch_route.into()).unwrap(), &required)
                    .unwrap(),
                required,
            }),
        };
        assert!(gate.recheck(&initial).is_ok());
        match change {
            Changed::TrustFile => {
                trust_data["policy_sha256"] = json!("replaced");
                std::fs::write(&trust_path, trust_data.to_string()).unwrap();
            }
            Changed::SelectedRun => {
                dispatch_reply["checks"][0]["attempt"] = json!(2);
                dispatch_reply["checks"][0]["run_id"] = json!("run-2");
            }
            Changed::Policy => policy_reply["request"]["policy_sha256"] = json!("replaced"),
        }
        assert!(
            gate.recheck(&|request| mock_query(request, &policy_reply, &dispatch_reply))
                .is_err()
        );
    }

    #[test]
    fn ci_recheck_rejects_changed_trust_file() {
        reject_changed_snapshot(Changed::TrustFile);
    }

    #[test]
    fn ci_recheck_rejects_changed_selected_run() {
        reject_changed_snapshot(Changed::SelectedRun);
    }

    #[test]
    fn ci_recheck_rejects_changed_policy() {
        reject_changed_snapshot(Changed::Policy);
    }
}
