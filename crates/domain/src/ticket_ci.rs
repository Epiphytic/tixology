mod dispatch;
pub mod read;
pub mod receipt;
pub mod upload;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_identity::evidence::checks::{Check, Devcontainer};

use crate::{
    Failure, Operation, Reply, Value,
    actions::canonical_json,
    authority::{READ, WRITE, validate_principal},
    forest::{not_found, tree},
    json,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    repository: String,
    head: String,
    tree: String,
    policy_sha256: String,
    execution_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution: Option<Execution>,
    checks: Vec<Check>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    optional_checks: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    review_accounts: BTreeMap<String, ReviewAccounts>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReviewAccounts {
    author: String,
    reviewer: String,
}

impl ReviewAccounts {
    fn valid(&self) -> bool {
        identifier(&self.author)
            && identifier(&self.reviewer)
            && !self.author.eq_ignore_ascii_case(&self.reviewer)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    approval: String,
    devcontainer: Devcontainer,
    image: String,
    error_tail_limit: u8,
}

impl Execution {
    fn valid(&self) -> bool {
        hex(&self.approval, 64)
            && identifier(&self.devcontainer.repository)
            && hex(&self.devcontainer.commit, 40)
            && identifier(&self.devcontainer.version)
            && identifier(&self.devcontainer.platform)
            && self
                .image
                .strip_prefix("sha256:")
                .is_some_and(|h| hex(h, 64))
            && self.error_tail_limit <= 20
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    revision: i32,
    plan_sha256: String,
    check_ids: Vec<String>,
    operation_key: Option<String>,
}

fn identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"./_-".contains(&byte))
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn unique_ids<'a>(ids: impl IntoIterator<Item = &'a str>) -> bool {
    let mut seen = BTreeSet::new();
    ids.into_iter().all(|id| identifier(id) && seen.insert(id)) && (1..=32).contains(&seen.len())
}

fn digest(document: &str) -> String {
    format!("{:x}", Sha256::digest(document))
}

fn document(row: &Value) -> Result<Value, Failure> {
    serde_json::from_str(row["document"].as_str().ok_or_else(Failure::internal)?)
        .map_err(|_| Failure::internal())
}

fn conflict() -> Failure {
    Failure::new(409, "CI request conflicts with the current binding")
}

fn page(route: &str, default: i64, maximum: i64) -> Result<(i64, i64), Failure> {
    let Some((_, query)) = route.split_once('?') else {
        return Ok((0, default));
    };
    let mut fields = BTreeMap::new();
    for item in query.split('&') {
        let (key, value) = item
            .split_once('=')
            .ok_or_else(|| Failure::bad_request("invalid CI page"))?;
        if !matches!(key, "after" | "limit") || fields.insert(key, value).is_some() {
            return Err(Failure::bad_request("invalid CI page"));
        }
    }
    let parse = |key, default, range: std::ops::RangeInclusive<i64>| {
        fields
            .get(key)
            .map_or(Some(default), |value| value.parse::<i64>().ok())
            .filter(|value| range.contains(value))
            .ok_or_else(|| Failure::bad_request("invalid CI page"))
    };
    Ok((
        parse("after", 0, 0..=i64::MAX)?,
        parse("limit", default, 1..=maximum)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CiPlanDelegationGrant {
    principal: String,
    repository: String,
    allowed_check_kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CiPlanDelegationRevoke {
    principal: String,
    #[serde(default)]
    repository: Option<String>,
}

impl Operation<'_> {
    pub(super) fn grant_ci_plan_delegation(&self) -> Result<Value, Failure> {
        if self.req.principal != self.req.operator {
            return Err(Failure::forbidden());
        }
        let input: CiPlanDelegationGrant = self.parse()?;
        validate_principal(&input.principal)?;
        if input.principal == self.req.operator
            || !identifier(&input.repository)
            || input.allowed_check_kind != "pr_review"
        {
            return Err(Failure::bad_request("invalid CI plan delegation"));
        }
        self.consume_event()?;
        let repo = input.repository.to_ascii_lowercase();
        self.query(
            "INSERT INTO ticket_ci_plan_delegations(principal,repository,allowed_check_kind,granted_by,granted_at,revoked_at)
             VALUES (?1,?2,?3,?4,?5,NULL)
             ON CONFLICT(principal,repository) DO UPDATE SET
                 allowed_check_kind=excluded.allowed_check_kind,
                 granted_by=excluded.granted_by,
                 granted_at=excluded.granted_at,
                 revoked_at=NULL",
            &[
                json!(input.principal),
                json!(repo),
                json!(input.allowed_check_kind),
                json!(self.req.principal),
                json!(self.req.now),
            ],
        )?;
        Ok(json!({
            "principal": input.principal,
            "repository": repo,
            "allowed_check_kind": input.allowed_check_kind,
            "granted_at": self.req.now,
        }))
    }

    pub(super) fn revoke_ci_plan_delegation(&self) -> Result<Value, Failure> {
        if self.req.principal != self.req.operator {
            return Err(Failure::forbidden());
        }
        let input: CiPlanDelegationRevoke = self.parse()?;
        validate_principal(&input.principal)?;
        if let Some(repo) = &input.repository
            && !identifier(repo)
        {
            return Err(Failure::bad_request(
                "invalid CI plan delegation repository",
            ));
        }
        self.consume_event()?;
        if let Some(repo) = input.repository {
            let repo_lower = repo.to_ascii_lowercase();
            self.query(
                "UPDATE ticket_ci_plan_delegations SET revoked_at=?3
                 WHERE principal=?1 AND repository=?2 AND revoked_at IS NULL",
                &[
                    json!(input.principal),
                    json!(repo_lower),
                    json!(self.req.now),
                ],
            )?;
            Ok(json!({
                "principal": input.principal,
                "repository": repo_lower,
                "revoked_at": self.req.now,
            }))
        } else {
            self.query(
                "UPDATE ticket_ci_plan_delegations SET revoked_at=?2 WHERE principal=?1 AND revoked_at IS NULL",
                &[json!(input.principal), json!(self.req.now)],
            )?;
            Ok(json!({
                "principal": input.principal,
                "revoked_at": self.req.now,
            }))
        }
    }

    pub(super) fn list_ci_plan_delegations(&self) -> Result<Value, Failure> {
        let rows = if self.req.principal == self.req.operator {
            self.query(
                "SELECT principal,repository,allowed_check_kind,granted_by,granted_at
                 FROM ticket_ci_plan_delegations WHERE revoked_at IS NULL ORDER BY principal,repository",
                &[],
            )?
        } else {
            self.query(
                "SELECT principal,repository,allowed_check_kind,granted_by,granted_at
                 FROM ticket_ci_plan_delegations WHERE principal=?1 AND revoked_at IS NULL ORDER BY repository",
                &[json!(self.req.principal)],
            )?
        };
        Ok(json!({ "delegations": rows }))
    }

    pub(super) fn approve_ci_plan(&self) -> Result<Value, Failure> {
        let is_operator = self.req.principal == self.req.operator;
        if !is_operator {
            // Fast-fail principals with zero active delegations before parsing full body.
            let any = self.query(
                "SELECT 1 FROM ticket_ci_plan_delegations WHERE principal=?1 AND revoked_at IS NULL LIMIT 1",
                &[json!(self.req.principal)],
            )?;
            if any.is_empty() {
                return Err(Failure::forbidden());
            }
        }
        let plan: Plan = self.parse()?;
        if !identifier(&plan.repository)
            || !hex(&plan.head, 40)
            || !hex(&plan.tree, 40)
            || !hex(&plan.policy_sha256, 64)
            || !hex(&plan.execution_sha256, 64)
            || !unique_ids(plan.checks.iter().map(Check::id))
            || !plan.checks.iter().all(Check::valid)
            || !plan.review_accounts.iter().all(|(id, accounts)| {
                accounts.valid()
                    && plan.checks.iter().any(
                        |check| matches!(check, Check::PrReview { check_id, .. } if check_id == id),
                    )
            })
            || (!plan.optional_checks.is_empty()
                && (!unique_ids(plan.optional_checks.iter().map(String::as_str))
                    || !plan
                        .optional_checks
                        .iter()
                        .all(|id| plan.checks.iter().any(|check| check.id() == id))))
        {
            return Err(Failure::bad_request("invalid CI plan"));
        }
        if let Some(execution) = &plan.execution
            && !execution.valid()
        {
            return Err(Failure::bad_request("invalid CI execution profile"));
        }
        if plan.execution.is_some() && plan.optional_checks.len() == plan.checks.len() {
            return Err(Failure::bad_request(
                "profiled CI plans must include at least one required check",
            ));
        }
        if !is_operator {
            let repo_lower = plan.repository.to_ascii_lowercase();
            let row = self
                .query(
                    "SELECT repository,allowed_check_kind FROM ticket_ci_plan_delegations
                     WHERE principal=?1 AND repository=?2 AND revoked_at IS NULL",
                    &[json!(self.req.principal), json!(repo_lower)],
                )?
                .pop()
                .ok_or_else(Failure::forbidden)?;
            let delegated_repo = row["repository"].as_str().ok_or_else(Failure::internal)?;
            let allowed_check_kind = row["allowed_check_kind"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            let caller_bytes = tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                &self.req.principal,
            )
            .ok();
            let matches_caller = |candidate: &str| {
                candidate.eq_ignore_ascii_case(&self.req.principal)
                    || (caller_bytes.is_some()
                        && tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                            candidate,
                        )
                        .ok()
                            == caller_bytes)
            };
            let self_review = plan
                .review_accounts
                .values()
                .any(|accounts| matches_caller(&accounts.reviewer))
                || plan.checks.iter().any(|check| match check {
                    Check::PrReview { reviewer, .. } => matches_caller(reviewer),
                    _ => false,
                });
            let all_release_notes_pr_reviews = !plan.checks.is_empty()
                && plan.checks.iter().all(|check| match check {
                    Check::PrReview { check_id, .. } => check_id.starts_with("release-notes"),
                    _ => false,
                });
            let execution_reused = if let Some(execution) = &plan.execution {
                let wanted_exec =
                    serde_json::to_value(execution).map_err(|_| Failure::internal())?;
                let wanted_exec_canon = canonical_json(&wanted_exec)?;
                // Allow delegated `release-notes*` pr_review plans to reuse an
                // execution profile ONLY when an operator-approved plan row for
                // the same repository (case-insensitive) already carries the
                // exact matching `execution_sha256` and canonical `execution` JSON.
                // Principals that ever held a delegation row cannot bootstrap a
                // new operator execution profile even after revocation.
                let candidates = self.query(
                    "SELECT p.document FROM ticket_ci_plans p
                     WHERE lower(json_extract(p.document,'$.repository'))=?1
                       AND json_extract(p.document,'$.execution_sha256')=?2
                       AND json_type(p.document,'$.execution')='object'
                       AND (
                           EXISTS (
                               SELECT 1 FROM ticket_ci_plan_approvals a
                               WHERE a.plan_digest=p.digest
                                 AND (
                                     a.approved_by=?3
                                     OR NOT EXISTS (
                                         SELECT 1 FROM ticket_ci_plan_delegations d
                                         WHERE d.principal=a.approved_by
                                     )
                                 )
                           )
                           OR NOT EXISTS (
                               SELECT 1 FROM ticket_ci_plan_approvals a
                               WHERE a.plan_digest=p.digest
                           )
                       )",
                    &[
                        json!(repo_lower),
                        json!(plan.execution_sha256),
                        json!(self.req.operator),
                    ],
                )?;
                let mut matched = false;
                for candidate in &candidates {
                    let doc = document(candidate)?;
                    if let Some(existing_exec) = doc.get("execution")
                        && canonical_json(existing_exec)? == wanted_exec_canon
                    {
                        matched = true;
                        break;
                    }
                }
                matched
            } else {
                true
            };
            if !plan.repository.eq_ignore_ascii_case(delegated_repo)
                || !execution_reused
                || allowed_check_kind != "pr_review"
                || !all_release_notes_pr_reviews
                || self_review
            {
                return Err(Failure::forbidden());
            }
        }
        let plan = serde_json::to_value(plan).map_err(|_| Failure::internal())?;
        let plan = canonical_json(&plan)?;
        let key = digest(&plan);
        self.consume_event()?;
        self.query(
            "INSERT INTO ticket_ci_plans(digest,document) VALUES (?1,?2) ON CONFLICT(digest) DO NOTHING",
            &[json!(key), json!(plan)],
        )?;
        self.query(
            "INSERT INTO ticket_ci_plan_approvals(plan_digest,approved_by,approved_at)
             VALUES (?1,?2,?3) ON CONFLICT(plan_digest,approved_by) DO NOTHING",
            &[json!(key), json!(self.req.principal), json!(self.req.now)],
        )?;
        Ok(json!({
            "plan_sha256": key,
            "approved_by": self.req.principal,
        }))
    }

    pub(super) fn ticket_ci(
        &self,
        task: &str,
        rest: &[&str],
        exact: bool,
    ) -> Result<Reply, Failure> {
        let node = self.load_node(task)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        if self.req.method == "POST" && !self.permitted("task", &node.path, WRITE)? {
            return Err(Failure::forbidden());
        }
        let body = match (self.req.method.as_str(), rest) {
            ("POST", ["requests"]) if exact => self.create_ci_request(task)?,
            ("GET", ["requests"]) => self.list_ci_requests(task)?,
            ("GET", ["requests", "merge-policy"]) if exact => {
                let row = self.query(
                    "SELECT EXISTS(
                         SELECT 1 FROM ticket_ci_requests q JOIN ticket_ci_plans p ON p.digest=q.plan_digest
                         WHERE q.task_id=?1 AND json_type(p.document,'$.execution')='object'
                     ) AS profile_required,
                     (SELECT document FROM ticket_ci_requests WHERE task_id=?1 ORDER BY sequence DESC LIMIT 1)
                     AS document",
                    &[json!(task)],
                )?.pop().ok_or_else(Failure::internal)?;
                let request = if row["document"].is_null() {
                    Value::Null
                } else {
                    document(&row)?
                };
                json!({"profile_required":row["profile_required"] == 1,"request":request})
            }
            ("GET", ["requests", "latest"]) if exact => self.query(
                "SELECT document FROM ticket_ci_requests WHERE task_id=?1 ORDER BY sequence DESC LIMIT 1",
                &[json!(task)],
            )?.pop().as_ref().map(document).transpose()?.unwrap_or(Value::Null),

            ("GET", ["requests", request]) if exact => document(&self.ci_request(task, request)?)?,
            ("GET", ["requests", request, "plan"]) if exact => {
                let request = document(&self.ci_request(task, request)?)?;
                self.ci_plan(&request["plan_sha256"])?
                    .ok_or_else(Failure::internal)?
            }
            ("GET", ["requests", request, "dispatch"]) if exact => {
                self.ci_dispatch_status(task, request)?
            }
            ("GET", ["requests", request, "attempts"]) => {
                self.ci_request(task, request)?;
                self.list_ci_attempts(request)?
            }
            ("GET", ["requests", request, "attempts", run]) if exact => {
                self.ci_request(task, request)?;
                self.ci_attempt(request, run, None)?.ok_or_else(not_found)?
            }
            ("POST", ["requests", request, "supersede"]) if exact => {
                self.require_ci_supervisor()?;
                self.supersede_ci_request(task, request)?
            }
            ("POST", ["requests", request, "reruns"]) if exact => {
                self.require_ci_supervisor()?;
                self.authorize_ci_rerun(task, request)?
            }
            ("POST", ["requests", request, "attempts"]) if exact => {
                self.require_ci_supervisor()?;
                self.create_ci_attempt(task, request)?
            }
            ("POST", ["requests", request, "attempts", run]) if exact => {
                self.require_ci_supervisor()?;
                self.transition_ci_attempt(task, request, run)?
            }
            ("GET", ["requests", request, "runs"]) => {
                self.ci_request(task, request)?;
                self.list_ci_runs(request)?
            }
            ("GET", ["requests", request, "runs", run]) if exact => {
                self.ci_request(task, request)?;
                self.ci_receipt(request, run)?
            }
            ("POST", ["requests", request, "runs"]) if exact => {
                self.ci_request(task, request)?;
                return Err(Failure::new(503, "CI receipt admission is unavailable"));
            }
            _ => return Err(not_found()),
        };
        Ok(Reply { status: 200, body })
    }

    fn ci_request(&self, task: &str, request: &str) -> Result<Value, Failure> {
        self.query(
            "SELECT document FROM ticket_ci_requests WHERE task_id=?1 AND request_id=?2",
            &[json!(task), json!(request)],
        )?
        .pop()
        .ok_or_else(not_found)
    }

    fn ci_plan(&self, digest: &Value) -> Result<Option<Value>, Failure> {
        self.query(
            "SELECT document FROM ticket_ci_plans WHERE digest=?1",
            std::slice::from_ref(digest),
        )?
        .pop()
        .as_ref()
        .map(document)
        .transpose()
    }

    fn list_ci_requests(&self, task: &str) -> Result<Value, Failure> {
        let (after, limit) = page(&self.req.route, 50, 100)?;
        let mut rows = self.query(
            "SELECT sequence,document FROM ticket_ci_requests WHERE task_id=?1 AND sequence>?2 ORDER BY sequence LIMIT ?3",
            &[json!(task), json!(after), json!(limit + 1)],
        )?;
        let next = if rows.len() > limit as usize {
            rows.pop();
            rows.last()
                .map_or(Value::Null, |row| row["sequence"].clone())
        } else {
            Value::Null
        };
        let requests = rows.iter().map(document).collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"requests":requests,"next_cursor":next}))
    }

    fn create_ci_request(&self, task: &str) -> Result<Value, Failure> {
        let input: Selection = self.parse()?;
        if input.revision <= 0
            || !hex(&input.plan_sha256, 64)
            || !unique_ids(input.check_ids.iter().map(String::as_str))
            || input
                .operation_key
                .as_deref()
                .is_some_and(|key| !identifier(key))
        {
            return Err(Failure::bad_request("invalid CI selection"));
        }
        let plan = self
            .ci_plan(&json!(input.plan_sha256))?
            .ok_or_else(|| Failure::bad_request("unknown CI plan"))?;
        let definitions = plan["checks"].as_array().ok_or_else(Failure::internal)?;
        let optional = plan["optional_checks"].as_array();
        if !plan["execution"].is_null()
            && definitions.iter().any(|check| {
                !optional.is_some_and(|ids| ids.contains(&check["check_id"]))
                    && !input
                        .check_ids
                        .iter()
                        .any(|id| check["check_id"] == id.as_str())
            })
        {
            return Err(Failure::bad_request("selection omits a required CI check"));
        }
        let checks = input
            .check_ids
            .iter()
            .map(|id| {
                definitions
                    .iter()
                    .find(|check| check["check_id"] == id.as_str())
                    .ok_or_else(|| Failure::bad_request("unapproved CI check"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut request = json!({
            "version":1,"state":"ready_for_ci","project":self.project,"ticket":task,
            "revision":input.revision,"repository":plan["repository"],"head":plan["head"],
            "tree":plan["tree"],"plan_sha256":input.plan_sha256,"policy_sha256":plan["policy_sha256"],
            "checks":checks
        });
        let id = digest(&canonical_json(&request)?);
        request["request_id"] = json!(id);
        let key = input.operation_key.as_deref().unwrap_or(&id);
        let binding = [json!(self.req.principal), json!(key)];
        if let Some(existing) = self
            .query(
                "SELECT request_id FROM ticket_ci_request_keys WHERE actor=?1 AND operation_key=?2",
                &binding,
            )?
            .pop()
        {
            return if existing["request_id"] == id {
                Ok(request)
            } else {
                Err(conflict())
            };
        }
        if self.ci_work_revision(task)? != i64::from(input.revision) {
            return Err(conflict());
        }
        self.consume_event()?;
        let rows = self.query(
            "INSERT INTO ticket_ci_requests(request_id,task_id,revision,repository,head,tree,plan_digest,document,recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT DO NOTHING RETURNING request_id",
            &[json!(id), json!(task), json!(input.revision), plan["repository"].clone(), plan["head"].clone(),
              plan["tree"].clone(), json!(input.plan_sha256), json!(canonical_json(&request)?),
              json!(self.now_micros.max(1))],
        )?;
        if rows.is_empty() {
            self.require_current_ci(task, &id)?;
        } else {
            self.enqueue_ci_checks(&id, &plan)?;
        }
        self.query(
            "INSERT INTO ticket_ci_request_keys(actor,operation_key,request_id) VALUES (?1,?2,?3)",
            &[binding[0].clone(), binding[1].clone(), json!(id)],
        )?;
        Ok(request)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    run_id: String,
    check_id: String,
    attempt: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transition {
    state: RunState,
    generation: i64,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RunState {
    Leased,
    Running,
    Timeout,
    Cancelled,
    InfrastructureError,
}

impl RunState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Leased => "leased",
            Self::Running => "running",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::InfrastructureError => "infrastructure_error",
        }
    }
}

fn terminal(state: &Value) -> bool {
    matches!(
        state.as_str(),
        Some("timeout" | "cancelled" | "infrastructure_error")
    )
}

const ATTEMPT_FIELDS: &str = "r.run_id,r.check_id,r.attempt,s.state,s.generation,s.recorded_at";

impl Operation<'_> {
    fn require_ci_supervisor(&self) -> Result<(), Failure> {
        if self.req.principal != self.req.operator {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    fn ci_work_revision(&self, task: &str) -> Result<i64, Failure> {
        let row = self
            .query(
                "SELECT coalesce(work.effective_revision, node.version) AS revision
             FROM nodes node LEFT JOIN task_work_state work ON work.task_id=node.id
             WHERE node.id=?1 AND node.task_open=1",
                &[json!(task)],
            )?
            .pop()
            .ok_or_else(conflict)?;
        row["revision"].as_i64().ok_or_else(Failure::internal)
    }

    fn require_current_ci(&self, task: &str, request: &str) -> Result<(), Failure> {
        let row = self
            .query(
                "SELECT q.request_id,q.revision,s.superseded_at FROM ticket_ci_requests q
             LEFT JOIN ticket_ci_supersessions s USING(request_id)
             WHERE q.task_id=?1 ORDER BY q.sequence DESC LIMIT 1",
                &[json!(task)],
            )?
            .pop()
            .ok_or_else(conflict)?;
        if row["request_id"] != request
            || !row["superseded_at"].is_null()
            || row["revision"] != self.ci_work_revision(task)?
        {
            return Err(conflict());
        }
        Ok(())
    }

    fn ci_attempt(
        &self,
        request: &str,
        run: &str,
        state: Option<&str>,
    ) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            &format!("SELECT {ATTEMPT_FIELDS} FROM ticket_ci_runs r JOIN ticket_ci_run_transitions s USING(run_id)
                WHERE r.request_id=?1 AND r.run_id=?2 AND (?3 IS NULL OR s.state=?3) ORDER BY s.step DESC LIMIT 1"),
            &[json!(request), json!(run), json!(state)],
        )?.pop())
    }

    fn list_ci_attempts(&self, request: &str) -> Result<Value, Failure> {
        let (after, limit) = page(&self.req.route, 50, 100)?;
        let mut rows = self.query(
            &format!("SELECT r.sequence,{ATTEMPT_FIELDS},
                EXISTS(SELECT 1 FROM ticket_ci_assignments a WHERE a.run_id=r.run_id) AS listener_claimed
                FROM ticket_ci_runs r JOIN ticket_ci_run_transitions s USING(run_id)
                WHERE r.request_id=?1 AND r.sequence>?2 AND s.step=(SELECT max(step) FROM ticket_ci_run_transitions WHERE run_id=r.run_id)
                ORDER BY r.sequence LIMIT ?3"),
            &[json!(request), json!(after), json!(limit + 1)],
        )?;
        let more = rows.len() > limit as usize;
        if more {
            rows.pop();
        }
        let mut next = Value::Null;
        for row in &mut rows {
            next = row
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("sequence")
                .ok_or_else(Failure::internal)?;
        }
        Ok(json!({"attempts":rows,"next_cursor":if more { next } else { Value::Null }}))
    }

    fn list_ci_runs(&self, request: &str) -> Result<Value, Failure> {
        let (after, limit) = page(&self.req.route, 50, 100)?;
        let mut rows = self.query(
            "SELECT r.sequence,r.run_id,r.check_id,r.attempt,c.archive_name,c.archive_sha256,c.archive_key_version,c.verified_outcome
             FROM ticket_ci_runs r JOIN ticket_ci_receipts c USING(run_id)
             WHERE r.request_id=?1 AND r.sequence>?2 AND c.verified_outcome IS NOT NULL
             ORDER BY r.sequence LIMIT ?3",
            &[json!(request), json!(after), json!(limit + 1)],
        )?;
        let more = rows.len() > limit as usize;
        if more {
            rows.pop();
        }
        let next = if more {
            rows.last()
                .map_or(Value::Null, |row| row["sequence"].clone())
        } else {
            Value::Null
        };
        for row in &mut rows {
            row.as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("sequence");
        }
        Ok(json!({"runs": rows, "next_cursor": next}))
    }

    fn ci_receipt(&self, request: &str, run: &str) -> Result<Value, Failure> {
        let mut row = self
            .query(
                "SELECT r.run_id,r.check_id,r.attempt,c.archive_name,c.archive_sha256,c.archive_key_version,c.verified_outcome,c.envelope
             FROM ticket_ci_runs r JOIN ticket_ci_receipts c USING(run_id)
             WHERE r.request_id=?1 AND r.run_id=?2 AND c.verified_outcome IS NOT NULL",
                &[json!(request), json!(run)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        row["envelope"] =
            serde_json::from_str(row["envelope"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        Ok(row)
    }

    fn create_ci_attempt(&self, task: &str, request: &str) -> Result<Value, Failure> {
        let input: Attempt = self.parse()?;
        if !identifier(&input.run_id) || input.run_id.contains('/') || input.attempt <= 0 {
            return Err(Failure::bad_request("invalid CI attempt"));
        }
        let request_doc = document(&self.ci_request(task, request)?)?;
        if !request_doc["checks"]
            .as_array()
            .ok_or_else(Failure::internal)?
            .iter()
            .any(|check| check["check_id"] == input.check_id)
        {
            return Err(Failure::bad_request("unapproved CI check"));
        }
        self.reject_superseded_ci(request)?;
        if let Some(old) = self.ci_attempt(request, &input.run_id, Some("queued"))? {
            return if old["attempt"] == input.attempt && old["check_id"] == input.check_id {
                Ok(old)
            } else {
                Err(conflict())
            };
        }
        self.require_current_ci(task, request)?;
        if !self
            .query(
                "SELECT 1 FROM ticket_ci_assignments a JOIN ticket_ci_runs r USING(run_id)
             WHERE r.request_id=?1 AND r.check_id=?2 LIMIT 1",
                &[json!(request), json!(input.check_id)],
            )?
            .is_empty()
        {
            return Err(conflict());
        }
        let previous = self.query(
            "SELECT r.attempt,s.state FROM ticket_ci_runs r JOIN ticket_ci_run_transitions s USING(run_id)
             WHERE r.request_id=?1 AND r.check_id=?2 ORDER BY r.attempt DESC,s.step DESC LIMIT 1",
            &[json!(request),json!(input.check_id)],
        )?.pop();
        if previous.as_ref().map_or(input.attempt != 1, |previous| {
            previous["attempt"]
                .as_i64()
                .and_then(|number| number.checked_add(1))
                != Some(i64::from(input.attempt))
                || !terminal(&previous["state"])
        }) {
            return Err(conflict());
        }
        self.consume_event()?;
        if self.query(
            "INSERT INTO ticket_ci_runs(run_id,request_id,check_id,attempt) VALUES (?1,?2,?3,?4)
             ON CONFLICT DO NOTHING RETURNING run_id",
            &[json!(input.run_id),json!(request),json!(input.check_id),json!(input.attempt)],
        )?.is_empty() {
            return Err(conflict());
        }
        self.append_ci_transition(&input.run_id, "queued", 0)?;
        self.ci_attempt(request, &input.run_id, Some("queued"))?
            .ok_or_else(Failure::internal)
    }

    fn transition_ci_attempt(
        &self,
        task: &str,
        request: &str,
        run: &str,
    ) -> Result<Value, Failure> {
        let input: Transition = self.parse()?;
        if !(0..=i64::from(i32::MAX)).contains(&input.generation) {
            return Err(Failure::bad_request("invalid CI generation"));
        }
        if !matches!(input.state, RunState::Cancelled)
            && !self
                .query(
                    "SELECT 1 FROM ticket_ci_assignments WHERE run_id=?1",
                    &[json!(run)],
                )?
                .is_empty()
        {
            return Err(Failure::forbidden());
        }
        self.record_ci_transition(task, request, run, input)
    }

    fn record_ci_transition(
        &self,
        task: &str,
        request: &str,
        run: &str,
        input: Transition,
    ) -> Result<Value, Failure> {
        let state = input.state.as_str();
        self.ci_request(task, request)?;
        if matches!(input.state, RunState::Leased | RunState::Running) {
            self.reject_superseded_ci(request)?;
        }
        if let Some(old) = self.ci_attempt(request, run, Some(state))? {
            return if old["generation"] == input.generation {
                Ok(old)
            } else {
                Err(conflict())
            };
        }
        if matches!(input.state, RunState::Leased | RunState::Running) {
            self.require_current_ci(task, request)?;
        }
        if !self
            .query(
                "SELECT 1 FROM ticket_ci_receipts WHERE run_id=?1",
                &[json!(run)],
            )?
            .is_empty()
        {
            return Err(conflict());
        }
        let current = self.ci_attempt(request, run, None)?.ok_or_else(not_found)?;
        let allowed = match (current["state"].as_str(), input.state) {
            (Some("queued"), RunState::Leased) => input.generation > 0,
            (Some("leased"), RunState::Running)
            | (
                Some("queued" | "leased" | "running"),
                RunState::Timeout | RunState::Cancelled | RunState::InfrastructureError,
            ) => current["generation"] == input.generation,
            _ => false,
        };
        if !allowed {
            return Err(conflict());
        }
        self.consume_event()?;
        self.append_ci_transition(run, state, input.generation)?;
        self.ci_attempt(request, run, Some(state))?
            .ok_or_else(Failure::internal)
    }

    fn append_ci_transition(&self, run: &str, state: &str, generation: i64) -> Result<(), Failure> {
        self.query(
            "INSERT INTO ticket_ci_run_transitions(run_id,step,state,generation,recorded_at)
             SELECT ?1,coalesce(max(step),0)+1,?2,?3,?4 FROM ticket_ci_run_transitions WHERE run_id=?1",
            &[json!(run), json!(state), json!(generation), json!(self.now_micros)],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_checks_require_a_valid_author_key_at_plan_approval() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../docs/checks/examples.json")).unwrap();
        let mut review = fixture["request"]["checks"][1].clone();
        assert!(
            serde_json::from_value::<Check>(review.clone())
                .unwrap()
                .valid()
        );
        let author = review["author"].as_str().unwrap();
        review["author"] = json!(format!("{}q", &author[..author.len() - 1]));
        assert!(!serde_json::from_value::<Check>(review).unwrap().valid());
    }
}
