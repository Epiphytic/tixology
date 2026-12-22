use serde_json::{Value, json};
use tixology::{Node, execution_capabilities::WorkerSelection};

use crate::{
    Failure, Operation,
    authority::{CLAIM, READ},
    forest::{not_found, tree},
    phase_acceptance::accepted_phase_gate,
    tasks::{detached_review_gate, graph_task_dependency_gate, human_condition_gate},
    worker_selection::{Filter, query_selection},
    workflow_packages::{legacy_workflow_gate, unbudgeted_workflow_gate},
    workflow_schedule::ScheduleStage,
};

const BLOCKED_PAGE: usize = 64;
const PREREQUISITE_LIMIT: usize = 8;

pub(super) fn queue_arguments(
    route: &str,
    allow_explain: bool,
) -> Result<(&str, bool, Option<WorkerSelection>), Failure> {
    let Some((_, query)) = route.split_once('?') else {
        return Ok(("", false, None));
    };
    let mut after = None;
    let mut explain = false;
    let mut selection = None;
    for field in query.split('&') {
        match field.split_once('=') {
            Some(("after", path)) if after.is_none() => {
                Node {
                    id: "cursor".into(),
                    path: path.into(),
                    title: "Cursor".into(),
                }
                .validate()
                .map_err(|error| Failure::bad_request(error.to_string()))?;
                if tree(path) != "task" {
                    return Err(Failure::bad_request("cursor must be a task path"));
                }
                after = Some(path);
            }
            Some(("explain", "1")) if allow_explain && !explain => explain = true,
            Some(("worker_selection", value)) if selection.is_none() => {
                selection = Some(query_selection(value)?);
            }
            _ => return Err(Failure::bad_request("invalid task queue query")),
        }
    }
    Ok((after.unwrap_or(""), explain, selection))
}

pub(super) fn blocker(code: &str, next_action: &str) -> Value {
    json!({"code":code,"next_action":next_action})
}

impl Operation<'_> {
    pub(super) fn ordinary_claim_gates(&self, id: &str) -> Result<Value, Failure> {
        self.query(
            concat!(
                "SELECT n.task_open AS open, n.accepted_at IS NOT NULL AS accepted, (",
                crate::ticket_fields::planning::executable!("n.document"),
                ") AS executable, (",
                accepted_phase_gate!(),
                ") AS accepted_phase, (",
                legacy_workflow_gate!(),
                " AND ",
                unbudgeted_workflow_gate!(),
                ") AS ordinary, (",
                detached_review_gate!(),
                ") AS review_clear, (",
                graph_task_dependency_gate!(),
                ") AS dependencies, (",
                human_condition_gate!(),
                ") AS human_condition FROM nodes n WHERE n.id = ?1",
            ),
            &[json!(id)],
        )?
        .pop()
        .ok_or_else(not_found)
    }

    pub(super) fn dispatch_deferral_blocker(&self, id: &str) -> Result<Option<Value>, Failure> {
        let Some(until) = self.active_deferral_until(id)? else {
            return Ok(None);
        };
        let mut reason = blocker("deferred", "wait_until");
        reason["until"] = json!(until);
        Ok(Some(reason))
    }

    pub(super) fn dispatch_policy_blocker(&self, id: &str) -> Result<Option<Value>, Failure> {
        let Some(failure) = self.lifecycle_claim_rejection(id, &self.req.principal)? else {
            return Ok(None);
        };
        let mut reason = blocker("lifecycle_policy", "check_signed_policy");
        reason["message"] = failure.body["error"].clone();
        Ok(Some(reason))
    }

    pub(super) fn explain_ordinary_task(&self, id: &str) -> Result<Value, Failure> {
        self.explain_ordinary_selection(id, None)
    }

    pub(super) fn explain_ordinary_selection(
        &self,
        id: &str,
        selection: Option<WorkerSelection>,
    ) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        self.explain_ordinary_node(node, &Filter::new(self, selection)?)
    }

    pub(super) fn explain_ordinary_filtered(
        &self,
        id: &str,
        filter: &Filter,
    ) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        self.explain_ordinary_node(node, filter)
    }

    fn explain_ordinary_node(
        &self,
        node: crate::forest::StoredNode,
        filter: &Filter,
    ) -> Result<Value, Failure> {
        let id = &node.id;
        let gates = self.ordinary_claim_gates(id)?;
        let state = self.task_state(id)?;
        let revision = self.effective_work_revision(id)?.unwrap_or(node.version);
        let mut blockers = Vec::new();
        let mut resumable = false;
        let mut lease = Value::Null;
        let mut role = "builder";
        if gates["open"] != 1 {
            blockers.push(blocker(
                if state.completed_at.is_some() {
                    "completed"
                } else {
                    "resolved"
                },
                "inspect_task",
            ));
        } else {
            if gates["executable"] != 1 {
                blockers.push(blocker("planning_required", "scope_task"));
            }
            if let Some(reason) = self.dispatch_deferral_blocker(id)? {
                blockers.push(reason);
            }
            let policy = self.dispatch_policy_blocker(id)?;
            let policy_clear = policy.is_none();
            blockers.extend(policy);
            let claimable = self.permitted("task", &node.path, CLAIM)?;
            let trust = self.own_claim_eligibility(&node);
            let protected_worker = if matches!(trust, Ok(Some(_))) {
                Some(self.claim_session_worker(&self.req.principal)?)
            } else {
                None
            };
            let assigned_here = state.assignee.as_deref().is_none_or(|actor| {
                actor == protected_worker.as_deref().unwrap_or(&self.req.principal)
            });
            if trust.is_err() {
                blockers.push(blocker(
                    "trusted_claim_eligibility",
                    "obtain_attested_claim_session",
                ));
            }
            if !claimable {
                blockers.push(blocker("claim_authority", "request_claim_grant"));
            }
            if !assigned_here {
                blockers.push(blocker("assigned", "ask_coordinator"));
            }
            if gates["ordinary"] != 1 {
                blockers.push(blocker("managed_workflow", "inspect_workflow"));
            }
            if gates["accepted"] != 1 {
                blockers.push(blocker("acceptance_required", "request_task_acceptance"));
            } else if gates["executable"] == 1 && gates["accepted_phase"] != 1 {
                blockers.push(blocker("phase_prerequisite", "inspect_phase_prerequisites"));
            }
            if gates["human_condition"] != 1 {
                blockers.push(blocker(
                    "external_human_condition",
                    "wait_for_human_condition",
                ));
            }
            if gates["dependencies"] != 1 {
                let mut reason = blocker("task_prerequisite", "inspect_task_prerequisites");
                reason["readable_tasks"] = json!(self.readable_claim_dependencies(id)?);
                blockers.push(reason);
            }
            if gates["review_clear"] != 1 {
                if let Some(review) = self.query(
                    "SELECT state, reviewer, review_expires_at FROM task_detached_review WHERE task_id = ?1",
                    &[json!(id)],
                )?.pop() {
                    role = match review["state"].as_str() {
                        Some("held") => "coordinator",
                        Some("accepted") => "integrator",
                        _ => "reviewer",
                    };
                    if review["state"] == "reviewing"
                        && let Some(expires) = review["review_expires_at"].as_i64().filter(|expiry| *expiry > self.req.now)
                    {
                        lease = json!({"expires_at":expires,"held_by_caller":review["reviewer"] == self.req.principal});
                    }
                }
                blockers.push(blocker("retained_review", "inspect_detached_review"));
            }
            if let Some(current) = self.active_work_lease(id)? {
                let held_by_caller = current["owner"] == self.req.principal;
                lease = json!({"expires_at":current["expires_at"],"held_by_caller":held_by_caller});
                // Claim-next resumes an existing ordinary lease independently of
                // whether a new lease would fit the current phase schedule.
                resumable = gates["executable"] == 1
                    && held_by_caller
                    && claimable
                    && trust.is_ok()
                    && assigned_here
                    && policy_clear
                    && gates["ordinary"] == 1
                    && gates["review_clear"] == 1
                    && gates["dependencies"] == 1
                    && gates["human_condition"] == 1;
                blockers.push(blocker(
                    "active_lease",
                    if resumable {
                        "resume_claim"
                    } else {
                        "wait_for_lease_release"
                    },
                ));
            } else if claimable
                && gates["ordinary"] == 1
                && !self.schedule_has_capacity(id, ScheduleStage::Build, false)?
            {
                blockers.push(blocker("schedule_capacity", "wait_for_capacity"));
            }
        }
        if !resumable && gates["open"] == 1 {
            blockers.extend(filter.reason(self, &node.document));
        }
        let eligible = blockers.is_empty();
        let next = if resumable {
            "resume_claim"
        } else if eligible {
            "claim"
        } else {
            blockers[0]["next_action"]
                .as_str()
                .ok_or_else(Failure::internal)?
        };
        Ok(json!({"id":id,"path":node.path,"role":role,
            "node_version":node.version,"work_revision":revision,"lease":lease,
            "observed_at":self.req.now,"eligible":eligible,"resumable":resumable,"next_action":next,"blockers":blockers}))
    }

    fn readable_claim_dependencies(&self, id: &str) -> Result<Vec<Value>, Failure> {
        let branches = self.read_branches()?;
        self.query(
            "SELECT dependency.id FROM edges e JOIN nodes dependency ON dependency.id = e.to_id
             LEFT JOIN task_state completed ON completed.task_id = e.to_id
             WHERE e.from_id = ?1 AND e.kind = 'depends_on' AND completed.completed_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM task_retained_review_satisfied disposition WHERE disposition.task_id=e.to_id)
               AND EXISTS (SELECT 1 FROM json_each(?2) branch
                           WHERE substr(dependency.path,1,length(branch.value))=branch.value)
             ORDER BY dependency.id LIMIT ?3",
            &[
                json!(id),
                json!(json!(branches).to_string()),
                json!(PREREQUISITE_LIMIT),
            ],
        )
        .map(|rows| rows.into_iter().map(|row| row["id"].clone()).collect())
    }

    pub(super) fn blocked_tasks(&self) -> Result<Value, Failure> {
        let (after, _, selection) = queue_arguments(&self.req.route, false)?;
        let filter = Filter::new(self, selection)?;
        let branches: Vec<_> = self
            .read_branches()?
            .into_iter()
            .filter(|branch| branch.starts_with("/task/"))
            .collect();
        if branches.is_empty() {
            return Ok(json!({"tasks":[],"next_cursor":null}));
        }
        let mut rows = self.query(
            "SELECT n.id,n.path FROM nodes n
             WHERE n.path >= '/task/' AND n.path < '/task0' AND n.path > ?1 AND n.task_open=1
               AND EXISTS (SELECT 1 FROM json_each(?2) branch
                           WHERE substr(n.path,1,length(branch.value))=branch.value)
             ORDER BY n.path LIMIT ?3",
            &[
                json!(after),
                json!(json!(branches).to_string()),
                json!(BLOCKED_PAGE + 1),
            ],
        )?;
        let more = rows.len() > BLOCKED_PAGE;
        rows.truncate(BLOCKED_PAGE);
        let next = if more {
            rows.last().map(|row| row["path"].clone())
        } else {
            None
        };
        let mut tasks = Vec::new();
        for row in rows {
            let id = row["id"].as_str().ok_or_else(Failure::internal)?;
            let explanation = self.explain_ordinary_filtered(id, &filter)?;
            if explanation["eligible"] == false && explanation["resumable"] == false {
                tasks.push(explanation);
            }
        }
        Ok(json!({"tasks":tasks,"next_cursor":next}))
    }
}
