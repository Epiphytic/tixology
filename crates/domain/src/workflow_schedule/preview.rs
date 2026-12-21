use std::cmp::Reverse;

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Failure, Operation, ScheduleStage};
use crate::{authority::READ, forest::not_found};

pub(super) const MICROS: i64 = 1_000_000;
const MAX_CANDIDATES: usize = 512;
const MAX_LISTENER_SECONDS: i64 = 300;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    parallelism: i64,
    build_limit: i64,
    review_limit: i64,
    integration_limit: i64,
    aging_seconds: i64,
    expiry_retry_limit: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Listener {
    stage: String,
    seconds: i64,
}

type CandidateRank<'a> = (
    bool,
    i64,
    bool,
    Reverse<u8>,
    bool,
    Reverse<(bool, u64)>,
    i64,
    &'a str,
);

struct Candidate {
    row: Value,
    queued_at: i64,
    accepted_at: i64,
    started: bool,
    recovery: bool,
    stage: ScheduleStage,
    priority: (bool, u64),
    path: String,
}

impl ScheduleStage {
    pub(crate) fn from_step(step: &Value) -> Option<Self> {
        match step["event"]
            .as_str()?
            .strip_prefix("https://tixology.dev/workflows/reviewed-build#")?
        {
            "claim-build" | "expire-builder-claim" => Some(Self::Build),
            "claim-ontology-review" | "claim-technical-review" => Some(Self::Review),
            "claim-integration" => Some(Self::Integration),
            _ => None,
        }
    }

    const fn downstream(self) -> u8 {
        match self {
            Self::Build => 0,
            Self::Review => 1,
            Self::Integration => 2,
        }
    }
}

impl Candidate {
    fn rank(&self, now: i64, aging: i64) -> CandidateRank<'_> {
        let aged = now.saturating_sub(self.queued_at) >= aging;
        if aged {
            (
                false,
                self.queued_at,
                false,
                Reverse(0),
                false,
                Reverse((false, 0)),
                self.accepted_at,
                &self.path,
            )
        } else {
            (
                true,
                0,
                !self.recovery,
                Reverse(self.stage.downstream()),
                !self.started,
                Reverse(self.priority),
                self.accepted_at,
                &self.path,
            )
        }
    }
}

impl Operation<'_> {
    pub(super) fn schedule_phase(&self, id: &str) -> Result<Value, Failure> {
        let phase = self
            .query(
                "SELECT id, path, accepted_at FROM workflow_phases WHERE id = ?1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        let path = phase["path"].as_str().ok_or_else(Failure::internal)?;
        if !self.permitted("task", path, READ)? {
            return Err(not_found());
        }
        Ok(phase)
    }

    pub(crate) fn set_phase_schedule(&self, phase: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()?;
        if self.schedule_phase(phase)?["accepted_at"].is_null() {
            return Err(Failure::new(
                409,
                "workflow schedule requires an accepted phase",
            ));
        }
        let policy: Policy = self.parse()?;
        if !(1..=64).contains(&policy.parallelism)
            || [
                policy.build_limit,
                policy.review_limit,
                policy.integration_limit,
            ]
            .iter()
            .any(|limit| !(1..=policy.parallelism).contains(limit))
            || !(1..=3600).contains(&policy.aging_seconds)
            || !(1..=16).contains(&policy.expiry_retry_limit)
        {
            return Err(Failure::bad_request(
                "invalid workflow phase scheduling policy",
            ));
        }
        if !self
            .query(
                "SELECT 1 FROM workflow_phase_members member
             JOIN nodes node ON node.id = member.task_id AND node.task_open = 1
             JOIN task_workflow_pins pin ON pin.task_id = member.task_id
             LEFT JOIN workflow_working_profiles profile ON profile.digest = pin.digest
             WHERE member.phase_id = ?1 AND profile.digest IS NULL LIMIT 1",
                &[json!(phase)],
            )?
            .is_empty()
        {
            return Err(Failure::new(
                409,
                "phase contains an open pin without scheduled leases",
            ));
        }
        let occupancy = self.schedule_occupancy(phase)?;
        if [
            ("active", policy.parallelism),
            ("build", policy.build_limit),
            ("review", policy.review_limit),
            ("integration", policy.integration_limit),
        ]
        .iter()
        .any(|(name, limit)| occupancy[*name].as_i64().unwrap_or_default() > *limit)
        {
            return Err(Failure::new(
                409,
                "workflow schedule policy exceeds current occupancy",
            ));
        }
        self.query(
            "INSERT INTO workflow_phase_schedule_policy VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(phase_id) DO UPDATE SET
               parallelism = excluded.parallelism, build_limit = excluded.build_limit,
               review_limit = excluded.review_limit, integration_limit = excluded.integration_limit,
               aging_seconds = excluded.aging_seconds, expiry_retry_limit = excluded.expiry_retry_limit
             RETURNING *",
            &[json!(phase), json!(policy.parallelism), json!(policy.build_limit), json!(policy.review_limit),
              json!(policy.integration_limit), json!(policy.aging_seconds), json!(policy.expiry_retry_limit)],
        )?.pop().ok_or_else(Failure::internal)
    }

    pub(super) fn schedule_occupancy(&self, phase: &str) -> Result<Value, Failure> {
        self.query(
            "SELECT count(*) AS active, count(CASE WHEN stage = 'build' THEN 1 END) AS build,
                      count(CASE WHEN stage = 'review' THEN 1 END) AS review,
                      count(CASE WHEN stage = 'integration' THEN 1 END) AS integration
             FROM workflow_schedule_phase_leases WHERE phase_id = ?1 AND expires_at > ?2",
            &[json!(phase), json!(self.now_micros)],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    pub(super) fn schedule_policy(&self, phase: &str) -> Result<Value, Failure> {
        self.query(
            "SELECT * FROM workflow_phase_schedule_policy WHERE phase_id = ?1",
            &[json!(phase)],
        )?
        .pop()
        .ok_or_else(not_found)
    }

    pub(crate) fn record_phase_schedule_listener(&self, phase: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.schedule_phase(phase)?;
        self.schedule_policy(phase)?;
        let listener: Listener = self.parse()?;
        if !matches!(listener.stage.as_str(), "build" | "review" | "integration")
            || !(1..=MAX_LISTENER_SECONDS).contains(&listener.seconds)
        {
            return Err(Failure::bad_request("invalid workflow schedule listener"));
        }
        self.query(
            "INSERT INTO workflow_schedule_listeners VALUES (?1,?2,?3,?4)
             ON CONFLICT(phase_id, actor, stage) DO UPDATE SET expires_at = excluded.expires_at
             RETURNING stage, expires_at",
            &[
                json!(phase),
                json!(self.req.principal),
                json!(listener.stage),
                json!(self.now_micros.saturating_add(listener.seconds * MICROS)),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    fn schedule_idle(&self, phase: &str) -> Result<Value, Failure> {
        Ok(json!(self.query(
            "SELECT listener.stage, count(*) AS count FROM workflow_schedule_listeners listener
             WHERE listener.phase_id = ?1 AND listener.expires_at > ?2 AND NOT EXISTS (
                 SELECT 1 FROM workflow_schedule_phase_leases lease
                 WHERE lease.phase_id = listener.phase_id AND lease.actor = listener.actor AND lease.expires_at > ?2
             )
             GROUP BY listener.stage ORDER BY listener.stage",
            &[json!(phase), json!(self.now_micros)],
        )?))
    }

    pub(crate) fn read_phase_schedule(&self, phase: &str) -> Result<Value, Failure> {
        self.schedule_phase(phase)?;
        let mut snapshot = self.read_scoped_phase_schedule(phase, None)?;
        snapshot["policy"] = self.schedule_policy(phase)?;
        snapshot["occupancy"] = self.schedule_occupancy(phase)?;
        snapshot["idle_listeners"] = self.schedule_idle(phase)?;
        match self.require_project_administrator() {
            Ok(()) => snapshot["scaling"] = self.read_phase_scaling(phase, &snapshot["policy"])?,
            Err(error) if error.status == 403 => {}
            Err(error) => return Err(error),
        }
        Ok(snapshot)
    }

    /// Reuse the ranked candidate set without phase-wide metrics. Callers
    /// authorize their enclosing phase and task scope before using this view.
    pub(crate) fn read_scoped_phase_schedule(
        &self,
        phase: &str,
        task_filter: Option<&str>,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.scoped_phase_candidates(phase, task_filter, true, None)
    }

    pub(crate) fn scoped_phase_candidates(
        &self,
        phase: &str,
        task_filter: Option<&str>,
        require_capacity: bool,
        worker_filter: Option<&crate::worker_selection::Filter>,
    ) -> Result<Value, Failure> {
        let policy = self.schedule_policy(phase)?;
        let aging = policy["aging_seconds"]
            .as_i64()
            .ok_or_else(Failure::internal)?
            * MICROS;
        let mut candidates = Vec::new();
        let mut alerts = Vec::new();
        let rows = self.schedule_candidate_rows(phase, task_filter, worker_filter.is_some())?;
        let priorities = self.task_priority_graph()?;
        for row in rows {
            let task = row["id"].as_str().ok_or_else(Failure::internal)?;
            let path = row["path"].as_str().ok_or_else(Failure::internal)?;
            if !self.permitted("task", path, READ)? || !self.workflow_phase_ready(task)? {
                continue;
            }
            let mut blocked_stages = Vec::new();
            for role in self.query(
                "SELECT DISTINCT role FROM workflow_working_role_leases WHERE task_id = ?1",
                &[json!(task)],
            )? {
                let role = role["role"].as_str().ok_or_else(Failure::internal)?;
                let Some(expiries) = self.schedule_expiry_alert(task, role)? else {
                    continue;
                };
                let stage = match role.rsplit_once('#').map(|(_, local)| local) {
                    Some("builder") => ScheduleStage::Build,
                    Some("integrator") => ScheduleStage::Integration,
                    _ => ScheduleStage::Review,
                };
                alerts.push(json!({"task_id": task, "stage": stage.name(), "role": role, "expired_leases": expiries}));
                blocked_stages.push(role.to_owned());
            }
            if worker_filter.is_some_and(|filter| {
                row["document"]
                    .as_str()
                    .is_none_or(|document| filter.reason(self, document).is_some())
            }) {
                continue;
            }
            let projection = self.read_workflow(task)?;
            let mut priority = None;
            for step in projection["steps"].as_array().into_iter().flatten() {
                let Some(stage) = ScheduleStage::from_step(step) else {
                    continue;
                };
                let role = if matches!(stage, ScheduleStage::Build) {
                    "https://tixology.dev/workflows/reviewed-build#builder"
                } else {
                    step["role"].as_str().ok_or_else(Failure::internal)?
                };
                if blocked_stages.iter().any(|blocked| blocked == role) {
                    continue;
                }
                if step["route"].is_null()
                    || !step["unavailable"].is_null()
                    || (require_capacity && !self.schedule_has_capacity(task, stage, false)?)
                {
                    continue;
                }
                let queued_at = row["queued_at"].as_i64().ok_or_else(Failure::internal)?;
                let accepted_at = row["accepted_at"].as_i64().ok_or_else(Failure::internal)?;
                let started = !row["started_at"].is_null();
                let recovery = self.schedule_recovery(task, role, step, &projection)?;
                let assigned = serde_json::from_value::<u8>(row["priority"].clone())
                    .map_err(|_| Failure::internal())?;
                if priority.is_none() {
                    priority = Some(priorities.score(task, assigned)?);
                }
                let score = priority.as_ref().ok_or_else(Failure::internal)?;
                candidates.push(Candidate {
                    row: json!({"task_id": task, "stage": stage.name(), "queued_at": queued_at,
                        "accepted_at": accepted_at, "phase_started": started,
                        "assigned_priority": assigned, "effective_priority": score.effective_priority,
                        "downstream_count": score.downstream_count,
                        "workflow_digest": projection["workflow"]["digest"],
                        "work_revision": projection["work_revision"], "step": step,
                        "claim_role": role, "expected_state": projection["workflow"]["state"]}),
                    queued_at,
                    accepted_at,
                    started,
                    recovery,
                    stage,
                    priority: score.order_key(assigned),
                    path: path.to_owned(),
                });
            }
        }
        candidates.sort_by(|a, b| {
            a.rank(self.now_micros, aging)
                .cmp(&b.rank(self.now_micros, aging))
        });
        Ok(json!({
            "ready": candidates.into_iter().map(|candidate| candidate.row).collect::<Vec<_>>(),
            "expiry_alerts": alerts,
        }))
    }

    fn schedule_candidate_rows(
        &self,
        phase: &str,
        task_filter: Option<&str>,
        include_scope: bool,
    ) -> Result<Vec<Value>, Failure> {
        let rows = self.query(
            concat!("SELECT node.id, node.path, node.accepted_at, node.priority, pin.state,
                    CASE WHEN ?4 THEN node.document ELSE 'null' END AS document,
                    coalesce((SELECT max(recorded_at) FROM workflow_working_role_events WHERE task_id = node.id),
                             (SELECT max(recorded_at) FROM workflow_transition_receipts WHERE task_id = node.id),
                             node.accepted_at) AS queued_at,
                    (SELECT start.started_at FROM workflow_phase_members scope
                     JOIN workflow_phases owner ON owner.id = scope.phase_id
                     LEFT JOIN workflow_schedule_started start ON start.phase_id = owner.id
                     WHERE scope.task_id = node.id ORDER BY length(owner.path) DESC LIMIT 1) AS started_at
             FROM workflow_phase_members member JOIN nodes node ON node.id = member.task_id
             JOIN task_workflow_pins pin ON pin.task_id = node.id
             JOIN workflow_working_profiles profile ON profile.digest = pin.digest
             WHERE member.phase_id = ?1 AND node.task_open = 1 AND node.accepted_at IS NOT NULL
               AND (?3 IS NULL OR node.id = ?3)
               AND NOT EXISTS (SELECT 1 FROM task_deferrals d WHERE d.task_id = node.id AND d.deferred_until > ?5)
             AND ",
                crate::ticket_fields::planning::executable!("node.document"),
                " ORDER BY node.path LIMIT ?2"
            ),
            &[json!(phase), json!(MAX_CANDIDATES + 1), json!(task_filter), json!(u8::from(include_scope)), json!(self.req.now)],
        )?;
        if rows.len() > MAX_CANDIDATES {
            return Err(Failure::new(
                413,
                "workflow schedule exceeds the phase examination bound",
            ));
        }
        Ok(rows)
    }

    pub(super) fn scaling_ready(&self, phase: &str, policy: &Value) -> Result<Vec<Value>, Failure> {
        const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
        let aging = policy["aging_seconds"]
            .as_i64()
            .ok_or_else(Failure::internal)?
            * MICROS;
        let mut candidates = Vec::new();
        let priorities = self.task_priority_graph()?;
        for row in self.schedule_candidate_rows(phase, None, true)? {
            let task = row["id"].as_str().ok_or_else(Failure::internal)?;
            let path = row["path"].as_str().ok_or_else(Failure::internal)?;
            let recovery = match row["state"].as_str() {
                Some("https://tixology.dev/workflows/reviewed-build#ready") => false,
                Some("https://tixology.dev/workflows/reviewed-build#claimed") => true,
                _ => continue,
            };
            if !self.workflow_phase_ready(task)?
                || self.task_coverage_blocks_builder(task)?
                || self.schedule_expiry_alert(task, BUILDER)?.is_some()
                || !self.scaling_candidate_available(phase, task)?
            {
                continue;
            }
            let queued_at = row["queued_at"].as_i64().ok_or_else(Failure::internal)?;
            let accepted_at = row["accepted_at"].as_i64().ok_or_else(Failure::internal)?;
            let assigned = serde_json::from_value::<u8>(row["priority"].clone())
                .map_err(|_| Failure::internal())?;
            let score = priorities.score(task, assigned)?;
            candidates.push(Candidate {
                row: json!({"id": task, "scope": super::adaptive::task_scope(&row["document"])?}),
                queued_at,
                accepted_at,
                started: !row["started_at"].is_null(),
                recovery,
                stage: ScheduleStage::Build,
                priority: score.order_key(assigned),
                path: path.to_owned(),
            });
        }
        candidates.sort_by(|a, b| {
            a.rank(self.now_micros, aging)
                .cmp(&b.rank(self.now_micros, aging))
        });
        Ok(candidates
            .into_iter()
            .map(|candidate| candidate.row)
            .collect())
    }

    fn schedule_recovery(
        &self,
        task: &str,
        role: &str,
        step: &Value,
        projection: &Value,
    ) -> Result<bool, Failure> {
        let Some(generation) = step["expected_generation"]
            .as_i64()
            .filter(|generation| *generation > 0)
        else {
            return Ok(false);
        };
        Ok(!self
            .query(
                "SELECT 1 FROM workflow_working_lease_fences
              WHERE task_id = ?1 AND role = ?2 AND generation = ?3 AND work_revision = ?4
                AND retired_at IS NULL AND effective_expires_at <= ?5",
                &[
                    json!(task),
                    json!(role),
                    json!(generation),
                    projection["work_revision"].clone(),
                    json!(self.now_micros),
                ],
            )?
            .is_empty())
    }

    pub(crate) fn schedule_expiry_alert(
        &self,
        task: &str,
        role: &str,
    ) -> Result<Option<i64>, Failure> {
        let row = self.query(
            "SELECT minimum AS retry_limit FROM (
                 SELECT min(policy.expiry_retry_limit) AS minimum
                 FROM workflow_phase_members member JOIN workflow_phase_schedule_policy policy USING (phase_id)
                 WHERE member.task_id = ?1
             ) WHERE minimum IS NOT NULL",
            &[json!(task)],
        )?.pop();
        let Some(row) = row else { return Ok(None) };
        let limit = row["retry_limit"].as_i64().ok_or_else(Failure::internal)?;
        let row = self.query(
            "SELECT count(*) AS expiries FROM workflow_working_lease_fences lease
             WHERE lease.task_id = ?1 AND lease.role = ?2
               AND lease.active_until = lease.effective_expires_at AND lease.effective_expires_at <= ?3
               AND lease.generation > coalesce((
                   SELECT max(retired.generation) FROM workflow_working_lease_fences retired
                   WHERE retired.task_id = ?1 AND retired.role = ?2 AND retired.retired_at < retired.effective_expires_at
               ), 0)",
            &[json!(task), json!(role), json!(self.now_micros)],
        )?.pop().ok_or_else(Failure::internal)?;
        let expiries = row["expiries"].as_i64().ok_or_else(Failure::internal)?;
        Ok((expiries >= limit).then_some(expiries))
    }

    pub(crate) fn require_schedule_role_capacity(
        &self,
        task: &str,
        role: &str,
        stage: ScheduleStage,
    ) -> Result<(), Failure> {
        self.require_task_not_deferred(task)?;
        if self.schedule_expiry_alert(task, role)?.is_some() {
            return Err(Failure::new(
                409,
                "workflow phase schedule expiry retry limit reached",
            ));
        }
        self.require_schedule_capacity(task, stage, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(
        path: &str,
        stage: ScheduleStage,
        started: bool,
        accepted_at: i64,
        queued_at: i64,
    ) -> Candidate {
        Candidate {
            row: Value::Null,
            queued_at,
            accepted_at,
            started,
            recovery: false,
            stage,
            priority: (false, 10),
            path: path.into(),
        }
    }

    #[test]
    fn verified_recovery_precedes_fresh_review_but_cannot_starve_an_aged_builder() {
        let older = candidate("/task/older", ScheduleStage::Build, false, 0, 0);
        let review = candidate("/task/review", ScheduleStage::Review, true, 1, 4);
        let mut recovery = candidate("/task/recovery", ScheduleStage::Build, true, 2, 4);
        recovery.recovery = true;
        assert!(recovery.rank(9, 10) < review.rank(9, 10));
        assert!(older.rank(10, 10) < recovery.rank(10, 10));
    }

    #[test]
    fn sustained_build_arrivals_keep_downstream_and_older_unstarted_work_serviceable() {
        let older = candidate("/task/older", ScheduleStage::Build, false, 0, 0);
        let review = candidate("/task/review", ScheduleStage::Review, true, 1, 4);
        let integration = candidate("/task/integration", ScheduleStage::Integration, true, 2, 5);
        let aging = 10;
        for tick in 5..30 {
            let incoming = candidate("/task/new-build", ScheduleStage::Build, true, tick, tick);
            for downstream in [&review, &integration] {
                assert!(downstream.rank(tick, aging) < incoming.rank(tick, aging));
                if tick >= aging {
                    assert!(older.rank(tick, aging) < downstream.rank(tick, aging));
                }
            }
            if tick < aging {
                assert!(incoming.rank(tick, aging) < older.rank(tick, aging));
            }
        }
        assert!(integration.rank(9, aging) < review.rank(9, aging));
        let first = candidate("/task/a", ScheduleStage::Build, true, 3, 6);
        let second = candidate("/task/b", ScheduleStage::Build, true, 3, 6);
        let later = candidate("/task/0", ScheduleStage::Build, true, 4, 6);
        assert!(first.rank(9, aging) < second.rank(9, aging));
        assert!(second.rank(9, aging) < later.rank(9, aging));
    }
    #[test]
    fn priority_ranks_within_existing_schedule_cohorts() {
        let mut first = candidate("/task/first/", ScheduleStage::Build, false, 1, 95);
        let mut second = candidate("/task/second/", ScheduleStage::Build, false, 2, 95);
        first.priority = (false, 340);
        second.priority = (true, 0);
        assert!(second.rank(100, 10) < first.rank(100, 10));
        first.started = true;
        assert!(first.rank(100, 10) < second.rank(100, 10));
        first.started = false;
        first.recovery = true;
        assert!(first.rank(100, 10) < second.rank(100, 10));
        first.recovery = false;
        first.stage = ScheduleStage::Review;
        assert!(first.rank(100, 10) < second.rank(100, 10));
        first.stage = ScheduleStage::Build;
        first.queued_at = 90;
        assert!(first.rank(100, 10) < second.rank(100, 10));
        assert!(first.rank(105, 10) < second.rank(105, 10));
    }
}
