use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::{CLAIM, READ},
    forest::not_found,
    validate_id,
};

const MAX_TASKS: usize = 128;
const MAX_LEASES: usize = 128;
const FRESH_SECONDS: i64 = 300;
const STAGES: [&str; 3] = ["build", "review", "integration"];

#[derive(Default, Serialize)]
struct Stage {
    ready: usize,
    blocked: usize,
    active: usize,
    available_slots: Option<u64>,
}

impl Operation<'_> {
    pub(super) fn read_phase_status(&self, phase: &str) -> Result<Value, Failure> {
        validate_id(phase)?;
        let row = self
            .query(
                "SELECT path FROM workflow_phases WHERE id=?1",
                &[json!(phase)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        let path = row["path"].as_str().ok_or_else(Failure::internal)?;
        if !self.permitted("task", path, READ)? {
            if self
                .read_branches()?
                .iter()
                .any(|branch| branch.starts_with(path))
            {
                return Ok(self.incomplete_phase_status(phase, "read_phase_scope"));
            }
            return Err(not_found());
        }
        match self.phase_status_snapshot(phase) {
            Err(error) if error.status == 413 => {
                Ok(self.incomplete_phase_status(phase, "examination_limit"))
            }
            result => result,
        }
    }

    fn incomplete_phase_status(&self, phase: &str, reason: &str) -> Value {
        json!({"format":"phase-status-v1","phase":phase,"observed_at":self.req.now,
            "visibility":"incomplete","reason":reason,"stages":null,"workers":null,
            "unclassified":null,"bottlenecks":[],"next_action":if reason == "examination_limit" {"narrow_phase"} else {"inspect_phase_scope"}})
    }

    fn phase_status_snapshot(&self, phase: &str) -> Result<Value, Failure> {
        let phases = &[json!(phase)];
        let policy = self
            .query(
                "SELECT p.parallelism,p.build_limit,p.review_limit,p.integration_limit,
                    scaling.build_limit AS adaptive_build_limit
             FROM workflow_phase_schedule_policy p
             LEFT JOIN workflow_schedule_scaling_limits scaling USING (phase_id)
             WHERE p.phase_id=?1",
                phases,
            )?
            .pop();
        let candidates = self.query(
            "SELECT n.id,n.path,pin.state AS workflow,review.state AS detached
             FROM workflow_phase_members member JOIN nodes n ON n.id=member.task_id
             LEFT JOIN task_workflow_pins pin ON pin.task_id=n.id
             LEFT JOIN task_detached_review review ON review.task_id=n.id
             WHERE member.phase_id=?1 AND n.task_open=1 ORDER BY n.path LIMIT ?2",
            &[json!(phase), json!(MAX_TASKS + 1)],
        )?;
        let leases = self.query(
            "SELECT l.task_id,l.actor,l.stage,n.path,1 AS scheduled
             FROM workflow_schedule_phase_leases l JOIN nodes n ON n.id=l.task_id
             WHERE l.phase_id=?1 AND l.expires_at>?2
             UNION ALL
             SELECT r.task_id,r.reviewer,'review',n.path,0
             FROM workflow_phase_members m JOIN task_detached_review r ON r.task_id=m.task_id
             JOIN nodes n ON n.id=r.task_id
             WHERE m.phase_id=?1 AND n.task_open=1 AND r.state='reviewing' AND r.review_expires_at>?3
             LIMIT ?4",
            &[json!(phase), json!(self.now_micros), json!(self.req.now), json!(MAX_LEASES + 1)],
        )?;
        if candidates.len() > MAX_TASKS || leases.len() > MAX_LEASES {
            return Err(Failure::new(413, "phase status examination bound exceeded"));
        }
        for row in candidates.iter().chain(&leases) {
            if !self.permitted(
                "task",
                row["path"].as_str().ok_or_else(Failure::internal)?,
                READ,
            )? {
                return Ok(self.incomplete_phase_status(phase, "read_phase_scope"));
            }
        }

        let mut stages: BTreeMap<_, _> = STAGES
            .into_iter()
            .map(|stage| (stage, Stage::default()))
            .collect();
        let mut active = BTreeSet::new();
        let mut workers = BTreeMap::new();
        let mut scheduled = BTreeMap::<_, u64>::new();
        for lease in &leases {
            let task = lease["task_id"].as_str().ok_or_else(Failure::internal)?;
            let stage = lease["stage"].as_str().ok_or_else(Failure::internal)?;
            stages.get_mut(stage).ok_or_else(Failure::internal)?.active += 1;
            active.insert(task);
            if lease["scheduled"] == 1 {
                *scheduled.entry(stage).or_default() += 1;
            }
            let actor = lease["actor"].as_str().ok_or_else(Failure::internal)?;
            let verified = stage == "build" && self.has_recent_claim_work(task, actor)?;
            workers
                .entry(actor)
                .and_modify(|value| *value &= verified)
                .or_insert(verified);
        }

        if let Some(policy) = &policy {
            let parallelism = number(policy, "parallelism")?;
            let available = parallelism.saturating_sub(scheduled.values().sum());
            for (stage, limit) in [
                ("build", "build_limit"),
                ("review", "review_limit"),
                ("integration", "integration_limit"),
            ] {
                let row = stages.get_mut(stage).ok_or_else(Failure::internal)?;
                let stage_limit = if stage == "build" {
                    number(policy, limit)?
                        .min(policy["adaptive_build_limit"].as_u64().unwrap_or(u64::MAX))
                } else {
                    number(policy, limit)?
                };
                row.available_slots = Some(available.min(
                    stage_limit.saturating_sub(scheduled.get(stage).copied().unwrap_or_default()),
                ));
            }
        }

        #[cfg(feature = "workflow-role-preview")]
        let managed_ready = if policy.is_some() {
            self.phase_status_dispatch_ready(phase)?
        } else {
            BTreeSet::new()
        };
        let mut unclassified = 0;
        let mut bottlenecks = BTreeMap::new();
        for row in &candidates {
            let id = row["id"].as_str().ok_or_else(Failure::internal)?;
            if active.contains(id) {
                continue;
            }
            if let Some(state) = row["workflow"].as_str() {
                #[cfg(feature = "workflow-role-preview")]
                if let Some(stage) = crate::workflow_dispatch::phase_status_stage(state) {
                    let counts = stages.get_mut(stage).ok_or_else(Failure::internal)?;
                    if managed_ready.contains(&(id.to_owned(), stage)) {
                        counts.ready += 1;
                    } else {
                        counts.blocked += 1;
                        count_blocker(&mut bottlenecks, "inspect_workflow");
                    }
                    continue;
                }
                #[cfg(not(feature = "workflow-role-preview"))]
                let _ = state;
                unclassified += 1;
                continue;
            }
            let stage = match row["detached"].as_str() {
                Some("awaiting_review" | "reviewing") => "review",
                Some("accepted") => "integration",
                _ => "build",
            };
            let explanation = self.explain_ordinary_task(id)?;
            let counts = stages.get_mut(stage).ok_or_else(Failure::internal)?;
            if explanation["eligible"] == true {
                counts.ready += 1;
            } else {
                counts.blocked += 1;
                for blocker in explanation["blockers"].as_array().into_iter().flatten() {
                    if let Some(code) = blocker["code"].as_str() {
                        count_blocker(&mut bottlenecks, code);
                    }
                }
            }
        }

        let verified = workers.values().filter(|value| **value).count();
        let unknown = workers.len() - verified;
        if unknown != 0 {
            bottlenecks.insert("worker_evidence_unknown", unknown);
        }
        let next = if stages.values().any(|stage| stage.ready != 0) {
            "inspect_ready_queue"
        } else if !bottlenecks.is_empty() {
            "inspect_phase_bottlenecks"
        } else if unclassified != 0 {
            "inspect_workflow"
        } else if leases.is_empty() {
            "no_open_work"
        } else {
            "inspect_active_work"
        };
        let retirement = self.phase_retirement(phase)?;
        Ok(
            json!({"format":"phase-status-v1","phase":phase,"observed_at":self.req.now,
            "visibility":"complete","stages":stages,"workers":{"verified":verified,"unknown":unknown},
            "unclassified":unclassified,
            "bottlenecks":bottlenecks.into_iter().map(|(code,count)| json!({"code":code,"count":count})).collect::<Vec<_>>(),
            "next_action":next,"retired":retirement.is_some(),"retirement":retirement}),
        )
    }

    // Signed action runs bind both the reporter and the ordinary claim generation.
    // Scaler events and listener heartbeats do not carry an exact generation.
    fn has_recent_claim_work(&self, task: &str, actor: &str) -> Result<bool, Failure> {
        let Some(lease) = self
            .query(
                "SELECT generation,claim_grant_id,claimed_at / 1000000 AS started_at FROM task_leases
             WHERE task_id=?1 AND owner=?2 AND expires_at>?3",
                &[json!(task), json!(actor), json!(self.req.now)],
            )?
            .pop()
        else {
            return Ok(false);
        };
        let Some(id) = lease["claim_grant_id"].as_str() else {
            return Ok(false);
        };
        let node = self.load_node(task)?;
        if !self.live_grant(id)?.is_some_and(|grant| {
            grant.recipient == actor
                && grant.tree == "task"
                && grant.actions & CLAIM != 0
                && node.path.starts_with(&grant.branch)
        }) || !self.permitted_for(actor, "task", &node.path, READ)?
        {
            return Ok(false);
        }
        Ok(!self
            .query(
                "SELECT 1 FROM task_actions a JOIN task_action_runs r USING (run_id)
             WHERE a.task_id=?1 AND r.task_id=?1 AND json_extract(r.binding,'$.reporter')=?2
               AND json_extract(r.binding,'$.generation')=?3
               AND a.observed_at BETWEEN max(?4, ?5) AND ?6
               AND a.received_at BETWEEN max(?4, ?5) AND ?6 AND a.expires_at>?6
               AND (
                   (a.kind='file_batch' AND json_array_length(a.payload,'$.changes')>0)
                   OR (a.kind='git_command' AND json_extract(a.payload,'$.outcome')='success'
                      AND json_extract(a.payload,'$.operation')='commit'
                      AND json_extract(a.payload,'$.head') IS NOT NULL)
               )
             ORDER BY a.sequence DESC LIMIT 1",
                &[
                    json!(task),
                    json!(actor),
                    lease["generation"].clone(),
                    lease["started_at"].clone(),
                    json!(self.req.now.saturating_sub(FRESH_SECONDS)),
                    json!(self.req.now),
                ],
            )?
            .is_empty())
    }
}

fn number(row: &Value, key: &str) -> Result<u64, Failure> {
    row[key].as_u64().ok_or_else(Failure::internal)
}

fn count_blocker(counts: &mut BTreeMap<&'static str, usize>, code: &str) {
    let name = match code {
        "schedule_capacity" => "schedule_capacity",
        "deferred" => "deferred",
        "lifecycle_policy" => "lifecycle_policy",
        "task_prerequisite" | "phase_prerequisite" => "prerequisite",
        "retained_review" => "retained_review",
        "acceptance_required" => "acceptance_required",
        "claim_authority" | "assigned" => "claim_scope",
        _ => "inspect_workflow",
    };
    *counts.entry(name).or_default() += 1;
}
