use std::collections::BTreeMap;

use serde_json::{Value, json};
use tixology::stale::{MAX_ASSIGNMENTS, MAX_EVENTS, Query, Report, Snapshot};

use super::preview::MICROS;
use crate::{Failure, Operation, authority::READ, validate_id};

impl Operation<'_> {
    pub(crate) fn read_stale_work(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()?;
        let query: Query = self.parse()?;
        validate_id(&query.phase)?;
        if !query.thresholds.valid() {
            return Err(Failure::bad_request("invalid stale evidence thresholds"));
        }
        self.schedule_phase(&query.phase)?;
        let mut active = self.stale_assignments(&query.phase)?;
        let mut starts = BTreeMap::new();
        for row in &mut active {
            let fields = row.as_object_mut().ok_or_else(Failure::internal)?;
            let started = fields
                .remove("started_at")
                .and_then(|at| at.as_i64())
                .ok_or_else(Failure::internal)?;
            fields.insert("start".into(), json!(started / MICROS));
            let id = row["id"].as_str().ok_or_else(Failure::internal)?;
            let stage = row["stage"].as_str().ok_or_else(Failure::internal)?;
            starts
                .entry((id, stage))
                .and_modify(|earliest: &mut i64| *earliest = (*earliest).min(started))
                .or_insert(started);
        }
        let windows: Vec<_> = starts
            .into_iter()
            .map(|((id, stage), start)| json!([id, stage, start]))
            .collect();
        let events = self.stale_events(&query.phase, &windows)?;
        let snapshot: Snapshot = serde_json::from_value(json!({
            "now": self.now_micros / MICROS,
            "active": active,
            "events": events,
        }))
        .map_err(|_| Failure::internal())?;
        serde_json::to_value(Report::new(&snapshot, query.thresholds, Some(query.phase)))
            .map_err(|_| Failure::internal())
    }

    fn stale_assignments(&self, phase: &str) -> Result<Vec<Value>, Failure> {
        let branches = json!(self.read_branches()?).to_string();
        let rows = self.query(
            "WITH members AS (
                 SELECT member.task_id, node.path FROM workflow_phase_members member
                 JOIN nodes node ON node.id = member.task_id AND node.task_open = 1
                 WHERE member.phase_id = ?1
                   AND EXISTS (SELECT 1 FROM json_each(?3) branch
                               WHERE substr(node.path, 1, length(branch.value)) = branch.value)
             )
             SELECT members.task_id AS id, members.path,
                    CASE lease.role
                         WHEN 'https://tixology.dev/workflows/reviewed-build#builder' THEN 'build'
                         WHEN 'https://tixology.dev/workflows/reviewed-build#integrator' THEN 'integration'
                         ELSE 'review'
                    END AS stage,
                    lease.recorded_at AS started_at,
                    (lease.effective_expires_at + 999999) / 1000000 AS expires
             FROM members JOIN workflow_working_lease_fences lease USING (task_id)
             WHERE lease.retired_at IS NULL
               AND lease.generation = (
                   SELECT max(prior.generation) FROM workflow_working_role_leases prior
                   WHERE prior.task_id = lease.task_id AND prior.role = lease.role
               )
             UNION ALL
             SELECT members.task_id, members.path, 'build', lease.claimed_at, lease.expires_at
             FROM members JOIN task_leases lease USING (task_id)
             ORDER BY id, stage, started_at LIMIT ?2",
            &[json!(phase), json!(MAX_ASSIGNMENTS + 1), json!(branches)],
        )?;
        if rows.len() > MAX_ASSIGNMENTS {
            return Err(Failure::new(
                413,
                "stale assignment examination bound exceeded",
            ));
        }
        let mut visible = Vec::new();
        for mut row in rows {
            let path = row["path"].as_str().ok_or_else(Failure::internal)?;
            if self.permitted("task", path, READ)? {
                row.as_object_mut()
                    .ok_or_else(Failure::internal)?
                    .remove("path");
                visible.push(row);
            }
        }
        Ok(visible)
    }

    fn stale_events(&self, phase: &str, windows: &[Value]) -> Result<Vec<Value>, Failure> {
        if windows.is_empty() {
            return Ok(Vec::new());
        }
        let rows = self.query(
            "WITH visible AS (
                 SELECT json_extract(value, '$[0]') AS task_id,
                        json_extract(value, '$[1]') AS stage,
                        json_extract(value, '$[2]') AS started_at
                 FROM json_each(?2)
             )
             SELECT observation.task_id AS id, observation.kind, observation.digest, 'build' AS stage,
                    observation.recorded_at / 1000000 AS at
             FROM visible JOIN workflow_schedule_scaling_events observation USING (task_id)
             WHERE observation.phase_id = ?1 AND visible.stage = 'build'
               AND observation.recorded_at BETWEEN visible.started_at AND ?4
               AND observation.kind IN ('diff','test','log','resolved','review_retry','test_retry')
             UNION ALL
             SELECT artifact.task_id, 'commit', artifact.head, 'build', MIN(artifact.recorded_at) / 1000000
             FROM visible JOIN workflow_working_artifacts artifact USING (task_id)
             WHERE visible.stage = 'build' AND artifact.recorded_at <= ?4
             GROUP BY artifact.task_id, artifact.head, visible.started_at
             HAVING MIN(artifact.recorded_at) >= visible.started_at
             UNION ALL
             SELECT review.task_id, 'review', review.event_id, 'review', review.recorded_at / 1000000
             FROM visible JOIN workflow_working_reviews review USING (task_id)
             WHERE visible.stage = 'review' AND review.recorded_at BETWEEN visible.started_at AND ?4
             ORDER BY at, id, kind, digest LIMIT ?3",
            &[
                json!(phase),
                json!(json!(windows).to_string()),
                json!(MAX_EVENTS + 1),
                json!(self.now_micros),
            ],
        )?;
        if rows.len() > MAX_EVENTS {
            return Err(Failure::new(
                413,
                "stale evidence examination bound exceeded",
            ));
        }
        Ok(rows)
    }
}
