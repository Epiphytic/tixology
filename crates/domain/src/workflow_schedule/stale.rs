use std::collections::BTreeSet;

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
        let active = self.stale_assignments(&query.phase)?;
        let ids = active
            .iter()
            .map(|row| &row["id"])
            .filter_map(Value::as_str)
            .collect::<BTreeSet<_>>();
        let events = self.stale_events(&query.phase, &ids)?;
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
        let rows = self.query(
            "WITH members AS (
                 SELECT member.task_id, node.path FROM workflow_phase_members member
                 JOIN nodes node ON node.id = member.task_id AND node.task_open = 1
                 WHERE member.phase_id = ?1
             )
             SELECT members.task_id AS id, members.path,
                    CASE lease.role
                         WHEN 'https://tixology.dev/workflows/reviewed-build#builder' THEN 'build'
                         WHEN 'https://tixology.dev/workflows/reviewed-build#integrator' THEN 'integration'
                         ELSE 'review'
                    END AS stage,
                    lease.recorded_at / 1000000 AS start,
                    (lease.effective_expires_at + 999999) / 1000000 AS expires
             FROM members JOIN workflow_working_lease_fences lease USING (task_id)
             WHERE lease.retired_at IS NULL
               AND lease.generation = (
                   SELECT max(prior.generation) FROM workflow_working_role_leases prior
                   WHERE prior.task_id = lease.task_id AND prior.role = lease.role
               )
             UNION ALL
             SELECT members.task_id, members.path, 'build', lease.claimed_at / 1000000, lease.expires_at
             FROM members JOIN task_leases lease USING (task_id)
             ORDER BY id, stage, start LIMIT ?2",
            &[json!(phase), json!(MAX_ASSIGNMENTS + 1)],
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

    fn stale_events(&self, phase: &str, ids: &BTreeSet<&str>) -> Result<Vec<Value>, Failure> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = self.query(
            "WITH visible AS (SELECT value AS task_id FROM json_each(?2))
             SELECT observation.task_id AS id, observation.kind, observation.digest, 'build' AS stage,
                    observation.recorded_at / 1000000 AS at
             FROM visible JOIN workflow_schedule_scaling_events observation USING (task_id)
             WHERE observation.phase_id = ?1
               AND observation.kind IN ('diff','test','log','resolved','review_retry','test_retry')
             UNION ALL
             SELECT artifact.task_id, 'commit', artifact.head, 'build', MIN(artifact.recorded_at) / 1000000
             FROM visible JOIN workflow_working_artifacts artifact USING (task_id)
             GROUP BY artifact.task_id, artifact.head
             UNION ALL
             SELECT review.task_id, 'review', review.event_id, 'review', review.recorded_at / 1000000
             FROM visible JOIN workflow_working_reviews review USING (task_id)
             ORDER BY at, id, kind, digest LIMIT ?3",
            &[json!(phase), json!(json!(ids).to_string()), json!(MAX_EVENTS + 1)],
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
