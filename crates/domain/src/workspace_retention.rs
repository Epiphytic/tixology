//! Source-local retention policy preview. Published collection requires a
//! separate coordinator that can qualify inventory and recheck each reference.
use chrono::{DateTime, Months, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Failure, Operation, Reply,
    authority::{READ, WRITE},
    workspace_artifacts as artifacts,
};

const DAY: i64 = 86_400;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    finished_days: u32,
    unused_months: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            finished_days: 7,
            unused_months: 3,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Overrides {
    finished_days: Option<u32>,
    unused_months: Option<u32>,
    pinned: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Use {}

impl Policy {
    fn validate(self) -> Result<Self, Failure> {
        if (1..=365).contains(&self.finished_days) && (1..=36).contains(&self.unused_months) {
            Ok(self)
        } else {
            Err(Failure::bad_request("invalid artifact retention window"))
        }
    }

    fn apply(self, overrides: &Overrides) -> Self {
        Self {
            finished_days: overrides.finished_days.unwrap_or(self.finished_days),
            unused_months: overrides.unused_months.unwrap_or(self.unused_months),
        }
    }
}

fn policy(op: &Operation<'_>) -> Result<Policy, Failure> {
    op.query(
        "SELECT finished_days,unused_months FROM artifact_retention_policy",
        &[],
    )?
    .pop()
    .map(serde_json::from_value)
    .transpose()
    .map(|value| value.unwrap_or_default())
    .map_err(|_| Failure::internal())
}

pub(super) fn dispatch(op: &Operation<'_>, parts: &[&str]) -> Result<Reply, Failure> {
    let body = match (op.req.method.as_str(), parts) {
        ("GET", ["artifact-retention"]) => {
            artifacts::authorize(op, READ)?;
            json!(policy(op)?)
        }
        ("PUT", ["artifact-retention"]) => {
            op.require_project_administrator()?;
            let policy = op.parse::<Policy>()?.validate()?;
            op.consume_event()?;
            op.query(
                "INSERT INTO artifact_retention_policy VALUES (1,?1,?2)
                 ON CONFLICT(singleton) DO UPDATE SET
                     finished_days=excluded.finished_days,unused_months=excluded.unused_months",
                &[json!(policy.finished_days), json!(policy.unused_months)],
            )?;
            json!(policy)
        }
        ("GET" | "PUT", ["artifact-retention", id])
        | ("POST", ["artifact-retention", id, "use"]) => {
            if !artifacts::id_valid(id) {
                return Err(Failure::new(404, "artifact not found"));
            }
            artifacts::authorize(op, READ)?;
            let target = artifacts::retention_target(op, id)?;
            let root_id = target.source.as_deref().unwrap_or(id);
            let root = if root_id == *id {
                None
            } else {
                Some(artifacts::retention_target(op, root_id)?)
            };
            if op.req.method != "GET" {
                artifacts::authorize(op, WRITE)?;
                if root.is_some() {
                    return Err(Failure::new(409, "artifact inherits source retention"));
                }
                if op.req.method == "PUT" {
                    if op.req.principal != target.owner {
                        op.require_project_administrator()?;
                    }
                    let overrides = op.parse::<Overrides>()?;
                    policy(op)?.apply(&overrides).validate()?;
                    op.consume_event()?;
                    op.query(
                        "INSERT INTO artifact_retention_overrides VALUES (?1,?2,?3,?4)
                         ON CONFLICT(artifact) DO UPDATE SET finished_days=excluded.finished_days,
                            unused_months=excluded.unused_months,pinned=excluded.pinned",
                        &[
                            json!(id),
                            json!(overrides.finished_days),
                            json!(overrides.unused_months),
                            json!(i64::from(overrides.pinned)),
                        ],
                    )?;
                } else {
                    op.parse::<Use>()?;
                    op.consume_event()?;
                    op.query(
                        "INSERT INTO artifact_retention_usage VALUES (?1,?2)
                         ON CONFLICT(artifact) DO UPDATE SET last_used_at=max(last_used_at,excluded.last_used_at)",
                        &[json!(id), json!(op.req.now)],
                    )?;
                }
            }
            preview(op, id, &target, root_id, root.as_ref().unwrap_or(&target))?
        }
        _ => return Err(Failure::new(404, "route not found")),
    };
    Ok(Reply { status: 200, body })
}

fn calendar_deadline(seconds: i64, months: u32) -> Result<i64, Failure> {
    DateTime::<Utc>::from_timestamp(seconds, 0)
        .and_then(|date| date.checked_add_months(Months::new(months)))
        .map(|date| date.timestamp())
        .ok_or_else(Failure::internal)
}

fn preview(
    op: &Operation<'_>,
    id: &str,
    target: &artifacts::RetentionTarget,
    root_id: &str,
    root: &artifacts::RetentionTarget,
) -> Result<Value, Failure> {
    let overrides: Overrides = op
        .query(
            "SELECT finished_days,unused_months,pinned != 0 AS pinned
         FROM artifact_retention_overrides WHERE artifact=?1",
            &[json!(root_id)],
        )?
        .pop()
        .map(|mut row| {
            row["pinned"] = json!(row["pinned"] == 1);
            serde_json::from_value(row).map_err(|_| Failure::internal())
        })
        .transpose()?
        .unwrap_or_default();
    let policy = policy(op)?.apply(&overrides);
    let local = op.query(
        "WITH tickets(node) AS (
             SELECT l.node FROM artifact_links l
             JOIN nodes n ON n.id=l.node AND n.path LIKE '/task/%'
             WHERE l.source_project=?1 AND l.artifact=?2 AND l.detached=0
             UNION
             SELECT r.task_id FROM build_evidence e
             JOIN ticket_ci_runs c ON c.run_id=e.run_id
             JOIN ticket_ci_requests r ON r.request_id=c.request_id
             WHERE e.id=?2 AND e.kind!='ci_log'
         ), terminal(finished_at) AS (
             SELECT CASE WHEN n.task_open=0 THEN
                        coalesce(s.completed_at, r.recorded_at/1000000 + (r.recorded_at%1000000 != 0))
                    END
             FROM tickets t LEFT JOIN nodes n ON n.id=t.node
             LEFT JOIN task_state s ON s.task_id=t.node
             LEFT JOIN task_resolution_current r ON r.task_id=t.node
         )
         SELECT max(finished_at) AS last_finished_at,
                coalesce(max(finished_at IS NULL),0) AS unfinished
         FROM terminal",
        &[json!(op.project),json!(root_id)],
    )?.pop().ok_or_else(Failure::internal)?;
    let protection = op.query(
        "SELECT (EXISTS(SELECT 1 FROM artifact_source_holds WHERE artifact=?1 AND state!='released')
                 OR EXISTS(SELECT 1 FROM graph_artifact_links WHERE source_project=?2 AND artifact=?1 AND detached=0))
                    AS source_hold,
                EXISTS(SELECT 1 FROM artifact_legacy_holds WHERE artifact=?1) AS legacy_inventory,
                (SELECT last_used_at FROM artifact_retention_usage WHERE artifact=?1) AS last_use_at",
        &[json!(root_id),json!(op.project)],
    )?.pop().ok_or_else(Failure::internal)?;
    let evidence = op
        .query(
            &format!(
                "SELECT {} AS deadline FROM build_evidence e WHERE e.id=?1 AND e.kind!='ci_log'",
                crate::build_evidence::upload_deadline_sql()
            ),
            &[json!(root_id)],
        )?
        .pop()
        .and_then(|row| row["deadline"].as_i64());
    let last_use = protection["last_use_at"]
        .as_i64()
        .unwrap_or(root.created_at)
        .max(root.created_at);
    let unused_deadline = calendar_deadline(last_use, policy.unused_months)?;
    let finished_deadline = local["last_finished_at"]
        .as_i64()
        .map(|seconds| {
            seconds
                .checked_add(i64::from(policy.finished_days) * DAY)
                .ok_or_else(Failure::internal)
        })
        .transpose()?;
    let projected_deadline = [Some(unused_deadline), finished_deadline, evidence]
        .into_iter()
        .flatten()
        .max()
        .ok_or_else(Failure::internal)?;

    // A local scan cannot prove the absence of remote ticket, chat, or
    // ontology references, even if all known reservations are released.
    let mut blockers = vec!["unverified_inventory"];
    for (active, label) in [
        (protection["legacy_inventory"] == 1, "legacy_inventory"),
        (protection["source_hold"] == 1, "source_hold"),
        (local["unfinished"] == 1, "unfinished_ticket"),
        (overrides.pinned, "pinned"),
        (root_id != id, "derivative"),
    ] {
        if active {
            blockers.push(label);
        }
    }
    Ok(json!({
        "id":id,"kind":target.kind,"policy":policy,"last_use_at":last_use,
        "projected_deadline":projected_deadline,"eligible_at":null,"blockers":blockers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_months_clamp_to_the_last_utc_day() {
        let timestamp = |rfc3339: &str| DateTime::parse_from_rfc3339(rfc3339).unwrap().timestamp();
        for (start, months, end) in [
            ("2024-01-31T23:59:59Z", 1, "2024-02-29T23:59:59Z"),
            ("2025-01-31T23:59:59Z", 1, "2025-02-28T23:59:59Z"),
            ("2025-11-30T12:34:56Z", 3, "2026-02-28T12:34:56Z"),
        ] {
            assert_eq!(
                calendar_deadline(timestamp(start), months).unwrap(),
                timestamp(end)
            );
        }
        assert!(calendar_deadline(i64::MAX, 3).is_err());
    }
}
