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
            crate::workspace_retirement::guard(op.db, id, op.req.now)?;
            let target = artifacts::retention_target(op, id)?;
            if op.req.method != "GET" {
                artifacts::authorize(op, WRITE)?;
                if target.source.is_some() {
                    return Err(Failure::new(409, "artifact inherits source retention"));
                }
            }
            if target.source.is_some() {
                return Ok(Reply {
                    status: 200,
                    body: json!({"id":id,"kind":target.kind,"eligible_at":null,
                        "blockers":["unverified_inventory","derivative"]}),
                });
            }
            if op.req.method != "GET" {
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
            preview(op, id, &target)?
        }
        _ => return Err(Failure::new(404, "route not found")),
    };
    Ok(Reply { status: 200, body })
}

pub(super) fn destination_scan(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    crate::workspace_retirement::guard(op.db, id, op.req.now)?;
    scan_storage(op, id)
}

pub(super) fn scan_storage(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    if !artifacts::id_valid(id) {
        return Err(Failure::new(404, "artifact not found"));
    }
    artifacts::authorize(op, READ)?;
    let target = artifacts::retention_target(op, id)?;
    let report = if target.source.is_some() {
        json!({"id":id,"kind":target.kind,"eligible_at":null,"blockers":["unverified_inventory","derivative"]})
    } else {
        preview(op, id, &target)?
    };
    let mut family = Vec::new();
    let mut projects = Vec::new();
    let mut limited = false;
    let mut ambiguous = false;
    if report["policy"].is_object() {
        let rows = op.query(
            "SELECT ?1 AS id UNION SELECT id FROM workspace_artifacts WHERE transcript_source=?1
             UNION SELECT id FROM workspace_artifacts WHERE
               (CASE WHEN json_valid(media_options) THEN json_extract(media_options,'$.source_id') END)=?1
             ORDER BY id LIMIT 129", &[json!(id)])?;
        limited = rows.len() > 128;
        for row in rows.into_iter().take(128) {
            family.push(row["id"].clone());
        }
        if !limited {
            let rows = op.query(
                "SELECT DISTINCT destination FROM artifact_source_holds
                 WHERE destination<>?1 AND artifact IN (SELECT value FROM json_each(?2))
                   AND state!='released' ORDER BY destination LIMIT 17",
                &[json!(op.project), json!(json!(family).to_string())],
            )?;
            // Legacy chat reservations share this string with a valid project
            // name. A project result cannot prove anything about chat.
            limited = rows.len() > 16;
            ambiguous = !op
                .query(
                    "SELECT 1 FROM artifact_source_holds WHERE destination='conversations'
                 AND artifact IN (SELECT value FROM json_each(?1)) AND state!='released' LIMIT 1",
                    &[json!(json!(family).to_string())],
                )?
                .is_empty();
            for row in rows.into_iter().take(16) {
                projects.push(row["destination"].clone());
            }
        }
    }
    Ok(Reply {
        status: 200,
        body: json!({"report":report,"family":family,"projects":projects,"limited":limited,"ambiguous":ambiguous}),
    })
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
) -> Result<Value, Failure> {
    let overrides: Overrides = op
        .query(
            "SELECT finished_days,unused_months,pinned != 0 AS pinned
         FROM artifact_retention_overrides WHERE artifact=?1",
            &[json!(id)],
        )?
        .pop()
        .map(|mut row| {
            row["pinned"] = json!(row["pinned"] == 1);
            serde_json::from_value(row).map_err(|_| Failure::internal())
        })
        .transpose()?
        .unwrap_or_default();
    let policy = policy(op)?.apply(&overrides);
    let facts = op.query(
        &format!("WITH family(id) AS (
             SELECT ?2
             UNION
             SELECT id FROM workspace_artifacts WHERE transcript_source=?2
             UNION
             SELECT id FROM workspace_artifacts WHERE
               (CASE WHEN json_valid(media_options) THEN json_extract(media_options,'$.source_id') END)=?2
         ), tickets(node) AS (
             SELECT l.node FROM artifact_links l
             JOIN nodes n ON n.id=l.node AND n.path LIKE '/task/%'
             WHERE l.source_project=?1 AND l.artifact IN family AND l.detached=0
             UNION
             SELECT r.task_id FROM build_evidence e
             JOIN ticket_ci_runs c ON c.run_id=e.run_id
             JOIN ticket_ci_requests r ON r.request_id=c.request_id
             WHERE e.id IN family AND e.kind!='ci_log'
         ), terminal(finished_at) AS (
             SELECT t.finished_at FROM tickets r
             LEFT JOIN artifact_reference_ticket_completion t ON t.id=r.node
         )
         SELECT max(CASE WHEN finished_at>0 AND finished_at<=?3 THEN finished_at END) AS last_finished_at,
                coalesce(max(finished_at IS NULL OR finished_at<=0 OR finished_at>?3),0) AS unfinished,
                (EXISTS(SELECT 1 FROM artifact_source_holds WHERE artifact IN family AND state!='released')
                 OR EXISTS(SELECT 1 FROM graph_artifact_links WHERE source_project=?1 AND artifact IN family AND detached=0))
                    AS source_hold,
                (EXISTS(SELECT 1 FROM artifact_retention_legacy_inventory WHERE artifact IN family)
                 OR EXISTS(SELECT 1 FROM artifact_legacy_holds WHERE artifact IN family)) AS legacy_inventory,
                EXISTS(SELECT 1 FROM artifact_reference_pending_preparations p
                    WHERE p.source_project=?1 AND p.artifact IN family) AS pending_reference,
                EXISTS(SELECT 1 FROM artifact_links l JOIN nodes n ON n.id=l.node
                    WHERE l.source_project=?1 AND l.artifact IN family AND l.detached=0
                      AND substr(n.path,1,6)!='/task/') AS non_task_reference,
                (SELECT last_used_at FROM artifact_retention_usage WHERE artifact=?2) AS last_use_at,
                (SELECT max({}) FROM build_evidence e WHERE e.id IN family AND e.kind!='ci_log') AS evidence_deadline
         FROM terminal", crate::build_evidence::upload_deadline_sql()),
        &[json!(op.project),json!(id),json!(op.req.now)],
    )?.pop().ok_or_else(Failure::internal)?;
    let last_use = facts["last_use_at"]
        .as_i64()
        .unwrap_or(target.created_at)
        .max(target.created_at);
    let unused_deadline = calendar_deadline(last_use, policy.unused_months)?;
    let finished_deadline = facts["last_finished_at"]
        .as_i64()
        .map(|seconds| {
            seconds
                .checked_add(i64::from(policy.finished_days) * DAY)
                .ok_or_else(Failure::internal)
        })
        .transpose()?;
    let projected_deadline = [
        Some(unused_deadline),
        finished_deadline,
        facts["evidence_deadline"].as_i64(),
    ]
    .into_iter()
    .flatten()
    .max()
    .ok_or_else(Failure::internal)?;

    // A local scan cannot prove the absence of remote ticket, chat, or
    // ontology references, even if all known reservations are released.
    let mut blockers = vec!["unverified_inventory"];
    for (active, label) in [
        (facts["legacy_inventory"] == 1, "legacy_inventory"),
        (facts["source_hold"] == 1, "source_hold"),
        (facts["unfinished"] == 1, "unfinished_ticket"),
        (facts["pending_reference"] == 1, "pending_reference"),
        (facts["non_task_reference"] == 1, "non_task_reference"),
        (overrides.pinned, "pinned"),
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
    fn legacy_inventory_does_not_create_evidence_read_holds() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE artifact_legacy_holds(artifact TEXT PRIMARY KEY);
             CREATE TABLE workspace_artifacts(id TEXT PRIMARY KEY, transcript_source TEXT, media_options TEXT);
             CREATE TABLE workspace_uploads(id TEXT PRIMARY KEY,state TEXT);
             INSERT INTO workspace_artifacts VALUES ('legacy',NULL,NULL);
             INSERT INTO workspace_uploads VALUES ('published','published'),('pending','active');",
        ).unwrap();
        db.execute_batch(include_str!(
            "../../../migrations/0157_artifact_retention_preview.sql"
        ))
        .unwrap();
        let count = |table| {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
        };
        assert_eq!(count("artifact_legacy_holds"), 0);
        assert_eq!(count("artifact_retention_legacy_inventory"), 2);
    }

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
