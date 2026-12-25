use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Failure, Operation, authority::READ, forest::not_found, forest::tree, validate_id};

const MAX_DASHBOARD_ROWS: u8 = 25;
const MAX_STATUS_ROWS: u8 = 100;
const DEFAULT_STATUS_ROWS: u8 = 50;
const MAX_DASHBOARD_VIEW_SECONDS: i64 = 15;
const MAX_STATUS_RESPONSE_BYTES: usize = 56 * 1024;
const MAX_BLOCKERS_PREVIEW: usize = 5;
const MAX_ACTIVITY_DETAIL: usize = 20;
const MAX_CRITERIA_DETAIL: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Access {
    scope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    scope: String,
    limit: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusRequest {
    scope: String,
    limit: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskRequest {
    scope: String,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PhaseRequest {
    scope: String,
    phase: String,
    limit: Option<u8>,
}

fn scope_upper(scope: &str) -> Result<String, Failure> {
    Ok(format!(
        "{}0",
        scope.strip_suffix('/').ok_or_else(Failure::internal)?
    ))
}

fn clean_excerpt(raw: &str, max_chars: usize) -> String {
    let normalized: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let collapsed = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn extract_document_fields(raw_doc: &str) -> (Option<String>, Vec<String>) {
    let Ok(doc) = serde_json::from_str::<Value>(raw_doc) else {
        return (None, Vec::new());
    };
    let Some(obj) = doc.as_object() else {
        return (None, Vec::new());
    };
    let version_ok = match obj.get("ticket_schema_version") {
        None | Some(Value::Null) => true,
        Some(v) => v.as_i64() == Some(1),
    };
    if !version_ok {
        return (None, Vec::new());
    }
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let criteria = obj
        .get("acceptance_criteria")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .take(MAX_CRITERIA_DETAIL)
                .map(|s| clean_excerpt(s, 300))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    (description, criteria)
}

fn is_in_process_status(status: &str) -> bool {
    matches!(
        status,
        "claimed" | "awaiting-review" | "reviewing" | "accepted"
    )
}

fn clamp_past(ts: Option<i64>, now: i64) -> Option<i64> {
    ts.filter(|&v| v > 0).map(|v| v.min(now))
}

fn resolve_status_and_state_since(
    row: &Value,
    now: i64,
    accepted_at: Option<i64>,
) -> (&'static str, Option<i64>) {
    let task_open = row["task_open"].as_i64().unwrap_or(1) == 1;
    if !task_open {
        let completed_at = row["completed_at"].as_i64();
        return if completed_at.is_some() {
            ("completed", clamp_past(completed_at, now))
        } else {
            ("resolved", None)
        };
    }

    let deferred_until = row["deferred_until"].as_i64().filter(|&u| u > now);
    if deferred_until.is_some() {
        let since = clamp_past(row["deferred_recorded_at"].as_i64(), now);
        return ("deferred", since);
    }

    let detached = row["detached_state"].as_str();
    let detached_state_since = row["detached_state_since"].as_i64().filter(|&v| v > 0);
    let review_expires = row["review_expires_at"].as_i64().unwrap_or(0);
    let workflow_state = row["workflow_state"].as_str();
    let working_lease_at = row["working_lease_at"]
        .as_i64()
        .filter(|&v| v > 0)
        .map(|v| v / 1_000_000);
    let has_working_lease = working_lease_at.is_some();
    let hold_active = row["hold_active"].as_i64().unwrap_or(0) == 1;
    let hold_recorded_at = row["hold_recorded_at"]
        .as_i64()
        .filter(|&v| v > 0)
        .map(|v| v / 1_000_000);
    let lease_expires = row["lease_expires_at"].as_i64().filter(|&v| v > now);
    let lease_claimed_at = row["lease_claimed_at"]
        .as_i64()
        .filter(|&v| v > 0)
        .map(|v| v / 1_000_000);

    let status = match detached {
        Some("reviewing") if review_expires > now => "reviewing",
        Some("reviewing" | "awaiting_review") => "awaiting-review",
        Some("held") => "held",
        Some("accepted") => "accepted",
        _ => {
            if matches!(
                workflow_state,
                Some("on-hold" | "hold-requested" | "builder-hold-unconfirmed")
            ) || workflow_state.is_some_and(|s| s.contains("-hold-"))
                || hold_active
            {
                "held"
            } else if matches!(
                workflow_state,
                Some("ontology-in-review" | "technical-in-review")
            ) && has_working_lease
            {
                "reviewing"
            } else if matches!(
                workflow_state,
                Some(
                    "ontology-ready"
                        | "technical-review-ready"
                        | "ontology-in-review"
                        | "technical-in-review"
                        | "approval-request-ready"
                        | "waiting-for-approval"
                )
            ) {
                "awaiting-review"
            } else if lease_expires.is_some() || has_working_lease {
                "claimed"
            } else if row["is_blocked"].as_i64().unwrap_or(0) == 1 {
                "blocked"
            } else if accepted_at.is_none() {
                "unaccepted"
            } else {
                "ready"
            }
        }
    };

    let state_since = match status {
        "claimed" => clamp_past(lease_claimed_at.or(working_lease_at), now),
        "held" => {
            if detached == Some("held") {
                clamp_past(detached_state_since, now)
            } else if hold_active {
                clamp_past(hold_recorded_at, now)
            } else {
                clamp_past(working_lease_at, now)
            }
        }
        "reviewing" | "awaiting-review" | "accepted" => {
            if matches!(detached, Some("reviewing" | "awaiting_review" | "accepted")) {
                clamp_past(detached_state_since, now)
            } else {
                clamp_past(working_lease_at, now)
            }
        }
        "ready" => {
            let max_dep = row["latest_dep_completed_at"].as_i64().filter(|&v| v > 0);
            let latest_def_ready = match row["latest_deferral_until"].as_i64() {
                Some(until) if until > 0 && until <= now => Some(until),
                Some(_) => None,
                None => row["latest_deferral_recorded_at"]
                    .as_i64()
                    .filter(|&v| v > 0),
            };
            let max_lease_rel = row["latest_lease_released_at"].as_i64().filter(|&v| v > 0);
            let max_gate_rel = row["latest_gate_released_at"].as_i64().filter(|&v| v > 0);
            let max_requeued = if detached == Some("requeued") {
                detached_state_since
            } else {
                None
            };
            let candidate = [
                accepted_at,
                max_dep,
                latest_def_ready,
                max_lease_rel,
                max_gate_rel,
                max_requeued,
            ]
            .into_iter()
            .flatten()
            .max();
            let latest_claim_acquired = row["latest_claim_acquired_at"]
                .as_i64()
                .filter(|&v| v > 0)
                .map(|v| v / 1_000_000);
            // If a lease was acquired after every known return-to-ready event (for example,
            // an expired, revoked, or reassigned lease without a release record), dwell time
            // is unknown rather than reverting to accepted_at.
            if let (Some(acq), Some(cand)) = (latest_claim_acquired, candidate)
                && acq > cand
            {
                None
            } else if latest_claim_acquired.is_some() && candidate.is_none() {
                None
            } else {
                clamp_past(candidate, now)
            }
        }
        // Blocked and unaccepted tasks have no authoritative transition timestamp
        // when edge/gate creation times are absent; report null ("unknown").
        _ => None,
    };
    (status, state_since)
}

fn trim_payload_to_budget(
    base: &mut Value,
    items: &mut Vec<Value>,
    budget: usize,
) -> Result<(), Failure> {
    loop {
        base["items"] = Value::Array(items.clone());
        let len = serde_json::to_vec(base)
            .map_err(|_| Failure::internal())?
            .len();
        if len <= budget {
            return Ok(());
        }
        if !items.is_empty() {
            items.pop();
            base["has_more"] = json!(true);
            continue;
        }
        if let Some(phases) = base.get_mut("phases").and_then(Value::as_array_mut)
            && !phases.is_empty()
        {
            phases.pop();
            base["phases_truncated"] = json!(true);
            continue;
        }
        return Ok(());
    }
}

fn trim_task_payload_to_budget(payload: &mut Value, budget: usize) -> Result<(), Failure> {
    let serialized_len = |v: &Value| -> Result<usize, Failure> {
        serde_json::to_vec(v)
            .map(|b| b.len())
            .map_err(|_| Failure::internal())
    };
    if serialized_len(payload)? <= budget {
        return Ok(());
    }
    loop {
        let popped = payload
            .get_mut("activity")
            .and_then(Value::as_array_mut)
            .and_then(Vec::pop)
            .is_some();
        if !popped {
            break;
        }
        payload["activity_truncated"] = json!(true);
        if serialized_len(payload)? <= budget {
            return Ok(());
        }
    }
    for pointer in [
        "/dependencies/dependents",
        "/dependencies/blockers",
        "/task/acceptance_criteria",
    ] {
        loop {
            let popped = payload
                .pointer_mut(pointer)
                .and_then(Value::as_array_mut)
                .and_then(Vec::pop)
                .is_some();
            if !popped {
                break;
            }
            if serialized_len(payload)? <= budget {
                return Ok(());
            }
        }
    }
    if let Some(desc) = payload
        .pointer("/task/description")
        .and_then(Value::as_str)
        .map(str::to_owned)
    {
        let mut chars: Vec<char> = desc.chars().collect();
        while !chars.is_empty() {
            let next_len = chars.len() / 2;
            chars.truncate(next_len);
            let truncated: String = chars.iter().collect();
            payload["task"]["description"] = if truncated.is_empty() {
                Value::Null
            } else {
                Value::String(format!("{truncated}…"))
            };
            if serialized_len(payload)? <= budget {
                return Ok(());
            }
        }
    }
    Ok(())
}

const STATUS_ROW_SELECT: &str = "
    SELECT n.id, n.path, n.title, n.priority, n.version, n.task_open, n.document,
           n.accepted_at,
           state.assignee,
           state.completed_at,
           lease.owner AS claimant,
           lease.expires_at AS lease_expires_at,
           lease.claimed_at AS lease_claimed_at,
           review.state AS detached_state,
           review.owner AS detached_owner,
           review.next_owner AS detached_next_owner,
           review.reviewer AS detached_reviewer,
           review.review_expires_at AS review_expires_at,
           review.evidence AS detached_evidence,
           review.artifact_head AS detached_artifact_head,
           review.revision AS detached_revision,
           review.merge_commit AS detached_merge_commit,
           review.state_since AS detached_state_since,
           deferral.deferred_until AS deferred_until,
           deferral_ev.recorded_at AS deferred_recorded_at,
           deferral_ev.reason AS deferred_reason,
           (SELECT de.deferred_until FROM task_deferral_events de
            WHERE de.task_id = n.id ORDER BY de.sequence DESC LIMIT 1)
            AS latest_deferral_until,
           (SELECT de.recorded_at FROM task_deferral_events de
            WHERE de.task_id = n.id ORDER BY de.sequence DESC LIMIT 1)
            AS latest_deferral_recorded_at,
           (SELECT max(ca.acquired_at) FROM task_claim_acquisitions ca
            WHERE ca.task_id = n.id) AS latest_claim_acquired_at,
           (SELECT max(lr.released_at) FROM task_lease_releases lr
            WHERE lr.task_id = n.id) AS latest_lease_released_at,
           (SELECT max(he.recorded_at) FROM human_condition_events he
            WHERE he.task_id = n.id AND he.kind = 'released') AS latest_gate_released_at,
           CASE WHEN pin.state GLOB 'https://tixology.dev/workflows/reviewed-build#*'
                THEN substr(pin.state, length('https://tixology.dev/workflows/reviewed-build#') + 1)
           END AS workflow_state,
           (SELECT entry.recorded_at FROM workflow_working_role_leases entry
            JOIN workflow_working_lease_fences fences ON fences.event_id = entry.event_id
            JOIN task_work_state work ON work.task_id = entry.task_id
            WHERE n.task_open = 1 AND pin.task_id IS NOT NULL
              AND entry.task_id = n.id AND entry.digest = pin.digest
              AND entry.work_revision = work.effective_revision
              AND entry.recorded_at <= ?4 AND fences.active_until > ?4
              AND NOT EXISTS (
                  SELECT 1 FROM workflow_working_role_leases newer
                  WHERE newer.task_id = entry.task_id AND newer.role = entry.role
                    AND newer.generation > entry.generation
              )
            ORDER BY entry.recorded_at DESC, entry.event_id LIMIT 1) AS working_lease_at,
           (SELECT entry.holder FROM workflow_working_role_leases entry
            JOIN workflow_working_lease_fences fences ON fences.event_id = entry.event_id
            JOIN task_work_state work ON work.task_id = entry.task_id
            WHERE n.task_open = 1 AND pin.task_id IS NOT NULL
              AND entry.task_id = n.id AND entry.digest = pin.digest
              AND entry.work_revision = work.effective_revision
              AND entry.recorded_at <= ?4 AND fences.active_until > ?4
              AND NOT EXISTS (
                  SELECT 1 FROM workflow_working_role_leases newer
                  WHERE newer.task_id = entry.task_id AND newer.role = entry.role
                    AND newer.generation > entry.generation
              )
            ORDER BY entry.recorded_at DESC, entry.event_id LIMIT 1) AS working_lease_owner,
           EXISTS (
               SELECT 1 FROM workflow_attempt_hold_current hold
               WHERE hold.task_id = n.id AND hold.status IN ('held', 'pending')
                 AND hold.attempt = (SELECT max(attempt) FROM workflow_attempts WHERE task_id = n.id)
           ) AS hold_active,
           (SELECT hold.recorded_at FROM workflow_attempt_hold_current hold
            WHERE hold.task_id = n.id AND hold.status IN ('held', 'pending')
              AND hold.attempt = (SELECT max(attempt) FROM workflow_attempts WHERE task_id = n.id)
            LIMIT 1) AS hold_recorded_at,
           (SELECT h.reason FROM workflow_attempt_hold_current hold
            JOIN workflow_attempt_holds h
              ON h.task_id = hold.task_id AND h.attempt = hold.attempt
             AND h.hold_sequence = hold.hold_sequence
            WHERE hold.task_id = n.id AND hold.status IN ('held', 'pending')
              AND hold.attempt = (SELECT max(attempt) FROM workflow_attempts WHERE task_id = n.id)
            LIMIT 1) AS hold_reason,
           (EXISTS (
               SELECT 1 FROM edges e LEFT JOIN task_state ds ON ds.task_id = e.to_id
               WHERE e.from_id = n.id AND e.kind = 'depends_on' AND ds.completed_at IS NULL
                 AND NOT EXISTS (
                     SELECT 1 FROM task_retained_review_satisfied s WHERE s.task_id = e.to_id
                     AND NOT EXISTS (SELECT 1 FROM task_workflow_pins p2 WHERE p2.task_id = n.id)
                 )
           ) OR EXISTS (
               SELECT 1 FROM human_condition_gates g WHERE g.task_id = n.id AND g.state <> 'released'
           ) OR EXISTS (
               SELECT 1 FROM workflow_phase_members m
               JOIN workflow_blocked_phase_edges b ON b.consumer_id = m.phase_id
               WHERE m.task_id = n.id
           )) AS is_blocked,
           (SELECT max(ds.completed_at) FROM edges e
            JOIN task_state ds ON ds.task_id = e.to_id
            WHERE e.from_id = n.id AND e.kind = 'depends_on' AND ds.completed_at IS NOT NULL)
            AS latest_dep_completed_at,
           (SELECT t.recorded_at FROM task_turn_updates t
            WHERE t.task_id = n.id ORDER BY t.recorded_at DESC, t.turn_id DESC LIMIT 1)
            AS latest_activity_at,
           (SELECT t.owner FROM task_turn_updates t
            WHERE t.task_id = n.id ORDER BY t.recorded_at DESC, t.turn_id DESC LIMIT 1)
            AS latest_activity_author,
           (SELECT t.comment FROM task_turn_updates t
            WHERE t.task_id = n.id ORDER BY t.recorded_at DESC, t.turn_id DESC LIMIT 1)
            AS latest_activity_comment,
           (SELECT t.kind FROM task_turn_updates t
            WHERE t.task_id = n.id ORDER BY t.recorded_at DESC, t.turn_id DESC LIMIT 1)
            AS latest_activity_kind,
           (SELECT p.id FROM workflow_phase_members m
            JOIN workflow_phases p ON p.id = m.phase_id
            WHERE m.task_id = n.id AND p.path >= ?1 AND p.path < ?2
            ORDER BY length(p.path) DESC, p.id ASC LIMIT 1) AS phase_id,
           (SELECT p.path FROM workflow_phase_members m
            JOIN workflow_phases p ON p.id = m.phase_id
            WHERE m.task_id = n.id AND p.path >= ?1 AND p.path < ?2
            ORDER BY length(p.path) DESC, p.id ASC LIMIT 1) AS phase_path
    FROM nodes n
    LEFT JOIN task_state state ON state.task_id = n.id
    LEFT JOIN task_leases lease ON lease.task_id = n.id AND lease.expires_at > ?3
    LEFT JOIN task_detached_review review ON review.task_id = n.id
    LEFT JOIN task_deferrals deferral ON deferral.task_id = n.id AND deferral.deferred_until > ?3
    LEFT JOIN task_deferral_events deferral_ev
      ON deferral_ev.task_id = deferral.task_id AND deferral_ev.sequence = deferral.sequence
    LEFT JOIN task_workflow_pins pin ON pin.task_id = n.id
";

impl Operation<'_> {
    fn authorize_dashboard_scope(&self, scope: &str) -> Result<i64, Failure> {
        if tixology::validate_path(scope).is_err() || !matches!(tree(scope), "task" | "spec") {
            return Err(Failure::bad_request("invalid dashboard scope"));
        }
        if self.mechanism != Some("nostr") {
            return Err(Failure::forbidden());
        }

        let mut deadline = self.req.now + MAX_DASHBOARD_VIEW_SECONDS;
        if !self.check_permission_with_deadline(
            tree(scope),
            scope,
            READ,
            false,
            Some(&mut deadline),
        )? || deadline <= self.req.now
        {
            return Err(Failure::forbidden());
        }
        Ok(deadline - self.req.now)
    }

    pub(super) fn dashboard_access(&self) -> Result<Value, Failure> {
        let Access { scope } = self.parse()?;
        let valid_for = self.authorize_dashboard_scope(&scope)?;
        Ok(json!({"version":1,"project":self.project,"scope":scope,
                  "browser_key":self.req.principal,"valid_for":valid_for}))
    }

    pub(super) fn dashboard_read(&self) -> Result<Value, Failure> {
        let Read { scope, limit } = self.parse()?;
        if !(1..=MAX_DASHBOARD_ROWS).contains(&limit) {
            return Err(Failure::bad_request("invalid dashboard row limit"));
        }
        let valid_for = self.authorize_dashboard_scope(&scope)?;
        let upper = scope_upper(&scope)?;
        let mut items = self.query(
            "SELECT id, path, title FROM nodes WHERE path >= ?1 AND path < ?2 ORDER BY path LIMIT ?3",
            &[json!(scope), json!(upper), json!(usize::from(limit) + 1)],
        )?;
        let has_more = items.len() > usize::from(limit);
        items.truncate(usize::from(limit));
        Ok(json!({"version":1,"project":self.project,"scope":scope,
                  "browser_key":self.req.principal,"valid_for":valid_for,"items":items,"has_more":has_more}))
    }

    fn scoped_blockers(
        &self,
        task_id: &str,
        scope: &str,
        limit: usize,
    ) -> Result<Vec<Value>, Failure> {
        let rows = self.query(
            "SELECT dep.id, dep.path, dep.title
             FROM edges e
             JOIN nodes dep ON dep.id = e.to_id
             LEFT JOIN task_state ds ON ds.task_id = dep.id
             WHERE e.from_id = ?1 AND e.kind = 'depends_on' AND ds.completed_at IS NULL
             ORDER BY dep.path ASC LIMIT ?2",
            &[json!(task_id), json!(limit)],
        )?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let path = row["path"].as_str().unwrap_or("");
                if path.starts_with(scope) {
                    json!({
                        "id": row["id"],
                        "title": row["title"],
                        "in_scope": true
                    })
                } else {
                    json!({
                        "id": null,
                        "title": "External prerequisite",
                        "in_scope": false
                    })
                }
            })
            .collect())
    }

    fn scoped_dependents(
        &self,
        task_id: &str,
        scope: &str,
        limit: usize,
    ) -> Result<Vec<Value>, Failure> {
        let rows = self.query(
            "SELECT dep.id, dep.path, dep.title
             FROM edges e
             JOIN nodes dep ON dep.id = e.from_id
             WHERE e.to_id = ?1 AND e.kind = 'depends_on'
             ORDER BY dep.path ASC LIMIT ?2",
            &[json!(task_id), json!(limit)],
        )?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let path = row["path"].as_str().unwrap_or("");
                if path.starts_with(scope) {
                    json!({
                        "id": row["id"],
                        "title": row["title"],
                        "in_scope": true
                    })
                } else {
                    json!({
                        "id": null,
                        "title": "External dependent",
                        "in_scope": false
                    })
                }
            })
            .collect())
    }

    fn build_status_item(&self, row: &Value, scope: &str) -> Result<Value, Failure> {
        let id = row["id"].as_str().ok_or_else(Failure::internal)?;
        let created_at = row["accepted_at"]
            .as_i64()
            .filter(|&v| v > 0)
            .map(|v| (v / 1_000_000).min(self.req.now));
        let (status, state_since) = resolve_status_and_state_since(row, self.req.now, created_at);
        let owner = row["claimant"]
            .as_str()
            .or_else(|| row["working_lease_owner"].as_str())
            .or_else(|| {
                let d = row["detached_state"].as_str();
                if d == Some("reviewing")
                    && row["review_expires_at"].as_i64().unwrap_or(0) > self.req.now
                {
                    row["detached_reviewer"].as_str()
                } else if matches!(
                    d,
                    Some("awaiting_review" | "reviewing" | "held" | "accepted")
                ) {
                    row["detached_next_owner"]
                        .as_str()
                        .or_else(|| row["detached_owner"].as_str())
                } else {
                    None
                }
            })
            .or_else(|| row["assignee"].as_str());

        let reason = if status == "deferred" {
            row["deferred_reason"]
                .as_str()
                .map(|s| clean_excerpt(s, 200))
        } else if status == "held" {
            let detached_reason = if row["detached_state"].as_str() == Some("held") {
                row["detached_evidence"].as_str()
            } else {
                None
            };
            detached_reason
                .or_else(|| row["hold_reason"].as_str())
                .or_else(|| row["detached_evidence"].as_str())
                .map(|s| clean_excerpt(s, 200))
        } else if status == "unaccepted" {
            Some("Awaiting phase acceptance".to_owned())
        } else {
            None
        };

        let (description, criteria) =
            extract_document_fields(row["document"].as_str().unwrap_or("null"));
        let description_excerpt = description.as_deref().map(|s| clean_excerpt(s, 180));
        let acceptance_summary = if criteria.is_empty() {
            Value::Null
        } else {
            json!({
                "count": criteria.len(),
                "first": clean_excerpt(&criteria[0], 140)
            })
        };
        let latest_activity = match (
            row["latest_activity_at"].as_i64(),
            row["latest_activity_comment"].as_str(),
        ) {
            (Some(recorded_at), Some(comment)) => json!({
                "kind": row["latest_activity_kind"].as_str().unwrap_or("comment"),
                "recorded_at": recorded_at,
                "author": row["latest_activity_author"],
                "excerpt": clean_excerpt(comment, 160)
            }),
            _ => Value::Null,
        };
        let blockers = if status == "blocked" {
            self.scoped_blockers(id, scope, MAX_BLOCKERS_PREVIEW)?
        } else {
            Vec::new()
        };
        let lease_expires_at = if status == "reviewing" {
            row["review_expires_at"]
                .as_i64()
                .filter(|&v| v > self.req.now)
                .or_else(|| {
                    row["lease_expires_at"]
                        .as_i64()
                        .filter(|&v| v > self.req.now)
                })
        } else {
            row["lease_expires_at"]
                .as_i64()
                .filter(|&v| v > self.req.now)
        };
        let deferred_until = row["deferred_until"].as_i64().filter(|&v| v > self.req.now);

        Ok(json!({
            "id": id,
            "path": row["path"],
            "title": row["title"],
            "priority": row["priority"],
            "status": status,
            "phase_id": row["phase_id"],
            "phase_path": row["phase_path"],
            "owner": owner,
            "created_at": created_at,
            "state_since": state_since,
            "lease_expires_at": lease_expires_at,
            "deferred_until": deferred_until,
            "reason": reason,
            "blockers": blockers,
            "description_excerpt": description_excerpt,
            "acceptance_summary": acceptance_summary,
            "latest_activity": latest_activity,
        }))
    }

    fn scoped_phase_summaries(&self, scope: &str, upper: &str) -> Result<Vec<Value>, Failure> {
        let phases = self.query(
            "SELECT id, path, stage FROM workflow_phases WHERE path >= ?1 AND path < ?2 ORDER BY path ASC LIMIT 64",
            &[json!(scope), json!(upper)],
        )?;
        if phases.is_empty() {
            return Ok(Vec::new());
        }
        let rows = self.query(
            &format!(
                "{STATUS_ROW_SELECT}
                 WHERE n.path >= ?1 AND n.path < ?2 AND substr(n.path, 1, 6) = '/task/'",
            ),
            &[
                json!(scope),
                json!(upper),
                json!(self.req.now),
                json!(self.now_micros),
            ],
        )?;
        let mut counts: BTreeMap<String, (usize, usize, usize, usize, usize)> = BTreeMap::new();
        for p in &phases {
            if let Some(pid) = p["id"].as_str() {
                counts.insert(pid.to_owned(), (0, 0, 0, 0, 0));
            }
        }
        for row in &rows {
            let Some(pid) = row["phase_id"].as_str() else {
                continue;
            };
            let Some(entry) = counts.get_mut(pid) else {
                continue;
            };
            let accepted_at = row["accepted_at"]
                .as_i64()
                .filter(|&v| v > 0)
                .map(|v| (v / 1_000_000).min(self.req.now));
            let (status, _) = resolve_status_and_state_since(row, self.req.now, accepted_at);
            entry.0 += 1;
            match status {
                "completed" | "resolved" => entry.3 += 1,
                s if is_in_process_status(s) => entry.1 += 1,
                "blocked" => {
                    entry.2 += 1;
                    entry.4 += 1;
                }
                _ => entry.2 += 1,
            }
        }
        Ok(phases
            .into_iter()
            .filter_map(|p| {
                let id = p["id"].as_str()?.to_owned();
                let (total, in_process, queued, completed, blocked) =
                    counts.get(&id).copied().unwrap_or_default();
                Some(json!({
                    "id": id,
                    "path": p["path"],
                    "stage": p["stage"],
                    "total": total,
                    "in_process": in_process,
                    "queued": queued,
                    "completed": completed,
                    "blocked": blocked,
                }))
            })
            .collect())
    }

    pub(super) fn dashboard_status(&self) -> Result<Value, Failure> {
        let StatusRequest { scope, limit } = self.parse()?;
        let limit = limit.unwrap_or(DEFAULT_STATUS_ROWS);
        if !(1..=MAX_STATUS_ROWS).contains(&limit) {
            return Err(Failure::bad_request("invalid dashboard status limit"));
        }
        let valid_for = self.authorize_dashboard_scope(&scope)?;
        if tree(&scope) != "task" {
            return Ok(json!({
                "version": 1,
                "project": self.project,
                "scope": scope,
                "browser_key": self.req.principal,
                "valid_for": valid_for,
                "observed_at": self.req.now,
                "total": 0,
                "has_more": false,
                "items": [],
                "phases": []
            }));
        }
        let upper = scope_upper(&scope)?;
        let all_open_rows = self.query(
            &format!(
                "{STATUS_ROW_SELECT}
                 WHERE n.path >= ?1 AND n.path < ?2 AND substr(n.path, 1, 6) = '/task/' AND n.task_open = 1
                 ORDER BY n.priority DESC, n.path ASC",
            ),
            &[
                json!(scope),
                json!(upper),
                json!(self.req.now),
                json!(self.now_micros),
            ],
        )?;
        let total = all_open_rows.len() as u64;
        let mut in_process_rows = Vec::new();
        let mut queued_rows = Vec::new();
        for row in &all_open_rows {
            let accepted_at = row["accepted_at"]
                .as_i64()
                .filter(|&v| v > 0)
                .map(|v| (v / 1_000_000).min(self.req.now));
            let (status, _) = resolve_status_and_state_since(row, self.req.now, accepted_at);
            if is_in_process_status(status) {
                in_process_rows.push(row);
            } else {
                queued_rows.push(row);
            }
        }
        let in_process_count = in_process_rows.len() as u64;
        let queued_count = queued_rows.len() as u64;
        let mut has_more = all_open_rows.len() > usize::from(limit);
        let mut items = Vec::with_capacity(all_open_rows.len().min(usize::from(limit)));
        for row in in_process_rows
            .into_iter()
            .chain(queued_rows)
            .take(usize::from(limit))
        {
            items.push(self.build_status_item(row, &scope)?);
        }
        let phases = self.scoped_phase_summaries(&scope, &upper)?;
        let mut response = json!({
            "version": 1,
            "project": self.project,
            "scope": scope,
            "browser_key": self.req.principal,
            "valid_for": valid_for,
            "observed_at": self.req.now,
            "total": total,
            "counts": {
                "in_process": in_process_count,
                "queued": queued_count,
                "total": total,
            },
            "has_more": has_more,
            "items": [],
            "phases": phases,
        });
        trim_payload_to_budget(&mut response, &mut items, MAX_STATUS_RESPONSE_BYTES)?;
        if response["has_more"] == true {
            has_more = true;
        }
        response["has_more"] = json!(has_more);
        Ok(response)
    }

    pub(super) fn dashboard_task(&self) -> Result<Value, Failure> {
        let TaskRequest { scope, id } = self.parse()?;
        validate_id(&id)?;
        let valid_for = self.authorize_dashboard_scope(&scope)?;
        if tree(&scope) != "task" {
            return Err(not_found());
        }
        let upper = scope_upper(&scope)?;
        let Some(row) = self
            .query(
                &format!("{STATUS_ROW_SELECT} WHERE n.id = ?5"),
                &[
                    json!(scope),
                    json!(upper),
                    json!(self.req.now),
                    json!(self.now_micros),
                    json!(id),
                ],
            )?
            .pop()
        else {
            return Err(not_found());
        };
        let path = row["path"].as_str().ok_or_else(Failure::internal)?;
        if tree(path) != "task" || !path.starts_with(&scope) {
            return Err(not_found());
        }
        let mut task = self.build_status_item(&row, &scope)?;
        let (description, criteria) =
            extract_document_fields(row["document"].as_str().unwrap_or("null"));
        task["description"] = json!(description.map(|s| clean_excerpt(&s, 4096)));
        task["acceptance_criteria"] = json!(criteria);
        task["version"] = row["version"].clone();
        task["review"] = match row["detached_state"].as_str() {
            Some(state) => json!({
                "state": state,
                "owner": row["detached_owner"],
                "next_owner": row["detached_next_owner"],
                "reviewer": row["detached_reviewer"],
                "artifact_head": row["detached_artifact_head"],
                "revision": row["detached_revision"],
                "review_expires_at": row["review_expires_at"],
                "merge_commit": row["detached_merge_commit"],
                "evidence": row["detached_evidence"].as_str().map(|s| clean_excerpt(s, 300)),
            }),
            None => Value::Null,
        };
        let blockers = self.scoped_blockers(&id, &scope, 32)?;
        let dependents = self.scoped_dependents(&id, &scope, 32)?;
        let activity_rows = self.query(
            "SELECT turn_id, owner, kind, comment, state, recorded_at
             FROM task_turn_updates WHERE task_id = ?1
             ORDER BY recorded_at DESC, turn_id DESC LIMIT ?2",
            &[json!(id), json!(MAX_ACTIVITY_DETAIL)],
        )?;
        let activity: Vec<Value> = activity_rows
            .into_iter()
            .map(|r| {
                json!({
                    "turn_id": r["turn_id"],
                    "author": r["owner"],
                    "kind": r["kind"],
                    "state": r["state"],
                    "recorded_at": r["recorded_at"],
                    "comment": r["comment"].as_str().map(|s| clean_excerpt(s, 400)),
                })
            })
            .collect();
        let mut response = json!({
            "version": 1,
            "project": self.project,
            "scope": scope,
            "browser_key": self.req.principal,
            "valid_for": valid_for,
            "observed_at": self.req.now,
            "task": task,
            "dependencies": {
                "blockers": blockers,
                "dependents": dependents,
            },
            "activity": activity,
        });
        trim_task_payload_to_budget(&mut response, MAX_STATUS_RESPONSE_BYTES)?;
        Ok(response)
    }

    pub(super) fn dashboard_phase(&self) -> Result<Value, Failure> {
        let PhaseRequest {
            scope,
            phase,
            limit,
        } = self.parse()?;
        validate_id(&phase)?;
        let limit = limit.unwrap_or(DEFAULT_STATUS_ROWS);
        if !(1..=MAX_STATUS_ROWS).contains(&limit) {
            return Err(Failure::bad_request("invalid dashboard phase limit"));
        }
        let valid_for = self.authorize_dashboard_scope(&scope)?;
        if tree(&scope) != "task" {
            return Err(not_found());
        }
        let (phase_id, phase_path, phase_stage) = if let Some(row) = self
            .query(
                "SELECT id, path, stage FROM workflow_phases WHERE id = ?1",
                &[json!(phase)],
            )?
            .pop()
        {
            let p = row["path"].as_str().ok_or_else(Failure::internal)?;
            if !p.starts_with(&scope) {
                return Err(not_found());
            }
            (
                row["id"].as_str().ok_or_else(Failure::internal)?.to_owned(),
                p.to_owned(),
                row["stage"].clone(),
            )
        } else if let Some(node) = self
            .query("SELECT id, path FROM nodes WHERE id = ?1", &[json!(phase)])?
            .pop()
        {
            let p = node["path"].as_str().ok_or_else(Failure::internal)?;
            if tree(p) != "task" || !p.starts_with(&scope) {
                return Err(not_found());
            }
            (
                node["id"]
                    .as_str()
                    .ok_or_else(Failure::internal)?
                    .to_owned(),
                p.to_owned(),
                Value::Null,
            )
        } else {
            return Err(not_found());
        };
        let phase_upper = scope_upper(&phase_path)?;
        let all_rows = self.query(
            &format!(
                "{STATUS_ROW_SELECT}
                 WHERE n.path >= ?5 AND n.path < ?6 AND substr(n.path, 1, 6) = '/task/'
                 ORDER BY n.priority DESC, n.path ASC",
            ),
            &[
                json!(scope),
                json!(scope_upper(&scope)?),
                json!(self.req.now),
                json!(self.now_micros),
                json!(phase_path),
                json!(phase_upper),
            ],
        )?;
        let mut total = 0usize;
        let mut in_process = 0usize;
        let mut queued = 0usize;
        let mut completed = 0usize;
        let mut by_status: BTreeMap<&str, usize> = BTreeMap::new();
        let mut waves_map: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
        let mut in_process_rows = Vec::new();
        let mut queued_rows = Vec::new();
        for row in &all_rows {
            let accepted_at = row["accepted_at"]
                .as_i64()
                .filter(|&v| v > 0)
                .map(|v| (v / 1_000_000).min(self.req.now));
            let (status, _) = resolve_status_and_state_since(row, self.req.now, accepted_at);
            total += 1;
            *by_status.entry(status).or_default() += 1;
            let prio = row["priority"].as_u64().unwrap_or(100);
            let wave = waves_map.entry(prio).or_insert((0, 0));
            wave.0 += 1;
            match status {
                "completed" | "resolved" => {
                    completed += 1;
                    wave.1 += 1;
                }
                s if is_in_process_status(s) => {
                    in_process += 1;
                    in_process_rows.push(row);
                }
                _ => {
                    queued += 1;
                    queued_rows.push(row);
                }
            }
        }
        let open_count = in_process_rows.len() + queued_rows.len();
        let has_more = open_count > usize::from(limit);
        let mut items = Vec::with_capacity(open_count.min(usize::from(limit)));
        for row in in_process_rows
            .into_iter()
            .chain(queued_rows)
            .take(usize::from(limit))
        {
            items.push(self.build_status_item(row, &scope)?);
        }
        let waves: Vec<Value> = waves_map
            .into_iter()
            .rev()
            .map(|(priority, (count, done))| {
                json!({"priority": priority, "total": count, "completed": done})
            })
            .collect();
        let mut response = json!({
            "version": 1,
            "project": self.project,
            "scope": scope,
            "browser_key": self.req.principal,
            "valid_for": valid_for,
            "observed_at": self.req.now,
            "phase": {
                "id": phase_id,
                "path": phase_path,
                "stage": phase_stage,
            },
            "counts": {
                "total": total,
                "in_process": in_process,
                "queued": queued,
                "completed": completed,
                "by_status": by_status,
            },
            "waves": waves,
            "has_more": has_more,
            "items": [],
        });
        trim_payload_to_budget(&mut response, &mut items, MAX_STATUS_RESPONSE_BYTES)?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_status_uses_authoritative_transition_timestamps() {
        let now = 1_000_000;
        let created = Some(now - 600);

        // Unrelated latest_activity_at must never reset dwell for awaiting-review.
        let awaiting = json!({
            "task_open": 1,
            "detached_state": "awaiting_review",
            "detached_state_since": now - 120,
            "latest_activity_at": now - 1,
        });
        assert_eq!(
            resolve_status_and_state_since(&awaiting, now, created),
            ("awaiting-review", Some(now - 120))
        );

        // Workflow hold uses workflow_attempt_hold_current.recorded_at (micros -> secs).
        let held = json!({
            "task_open": 1,
            "hold_active": 1,
            "hold_recorded_at": (now - 45) * 1_000_000,
            "latest_activity_at": now - 1,
        });
        assert_eq!(
            resolve_status_and_state_since(&held, now, created),
            ("held", Some(now - 45))
        );

        // Unaccepted task without blockers is "unaccepted", never "ready".
        let unaccepted = json!({"task_open": 1, "is_blocked": 0});
        assert_eq!(
            resolve_status_and_state_since(&unaccepted, now, None),
            ("unaccepted", None)
        );

        // Blocked task without edge timestamp returns null ("unknown").
        let blocked = json!({"task_open": 1, "is_blocked": 1});
        assert_eq!(
            resolve_status_and_state_since(&blocked, now, created),
            ("blocked", None)
        );

        // Released claim advances ready state_since to latest_lease_released_at.
        let released = json!({
            "task_open": 1,
            "is_blocked": 0,
            "latest_lease_released_at": now - 30,
        });
        assert_eq!(
            resolve_status_and_state_since(&released, now, created),
            ("ready", Some(now - 30))
        );

        // N2: Expired/revoked lease where latest_claim_acquired_at is newer than every
        // known return-to-ready time must return None ("unknown"), never accepted_at.
        let expired_lease = json!({
            "task_open": 1,
            "is_blocked": 0,
            "latest_claim_acquired_at": (now - 100) * 1_000_000,
        });
        assert_eq!(
            resolve_status_and_state_since(&expired_lease, now, created),
            ("ready", None)
        );

        // N2: Cancelled deferral uses the undefer event's recorded_at (never the cancelled deadline).
        let undeferred = json!({
            "task_open": 1,
            "is_blocked": 0,
            "latest_deferral_recorded_at": now - 30,
            "latest_deferral_until": Value::Null,
        });
        assert_eq!(
            resolve_status_and_state_since(&undeferred, now, created),
            ("ready", Some(now - 30))
        );

        // N2: Expired deferral uses its expired deferred_until deadline.
        let expired_deferral = json!({
            "task_open": 1,
            "is_blocked": 0,
            "latest_deferral_recorded_at": now - 120,
            "latest_deferral_until": now - 15,
        });
        assert_eq!(
            resolve_status_and_state_since(&expired_deferral, now, created),
            ("ready", Some(now - 15))
        );
    }

    #[test]
    fn trim_payload_to_budget_trims_long_phases_when_items_empty() {
        let phases: Vec<Value> = (0..64)
            .map(|i| json!({"id": format!("lp-{i:02}"), "path": format!("/task/{}/p-{i}/", "a".repeat(1200))}))
            .collect();
        let mut response = json!({"has_more": false, "items": [], "phases": phases});
        let mut items = Vec::new();
        trim_payload_to_budget(&mut response, &mut items, MAX_STATUS_RESPONSE_BYTES).unwrap();
        let len = serde_json::to_vec(&response).unwrap().len();
        assert!(len <= MAX_STATUS_RESPONSE_BYTES, "len={len}");
        assert_eq!(response["phases_truncated"], true);
    }
}
