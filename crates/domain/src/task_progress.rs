use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::READ,
    forest::{StoredNode, not_found},
    task_handoffs::StoredHandoff,
};

const MAX_COMMENTS: usize = 20;
const MAX_COMMENT_BYTES: usize = 16 * 1024;

pub(super) struct ProgressInputs<'a> {
    pub(super) task: &'a StoredNode,
    pub(super) revision: i64,
    pub(super) pending_revision: Option<i64>,
    pub(super) handoff: Option<&'a StoredHandoff>,
    pub(super) review_feedback: Option<&'a Value>,
    pub(super) observed_head: Option<&'a str>,
}

impl Operation<'_> {
    /// Reuse the same projection for claim context and execution briefs.
    /// Review feedback must come from the live, authorized review feedback read.
    pub(super) fn reconcile_task_progress(
        &self,
        inputs: ProgressInputs<'_>,
    ) -> Result<Value, Failure> {
        if !self.permitted("task", &inputs.task.path, READ)? {
            return Err(not_found());
        }
        let mut conflicts = Vec::new();
        let current = current_handoff(&inputs, &mut conflicts);
        let (comments, history_truncated) =
            self.progress_comments(&inputs, current, &mut conflicts)?;
        let latest = comments.last();
        let mut unknowns = Vec::new();
        if latest.is_none() && current.is_none() {
            unknowns.push("history");
        }
        if comments.iter().any(|comment| comment["revision"].is_null()) {
            unknowns.push("comment_revision");
        }
        if current.is_some_and(|handoff| handoff.missing_comment_anchor)
            || comments.iter().any(|comment| comment["order"] == "unknown")
        {
            unknowns.push("comment_order");
        }
        let document: Value =
            serde_json::from_str(&inputs.task.document).map_err(|_| Failure::internal())?;
        let first_action = document["first_action"]
            .as_str()
            .filter(|text| !text.trim().is_empty());
        let reported = current.map_or(&Value::Null, |handoff| &handoff.record);
        let (source, confidence, mut next_action) = if let Some(handoff) = current {
            let action = if latest.is_some() {
                Some("Reconcile later progress comments with the handoff.")
            } else {
                handoff.record["next_action"].as_str()
            };
            (Some(handoff_source(handoff)), "reported", action)
        } else if let Some(comment) = latest {
            let sequence = comment["sequence"].as_i64().ok_or_else(Failure::internal)?;
            (
                Some(format!("comment:{sequence}")),
                "reported",
                Some("Compare the latest progress comment with the assignment."),
            )
        } else if first_action.is_some() {
            (
                Some(format!("task:{}", inputs.revision)),
                "assigned",
                first_action,
            )
        } else {
            (None, "unknown", None)
        };

        let mut next_action_source = source.clone();
        let review = review_progress(&inputs, current, &mut conflicts);
        if let Some(review) = &review {
            next_action_source = review["source"].as_str().map(str::to_owned);
            next_action = if review["applies"] == true {
                if review["status"] == "recorded" {
                    Some("Read the reviewer correction and check the requested changes.")
                } else {
                    Some("Get the requested changes from the coordinator.")
                }
            } else {
                Some("Compare the current head with the reviewed commit.")
            };
        }
        if let Some(pending) = inputs.pending_revision {
            next_action = Some("Review and acknowledge the pending assignment revision.");
            next_action_source = Some(format!("task:{pending}"));
        }
        if next_action.is_none() {
            unknowns.push("next_action");
        }
        let mut work = ReportedWork::from_handoff(current, &mut conflicts);
        let mut latest_has_work_labels = false;
        for comment in comments
            .iter()
            .filter(|comment| comment["order"] == "known")
        {
            latest_has_work_labels = work.apply_comment(comment, &mut conflicts);
        }
        if current.is_none()
            && work.remaining.is_empty()
            && !latest_has_work_labels
            && let Some(comment) = latest
            && let Some(text) = comment["comment"].as_str()
        {
            work.add("remaining", text, &comment_source(comment), &mut conflicts);
        }
        if let Some(review) = review.as_ref().filter(|review| review["applies"] == true)
            && let (Some(correction), Some(source)) =
                (review["correction"].as_str(), review["source"].as_str())
        {
            work.add("remaining", correction, source, &mut conflicts);
        }
        if reported["completed"].is_null() && work.completed.is_empty() {
            unknowns.push("completed");
        }
        if reported["remaining"].is_null() && work.remaining.is_empty() {
            unknowns.push("remaining");
        }
        for field in ["failed_attempts", "blockers", "state", "verification"] {
            if reported[field].is_null() {
                unknowns.push(field);
            }
        }
        if inputs.observed_head.is_none() {
            unknowns.push("observed_head");
        }
        if current.is_some() {
            for (field, path) in [
                ("branch", "state.branch"),
                ("worktree", "state.worktree"),
                ("commit", "state.commit"),
                ("pr", "state.pr"),
                ("dirty", "state.dirty"),
            ] {
                if reported["state"][field].is_null() {
                    unknowns.push(path);
                }
            }
        }
        let verification = reported["verification"]
            .as_array()
            .map(|reports| json!({"confidence": "reported", "results": reports}));
        Ok(json!({
            "handoff": reported, "latest_comment": latest, "comments": comments,
            "next_action": next_action, "next_action_source": next_action_source,
            "source": source, "confidence": confidence,
            "revision": inputs.revision, "pending_revision": inputs.pending_revision,
            "completed": reported_items(&work.completed, &reported["completed"]),
            "remaining": reported_items(&work.remaining, &reported["remaining"]),
            "work_reports": work.reports, "suggested_next_actions": work.next_actions,
            "failed_attempts": reported["failed_attempts"], "blockers": reported["blockers"],
            "state": reported["state"], "verification": verification, "review": review,
            "conflicts": conflicts, "unknowns": unknowns, "history_truncated": history_truncated,
        }))
    }

    fn progress_comments(
        &self,
        inputs: &ProgressInputs<'_>,
        current: Option<&StoredHandoff>,
        conflicts: &mut Vec<Value>,
    ) -> Result<(Vec<Value>, bool), Failure> {
        let watermark = current.and_then(|handoff| handoff.comment_sequence);
        let handoff_time = current.and_then(|handoff| handoff.record["time"].as_i64());
        let mut comments = Vec::new();
        let mut bytes = 0;
        let mut stale_comment = None;
        let rows = self.query(
            "SELECT rowid AS sequence, owner, kind, revision, recorded_at,
                    CASE WHEN ?2 IS NULL AND recorded_at = ?3 THEN 'unknown' ELSE 'known' END AS 'order',
                    comment
             FROM task_turn_updates
             WHERE task_id = ?1 AND kind IN ('comment', 'turn_update')
               AND ((?2 IS NOT NULL AND rowid > ?2)
                    OR (?2 IS NULL AND (?3 IS NULL OR recorded_at >= ?3)))
               AND lower(trim(comment, char(9) || char(10) || char(13) || ' '))
                   NOT IN ('', 'heartbeat', 'heartbeat.', 'lease renewed', 'lease renewed.')
             ORDER BY rowid DESC LIMIT ?4",
            &[json!(inputs.task.id), json!(watermark), json!(handoff_time),
              json!(MAX_COMMENTS + 1)],
        )?;
        let mut truncated = rows.len() > MAX_COMMENTS;
        for row in rows {
            if let Some(revision) = row["revision"].as_i64()
                && revision != inputs.revision
            {
                if stale_comment.is_none() {
                    stale_comment = Some(
                        json!({"code":"stale_revision", "source":comment_source(&row),
                        "reported_revision":revision, "current_revision":inputs.revision}),
                    );
                }
                continue;
            }
            bytes += row.to_string().len();
            if comments.len() == MAX_COMMENTS || bytes > MAX_COMMENT_BYTES && !comments.is_empty() {
                truncated = true;
                break;
            }
            comments.push(row);
        }
        conflicts.extend(stale_comment);
        comments.reverse();
        Ok((comments, truncated))
    }
}

#[derive(Default)]
struct ReportedWork {
    completed: Vec<String>,
    remaining: Vec<String>,
    sources: BTreeMap<(String, &'static str), String>,
    reports: Vec<Value>,
    next_actions: Vec<Value>,
}

impl ReportedWork {
    fn from_handoff(handoff: Option<&StoredHandoff>, conflicts: &mut Vec<Value>) -> Self {
        let mut work = Self::default();
        if let Some(handoff) = handoff {
            let source = handoff_source(handoff);
            for field in ["completed", "remaining"] {
                for item in handoff.record[field]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    work.add(field, item, &source, conflicts);
                }
            }
        }
        work
    }

    fn apply_comment(&mut self, comment: &Value, conflicts: &mut Vec<Value>) -> bool {
        let Some(text) = comment["comment"].as_str() else {
            return false;
        };
        let source = comment_source(comment);
        let mut has_work_labels = false;
        for (label, item) in text.lines().filter_map(|line| line.split_once(':')) {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            match label.trim().to_ascii_lowercase().as_str() {
                "completed" => self.add("completed", item, &source, conflicts),
                "remaining" => self.add("remaining", item, &source, conflicts),
                "next" => self
                    .next_actions
                    .push(json!({"source":source, "text":item, "confidence":"reported"})),
                _ => continue,
            }
            has_work_labels = true;
        }
        has_work_labels
    }

    fn add(&mut self, field: &'static str, item: &str, source: &str, conflicts: &mut Vec<Value>) {
        let key = item.trim().to_ascii_lowercase();
        if self.sources.contains_key(&(key.clone(), field)) {
            return;
        }
        let (items, opposite) = if field == "completed" {
            (&mut self.completed, "remaining")
        } else {
            (&mut self.remaining, "completed")
        };
        if let Some(previous) = self.sources.get(&(key.clone(), opposite)) {
            conflicts.push(
                json!({"code":"reported_work_conflict", "sources":[previous, source],
                "field":field, "index":items.len()}),
            );
        }
        self.sources.insert((key, field), source.to_owned());
        self.reports.push(
            json!({"source":source, "confidence":"reported", "field":field, "index":items.len()}),
        );
        items.push(item.to_owned());
    }
}

fn reported_items(items: &[String], baseline: &Value) -> Value {
    if baseline.is_null() && items.is_empty() {
        Value::Null
    } else {
        json!(items)
    }
}

fn comment_source(comment: &Value) -> String {
    format!("comment:{}", comment["sequence"])
}

fn current_handoff<'a>(
    inputs: &ProgressInputs<'a>,
    conflicts: &mut Vec<Value>,
) -> Option<&'a StoredHandoff> {
    let handoff = inputs.handoff?;
    if handoff.record["revision"] != inputs.revision {
        conflicts.push(json!({
            "code": "stale_revision", "source": handoff_source(handoff),
            "reported_revision": handoff.record["revision"], "current_revision": inputs.revision,
        }));
        return None;
    }
    if let (Some(head), Some(commit)) = (
        inputs.observed_head,
        handoff.record["state"]["commit"].as_str(),
    ) && !head.eq_ignore_ascii_case(commit)
    {
        conflicts.push(json!({
            "code": "changed_head", "source": handoff_source(handoff),
            "reported_head": commit, "current_head": head,
        }));
        return None;
    }
    Some(handoff)
}

fn review_progress(
    inputs: &ProgressInputs<'_>,
    handoff: Option<&StoredHandoff>,
    conflicts: &mut Vec<Value>,
) -> Option<Value> {
    let feedback = inputs.review_feedback?;
    let source = format!("review:{}", feedback["decision_operation_id"].as_str()?);
    let head = feedback["artifact_head"].as_str()?;
    let current_head = inputs
        .observed_head
        .or_else(|| handoff.and_then(|handoff| handoff.record["state"]["commit"].as_str()));
    let applies = current_head.is_none_or(|current| current.eq_ignore_ascii_case(head));
    if applies {
        if let Some(handoff) = handoff {
            conflicts.push(json!({"code": "review_changes_requested", "source": source,
                "handoff": handoff_source(handoff)}));
        }
    } else {
        conflicts.push(json!({"code": "changed_review_head", "source": source,
            "reviewed_head": head, "current_head": current_head}));
    }
    Some(json!({
        "source": source, "confidence": "verified", "decision": "changes_requested",
        "applies": applies, "revision": feedback["revision"], "artifact_head": head,
        "status": feedback["status"], "review_generation": feedback["review_generation"],
        "submission": feedback["handoff_operation_id"], "correction": feedback["builder_feedback"],
    }))
}

fn handoff_source(handoff: &StoredHandoff) -> String {
    format!("handoff:{}", handoff.record["sequence"])
}
