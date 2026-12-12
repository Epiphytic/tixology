use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    watch::{DispatchScope, DispatchStage, task_readable},
    workflow_registry::{StagedProfile, hex_digest},
};

const REPLAY_WINDOW: i64 = 2_048;
const PAGE_SIZE: i64 = 64;
const STATE_BASE: &str = "https://tixology.dev/workflows/reviewed-build#";

struct CursorScope([u8; 32]);

impl CursorScope {
    fn new(project: &str, actor: &str, scope: &DispatchScope) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"tixology-workflow-dispatch-v1\0");
        for part in [
            project,
            actor,
            &scope.phase,
            scope.stage.name(),
            scope.task.as_deref().unwrap_or(""),
        ] {
            hash.update(part.as_bytes());
            hash.update(b"\0");
        }
        Self(hash.finalize().into())
    }

    fn cursor(&self, sequence: i64) -> String {
        format!("v1.{sequence}.{}", hex_digest(&self.0))
    }

    fn sequence(&self, cursor: &str) -> Result<i64, Failure> {
        let invalid = || Failure::bad_request("invalid workflow dispatch cursor for this scope");
        let mut fields = cursor.split('.');
        let (Some("v1"), Some(raw), Some(key), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(invalid());
        };
        if key != hex_digest(&self.0) {
            return Err(invalid());
        }
        let sequence = raw.parse::<i64>().map_err(|_| invalid())?;
        if sequence < 0 || sequence.to_string() != raw {
            return Err(invalid());
        }
        Ok(sequence)
    }
}

fn state_matches(stage: DispatchStage, state: &str) -> bool {
    let Some(state) = state.strip_prefix(STATE_BASE) else {
        return false;
    };
    match stage {
        DispatchStage::Build => matches!(
            state,
            "enrollment"
                | "ready"
                | "claimed"
                | "in-progress"
                | "committed"
                | "rework-enrollment"
                | "hold-requested"
                | "builder-hold-unconfirmed"
                | "on-hold"
        ),
        DispatchStage::Review => {
            matches!(
                state,
                "ontology-ready"
                    | "ontology-in-review"
                    | "technical-review-ready"
                    | "technical-in-review"
                    | "approval-request-ready"
                    | "waiting-for-approval"
            ) || state.starts_with("ontology-in-review-hold")
                || state.starts_with("technical-in-review-hold")
        }
        DispatchStage::Integration => {
            matches!(state, "ready-to-push" | "integrating" | "closeout-ready")
                || state.starts_with("integrating-hold-")
        }
    }
}

impl Operation<'_> {
    pub(super) fn read_workflow_dispatch(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let query = self
            .req
            .route
            .split_once('?')
            .ok_or_else(|| Failure::bad_request("workflow dispatch requires phase and stage"))?
            .1;
        let (scope, cursor) = DispatchScope::parse(query, true)?;
        let phase_path =
            scope.authorize(self.db, &self.req.principal, self.req.now, self.evidence)?;
        let binding = CursorScope::new(self.project, &self.req.principal, &scope);
        let current = self
            .query(
                "SELECT COALESCE(MAX(sequence),0) AS sequence FROM workflow_handoff_notifications",
                &[],
            )?
            .pop()
            .and_then(|row| row["sequence"].as_i64())
            .ok_or_else(Failure::internal)?;
        let previous = cursor.map(|cursor| binding.sequence(cursor)).transpose()?;

        if let Some(previous) = previous
            && previous <= current
            && current - previous <= REPLAY_WINDOW
        {
            let mut events = Vec::new();
            let mut position = previous;
            let rows = self.query(
                "SELECT event.sequence, event.task_id, event.workflow_digest, event.work_revision,
                        event.transition, event.from_state, event.to_state, event.event_id,
                        event.recorded_at, n.path,
                        EXISTS (SELECT 1 FROM workflow_phase_members member
                                WHERE member.task_id = n.id AND member.phase_id = ?4) AS phase_member
                   FROM workflow_handoff_notifications event JOIN nodes n ON n.id = event.task_id
                  WHERE event.sequence > ?1 AND event.sequence <= ?2
                  ORDER BY event.sequence LIMIT ?3",
                &[json!(previous), json!(current), json!(PAGE_SIZE), json!(scope.phase)],
            )?;
            let more = rows.len() == PAGE_SIZE as usize;
            for mut row in rows {
                position = row["sequence"].as_i64().ok_or_else(Failure::internal)?;
                let path = row["path"].as_str().ok_or_else(Failure::internal)?;
                if row["phase_member"] != 1
                    || !path.starts_with(&phase_path)
                    || scope.task.as_ref().is_some_and(|id| row["task_id"] != *id)
                    || !["from_state", "to_state"].iter().any(|key| {
                        row[key]
                            .as_str()
                            .is_some_and(|state| state_matches(scope.stage, state))
                    })
                    || !task_readable(
                        self.db,
                        &self.req.principal,
                        path,
                        self.req.now,
                        self.evidence,
                    )?
                {
                    continue;
                }
                let fields = row.as_object_mut().ok_or_else(Failure::internal)?;
                fields.remove("path");
                fields.remove("phase_member");
                fields.remove("sequence");
                events.push(row);
            }
            let position = if more { position } else { current };
            return Ok(json!({
                "type": "replay", "cursor": binding.cursor(position), "events": events, "more": position < current,
            }));
        }

        let (tasks, expiry_alerts) = self.dispatch_snapshot(&scope)?;
        let live = self.dispatch_live(&scope)?;
        Ok(json!({
            "type": if previous.is_none() { "snapshot" } else { "resync_required" },
            "cursor": binding.cursor(current), "tasks": tasks, "live": live,
            "expiry_alerts": expiry_alerts,
        }))
    }

    fn dispatch_snapshot(
        &self,
        scope: &DispatchScope,
    ) -> Result<(Vec<Value>, Vec<Value>), Failure> {
        let mut schedule = self.read_scoped_phase_schedule(&scope.phase, scope.task.as_deref())?;
        let scoped = |snapshot: &mut Value, key: &str| -> Result<Vec<Value>, Failure> {
            let rows = snapshot
                .get_mut(key)
                .and_then(Value::as_array_mut)
                .ok_or_else(Failure::internal)?;
            Ok(std::mem::take(rows)
                .into_iter()
                .filter(|row| {
                    row["stage"] == scope.stage.name()
                        && scope.task.as_ref().is_none_or(|id| row["task_id"] == *id)
                })
                .collect())
        };
        let mut tasks = scoped(&mut schedule, "ready")?;
        for row in &mut tasks {
            if matches!(scope.stage, DispatchStage::Integration)
                && row["workflow_digest"]
                    .as_str()
                    .and_then(StagedProfile::recognize)
                    .and_then(StagedProfile::working_approval_gate)
                    == Some(true)
            {
                row["requires_provider_observation"] = json!(true);
            }
        }
        Ok((tasks, scoped(&mut schedule, "expiry_alerts")?))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRequest {
    phase: String,
    stage: DispatchStage,
    task: Option<String>,
    lease_seconds: i64,
    operation_key: String,
    provider_observation: Option<Value>,
}

fn claim_payload(row: &Value, input: &ClaimRequest) -> Value {
    let step = &row["step"];
    let key = hex_digest(
        &Sha256::digest(format!(
            "tixology-workflow-dispatch-claim-v1\0{}",
            input.operation_key
        ))
        .into(),
    );
    let mut body = json!({
        "workflow_digest": row["workflow_digest"],
        "expected_revision": row["work_revision"],
        "expected_sequence": step["expected_sequence"],
        "expected_generation": step["expected_generation"],
        "lease_seconds": input.lease_seconds,
        "idempotency_key": key,
    });
    match input.stage {
        DispatchStage::Build => {
            body["attempt"] = json!(1);
            body["role"] = row["claim_role"].clone();
            body["expected_state"] = row["expected_state"].clone();
            body["enrollment_grant_id"] = step["grant_id"].clone();
        }
        DispatchStage::Review => {
            body["attempt"] = json!(1);
            body["role"] = row["claim_role"].clone();
            body["expected_state"] = row["expected_state"].clone();
            body["review_grant_id"] = step["grant_id"].clone();
            for field in [
                "enrollment_event_id",
                "artifact_event_id",
                "ontology_event_id",
            ] {
                if let Some(value) = step.get(field) {
                    body[field] = value.clone();
                }
            }
        }
        DispatchStage::Integration => {
            for field in ["grant_id", "authorization_event_id", "approval_digest"] {
                body[field] = step[field].clone();
            }
            if let Some(observation) = &input.provider_observation {
                body["provider_observation"] = observation.clone();
            }
        }
    }
    body
}

fn stage_roles(stage: DispatchStage) -> [&'static str; 2] {
    const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
    const INTEGRATOR: &str = "https://tixology.dev/workflows/reviewed-build#integrator";
    match stage {
        DispatchStage::Build => [BUILDER, BUILDER],
        DispatchStage::Review => [
            "https://tixology.dev/workflows/reviewed-build#ontology-reviewer",
            "https://tixology.dev/workflows/reviewed-build#technical-reviewer",
        ],
        DispatchStage::Integration => [INTEGRATOR, INTEGRATOR],
    }
}

impl Operation<'_> {
    fn dispatch_live(&self, scope: &DispatchScope) -> Result<Vec<Value>, Failure> {
        use crate::authority::{APPROVE, CLAIM};
        let [first, second] = stage_roles(scope.stage);
        let rows = self.query(
            "SELECT lease.task_id, lease.role, lease.digest AS workflow_digest,
                    lease.work_revision, lease.generation, lease.event_id, lease.grant_id,
                    lease.effective_expires_at AS expires_at, pin.state, n.path
               FROM workflow_working_role_leases entry
               JOIN workflow_working_lease_fences lease ON lease.event_id = entry.event_id
               JOIN task_workflow_pins pin ON pin.task_id = lease.task_id AND pin.digest = lease.digest
               JOIN task_work_state work ON work.task_id = pin.task_id
                    AND work.effective_revision = lease.work_revision
               JOIN workflow_phase_members member ON member.task_id = pin.task_id
               JOIN nodes n ON n.id = pin.task_id
              WHERE entry.holder = ?1 AND entry.role IN (?2, ?3) AND member.phase_id = ?4
                AND lease.active_until > ?5 AND n.task_open = 1
                AND (?6 IS NULL OR n.id = ?6)
              ORDER BY lease.task_id, lease.role LIMIT 65",
            &[
                json!(self.req.principal), json!(first), json!(second), json!(scope.phase),
                json!(self.now_micros), json!(scope.task),
            ],
        )?;
        if rows.len() > 64 {
            return Err(Failure::new(
                413,
                "workflow dispatch live lease bound exceeded",
            ));
        }
        let action = match scope.stage {
            DispatchStage::Build => CLAIM,
            _ => APPROVE,
        };
        let mut live = Vec::new();
        for mut row in rows {
            let path = row["path"].as_str().ok_or_else(Failure::internal)?;
            let grant_id = row["grant_id"].as_str().ok_or_else(Failure::internal)?;
            if !self.permitted("task", path, crate::authority::READ)?
                || !self.live_grant(grant_id)?.is_some_and(|grant| {
                    grant.recipient == self.req.principal
                        && grant.tree == "task"
                        && path.starts_with(&grant.branch)
                        && grant.actions & action != 0
                })
            {
                continue;
            }
            row.as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("path");
            row["stage"] = json!(scope.stage.name());
            live.push(row);
        }
        Ok(live)
    }

    pub(super) fn claim_workflow_dispatch(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let input: ClaimRequest = self.parse()?;
        crate::validate_id(&input.phase)?;
        crate::validate_id(&input.operation_key)?;
        if let Some(task) = &input.task {
            crate::validate_id(task)?;
        }
        if !(1..=300).contains(&input.lease_seconds) {
            return Err(Failure::bad_request(
                "workflow dispatch requires a lease of 1 to 300 seconds",
            ));
        }
        if input.provider_observation.is_some()
            && (!matches!(input.stage, DispatchStage::Integration) || input.task.is_none())
        {
            return Err(Failure::bad_request(
                "provider observation requires a specific integration task",
            ));
        }
        let scope = DispatchScope {
            phase: input.phase.clone(),
            task: input.task.clone(),
            stage: input.stage,
        };
        scope.authorize(self.db, &self.req.principal, self.req.now, self.evidence)?;
        let digest = hex_digest(&Sha256::digest(&self.req.body).into());
        if let Some(entry) = self
            .query(
                "SELECT request_digest, task_id, role, adapter_body FROM workflow_dispatch_claims
               WHERE actor = ?1 AND operation_key = ?2",
                &[json!(self.req.principal), json!(input.operation_key)],
            )?
            .pop()
        {
            if entry["request_digest"] != digest {
                return Err(Failure::new(
                    409,
                    "workflow dispatch operation key already used",
                ));
            }
            let mut exact_scope = scope.clone();
            exact_scope.task = Some(
                entry["task_id"]
                    .as_str()
                    .ok_or_else(Failure::internal)?
                    .to_owned(),
            );
            exact_scope.authorize(self.db, &self.req.principal, self.req.now, self.evidence)?;
            let body = entry["adapter_body"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            return self.apply_dispatch_claim(&entry, input.stage, body.as_bytes());
        }

        if let Some(live) = self.dispatch_live(&scope)?.into_iter().next() {
            return Ok(json!({
                "task_id": live["task_id"], "stage": input.stage.name(), "role": live["role"],
                "workflow_digest": live["workflow_digest"], "work_revision": live["work_revision"],
                "lease": live, "resumed": true,
            }));
        }
        let (tasks, _) = self.dispatch_snapshot(&scope)?;
        let mut requires_provider = false;
        let candidate = tasks.into_iter().find(|row| {
            if row["requires_provider_observation"] == true && input.provider_observation.is_none()
            {
                requires_provider = true;
                return false;
            }
            true
        });
        let Some(row) = candidate else {
            if requires_provider && input.task.is_some() {
                return Err(Failure::new(
                    409,
                    "the selected integration task requires fresh provider observation",
                ));
            }
            return Ok(json!({"task_id": null, "lease": null}));
        };
        let body = claim_payload(&row, &input);
        let bytes = serde_json::to_string(&body).map_err(|_| Failure::internal())?;
        let entry = json!({"task_id": row["task_id"], "role": row["claim_role"]});
        let response = self.apply_dispatch_claim(&entry, input.stage, bytes.as_bytes())?;
        self.query(
            "INSERT INTO workflow_dispatch_claims (actor, operation_key, request_digest, task_id, role, stage, adapter_body)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            &[json!(self.req.principal), json!(input.operation_key), json!(digest), entry["task_id"].clone(),
              entry["role"].clone(), json!(input.stage.name()), json!(bytes)],
        )?;
        Ok(response)
    }

    // The host has authenticated the dispatch request and opened its write
    // transaction. Derive only the exact adapter body selected in that same
    // transaction and keep the original credential and consumed event.
    fn apply_dispatch_claim(
        &self,
        entry: &Value,
        stage: DispatchStage,
        bytes: &[u8],
    ) -> Result<Value, Failure> {
        let task = entry["task_id"].as_str().ok_or_else(Failure::internal)?;
        let suffix = match stage {
            DispatchStage::Build => "leases",
            DispatchStage::Review => "review-leases",
            DispatchStage::Integration => "attempts/1/integration-leases",
        };
        let request = crate::Request {
            method: self.req.method.clone(),
            route: format!("/tasks/{task}/workflow/{suffix}"),
            body: bytes.to_vec(),
            principal: self.req.principal.clone(),
            event_id: self.req.event_id.clone(),
            valid_until: self.req.valid_until,
            now: self.req.now,
            operator: self.req.operator.clone(),
        };
        let mut operation = Operation::new(self.db, &request, self.project, self.now_micros);
        operation.evidence = self.evidence;
        operation.mechanism = self.mechanism;
        operation.credential_expires_at = self.credential_expires_at;
        let lease = match stage {
            DispatchStage::Build => operation.claim_preview_lease(task)?,
            DispatchStage::Review => operation.claim_preview_review_lease(task)?,
            DispatchStage::Integration => operation.claim_integration(task, "1")?,
        };
        let body: Value = serde_json::from_slice(bytes).map_err(|_| Failure::internal())?;
        Ok(json!({
            "task_id": task, "stage": stage.name(), "role": entry["role"],
            "workflow_digest": body["workflow_digest"], "work_revision": body["expected_revision"],
            "lease": lease, "resumed": false,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_cursor_is_canonical_and_bound_to_project_actor_and_selector() {
        let (scope, _) =
            DispatchScope::parse("phase=release&stage=build&task=parser", false).unwrap();
        let binding = CursorScope::new("release-tools", "actor-one", &scope);
        let cursor = binding.cursor(49);
        assert_eq!(binding.sequence(&cursor).unwrap(), 49);
        for (project, actor) in [("different", "actor-one"), ("release-tools", "actor-two")] {
            assert!(
                CursorScope::new(project, actor, &scope)
                    .sequence(&cursor)
                    .is_err()
            );
        }
        let (other, _) =
            DispatchScope::parse("phase=release&stage=review&task=parser", false).unwrap();
        assert!(
            CursorScope::new("release-tools", "actor-one", &other)
                .sequence(&cursor)
                .is_err()
        );
        assert!(binding.sequence(&cursor.replace(".49.", ".049.")).is_err());
        assert!(binding.sequence(&cursor.replace(".49.", ".-49.")).is_err());
    }

    #[test]
    fn gated_integration_dispatch_preserves_provider_witness_as_an_exact_adapter_field() {
        let witness = json!({"observed_at": 123, "observation": {"kind": "open"}});
        let scope = ClaimRequest {
            phase: "release".into(),
            stage: DispatchStage::Integration,
            task: Some("parser".into()),
            lease_seconds: 30,
            operation_key: "fixture".into(),
            provider_observation: Some(witness.clone()),
        };
        let row = json!({
            "workflow_digest": "incoming-digest", "work_revision": 42,
            "step": {"expected_sequence": 12, "expected_generation": 3, "grant_id": "scoped-integrator",
                     "authorization_event_id": "verified-authorization", "approval_digest": "approval-digest",
                     "route": "/ignored-route"},
        });
        let body = claim_payload(&row, &scope);
        assert_eq!(body["provider_observation"], witness);
        assert_eq!(body["approval_digest"], "approval-digest");
        assert_eq!(body["expected_revision"], 42);
        assert!(body.get("route").is_none());
        assert!(body.get("task").is_none());
    }
}
