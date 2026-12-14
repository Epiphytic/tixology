use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tixology_workflow::{Evidence, Facts};

use crate::{
    Failure, Operation,
    forest::StoredNode,
    workflow_enrollment::EnrollmentBinding,
    workflow_integration_preview::{IntegrationProof, Kind, OpenPullObservation, independent_of},
};

use super::{
    MICROS_PER_SECOND, NS, WorkingEvent,
    integration::{READY, ROLE, decode, text, validate_proof},
    key_conflict, stale,
};

pub(super) const HELD: &str = "integrating-hold-unconfirmed";
pub(super) const RESUME: &str = "integrating-hold-resume-unconfirmed";
const CONTROLLER: &str = "https://tixology.dev/workflows/reviewed-build#hold-controller";
const FRESH_FOR: i64 = 300 * MICROS_PER_SECOND;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    pub(super) workflow_digest: String,
    pub(super) expected_revision: i64,
    pub(super) expected_sequence: u64,
    pub(super) hold_event_id: String,
    pub(super) lease_event_id: String,
    pub(super) lease_generation: i64,
    pub(super) authorization_event_id: String,
    pub(super) approval_digest: String,
}

impl Scope {
    fn from_hold(binding: &EnrollmentBinding, hold: &Value, approval: &Value) -> Value {
        json!({
            "workflow_digest": binding.digest, "expected_revision": binding.revision,
            "expected_sequence": hold["expected_sequence"], "hold_event_id": hold["hold_event_id"],
            "lease_event_id": hold["lease_event_id"], "lease_generation": hold["lease_generation"],
            "authorization_event_id": approval["event_id"], "approval_digest": approval["approval_digest"],
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum ProviderObservation {
    Open {
        pull_request: OpenPullObservation,
    },
    Merged {
        draft: bool,
        proof: Box<IntegrationProof>,
    },
}

#[cfg(test)]
#[test]
fn merged_observation_round_trips_the_nested_proof() {
    let wire = json!({
        "kind": "merged",
        "draft": false,
        "proof": {
            "pull_request_id": "PR_example",
            "pull_request_number": "42",
            "base_repository_id": "base",
            "head_repository_id": "head",
            "target_ref": "refs/heads/main",
            "head": "a".repeat(40),
            "merge_commit": "b".repeat(40),
            "first_parent": "c".repeat(40),
            "second_parent": "a".repeat(40),
            "merge_parent_count": 2,
            "merge_tree": "d".repeat(40),
            "reviewed_head_tree": "d".repeat(40),
            "target_tip": "b".repeat(40),
            "target_contains_merge": true,
            "reported_merged_at": 1000,
            "verification": "github",
        },
    });
    let observation: ProviderObservation = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(observation).unwrap(), wire);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    scope: Scope,
    grant_id: String,
    idempotency_key: String,
    observed_at: i64,
    observation: ProviderObservation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resume {
    scope: Scope,
    hold_grant_id: String,
    idempotency_key: String,
    observation_event_id: String,
}

impl Operation<'_> {
    pub(super) fn working_integrator_recovery_schema(&self) -> Result<bool, Failure> {
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_working_integrator_observations'",
            &[],
        )?.is_empty())
    }

    fn working_recovery_node(&self, id: &str) -> Result<StoredNode, Failure> {
        self.require_preview_signed_body()?;
        if !self.working_integrator_recovery_schema()? {
            return Err(stale());
        }
        self.preview_read_node(id)
    }

    fn working_integrator_hold(
        &self,
        binding: &EnrollmentBinding,
        approval: &Value,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT * FROM workflow_working_integrator_recovery_holds
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3 AND artifact_event_id = ?4",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    approval["artifact_event_id"].clone(),
                ],
            )?
            .pop())
    }

    fn exact_integrator_hold(
        &self,
        binding: &EnrollmentBinding,
        scope: &Scope,
        approval: &Value,
    ) -> Result<Value, Failure> {
        let hold = self
            .working_integrator_hold(binding, approval)?
            .ok_or_else(stale)?;
        if json!(scope) != Scope::from_hold(binding, &hold, approval) {
            return Err(stale());
        }
        Ok(hold)
    }

    fn working_provider_lineage(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        approval: &Value,
        grant: &str,
    ) -> Result<Value, Failure> {
        if approval["actor"] != self.req.principal || approval["grant_id"] != grant {
            return Err(Failure::forbidden());
        }
        self.check_live_authorization(node, approval)?;
        self.require_task_approval_for_provider(node, binding, approval, None)?;
        let context = self.working_authorized_context(node, binding, approval)?;
        let lineage = self.claim_lineage(grant)?;
        self.require_independent_working_maintainer(node, &lineage, &context)?;
        Ok(lineage)
    }

    fn working_recovery_controller(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        approval: &Value,
        grant: &str,
    ) -> Result<Value, Failure> {
        self.hold_controller(node, grant)?;
        self.check_live_authorization(node, approval)?;
        self.require_task_approval_for_provider(node, binding, approval, None)?;
        let context = self.working_authorized_context(node, binding, approval)?;
        let lineage = self.claim_lineage(grant)?;
        self.require_independent_working_integrator(node, &lineage, &context, Some(approval))?;
        for prior in self.query(
            "SELECT DISTINCT holder, grant_id FROM workflow_working_role_leases WHERE task_id = ?1 AND role = ?2",
            &[json!(node.id), json!(ROLE)],
        )? {
            independent_of(&self.req.principal, &lineage, text(&prior, "holder")?,
                           Some(self.claim_lineage(text(&prior, "grant_id")?)?))?;
        }
        Ok(lineage)
    }

    pub(super) fn require_recovered_integrator(
        &self,
        node: &StoredNode,
        grant: &str,
        approval: &Value,
    ) -> Result<(), Failure> {
        if !self.working_integrator_recovery_schema()? {
            return Ok(());
        }
        let recovery = self.query(
            "SELECT DISTINCT actor, grant_id FROM workflow_working_integrator_recovery_exclusions
             WHERE task_id = ?1 AND authorization_event_id = ?2",
            &[json!(node.id), approval["event_id"].clone()],
        )?;
        if recovery.is_empty() {
            return Ok(());
        }
        let lineage = self.claim_lineage(grant)?;
        for prior in recovery {
            independent_of(
                &self.req.principal,
                &lineage,
                text(&prior, "actor")?,
                Some(self.claim_lineage(text(&prior, "grant_id")?)?),
            )?;
        }
        Ok(())
    }

    pub(super) fn pinned_working_recovery_proof(
        &self,
        approval: &Value,
    ) -> Result<Option<Value>, Failure> {
        if !self.working_integrator_recovery_schema()? {
            return Ok(None);
        }
        let legacy = self
            .query(
                "SELECT evidence FROM workflow_working_integrator_observations
             WHERE authorization_event_id = ?1 AND json_extract(evidence, '$.kind') = 'merged'
             ORDER BY recorded_at, event_id LIMIT 1",
                &[approval["event_id"].clone()],
            )?
            .pop()
            .map(|row| Ok(decode(&row, "evidence")?["proof"].clone()))
            .transpose()?;
        if legacy.is_some() || !self.explicit_integration_hold_schema()? {
            return Ok(legacy);
        }
        self.query(
            "SELECT proof FROM workflow_working_explicit_pinned_merges WHERE authorization_event_id = ?1 LIMIT 1",
            &[approval["event_id"].clone()],
        )?.pop().map(|row| decode(&row, "proof")).transpose()
    }

    pub(crate) fn observe_working_integrator_expiry(&self, id: &str) -> Result<Value, Failure> {
        let node = self.working_recovery_node(id)?;
        let input: Observation = self.parse()?;
        let scope = &input.scope;
        let binding = self.working_binding(
            &node,
            &scope.workflow_digest,
            scope.expected_revision,
            &input.idempotency_key,
        )?;
        self.integration_grant(
            &node,
            Kind::Maintainer,
            &input.grant_id,
            &self.req.principal,
        )?;
        let approval = self.exact_working_integration_approval(
            &node,
            &scope.authorization_event_id,
            &scope.approval_digest,
        )?;
        if approval["grant_id"] != input.grant_id || approval["actor"] != self.req.principal {
            return Err(Failure::forbidden());
        }
        self.check_live_authorization(&node, &approval)?;
        if let Some(row) = self
            .query(
                "SELECT request_digest, receipt FROM workflow_working_integrator_observations
             WHERE task_id = ?1 AND actor = ?2 AND request_id = ?3",
                &[
                    json!(id),
                    json!(self.req.principal),
                    json!(input.idempotency_key),
                ],
            )?
            .pop()
        {
            if row["request_digest"] != self.body_fingerprint() {
                return Err(key_conflict());
            }
            return decode(&row, "receipt");
        }
        self.require_unused_working_request(id, &input.idempotency_key)?;
        let lineage = self.working_provider_lineage(&node, &binding, &approval, &input.grant_id)?;
        let hold = self.exact_integrator_hold(&binding, scope, &approval)?;
        if input.observed_at < hold["recorded_at"].as_i64().ok_or_else(Failure::internal)?
            || input.observed_at > self.now_micros
            || input.observed_at <= self.now_micros - FRESH_FOR
            || self.current_integrator_observation(id, &hold)?.is_some()
        {
            return Err(stale());
        }
        let authorized = decode(&approval, "receipt")?;
        let pull = &authorized["pull_request"];
        let pinned = self.pinned_working_recovery_proof(&approval)?;
        match &input.observation {
            ProviderObservation::Open { pull_request } => {
                let observed = json!(pull_request);
                if pull_request.draft
                    || pull_request.merged
                    || pinned.is_some()
                    || !pull
                        .as_object()
                        .ok_or_else(Failure::internal)?
                        .iter()
                        .all(|(key, value)| observed[key] == *value)
                {
                    return Err(stale());
                }
            }
            ProviderObservation::Merged { draft, proof } => {
                if *draft
                    || proof
                        .reported_merged_at
                        .checked_mul(MICROS_PER_SECOND)
                        .is_none_or(|merged_at| merged_at > input.observed_at)
                    || pinned.is_some_and(|saved| saved != json!(proof))
                {
                    return Err(stale());
                }
                validate_proof(proof, pull, &approval, self.now_micros)?;
            }
        }
        let head = match &input.observation {
            ProviderObservation::Open { pull_request } => &pull_request.head,
            ProviderObservation::Merged { proof, .. } => &proof.head,
        };
        self.require_task_approval_for_provider(&node, &binding, &approval, Some(head))?;
        let evidence = json!(input.observation);
        let receipt = json!({
            "task": id, "scope": scope, "observation": evidence,
            "actor": self.req.principal, "grant_id": input.grant_id, "event_id": self.req.event_id,
            "idempotency_key": input.idempotency_key, "observed_at": input.observed_at, "recorded_at": self.now_micros,
            "artifact_event_id": approval["artifact_event_id"], "ontology_event_id": approval["ontology_event_id"],
            "technical_event_id": approval["technical_event_id"], "integration_target": authorized["integration_target"],
        });
        self.query(
            "INSERT INTO workflow_working_integrator_observations
             (task_id, event_id, hold_event_id, authorization_event_id, approval_digest,
              expected_sequence, actor, grant_id, authority_lineage, request_id, request_digest,
              observed_at, recorded_at, evidence, receipt)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            &[
                json!(id),
                json!(self.req.event_id),
                json!(scope.hold_event_id),
                json!(scope.authorization_event_id),
                json!(scope.approval_digest),
                json!(scope.expected_sequence),
                json!(self.req.principal),
                json!(input.grant_id),
                json!(lineage.to_string()),
                json!(input.idempotency_key),
                json!(self.body_fingerprint()),
                json!(input.observed_at),
                json!(self.now_micros),
                json!(evidence.to_string()),
                json!(receipt.to_string()),
            ],
        )?;
        Ok(receipt)
    }

    fn current_integrator_observation(
        &self,
        id: &str,
        hold: &Value,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT * FROM workflow_working_integrator_observations
             WHERE task_id = ?1 AND hold_event_id = ?2 AND recorded_at <= ?3 AND observed_at > ?4
             ORDER BY recorded_at DESC, event_id DESC LIMIT 1",
                &[
                    json!(id),
                    hold["hold_event_id"].clone(),
                    json!(self.now_micros),
                    json!(self.now_micros - FRESH_FOR),
                ],
            )?
            .pop())
    }

    pub(crate) fn resume_working_integrator(&self, id: &str) -> Result<Value, Failure> {
        let node = self.working_recovery_node(id)?;
        let input: Resume = self.parse()?;
        let scope = &input.scope;
        let binding = self.working_binding(
            &node,
            &scope.workflow_digest,
            scope.expected_revision,
            &input.idempotency_key,
        )?;
        self.hold_controller(&node, &input.hold_grant_id)?;
        if let Some(receipt) = self.working_receipt(id, &input.idempotency_key, false, RESUME)? {
            return self.working_integrator_resume_receipt(receipt);
        }
        let approval = self.exact_working_integration_approval(
            &node,
            &scope.authorization_event_id,
            &scope.approval_digest,
        )?;
        let hold = self.exact_integrator_hold(&binding, scope, &approval)?;
        let observation = self
            .current_integrator_observation(id, &hold)?
            .filter(|row| {
                row["event_id"] == input.observation_event_id
                    && row["authorization_event_id"] == approval["event_id"]
            })
            .ok_or_else(stale)?;
        let lineage =
            self.working_recovery_controller(&node, &binding, &approval, &input.hold_grant_id)?;
        let lease = self
            .working_lease(id, ROLE)?
            .filter(|lease| {
                lease.event_id == scope.lease_event_id && lease.generation == scope.lease_generation
            })
            .ok_or_else(stale)?;
        let held = format!("{NS}{HELD}");
        let event = WorkingEvent {
            name: RESUME,
            from: &held,
            to: READY,
            role: CONTROLLER,
            lease_generation: None,
            artifact_event_id: Some(text(&approval, "artifact_event_id")?),
            authority_lineage: Some(&lineage),
            sequence: scope.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &input.hold_grant_id,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[Evidence::ResolvedHold],
            Facts {
                independent_hold_controller: true,
                ..Facts::new(true, true, false)
            },
        )?;
        self.query(
            "INSERT INTO workflow_working_integrator_resumes (task_id, event_id, observation_event_id)
             VALUES (?1,?2,?3)",
            &[json!(id), json!(self.req.event_id), observation["event_id"].clone()],
        )?;
        self.working_integrator_resume_receipt(self.record_working(&binding, &event, false)?)
    }

    fn working_integrator_resume_receipt(&self, mut receipt: Value) -> Result<Value, Failure> {
        let row = self.query(
            "SELECT observed.event_id AS observation_event_id, observed.hold_event_id,
                    observed.authorization_event_id, observed.approval_digest,
                    hold.lease_event_id, hold.generation AS fenced_generation
             FROM workflow_working_integrator_resumes resume
             JOIN workflow_working_integrator_observations observed ON observed.event_id = resume.observation_event_id
             JOIN workflow_working_unconfirmed_holds hold ON hold.task_id = observed.task_id AND hold.event_id = observed.hold_event_id
             WHERE resume.task_id = ?1 AND resume.event_id = ?2",
            &[receipt["task_id"].clone(), receipt["event_id"].clone()],
        )?.pop().ok_or_else(Failure::internal)?;
        receipt
            .as_object_mut()
            .ok_or_else(Failure::internal)?
            .extend(row.as_object().ok_or_else(Failure::internal)?.clone());
        Ok(receipt)
    }

    pub(super) fn working_integrator_observation_hint(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        grant: &str,
        approval: Option<&Value>,
    ) -> Result<Option<Value>, Failure> {
        let Some(approval) = approval else {
            return Ok(None);
        };
        if !self.working_integrator_recovery_schema()? {
            return Ok(None);
        }
        let Some(hold) = self.working_integrator_hold(binding, approval)? else {
            return Ok(None);
        };
        if self
            .current_integrator_observation(&node.id, &hold)?
            .is_some()
        {
            return Ok(None);
        }
        match self.working_provider_lineage(node, binding, approval, grant) {
            Ok(_) => Ok(Some(json!({
                "scope": Scope::from_hold(binding, &hold, approval), "grant_id": grant,
                "route": format!("/tasks/{}/workflow/working-integrator-observation", node.id),
            }))),
            Err(error) if matches!(error.status, 403 | 409) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn working_integrator_resume_hint(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        sequence: u64,
    ) -> Result<Option<Map<String, Value>>, Failure> {
        let Some(approval) = self.live_working_integration_approval(binding)? else {
            return Ok(None);
        };
        let Some(hold) = self
            .working_integrator_hold(binding, &approval)?
            .filter(|row| row["expected_sequence"] == sequence)
        else {
            return Ok(None);
        };
        let Some(observation) = self.current_integrator_observation(&node.id, &hold)? else {
            return Ok(None);
        };
        for row in self.query(
            "SELECT grant.id FROM workflow_hold_authority designation
             JOIN grants grant ON grant.id = designation.grant_id
             WHERE designation.task_id = ?1 AND grant.recipient = ?2 ORDER BY grant.id",
            &[json!(node.id), json!(self.req.principal)],
        )? {
            let grant = text(&row, "id")?;
            match self.working_recovery_controller(node, binding, &approval, grant) {
                Ok(_) => {
                    let hint = json!({
                        "scope": Scope::from_hold(binding, &hold, &approval),
                        "grant_id": grant, "observation_event_id": observation["event_id"],
                    });
                    return Ok(hint.as_object().cloned());
                }
                Err(error) if matches!(error.status, 403 | 409) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }
}
