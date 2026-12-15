use serde::Serialize;

use super::{
    ARTIFACT_READY, AdapterOperation, BUILDER, EventKind, Evidence, Facts, Failure, ONTOLOGY_READY,
    Operation, StoredNode, Value, attempt_number, conflict, digest_json, json, replay, stale,
    valid_sha256,
};
use crate::{
    authority::Grant,
    workflow_integration_preview::{independent_of, stored_lineage},
    workflow_registry::{StagedProfile, build_dispatch_preview_digest},
};

pub(crate) const ARTIFACT_COMMITTED: &str =
    "https://tixology.dev/workflows/reviewed-build#artifact-committed";
pub(crate) const START_BUILD: &str =
    "https://tixology.dev/workflows/reviewed-build#start-build-transition";
pub(crate) const DISPATCH_ARTIFACT: &str =
    "https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition";
const PHASE_REVIEWER: &str = "https://tixology.dev/workflows/reviewed-build#phase-reviewer";

const PUBLIC_START: &str = "task_id, attempt, role, generation, digest AS workflow_digest,
    work_revision, state, enrollment_event, lease_event, actor, grant_id, event_id, recorded_at, transition";
const PUBLIC_DISPATCH: &str =
    "task_id, attempt, transition, digest AS workflow_digest, work_revision,
    from_state, to_state, role, destination_role, actor, grant_id, enrollment_event, artifact_event,
    build_start_event, generation, base, head, sha256, event_id, recorded_at";

#[derive(serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BuildStart {
    pub(super) workflow_digest: String,
    pub(super) expected_revision: i64,
    pub(super) expected_state: String,
    pub(super) enrollment_grant_id: String,
    pub(super) lease_generation: i64,
    pub(super) lease_event_id: String,
    pub(super) idempotency_key: String,
    #[serde(
        default,
        deserialize_with = "present_sequence",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) expected_sequence: Option<i64>,
}

fn present_sequence<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<i64>, D::Error> {
    serde::Deserialize::deserialize(deserializer).map(Some)
}

#[derive(serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ArtifactDispatch {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    dispatch_grant_id: String,
    artifact_event_id: String,
    artifact_sha256: String,
    idempotency_key: String,
}

pub(crate) fn build_dispatch_transition(transition: &str) -> bool {
    matches!(transition, START_BUILD | DISPATCH_ARTIFACT)
}

fn checked_text<'a>(row: &'a Value, key: &str) -> Result<&'a str, Failure> {
    row[key].as_str().ok_or_else(Failure::internal)
}

fn omit_legacy_start_transition(row: &mut Value) {
    if let Some(fields) = row.as_object_mut()
        && fields.get("transition").is_some_and(Value::is_null)
    {
        fields.remove("transition");
    }
}

impl Operation<'_> {
    fn evaluate_build_dispatch(&self, digest: &str, dispatch: bool) -> Result<String, Failure> {
        let (id, role, origin, target, operation, evidence) = if dispatch {
            (
                DISPATCH_ARTIFACT,
                PHASE_REVIEWER,
                ARTIFACT_COMMITTED,
                ONTOLOGY_READY,
                AdapterOperation::DispatchCommittedArtifact,
                Evidence::CommittedArtifact,
            )
        } else {
            (
                START_BUILD,
                BUILDER,
                ARTIFACT_READY,
                ARTIFACT_READY,
                AdapterOperation::StartBuildExecution,
                Evidence::BuilderStart,
            )
        };
        let package = self.pinned_workflow_package(digest)?;
        let (_, event, _) = package
            .steps_at(origin)
            .find(|(candidate, _, rule)| {
                *candidate == role && rule.id() == id && rule.operation() == Some(operation)
            })
            .ok_or_else(Failure::internal)?;
        let facts = Facts {
            current_revision: true,
            phase_ready: true,
            active_role_lease: !dispatch,
            independent_reviewer: dispatch,
            ..Facts::default()
        };
        let rule = package
            .evaluate(
                origin,
                role,
                event,
                EventKind::Signed,
                facts,
                &[evidence].into(),
            )
            .map_err(|_| conflict("workflow transition guard did not match"))?;
        if rule.id() != id || rule.next_state() != target {
            return Err(Failure::internal());
        }
        Ok(rule.id().to_owned())
    }

    fn prior_build_dispatch(
        &self,
        id: &str,
        key: &str,
        fingerprint: &str,
        dispatch: bool,
    ) -> Result<Option<Value>, Failure> {
        let (table, fields) = if dispatch {
            ("workflow_attempt_dispatch_receipts", PUBLIC_DISPATCH)
        } else {
            ("workflow_attempt_build_starts", PUBLIC_START)
        };
        let args = &[json!(id), json!(self.req.principal), json!(key)];
        if let Some(prior) = self
            .query(
                &format!(
                    "SELECT {fields}, request_digest FROM {table}
             WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3"
                ),
                args,
            )?
            .pop()
        {
            let mut receipt = replay(prior, fingerprint)?;
            if !dispatch {
                omit_legacy_start_transition(&mut receipt);
            }
            return Ok(Some(receipt));
        }
        self.require_unused_preview_key(args)?;
        Ok(None)
    }

    pub(crate) fn start_preview_build(&self, id: &str, segment: &str) -> Result<Value, Failure> {
        let node = self.preview_read_node(id)?;
        let attempt = attempt_number(segment)?;
        let input: BuildStart = self.parse()?;
        if input.lease_generation <= 0 || input.lease_event_id.is_empty() {
            return Err(Failure::bad_request(
                "invalid workflow builder lease witness",
            ));
        }
        if input
            .expected_sequence
            .is_some_and(|sequence| sequence <= 0)
        {
            return Err(Failure::bad_request(
                "invalid workflow build start sequence",
            ));
        }
        match StagedProfile::recognize(&input.workflow_digest) {
            Some(profile) if profile.supports_working_roles() => {
                return self.start_working_builder(&node, attempt, &input);
            }
            Some(StagedProfile::BuilderClaim) => {
                return self.start_staged_builder(&node, attempt, &input);
            }
            _ => {}
        }
        if !build_dispatch_preview_digest(&input.workflow_digest) {
            return Err(stale());
        }
        let fingerprint = digest_json(
            b"tixology-workflow-build-start-v1\0",
            &json!([attempt, input]),
        );
        let binding = self.preview_binding(
            id,
            input.workflow_digest,
            input.expected_revision,
            &input.enrollment_grant_id,
            &input.idempotency_key,
        )?;
        let scope =
            self.scoped_preview_builder(&binding, &node, attempt, &input.enrollment_grant_id)?;
        if let Some(prior) =
            self.prior_build_dispatch(id, &input.idempotency_key, &fingerprint, false)?
        {
            return Ok(prior);
        }
        self.enforce_lifecycle_claim(id)?;
        self.require_preview_attempt(
            &node,
            &binding,
            attempt,
            &scope.enrollment_event,
            &input.expected_state,
        )?;
        let context = self
            .query(
                "SELECT * FROM workflow_build_start_context
             WHERE task_id = ?1 AND attempt = ?2 AND digest = ?3 AND work_revision = ?4
               AND generation = ?5 AND builder = ?6 AND builder_grant_id = ?7 AND lease_event = ?8
               AND lease_recorded_at <= ?9 AND expires_at > ?9",
                &[
                    json!(id),
                    json!(attempt),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(input.lease_generation),
                    json!(self.req.principal),
                    json!(scope.grant.id),
                    json!(input.lease_event_id),
                    json!(self.now_micros),
                ],
            )?
            .pop()
            .ok_or_else(|| conflict("workflow builder lease witness is stale or expired"))?;
        if self
            .stored_build_start(id, attempt, &input.lease_event_id)?
            .is_some()
        {
            return Err(conflict("this workflow builder lease has already started"));
        }
        if let Some(expected_sequence) = input.expected_sequence {
            let sequence = self
                .query(
                    "SELECT COUNT(*) + 1 AS sequence FROM workflow_attempt_build_starts
                     WHERE task_id = ?1 AND attempt = ?2 AND generation < ?3",
                    &[json!(id), json!(attempt), json!(input.lease_generation)],
                )?
                .pop()
                .and_then(|row| row["sequence"].as_i64())
                .ok_or_else(Failure::internal)?;
            if expected_sequence != sequence {
                return Err(conflict("workflow build start sequence is stale"));
            }
        }
        let transition = self.evaluate_build_dispatch(&binding.digest, false)?;
        self.query(
            &format!("INSERT INTO workflow_attempt_build_starts
                 (task_id,attempt,role,generation,digest,work_revision,state,enrollment_event,
                  lease_event,actor,grant_id,authority_lineage,event_id,idempotency_key,request_digest,recorded_at,transition)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
             RETURNING {PUBLIC_START}"),
            &[json!(id), json!(attempt), json!(BUILDER), json!(input.lease_generation), json!(binding.digest),
              json!(binding.revision), json!(ARTIFACT_READY), json!(scope.enrollment_event), json!(input.lease_event_id),
              json!(self.req.principal), json!(scope.grant.id), context["builder_lineage"].clone(),
              json!(self.req.event_id), json!(input.idempotency_key), json!(fingerprint), json!(self.now_micros), json!(transition)],
        )?.pop().ok_or_else(Failure::internal)
    }

    fn stored_build_start(
        &self,
        id: &str,
        attempt: i64,
        lease_event: &str,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT event_id, recorded_at FROM workflow_attempt_build_starts
             WHERE task_id = ?1 AND attempt = ?2 AND lease_event = ?3",
                &[json!(id), json!(attempt), json!(lease_event)],
            )?
            .pop())
    }

    pub(super) fn build_start_event(
        &self,
        id: &str,
        attempt: i64,
        lease_event: &str,
    ) -> Result<Option<String>, Failure> {
        self.stored_build_start(id, attempt, lease_event)?
            .filter(|row| {
                row["recorded_at"]
                    .as_i64()
                    .is_some_and(|ts| ts <= self.now_micros)
            })
            .map(|row| Ok(checked_text(&row, "event_id")?.to_owned()))
            .transpose()
    }

    pub(super) fn restricted_dispatch_grant(&self, grant: &Grant) -> Result<bool, Failure> {
        Ok(self.working_integration_authority_used(&grant.id)?
            || !self
                .query(
                    "SELECT 1 AS other_role FROM workflow_review_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_integration_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_hold_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = ?1",
                    &[json!(grant.id)],
                )?
                .is_empty())
    }

    fn dispatch_context(&self, id: &str, digest: &str) -> Result<Value, Failure> {
        self.query(
            "SELECT * FROM workflow_build_dispatch_context
             WHERE task_id = ?1 AND digest = ?2 AND committed_at <= ?3",
            &[json!(id), json!(digest), json!(self.now_micros)],
        )?
        .pop()
        .ok_or_else(stale)
    }

    fn dispatch_independence(&self, context: &Value, lineage: &Value) -> Result<(), Failure> {
        independent_of(
            &self.req.principal,
            lineage,
            checked_text(context, "builder")?,
            Some(stored_lineage(context, "builder_lineage")?),
        )
    }

    pub(crate) fn dispatch_preview_artifact(
        &self,
        id: &str,
        segment: &str,
    ) -> Result<Value, Failure> {
        let node = self.preview_read_node(id)?;
        let attempt = attempt_number(segment)?;
        if self.staged_working_pin(id)?.is_some() {
            return self.dispatch_working_artifact(&node, attempt, &self.parse()?);
        }
        let input: ArtifactDispatch = self.parse()?;
        if !valid_sha256(&input.artifact_sha256) || input.artifact_event_id.is_empty() {
            return Err(Failure::bad_request("invalid workflow artifact evidence"));
        }
        if !build_dispatch_preview_digest(&input.workflow_digest) {
            return Err(stale());
        }
        let fingerprint = digest_json(
            b"tixology-workflow-artifact-dispatch-v1\0",
            &json!([attempt, input]),
        );
        let binding = self.preview_binding(
            id,
            input.workflow_digest,
            input.expected_revision,
            &input.dispatch_grant_id,
            &input.idempotency_key,
        )?;
        let grant = self.scoped_workflow_approval_grant(&input.dispatch_grant_id, &node.path)?;
        if let Some(prior) =
            self.prior_build_dispatch(id, &input.idempotency_key, &fingerprint, true)?
        {
            return Ok(prior);
        }
        if self.restricted_dispatch_grant(&grant)? {
            return Err(Failure::forbidden());
        }
        let context = self.dispatch_context(id, &binding.digest)?;
        if context["attempt"] != attempt
            || context["work_revision"] != binding.revision
            || context["state"] != input.expected_state
            || context["artifact_event"] != input.artifact_event_id
            || context["sha256"] != input.artifact_sha256
        {
            return Err(stale());
        }
        let lineage = self.claim_lineage(&grant.id)?;
        self.dispatch_independence(&context, &lineage)?;
        if !self.workflow_phase_ready(id)? {
            return Err(conflict("workflow phase or task prerequisite is blocked"));
        }
        let transition = self.evaluate_build_dispatch(&binding.digest, true)?;
        self.query(
            &format!("INSERT INTO workflow_attempt_dispatch_receipts
                 (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,destination_role,
                  actor,grant_id,authority_lineage,enrollment_event,artifact_event,build_start_event,generation,
                  base,head,sha256,event_id,idempotency_key,request_digest,recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)
             RETURNING {PUBLIC_DISPATCH}"),
            &[json!(id), json!(attempt), json!(transition), json!(binding.digest), json!(binding.revision),
              json!(ARTIFACT_COMMITTED), json!(ONTOLOGY_READY), json!(PHASE_REVIEWER), context["destination_role"].clone(),
              json!(self.req.principal), json!(grant.id), json!(lineage.to_string()), context["enrollment_event"].clone(),
              context["artifact_event"].clone(), context["build_start_event"].clone(), context["generation"].clone(),
              context["base"].clone(), context["head"].clone(), context["sha256"].clone(),
              json!(self.req.event_id), json!(input.idempotency_key), json!(fingerprint), json!(self.now_micros)],
        )?.pop().ok_or_else(Failure::internal)
    }

    pub(crate) fn build_dispatch_step_blocker(
        &self,
        node: &StoredNode,
        digest: &str,
        transition: &str,
    ) -> Result<Option<&'static str>, Failure> {
        if self
            .work_state(&node.id)?
            .is_some_and(|work| work.pending_revision.is_some())
        {
            return Ok(Some("revision_pending"));
        }
        if transition == START_BUILD {
            if !self.workflow_phase_ready(&node.id)? {
                return Ok(Some("prerequisite_blocked"));
            }
            let available = self
                .query(
                    "SELECT lease_event, attempt, builder_grant_id, work_revision
                 FROM workflow_build_start_context WHERE task_id = ?1 AND builder = ?2
                   AND digest = ?3 AND lease_recorded_at <= ?4 AND expires_at > ?4",
                    &[
                        json!(node.id),
                        json!(self.req.principal),
                        json!(digest),
                        json!(self.now_micros),
                    ],
                )?
                .pop();
            let Some(lease) = available else {
                return Ok(Some("role_lease_required"));
            };
            let binding = crate::workflow_enrollment::EnrollmentBinding {
                task: node.id.clone(),
                digest: digest.to_owned(),
                revision: lease["work_revision"]
                    .as_i64()
                    .ok_or_else(Failure::internal)?,
            };
            let attempt = lease["attempt"].as_i64().ok_or_else(Failure::internal)?;
            let enrollment = self.rework_builder_enrollment(&binding, Some(attempt))?;
            if let Err(failure) = self.live_rework_builder_grant(
                node,
                &enrollment,
                checked_text(&lease, "builder_grant_id")?,
                &self.req.principal,
            ) {
                if failure.status == 403 {
                    return Ok(Some("permission_denied"));
                }
                return Err(failure);
            }
            return Ok(
                if self
                    .build_start_event(&node.id, attempt, checked_text(&lease, "lease_event")?)?
                    .is_some()
                {
                    Some("build_already_started")
                } else {
                    None
                },
            );
        }
        let mut grants = Vec::new();
        for grant in self.workflow_approval_grants(&node.path)? {
            if !self.restricted_dispatch_grant(&grant)? {
                grants.push(grant);
            }
        }
        if grants.is_empty() {
            return Ok(Some("permission_denied"));
        }
        if !self.workflow_phase_ready(&node.id)? {
            return Ok(Some("prerequisite_blocked"));
        }
        let context = match self.dispatch_context(&node.id, digest) {
            Ok(context) => context,
            Err(failure) if failure.status == 409 => return Ok(Some("not_eligible")),
            Err(failure) => return Err(failure),
        };
        for grant in grants {
            match self.dispatch_independence(&context, &self.claim_lineage(&grant.id)?) {
                Ok(()) => return Ok(None),
                Err(failure) if failure.status == 403 => {}
                Err(failure) => return Err(failure),
            }
        }
        Ok(Some("not_independent"))
    }

    pub(crate) fn add_build_dispatch_readback(
        &self,
        id: &str,
        digest: &str,
        result: &mut Value,
    ) -> Result<(), Failure> {
        let args = &[json!(id), json!(digest)];
        let execution = self.query(
            "SELECT attempt, work_revision, generation, lease_event, lease_recorded_at, expires_at,
                    start_event, started_at, artifact_event, base, head, sha256, bytes, committed_at,
                    dispatch_event, dispatched_at, destination_role
             FROM workflow_current_build_execution WHERE task_id = ?1 AND digest = ?2", args,
        )?.pop();
        let Some(mut row) = execution else {
            return Ok(());
        };
        let active = row["lease_recorded_at"]
            .as_i64()
            .is_some_and(|ts| ts <= self.now_micros)
            && row["expires_at"]
                .as_i64()
                .is_some_and(|ts| ts > self.now_micros);
        let stage = if !row["dispatch_event"].is_null() {
            "dispatched"
        } else if !row["artifact_event"].is_null() {
            "committed"
        } else if active
            && row["started_at"]
                .as_i64()
                .is_some_and(|ts| ts <= self.now_micros)
        {
            "in_progress"
        } else if active {
            "claimed"
        } else {
            "ready"
        };
        if let (Some(attempt), Some(sha)) = (row["attempt"].as_i64(), row["sha256"].as_str()) {
            row["artifact_path"] = json!(format!(
                "tasks/{id}/workflow/attempts/{attempt}/artifact/{sha}"
            ));
        }
        row["stage"] = json!(stage);
        result["build_execution"] = row;
        let mut starts = self.query(
            &format!(
                "SELECT {PUBLIC_START} FROM workflow_attempt_build_starts
             WHERE task_id = ?1 AND digest = ?2 ORDER BY attempt, generation"
            ),
            args,
        )?;
        for start in &mut starts {
            omit_legacy_start_transition(start);
        }
        result["build_starts"] = json!(starts);
        result["artifact_dispatches"] = json!(self.query(
            &format!(
                "SELECT {PUBLIC_DISPATCH} FROM workflow_attempt_dispatch_receipts
             WHERE task_id = ?1 AND digest = ?2 ORDER BY attempt"
            ),
            args,
        )?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_build_start_keeps_its_request_fingerprint() {
        let input: BuildStart = serde_json::from_value(json!({
            "workflow_digest": "digest",
            "expected_revision": 7,
            "expected_state": "ready",
            "enrollment_grant_id": "grant",
            "lease_generation": 2,
            "lease_event_id": "lease",
            "idempotency_key": "key"
        }))
        .unwrap();
        assert_eq!(
            digest_json(b"tixology-workflow-build-start-v1\0", &json!([1, input])),
            "575c44453b39515f884485ac50aa5e29629517fe97d3e51e5205c5feacaf45c6"
        );
    }
}
