DROP VIEW workflow_working_role_transitions;
CREATE VIEW workflow_working_role_transitions AS
WITH edges(transition, from_state, to_state, role, lease_rule, artifact_rule) AS (
    VALUES
      ('request-builder-hold', 'in-progress', 'hold-requested', NULL, 'builder-hold', 'none'),
      ('acknowledge-builder-hold', 'hold-requested', 'on-hold', 'builder', 'held', 'none'),
      ('builder-hold-expire', 'hold-requested', 'builder-hold-unconfirmed', NULL, 'builder-hold', 'none'),
      ('builder-hold-force', 'hold-requested', 'builder-hold-unconfirmed', NULL, 'builder-hold', 'none'),
      ('resume-builder-hold', 'on-hold', 'ready', NULL, 'builder-hold', 'none'),
      ('builder-hold-resume-unconfirmed', 'builder-hold-unconfirmed', 'ready', NULL, 'builder-hold', 'none'),
      ('enroll-rework', 'rework-enrollment', 'ready', NULL, 'enrollment', 'none'),
      ('claim-build', 'ready', 'claimed', 'builder', 'claim', 'none'),
      ('start-build', 'claimed', 'in-progress', 'builder', 'held', 'none'),
      ('expire-builder-claim', 'claimed', 'ready', 'builder', 'expired', 'none'),
      ('submit', 'in-progress', 'committed', 'builder', 'held', 'new'),
      ('dispatch-artifact', 'committed', 'ontology-ready', NULL, 'authority', 'latest'),
      ('claim-ontology-review', 'ontology-ready', 'ontology-in-review', 'ontology-reviewer', 'claim', 'latest'),
      ('claim-technical-review', 'technical-review-ready', 'technical-in-review', 'technical-reviewer', 'claim', 'latest'),
      ('claim-integration', 'ready-to-push', 'integrating', 'integrator', 'claim', 'latest'),
      ('claim-integration', 'integrating', 'integrating', 'integrator', 'claim', 'latest'),
      ('invalidate-integration-head', 'integrating', 'rework-enrollment', NULL, 'invalidation', 'latest'),
      ('integrate', 'integrating', 'closeout-ready', 'integrator', 'held', 'latest'),
      ('closeout', 'closeout-ready', 'done', NULL, 'authority', 'latest'),
      ('approve-ontology', 'ontology-in-review', 'technical-review-ready', 'ontology-reviewer', 'held', 'approve'),
      ('request-ontology-changes', 'ontology-in-review', 'rework-enrollment', 'ontology-reviewer', 'held', 'request-changes'),
      ('approve-technical', 'technical-in-review', 'ready-to-push', 'technical-reviewer', 'held', 'approve'),
      ('approve-technical-with-gate', 'technical-in-review', 'approval-request-ready', 'technical-reviewer', 'held', 'approve'),
      ('request-technical-changes', 'technical-in-review', 'rework-enrollment', 'technical-reviewer', 'held', 'request-changes'),
      ('in-progress-expire-working-role', 'in-progress', 'builder-hold-unconfirmed', 'builder', 'working-expired', 'none'),
      ('ontology-in-review-expire-working-role', 'ontology-in-review', 'ontology-in-review-hold-unconfirmed',
       'ontology-reviewer', 'working-expired', 'none'),
      ('technical-in-review-expire-working-role', 'technical-in-review', 'technical-in-review-hold-unconfirmed',
       'technical-reviewer', 'working-expired', 'none'),
      ('ontology-in-review-hold-resume-unconfirmed', 'ontology-in-review-hold-unconfirmed',
       'ontology-ready', NULL, 'authority', 'latest'),
      ('integrating-hold-resume-unconfirmed', 'integrating-hold-unconfirmed', 'ready-to-push', NULL, 'authority', 'latest'),
      ('integrating-expire-working-role', 'integrating', 'integrating-hold-unconfirmed', 'integrator', 'working-expired', 'none')
), namespace(iri) AS (VALUES ('https://tixology.dev/workflows/reviewed-build#'))
SELECT iri || transition || '-transition' AS transition,
       iri || from_state AS from_state, iri || to_state AS to_state,
       iri || role AS role, lease_rule, artifact_rule
FROM edges CROSS JOIN namespace;

CREATE VIEW workflow_working_integrator_recovery_holds AS
SELECT hold.task_id, expiry.digest, hold.work_revision, hold.event_id AS hold_event_id,
       hold.lease_event_id, hold.generation AS lease_generation, hold.recorded_at,
       expiry.sequence + 1 AS expected_sequence, claim.artifact_event_id
FROM workflow_working_unconfirmed_holds hold
JOIN workflow_working_role_events expiry ON expiry.task_id = hold.task_id AND expiry.event_id = hold.event_id
JOIN workflow_working_role_events claim ON claim.task_id = hold.task_id AND claim.event_id = hold.lease_event_id
JOIN task_workflow_pins pin ON pin.task_id = hold.task_id AND pin.digest = expiry.digest
JOIN task_work_state work ON work.task_id = hold.task_id AND work.effective_revision = hold.work_revision
    AND work.pending_revision IS NULL
JOIN nodes node ON node.id = hold.task_id AND node.task_open = 1 AND node.accepted_by IS NOT NULL
WHERE expiry.transition = 'https://tixology.dev/workflows/reviewed-build#integrating-expire-working-role-transition'
  AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
  AND pin.state = expiry.to_state
  AND expiry.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = hold.task_id)
  AND hold.generation = (SELECT MAX(generation) FROM workflow_working_role_leases
                         WHERE task_id = hold.task_id AND role = hold.role)
  AND NOT EXISTS (SELECT 1 FROM workflow_working_integration_proofs WHERE task_id = hold.task_id);

CREATE TABLE workflow_working_integrator_observations (
    task_id TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    hold_event_id TEXT NOT NULL,
    authorization_event_id TEXT NOT NULL,
    approval_digest TEXT NOT NULL,
    expected_sequence INTEGER NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL CHECK (json_valid(authority_lineage) AND json_type(authority_lineage) = 'array'),
    request_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    observed_at INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL,
    evidence TEXT NOT NULL CHECK (json_valid(evidence) AND json_type(evidence) = 'object'),
    receipt TEXT NOT NULL CHECK (json_valid(receipt) AND json_type(receipt) = 'object'),
    PRIMARY KEY (task_id, event_id),
    UNIQUE (task_id, actor, request_id),
    FOREIGN KEY (task_id, hold_event_id) REFERENCES workflow_working_unconfirmed_holds(task_id, event_id),
    FOREIGN KEY (task_id, authorization_event_id, approval_digest)
        REFERENCES workflow_working_integration_authorizations(task_id, event_id, approval_digest)
);

CREATE INDEX workflow_working_integrator_observation_hold
ON workflow_working_integrator_observations(task_id, hold_event_id, observed_at);
CREATE INDEX workflow_working_integrator_observation_approval
ON workflow_working_integrator_observations(authorization_event_id, recorded_at);

CREATE TABLE workflow_working_integrator_resumes (
    task_id TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    observation_event_id TEXT NOT NULL UNIQUE,
    PRIMARY KEY (task_id, event_id),
    FOREIGN KEY (task_id, observation_event_id) REFERENCES workflow_working_integrator_observations(task_id, event_id),
    FOREIGN KEY (task_id, event_id)
        REFERENCES workflow_working_role_events(task_id, event_id) DEFERRABLE INITIALLY DEFERRED
);

DROP VIEW workflow_working_request_keys;
CREATE VIEW workflow_working_request_keys AS
SELECT task_id, actor, request_id, event_id FROM workflow_working_role_events
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_role_renewals
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_integration_authorizations
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_integrator_observations;

CREATE TRIGGER workflow_working_integrator_observation_guard
BEFORE INSERT ON workflow_working_integrator_observations
WHEN EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.request_id))
OR EXISTS (
    SELECT 1 FROM workflow_working_integrator_observations existing
    WHERE existing.task_id = NEW.task_id AND existing.hold_event_id = NEW.hold_event_id
      AND (existing.recorded_at > NEW.recorded_at OR existing.observed_at > NEW.recorded_at - 300000000)
)
OR EXISTS (
    SELECT 1 FROM workflow_working_integrator_observations merged
    WHERE merged.authorization_event_id = NEW.authorization_event_id AND json_extract(merged.evidence, '$.kind') = 'merged'
      AND json_extract(merged.evidence, '$.proof') IS NOT json_extract(NEW.evidence, '$.proof')
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_working_integrator_recovery_holds hold
    JOIN workflow_working_live_integration_authorizations approval ON approval.task_id = hold.task_id
        AND approval.work_revision = hold.work_revision AND approval.artifact_event_id = hold.artifact_event_id
    JOIN grants maintainer ON maintainer.id = approval.grant_id
    WHERE hold.task_id = NEW.task_id AND hold.hold_event_id = NEW.hold_event_id
      AND hold.expected_sequence = NEW.expected_sequence AND hold.recorded_at <= NEW.observed_at
      AND NEW.recorded_at - 300000000 < NEW.observed_at AND NEW.observed_at <= NEW.recorded_at
      AND approval.event_id = NEW.authorization_event_id AND approval.approval_digest = NEW.approval_digest
      AND approval.actor = NEW.actor AND approval.grant_id = NEW.grant_id
      AND approval.authority_lineage = NEW.authority_lineage
      AND (maintainer.expires_at IS NULL OR NEW.recorded_at / 1000000 < maintainer.expires_at)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_working_role_leases prior
          WHERE prior.task_id = NEW.task_id AND prior.holder = NEW.actor
            AND prior.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
      )
      AND CASE json_extract(NEW.evidence, '$.kind')
          WHEN 'open' THEN json_type(NEW.evidence, '$.pull_request.draft') = 'false'
              AND json_type(NEW.evidence, '$.pull_request.merged') = 'false'
              AND NOT EXISTS (
                  SELECT 1 FROM json_each(approval.receipt, '$.pull_request') expected
                  WHERE expected.value IS NOT json_extract(NEW.evidence, '$.pull_request.' || expected.key)
              )
          WHEN 'merged' THEN json_type(NEW.evidence, '$.draft') = 'false'
              AND json_extract(NEW.evidence, '$.proof.pull_request_id') = json_extract(approval.receipt, '$.pull_request.id')
              AND json_extract(NEW.evidence, '$.proof.pull_request_number') = json_extract(approval.receipt, '$.pull_request.number')
              AND json_extract(NEW.evidence, '$.proof.base_repository_id') = json_extract(approval.receipt, '$.pull_request.base_repository_id')
              AND json_extract(NEW.evidence, '$.proof.head_repository_id') = json_extract(approval.receipt, '$.pull_request.head_repository_id')
              AND json_extract(NEW.evidence, '$.proof.target_ref') = json_extract(approval.receipt, '$.pull_request.target_ref')
              AND json_extract(NEW.evidence, '$.proof.head') = json_extract(approval.receipt, '$.pull_request.head')
              AND json_extract(NEW.evidence, '$.proof.first_parent') = json_extract(approval.receipt, '$.pull_request.base')
              AND json_extract(NEW.evidence, '$.proof.merge_parent_count') = 1
              AND json_type(NEW.evidence, '$.proof.second_parent') IS NULL
              AND json_type(NEW.evidence, '$.proof.target_contains_merge') = 'true'
              AND json_extract(NEW.evidence, '$.proof.verification') = 'githubSingleParentReviewedTreeAttestation'
              AND json_extract(NEW.evidence, '$.proof.merge_tree') = json_extract(NEW.evidence, '$.proof.reviewed_head_tree')
              AND json_type(NEW.evidence, '$.proof.reported_merged_at') = 'integer'
              AND json_extract(NEW.evidence, '$.proof.reported_merged_at') * 1000000 > approval.recorded_at
              AND json_extract(NEW.evidence, '$.proof.reported_merged_at') * 1000000 <= NEW.observed_at
          ELSE 0 END
)
BEGIN SELECT RAISE(ABORT, 'working integrator observation requires exact current expiry and approval'); END;

CREATE TRIGGER workflow_working_integrator_observation_no_update
BEFORE UPDATE ON workflow_working_integrator_observations
BEGIN SELECT RAISE(ABORT, 'working integrator observation is immutable'); END;

CREATE TRIGGER workflow_working_integrator_observation_no_delete
BEFORE DELETE ON workflow_working_integrator_observations
BEGIN SELECT RAISE(ABORT, 'working integrator observation is immutable'); END;

CREATE TRIGGER workflow_working_integrator_resume_order_guard
BEFORE INSERT ON workflow_working_integrator_resumes
WHEN EXISTS (SELECT 1 FROM workflow_working_role_events WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_working_integrator_resumes
           WHERE event_id = NEW.event_id OR observation_event_id = NEW.observation_event_id)
BEGIN SELECT RAISE(ABORT, 'working integrator resume evidence must precede its event'); END;

CREATE TRIGGER workflow_working_integrator_resume_no_update
BEFORE UPDATE ON workflow_working_integrator_resumes
BEGIN SELECT RAISE(ABORT, 'working integrator resume evidence is immutable'); END;

CREATE TRIGGER workflow_working_integrator_resume_no_delete
BEFORE DELETE ON workflow_working_integrator_resumes
BEGIN SELECT RAISE(ABORT, 'working integrator resume evidence is immutable'); END;

CREATE TRIGGER workflow_working_integrator_resume_event_guard
BEFORE INSERT ON workflow_working_role_events
BEGIN
    SELECT RAISE(ABORT, 'working integrator resume evidence requires its exact transition')
    WHERE NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#integrating-hold-resume-unconfirmed-transition'
      AND EXISTS (SELECT 1 FROM workflow_working_integrator_resumes WHERE event_id = NEW.event_id);

    SELECT RAISE(ABORT, 'working integrator resume requires current observation and independent controller')
    WHERE NEW.transition = 'https://tixology.dev/workflows/reviewed-build#integrating-hold-resume-unconfirmed-transition'
      AND NOT EXISTS (
          SELECT 1 FROM workflow_working_integrator_resumes resume
          JOIN workflow_working_integrator_observations observed ON observed.event_id = resume.observation_event_id
          JOIN workflow_working_integrator_recovery_holds hold ON hold.task_id = resume.task_id
              AND hold.hold_event_id = observed.hold_event_id
          JOIN workflow_working_live_integration_authorizations approval
              ON approval.event_id = observed.authorization_event_id
          JOIN grants maintainer ON maintainer.id = approval.grant_id
          JOIN workflow_hold_authority designation ON designation.task_id = resume.task_id
              AND designation.grant_id = NEW.grant_id AND designation.recorded_at <= NEW.recorded_at
          JOIN grants controller ON controller.id = designation.grant_id AND controller.recipient = NEW.actor
          JOIN nodes node ON node.id = resume.task_id AND node.path = controller.branch
          WHERE resume.task_id = NEW.task_id AND resume.event_id = NEW.event_id
            AND hold.digest = NEW.digest AND hold.work_revision = NEW.work_revision
            AND observed.expected_sequence = NEW.sequence AND hold.artifact_event_id = NEW.artifact_event_id
            AND observed.recorded_at <= NEW.recorded_at AND observed.observed_at > NEW.recorded_at - 300000000
            AND (maintainer.expires_at IS NULL OR NEW.recorded_at / 1000000 < maintainer.expires_at)
            AND controller.tree = 'task' AND controller.actions IN (32, 33) AND controller.delegable = 0
            AND controller.parent_id IS NOT NULL AND controller.revoked_at IS NULL
            AND (controller.expires_at IS NULL OR NEW.recorded_at / 1000000 < controller.expires_at)
            AND NEW.actor <> observed.actor AND NEW.grant_id <> observed.grant_id
            AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
            AND NOT EXISTS (
                SELECT 1 FROM workflow_working_role_leases prior
                WHERE prior.task_id = NEW.task_id AND prior.holder = NEW.actor
                  AND prior.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
            )
      );
END;

CREATE VIEW workflow_working_integrator_recovery_exclusions AS
SELECT observed.task_id, observed.authorization_event_id, observed.approval_digest,
       approval.artifact_event_id, approval.work_revision, actor.actor, actor.grant_id
FROM workflow_working_integrator_resumes resume
JOIN workflow_working_integrator_observations observed ON observed.event_id = resume.observation_event_id
JOIN workflow_working_integration_authorizations approval ON approval.event_id = observed.authorization_event_id
JOIN workflow_working_role_events actor ON actor.task_id = resume.task_id AND actor.event_id = resume.event_id
UNION ALL
SELECT observed.task_id, observed.authorization_event_id, observed.approval_digest,
       approval.artifact_event_id, approval.work_revision, lease.holder, lease.grant_id
FROM workflow_working_integrator_resumes resume
JOIN workflow_working_integrator_observations observed ON observed.event_id = resume.observation_event_id
JOIN workflow_working_integration_authorizations approval ON approval.event_id = observed.authorization_event_id
JOIN workflow_working_role_events claim ON claim.task_id = resume.task_id
    AND claim.artifact_event_id = approval.artifact_event_id
    AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
JOIN workflow_working_role_leases lease ON lease.task_id = claim.task_id AND lease.event_id = claim.event_id;

CREATE TRIGGER workflow_working_recovered_integrator_lease_guard
BEFORE INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
AND EXISTS (
    SELECT 1 FROM workflow_working_integrator_recovery_exclusions excluded
    JOIN workflow_working_live_integration_authorizations approval
        ON approval.event_id = excluded.authorization_event_id
    WHERE excluded.task_id = NEW.task_id AND excluded.work_revision = NEW.work_revision
      AND (excluded.actor = NEW.holder OR excluded.grant_id = NEW.grant_id)
)
BEGIN SELECT RAISE(ABORT, 'working recovery requires a new independent integrator'); END;

CREATE TRIGGER workflow_working_recovered_integrator_claim_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
AND EXISTS (
    SELECT 1 FROM workflow_working_integrator_recovery_exclusions excluded
    WHERE excluded.task_id = NEW.task_id AND excluded.work_revision = NEW.work_revision
      AND excluded.artifact_event_id = NEW.artifact_event_id
      AND (excluded.actor = NEW.actor OR excluded.grant_id = NEW.grant_id)
)
BEGIN SELECT RAISE(ABORT, 'working recovery requires a new independent claim'); END;

CREATE TRIGGER workflow_working_recovered_integrator_terminal_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#closeout-transition'
AND EXISTS (
    SELECT 1 FROM workflow_working_integrator_recovery_exclusions excluded
    WHERE excluded.task_id = NEW.task_id AND excluded.artifact_event_id = NEW.artifact_event_id
      AND (excluded.actor = NEW.actor OR excluded.grant_id = NEW.grant_id)
)
BEGIN SELECT RAISE(ABORT, 'working recovery closeout requires a new independent signer'); END;

CREATE TRIGGER workflow_working_pinned_recovery_proof_guard
BEFORE INSERT ON workflow_working_integration_proofs
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integrator_observations observed
    WHERE observed.authorization_event_id = NEW.authorization_event_id
      AND json_extract(observed.evidence, '$.kind') = 'merged'
      AND json_extract(observed.evidence, '$.proof') IS NOT json(NEW.proof)
)
BEGIN SELECT RAISE(ABORT, 'working recovery reconciliation requires the pinned merge proof'); END;

CREATE TRIGGER workflow_working_pinned_recovery_invalidation_guard
BEFORE INSERT ON workflow_working_integration_invalidations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integrator_observations observed
    WHERE observed.authorization_event_id = NEW.authorization_event_id
      AND json_extract(observed.evidence, '$.kind') = 'merged'
)
BEGIN SELECT RAISE(ABORT, 'working recovery cannot invalidate observed integration'); END;
