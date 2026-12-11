-- Make the existing disabled-profile technical resume edge executable. Keep the
-- ontology-resume evidence and guards unchanged.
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
      ('technical-in-review-hold-resume-unconfirmed', 'technical-in-review-hold-unconfirmed',
       'technical-review-ready', NULL, 'authority', 'latest'),
      ('integrating-hold-resume-unconfirmed', 'integrating-hold-unconfirmed', 'ready-to-push', NULL, 'authority', 'latest'),
      ('integrating-expire-working-role', 'integrating', 'integrating-hold-unconfirmed', 'integrator', 'working-expired', 'none')
), namespace(iri) AS (VALUES ('https://tixology.dev/workflows/reviewed-build#'))
SELECT iri || transition || '-transition' AS transition,
       iri || from_state AS from_state, iri || to_state AS to_state,
       iri || role AS role, lease_rule, artifact_rule
FROM edges CROSS JOIN namespace;

-- Reconstruct the signed expiry and its original review inputs, including the
-- most recent ontology approval observed by that technical claim. Historical
-- rows stay readable for idempotent request replay.
CREATE VIEW workflow_working_technical_expiries AS
SELECT expiry.task_id, expiry.digest, expiry.work_revision, expiry.sequence,
       hold.event_id AS hold_event_id, hold.role AS resume_role, hold.generation AS lease_generation,
       hold.lease_event_id, claim.artifact_event_id, lease.holder, lease.grant_id AS review_grant_id,
       lease.effective_expires_at, artifact.actor AS artifact_actor,
       approval.sequence AS ontology_sequence, ontology.event_id AS ontology_event_id,
       ontology.actor AS ontology_actor, ontology.authority_lineage AS ontology_lineage
FROM workflow_working_unconfirmed_holds hold
JOIN workflow_working_role_events expiry ON expiry.task_id = hold.task_id AND expiry.event_id = hold.event_id
    AND expiry.transition = 'https://tixology.dev/workflows/reviewed-build#technical-in-review-expire-working-role-transition'
JOIN workflow_working_effective_leases lease ON lease.task_id = hold.task_id AND lease.event_id = hold.lease_event_id
    AND lease.role = hold.role AND lease.generation = hold.generation
    AND lease.digest = expiry.digest AND lease.work_revision = expiry.work_revision
JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
    AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-technical-review-transition'
    AND claim.digest = lease.digest AND claim.work_revision = lease.work_revision
JOIN workflow_working_artifacts artifact ON artifact.task_id = claim.task_id
    AND artifact.event_id = claim.artifact_event_id AND artifact.work_revision = claim.work_revision
JOIN workflow_working_role_events approval ON approval.task_id = claim.task_id
    AND approval.digest = claim.digest AND approval.work_revision = claim.work_revision
    AND approval.artifact_event_id = claim.artifact_event_id
    AND approval.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
    AND approval.sequence = (SELECT MAX(prior.sequence) FROM workflow_working_role_events prior
        WHERE prior.task_id = claim.task_id AND prior.artifact_event_id = claim.artifact_event_id
          AND prior.transition = approval.transition AND prior.sequence < claim.sequence)
JOIN workflow_working_reviews ontology ON ontology.task_id = approval.task_id
    AND ontology.event_id = approval.event_id AND ontology.artifact_event_id = approval.artifact_event_id
    AND ontology.work_revision = approval.work_revision AND ontology.disposition = 'approve'
WHERE lease.effective_expires_at <= expiry.recorded_at;

CREATE TRIGGER workflow_working_technical_resume_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-resume-unconfirmed-transition'
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_technical_expiries expiry
    JOIN workflow_hold_authority designation ON designation.task_id = expiry.task_id
        AND designation.grant_id = NEW.grant_id AND designation.recorded_at <= NEW.recorded_at
    JOIN nodes node ON node.id = expiry.task_id
    JOIN task_work_state work ON work.task_id = expiry.task_id
        AND work.effective_revision = NEW.work_revision AND work.pending_revision IS NULL
    JOIN grants controller ON controller.id = designation.grant_id AND controller.branch = node.path
        AND controller.tree = 'task' AND controller.actions IN (32, 33)
        AND controller.delegable = 0 AND controller.parent_id IS NOT NULL
        AND controller.recipient = NEW.actor AND controller.revoked_at IS NULL
        AND (controller.expires_at IS NULL OR NEW.recorded_at / 1000000 < controller.expires_at)
    WHERE expiry.task_id = NEW.task_id AND expiry.digest = NEW.digest
        AND expiry.work_revision = NEW.work_revision AND expiry.sequence = NEW.sequence - 1
        AND expiry.artifact_event_id = NEW.artifact_event_id
        AND expiry.effective_expires_at <= NEW.recorded_at
        AND NEW.actor NOT IN (expiry.holder, expiry.ontology_actor, expiry.artifact_actor)
        AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
        AND expiry.lease_generation = (SELECT MAX(generation) FROM workflow_working_role_leases
            WHERE task_id = NEW.task_id AND role = expiry.resume_role)
        AND expiry.ontology_sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
            WHERE task_id = NEW.task_id AND artifact_event_id = NEW.artifact_event_id
              AND transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition')
)
BEGIN
    SELECT RAISE(ABORT, 'technical resume requires the current unconfirmed expiry, ontology approval and scoped controller');
END;
