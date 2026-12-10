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
      ('integrating-expire-working-role', 'integrating', 'integrating-hold-unconfirmed', 'integrator', 'working-expired', 'none')
), namespace(iri) AS (VALUES ('https://tixology.dev/workflows/reviewed-build#'))
SELECT iri || transition || '-transition' AS transition,
       iri || from_state AS from_state, iri || to_state AS to_state,
       iri || role AS role, lease_rule, artifact_rule
FROM edges CROSS JOIN namespace;

-- One immutable approval per artifact binds the predecessor and successor
-- to the same evidence. A retirement or a later event ends this path.
CREATE VIEW workflow_working_integrator_predecessors AS
SELECT lease.task_id, lease.digest, lease.work_revision, lease.generation,
       lease.holder, lease.grant_id, lease.effective_expires_at, claim.sequence,
       approval.artifact_event_id, approval.event_id AS authorization_event_id,
       approval.approval_digest
FROM workflow_working_lease_fences lease
JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
JOIN workflow_working_live_integration_authorizations approval ON approval.task_id = lease.task_id
    AND approval.work_revision = lease.work_revision AND approval.artifact_event_id = claim.artifact_event_id
WHERE lease.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
  AND lease.retired_at IS NULL
  AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
  AND claim.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = lease.task_id)
  AND NOT EXISTS (SELECT 1 FROM workflow_working_integration_proofs WHERE task_id = lease.task_id);

DROP TRIGGER workflow_working_integration_lease_guard;
CREATE TRIGGER workflow_working_integration_lease_guard
BEFORE INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_integration_candidates candidate
    WHERE candidate.task_id = NEW.task_id AND candidate.digest = NEW.digest
      AND candidate.work_revision = NEW.work_revision AND candidate.grant_id = NEW.grant_id
      AND candidate.holder = NEW.holder AND candidate.authorized_at <= NEW.recorded_at
      AND (candidate.maintainer_expires_at IS NULL
           OR NEW.recorded_at / 1000000 < candidate.maintainer_expires_at)
      AND (candidate.state = 'https://tixology.dev/workflows/reviewed-build#ready-to-push'
           OR (candidate.state = 'https://tixology.dev/workflows/reviewed-build#integrating' AND EXISTS (
               SELECT 1 FROM workflow_working_integrator_predecessors prior
               WHERE prior.task_id = NEW.task_id AND prior.digest = NEW.digest
                 AND prior.work_revision = NEW.work_revision AND prior.generation = NEW.generation - 1
                 AND prior.artifact_event_id = candidate.artifact_event_id
                 AND prior.effective_expires_at <= NEW.recorded_at
                 AND prior.holder <> NEW.holder AND prior.grant_id <> NEW.grant_id
           )))
)
BEGIN SELECT RAISE(ABORT, 'working integration lease requires current independent authorization'); END;

CREATE TRIGGER workflow_working_integrator_successor_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
 AND NEW.from_state = 'https://tixology.dev/workflows/reviewed-build#integrating'
 AND NOT EXISTS (
    SELECT 1 FROM workflow_working_integrator_predecessors prior
    WHERE prior.task_id = NEW.task_id AND prior.digest = NEW.digest
      AND prior.work_revision = NEW.work_revision AND prior.generation = NEW.lease_generation - 1
      AND prior.sequence = NEW.sequence - 1 AND prior.artifact_event_id = NEW.artifact_event_id
      AND prior.effective_expires_at <= NEW.recorded_at AND prior.holder <> NEW.actor AND prior.grant_id <> NEW.grant_id
 )
BEGIN SELECT RAISE(ABORT, 'working integration successor requires the exact expired integration claim'); END;
