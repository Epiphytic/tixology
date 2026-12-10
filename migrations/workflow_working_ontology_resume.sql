-- Assign the migration ordinal after the D2 and M2 migrations are integrated.
DROP TRIGGER workflow_hold_authority_guard;
CREATE TRIGGER workflow_hold_authority_guard BEFORE INSERT ON workflow_hold_authority
WHEN EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_review_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    LEFT JOIN workflow_role_preview_packages package ON package.digest = pin.digest
    JOIN nodes node ON node.id = pin.task_id
    JOIN grants leaf ON leaf.id = NEW.grant_id
    WHERE pin.task_id = NEW.task_id AND node.task_open = 1
      AND (package.supports_hold OR pin.digest =
        'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91')
      AND leaf.tree = 'task' AND leaf.branch = node.path AND leaf.actions IN (32,33) AND leaf.delegable = 0
      AND leaf.revoked_at IS NULL AND (leaf.expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold designation requires a fresh scoped nondelegable approval grant');
END;

DROP VIEW workflow_working_role_transitions;
CREATE VIEW workflow_working_role_transitions AS
WITH edges(transition, from_state, to_state, role, lease_rule, artifact_rule) AS (
    VALUES
      ('enroll-rework', 'rework-enrollment', 'ready', NULL, 'enrollment', 'none'),
      ('claim-build', 'ready', 'claimed', 'builder', 'claim', 'none'),
      ('start-build', 'claimed', 'in-progress', 'builder', 'held', 'none'),
      ('expire-builder-claim', 'claimed', 'ready', 'builder', 'expired', 'none'),
      ('submit', 'in-progress', 'committed', 'builder', 'held', 'new'),
      ('dispatch-artifact', 'committed', 'ontology-ready', NULL, 'authority', 'latest'),
      ('claim-ontology-review', 'ontology-ready', 'ontology-in-review', 'ontology-reviewer', 'claim', 'latest'),
      ('claim-technical-review', 'technical-review-ready', 'technical-in-review', 'technical-reviewer', 'claim', 'latest'),
      ('claim-integration', 'ready-to-push', 'integrating', 'integrator', 'claim', 'latest'),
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

-- Match the accepted expiry to the lease and artifact of its original review claim.
CREATE VIEW workflow_working_ontology_expiries AS
SELECT event.task_id, event.digest, event.work_revision, event.sequence,
       hold.event_id AS hold_event_id, hold.role AS resume_role, hold.generation AS lease_generation,
       hold.lease_event_id, claim.artifact_event_id, lease.holder, lease.grant_id AS review_grant_id
FROM workflow_working_unconfirmed_holds hold
JOIN workflow_working_role_events event ON event.task_id = hold.task_id AND event.event_id = hold.event_id
    AND event.transition = 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-expire-working-role-transition'
JOIN workflow_working_role_leases lease ON lease.task_id = hold.task_id AND lease.event_id = hold.lease_event_id
    AND lease.role = hold.role AND lease.generation = hold.generation
JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
    AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-ontology-review-transition';

CREATE TRIGGER workflow_working_ontology_resume_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-resume-unconfirmed-transition'
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_ontology_expiries expiry
    JOIN workflow_hold_authority designation ON designation.task_id = expiry.task_id
        AND designation.grant_id = NEW.grant_id AND designation.recorded_at <= NEW.recorded_at
    JOIN nodes node ON node.id = expiry.task_id
    JOIN grants controller ON controller.id = designation.grant_id AND controller.branch = node.path
        AND controller.tree = 'task' AND controller.actions IN (32, 33)
        AND controller.delegable = 0 AND controller.parent_id IS NOT NULL
    WHERE expiry.task_id = NEW.task_id AND expiry.digest = NEW.digest
        AND expiry.work_revision = NEW.work_revision AND expiry.sequence = NEW.sequence - 1
        AND expiry.artifact_event_id = NEW.artifact_event_id AND expiry.holder <> NEW.actor
        AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
        AND expiry.lease_generation = (SELECT MAX(generation) FROM workflow_working_role_leases
            WHERE task_id = NEW.task_id AND role = expiry.resume_role)
)
BEGIN SELECT RAISE(ABORT, 'ontology resume requires the current unconfirmed expiry and a scoped controller'); END;
