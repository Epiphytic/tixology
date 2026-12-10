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

-- Link the signed terminal event to the reconciliation already in the ledger.
-- The event and its notification must both exist at commit.
CREATE TABLE workflow_working_closeouts (
    task_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    integration_event_id TEXT NOT NULL,
    approval_digest TEXT NOT NULL,
    lease_event_id TEXT NOT NULL,
    lease_generation INTEGER NOT NULL,
    merge_commit TEXT NOT NULL,
    reviewed_head TEXT NOT NULL,
    integration_target TEXT NOT NULL CHECK (json_valid(integration_target)),
    FOREIGN KEY (integration_event_id) REFERENCES workflow_working_integration_proofs(event_id),
    FOREIGN KEY (task_id, event_id) REFERENCES workflow_working_role_events(task_id, event_id)
        DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (event_id) REFERENCES workflow_handoff_notifications(event_id)
        DEFERRABLE INITIALLY DEFERRED
);

CREATE VIEW workflow_working_closeout_context AS
SELECT event.task_id, event.event_id AS integration_event_id, event.work_revision,
       event.actor, event.grant_id, event.artifact_event_id, event.sequence, event.recorded_at,
       proof.authorization_event_id, proof.approval_digest, proof.lease_event_id,
       lease.generation AS lease_generation,
       json_extract(proof.proof, '$.merge_commit') AS merge_commit,
       json_extract(proof.proof, '$.head') AS reviewed_head,
       json_extract(authorization.receipt, '$.integration_target') AS integration_target,
       authorization.actor AS maintainer, artifact.actor AS builder, ontology.actor AS ontology_reviewer,
       technical.actor AS technical_reviewer, node.accepted_by, pin.enrollment_issuer,
       intake.actor AS intake_actor, dispatch.actor AS dispatcher
FROM workflow_working_integration_proofs proof
JOIN workflow_working_role_events event USING (task_id, event_id)
JOIN workflow_working_integration_authorizations authorization ON authorization.task_id = event.task_id
    AND authorization.event_id = proof.authorization_event_id
    AND authorization.approval_digest = proof.approval_digest
    AND authorization.work_revision = event.work_revision
    AND authorization.artifact_event_id = event.artifact_event_id
JOIN workflow_working_artifacts artifact ON artifact.task_id = event.task_id
    AND artifact.event_id = event.artifact_event_id AND artifact.work_revision = event.work_revision
    AND artifact.head = json_extract(proof.proof, '$.head')
JOIN task_workflow_pins pin ON pin.task_id = event.task_id AND pin.digest = event.digest
    AND pin.state = event.to_state
JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1 AND node.accepted_at IS NOT NULL
JOIN workflow_working_reviews ontology ON ontology.task_id = event.task_id
    AND ontology.event_id = authorization.ontology_event_id
JOIN workflow_working_reviews technical ON technical.task_id = event.task_id
    AND technical.event_id = authorization.technical_event_id
JOIN workflow_transition_receipts intake ON intake.task_id = event.task_id
    AND intake.digest = event.digest AND intake.work_revision = event.work_revision
    AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
JOIN workflow_working_role_events dispatch ON dispatch.task_id = event.task_id
    AND dispatch.artifact_event_id = event.artifact_event_id
    AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
JOIN task_work_state work ON work.task_id = event.task_id
    AND work.effective_revision = event.work_revision AND work.pending_revision IS NULL
JOIN workflow_working_lease_fences lease ON lease.task_id = event.task_id AND lease.event_id = proof.lease_event_id
    AND lease.digest = event.digest AND lease.work_revision = event.work_revision
    AND lease.role = event.lease_role AND lease.generation = event.lease_generation
    AND lease.holder = event.actor AND lease.grant_id = event.grant_id
    AND lease.retired_at = event.recorded_at AND lease.active_until = event.recorded_at
    AND event.recorded_at < lease.effective_expires_at
WHERE event.transition = 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
  AND event.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = event.task_id)
  AND lease.generation = (SELECT MAX(generation) FROM workflow_working_role_leases
      WHERE task_id = event.task_id AND role = event.lease_role)
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phase_members member
      JOIN workflow_blocked_phase_edges edge ON edge.consumer_id = member.phase_id
      WHERE member.task_id = event.task_id
  )
  AND NOT EXISTS (
      SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
      WHERE edge.from_id = event.task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
  );

-- A task reconciled before this migration may have no second integrator.
-- The administrator can assign a separate approval grant after reconciliation.
DROP TRIGGER workflow_working_integration_authority_guard;
CREATE TRIGGER workflow_working_integration_authority_guard
BEFORE INSERT ON workflow_working_integration_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id OR event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_review_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_phase_authority WHERE grant_id = NEW.grant_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1 AND node.accepted_by IS NOT NULL
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.tree = 'task' AND grant.branch = node.path
        AND grant.actions IN (32,33) AND grant.delegable = 0 AND grant.parent_id IS NOT NULL
        AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
    WHERE pin.task_id = NEW.task_id
      AND pin.digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
      AND (
          pin.state = 'https://tixology.dev/workflows/reviewed-build#ready-to-push'
          OR (NEW.kind = 'integrator' AND EXISTS (
              SELECT 1 FROM workflow_working_closeout_context context
              WHERE context.task_id = pin.task_id AND context.actor <> grant.recipient
                AND context.recorded_at <= NEW.recorded_at
          ))
      )
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient)
)
BEGIN SELECT RAISE(ABORT, 'working integration designation requires a fresh task-scoped approval grant'); END;

CREATE TRIGGER workflow_working_closeout_write_guard BEFORE INSERT ON workflow_working_closeouts
WHEN EXISTS (SELECT 1 FROM workflow_working_closeouts WHERE task_id = NEW.task_id OR event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_working_role_events WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_handoff_notifications WHERE event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'working closeout evidence is immutable and must precede its event'); END;

CREATE TRIGGER workflow_working_closeout_no_update BEFORE UPDATE ON workflow_working_closeouts
BEGIN SELECT RAISE(ABORT, 'working closeout evidence is immutable'); END;

CREATE TRIGGER workflow_working_closeout_no_delete BEFORE DELETE ON workflow_working_closeouts
BEGIN SELECT RAISE(ABORT, 'working closeout evidence is immutable'); END;

CREATE TRIGGER workflow_working_closeout_guard BEFORE INSERT ON workflow_working_role_events
BEGIN
    SELECT RAISE(ABORT, 'working closeout evidence requires a terminal event')
    WHERE NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#closeout-transition'
      AND EXISTS (SELECT 1 FROM workflow_working_closeouts WHERE event_id = NEW.event_id);

    SELECT RAISE(ABORT, 'working closeout requires exact reconciliation and separate scoped authority')
    WHERE NEW.transition = 'https://tixology.dev/workflows/reviewed-build#closeout-transition'
      AND NOT EXISTS (
        SELECT 1 FROM workflow_working_closeouts receipt
        JOIN workflow_working_closeout_context context ON context.task_id = receipt.task_id
            AND context.integration_event_id = receipt.integration_event_id
            AND context.approval_digest = receipt.approval_digest
            AND context.merge_commit = receipt.merge_commit AND context.reviewed_head = receipt.reviewed_head
            AND json(context.integration_target) = json(receipt.integration_target)
            AND context.lease_event_id = receipt.lease_event_id AND context.lease_generation = receipt.lease_generation
        JOIN workflow_working_integration_authority designation ON designation.task_id = context.task_id
            AND designation.kind = 'integrator' AND designation.grant_id = NEW.grant_id
            AND designation.recorded_at <= NEW.recorded_at
        JOIN nodes node ON node.id = context.task_id
        JOIN grants grant ON grant.id = designation.grant_id AND grant.recipient = NEW.actor
            AND grant.tree = 'task' AND grant.branch = node.path AND grant.actions IN (32,33)
            AND grant.delegable = 0 AND grant.parent_id IS NOT NULL
        WHERE receipt.task_id = NEW.task_id AND receipt.event_id = NEW.event_id
          AND context.work_revision = NEW.work_revision AND context.artifact_event_id = NEW.artifact_event_id
          AND context.sequence = NEW.sequence - 1 AND context.recorded_at <= NEW.recorded_at
          AND NEW.actor NOT IN (context.actor, context.maintainer, context.builder, context.ontology_reviewer,
              context.technical_reviewer, context.accepted_by, context.enrollment_issuer, context.intake_actor,
              context.dispatcher)
          AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
          AND NOT EXISTS (
              SELECT 1 FROM workflow_working_role_leases built
              WHERE built.task_id = NEW.task_id AND built.holder = NEW.actor
                AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder'
          )
      );
END;

CREATE TRIGGER workflow_working_closeout_notification_guard BEFORE INSERT ON workflow_handoff_notifications
WHEN EXISTS (SELECT 1 FROM workflow_working_closeouts WHERE event_id = NEW.event_id)
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_role_events event
    WHERE event.event_id = NEW.event_id AND event.task_id = NEW.task_id AND event.digest = NEW.workflow_digest
      AND event.work_revision = NEW.work_revision AND event.transition = NEW.transition
      AND event.from_state = NEW.from_state AND event.to_state = NEW.to_state
      AND event.actor = NEW.actor AND event.request_id = NEW.request_id AND event.recorded_at = NEW.recorded_at
      AND NEW.attempt = 1 AND NEW.lease_role IS NULL AND NEW.lease_generation IS NULL
)
BEGIN SELECT RAISE(ABORT, 'working closeout notification must match its terminal event'); END;

CREATE VIEW workflow_working_closeout_completion AS
SELECT event.task_id, event.work_revision, event.event_id, event.actor, event.recorded_at,
       event.recorded_at / 1000000 AS completed_at, receipt.integration_event_id, receipt.merge_commit
FROM workflow_working_closeouts receipt
JOIN workflow_working_role_events event USING (task_id, event_id)
JOIN task_workflow_pins pin ON pin.task_id = event.task_id AND pin.digest = event.digest AND pin.state = event.to_state
JOIN task_work_state work ON work.task_id = event.task_id AND work.effective_revision = event.work_revision
    AND work.pending_revision IS NULL
WHERE event.transition = 'https://tixology.dev/workflows/reviewed-build#closeout-transition'
  AND pin.state = 'https://tixology.dev/workflows/reviewed-build#done';

-- Reuse the ordinary completion guards. Keep the legacy witness used for
-- phase and task coverage separate from the staged terminal projection.
CREATE VIEW workflow_closeout_managed_pins AS
SELECT pin.task_id FROM task_workflow_pins pin
JOIN workflow_role_preview_packages package ON package.digest = pin.digest AND package.supports_workflow_closeout
UNION ALL
SELECT task_id FROM task_workflow_pins
WHERE digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91';

DROP VIEW workflow_authorized_task_completion;
CREATE VIEW workflow_authorized_task_completion AS
SELECT task_id, completed_at FROM workflow_closeout_completion_witness
UNION ALL
SELECT task_id, completed_at FROM workflow_working_closeout_completion
UNION ALL
SELECT settlement.covered_task_id, settlement.completed_at
FROM workflow_task_coverage_settlements settlement
JOIN workflow_task_coverage_decisions decision ON decision.event_id = settlement.decision_event_id
JOIN task_workflow_pins pin ON pin.task_id = settlement.covered_task_id
JOIN task_work_state work ON work.task_id = settlement.covered_task_id
    AND work.effective_revision = decision.covered_revision AND work.pending_revision IS NULL;

DROP TRIGGER task_state_workflow_closeout_insert_guard;
CREATE TRIGGER task_state_workflow_closeout_insert_guard BEFORE INSERT ON task_state
WHEN EXISTS (
    SELECT 1 FROM workflow_closeout_managed_pins pin
    WHERE pin.task_id = NEW.task_id
)
AND (
    EXISTS (SELECT 1 FROM task_state WHERE task_id = NEW.task_id AND completed_at IS NOT NULL)
    OR (NEW.completed_at IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM workflow_authorized_task_completion witness JOIN nodes node ON node.id = witness.task_id
        WHERE witness.task_id = NEW.task_id AND witness.completed_at IS NEW.completed_at AND node.task_open = 1
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls ordinary completion');
END;

DROP TRIGGER task_state_workflow_closeout_update_guard;
CREATE TRIGGER task_state_workflow_closeout_update_guard BEFORE UPDATE OF task_id, completed_at ON task_state
WHEN EXISTS (
    SELECT 1 FROM workflow_closeout_managed_pins pin
    WHERE pin.task_id IN (OLD.task_id, NEW.task_id)
)
AND (
    OLD.task_id IS NOT NEW.task_id
    OR (OLD.completed_at IS NOT NEW.completed_at AND (
        OLD.completed_at IS NOT NULL OR NOT EXISTS (
            SELECT 1 FROM workflow_authorized_task_completion witness JOIN nodes node ON node.id = witness.task_id
            WHERE witness.task_id = NEW.task_id AND witness.completed_at IS NEW.completed_at AND node.task_open = 1
        )
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls ordinary completion');
END;

DROP TRIGGER nodes_workflow_closeout_open_guard;
CREATE TRIGGER nodes_workflow_closeout_open_guard BEFORE UPDATE OF task_open ON nodes
WHEN NEW.task_open IS NOT OLD.task_open AND EXISTS (
    SELECT 1 FROM workflow_closeout_managed_pins pin
    WHERE pin.task_id = OLD.id
)
AND (
    OLD.task_open <> 1 OR NEW.task_open <> 0 OR NOT EXISTS (
        SELECT 1 FROM workflow_authorized_task_completion witness
        JOIN task_state completion ON completion.task_id = witness.task_id AND completion.completed_at = witness.completed_at
        WHERE witness.task_id = OLD.id
    )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls task openness');
END;

DROP TRIGGER task_state_workflow_closeout_delete_guard;
CREATE TRIGGER task_state_workflow_closeout_delete_guard BEFORE DELETE ON task_state
WHEN OLD.completed_at IS NOT NULL AND EXISTS (
    SELECT 1 FROM workflow_closeout_managed_pins pin
    WHERE pin.task_id = OLD.task_id
)
BEGIN
    SELECT RAISE(ABORT, 'workflow completion cannot be removed');
END;

DROP TRIGGER nodes_workflow_closeout_replace_guard;
CREATE TRIGGER nodes_workflow_closeout_replace_guard BEFORE INSERT ON nodes
WHEN EXISTS (
    SELECT 1 FROM workflow_closeout_managed_pins pin
    JOIN nodes existing ON existing.id = pin.task_id
    WHERE pin.task_id = NEW.id AND existing.task_open IS NOT NEW.task_open
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls task openness');
END;

CREATE TRIGGER workflow_working_closeout_apply AFTER UPDATE OF state ON task_workflow_pins
WHEN OLD.state = 'https://tixology.dev/workflows/reviewed-build#closeout-ready'
 AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#done'
 AND NEW.digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
BEGIN
    INSERT INTO task_state (task_id, completed_at)
    SELECT task_id, completed_at FROM workflow_working_closeout_completion WHERE task_id = NEW.task_id
    ON CONFLICT (task_id) DO UPDATE SET completed_at = excluded.completed_at
    WHERE task_state.completed_at IS NULL;
    SELECT RAISE(ABORT, 'working closeout did not complete exact task') WHERE changes() <> 1;

    UPDATE nodes SET task_open = 0 WHERE id = NEW.task_id AND task_open = 1;
    SELECT RAISE(ABORT, 'working closeout did not close exact task') WHERE changes() <> 1;

    UPDATE import_tasks SET
        local_time = (SELECT recorded_at FROM workflow_working_closeout_completion WHERE task_id = NEW.task_id),
        native_completed = 1
    WHERE task_id = NEW.task_id;
    SELECT RAISE(ABORT, 'working closeout did not record import completion')
    WHERE changes() <> (SELECT COUNT(*) FROM import_tasks WHERE task_id = NEW.task_id);
END;
