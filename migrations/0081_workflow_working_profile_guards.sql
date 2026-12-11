-- Resolve the working profile and its exact intake from the sealed registry.
-- Recreate the affected trigger suffixes in their existing per-table order.
-- Preserve every sibling trigger definition, including the approval gate fence.

DROP TRIGGER workflow_working_technical_review_hold_claim_key_guard;
DROP TRIGGER workflow_working_technical_review_hold_guard;
DROP TRIGGER workflow_working_technical_resume_guard;
DROP TRIGGER workflow_working_review_hold_claim_key_guard;
DROP TRIGGER workflow_working_review_hold_guard;
DROP TRIGGER workflow_working_ontology_resume_guard;
DROP TRIGGER workflow_working_disabled_approval_guard;
DROP TRIGGER workflow_working_recovered_integrator_terminal_guard;
DROP TRIGGER workflow_working_recovered_integrator_claim_guard;
DROP TRIGGER workflow_working_integrator_resume_event_guard;
DROP TRIGGER workflow_working_integrator_successor_guard;
DROP TRIGGER workflow_working_integration_approval_history_guard;
DROP TRIGGER workflow_working_event_guard;
DROP TRIGGER workflow_working_integration_authorization_guard;
DROP TRIGGER workflow_working_closeout_apply;
DROP TRIGGER workflow_working_integration_authority_guard;
DROP TRIGGER workflow_hold_authority_working_integration_guard;
DROP TRIGGER workflow_hold_authority_guard;
DROP TRIGGER workflow_working_pin_guard;
DROP TRIGGER workflow_working_pin_initial_guard;
DROP VIEW workflow_closeout_managed_pins;
DROP VIEW workflow_working_closeout_context;
DROP VIEW workflow_working_integration_candidates;

CREATE VIEW workflow_working_integration_candidates AS
SELECT authorization.task_id, authorization.work_revision, authorization.artifact_event_id,
       pin.digest, pin.state, integrator.id AS grant_id, integrator.recipient AS holder,
       MAX(authorization.recorded_at, designation.recorded_at) AS authorized_at,
       maintainer.expires_at AS maintainer_expires_at
FROM workflow_working_live_integration_authorizations authorization
JOIN nodes node ON node.id = authorization.task_id AND node.task_open = 1
JOIN task_workflow_pins pin ON pin.task_id = node.id
JOIN task_work_state work ON work.task_id = node.id
    AND work.pending_revision IS NULL AND work.effective_revision = authorization.work_revision
JOIN workflow_transition_receipts intake ON intake.task_id = pin.task_id
    AND intake.digest = pin.digest AND intake.work_revision = authorization.work_revision
    AND intake.transition = (SELECT intake_transition FROM workflow_working_profile_intakes
        WHERE digest = pin.digest AND ordinal = 1)
JOIN workflow_working_role_events dispatch ON dispatch.task_id = pin.task_id
    AND dispatch.artifact_event_id = authorization.artifact_event_id
    AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
JOIN grants maintainer ON maintainer.id = authorization.grant_id
JOIN workflow_working_integration_authority designation ON designation.task_id = authorization.task_id
    AND designation.kind = 'integrator'
JOIN grants integrator ON integrator.id = designation.grant_id
    AND integrator.tree = 'task' AND integrator.branch = node.path
    AND integrator.actions IN (32,33) AND integrator.revoked_at IS NULL
    AND integrator.delegable = 0 AND integrator.parent_id IS NOT NULL
WHERE integrator.recipient NOT IN (
      authorization.actor, authorization.builder, authorization.ontology_actor, authorization.technical_actor,
      node.accepted_by, pin.enrollment_issuer, intake.actor, dispatch.actor)
  AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases built
      WHERE built.task_id = authorization.task_id AND built.holder = integrator.recipient
        AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder')
  AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = integrator.recipient);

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
    AND intake.transition = (SELECT intake_transition FROM workflow_working_profile_intakes
        WHERE digest = event.digest AND ordinal = 1)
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

CREATE VIEW workflow_closeout_managed_pins AS
SELECT pin.task_id FROM task_workflow_pins pin
JOIN workflow_role_preview_packages package ON package.digest = pin.digest AND package.supports_workflow_closeout
UNION ALL
SELECT task_id FROM task_workflow_pins
WHERE digest IN (SELECT digest FROM workflow_working_profile_intakes);

CREATE TRIGGER workflow_working_pin_initial_guard BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (
    SELECT 1 FROM workflow_working_profile_intakes profile
    WHERE profile.digest = NEW.digest AND NEW.state <> profile.initial_state
)
BEGIN SELECT RAISE(ABORT, 'working workflow pin requires its initial design scope'); END;

CREATE TRIGGER workflow_working_pin_guard BEFORE UPDATE OF state ON task_workflow_pins
WHEN EXISTS (SELECT 1 FROM workflow_working_profile_intakes WHERE digest = OLD.digest)
AND NEW.state <> OLD.state
AND NOT (
    (OLD.state = (SELECT initial_state FROM workflow_working_profile_intakes
                  WHERE digest = OLD.digest)
     AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#enrollment')
    OR (OLD.state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
        AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#ready')
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_role_events event
    WHERE event.task_id = OLD.task_id AND event.digest = OLD.digest
      AND event.from_state = OLD.state AND event.to_state = NEW.state
      AND event.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = OLD.task_id)
)
BEGIN SELECT RAISE(ABORT, 'working workflow pin requires a matching ledger event'); END;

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
      AND (package.supports_hold OR EXISTS (
          SELECT 1 FROM workflow_working_profile_intakes WHERE digest = pin.digest
      ))
      AND leaf.tree = 'task' AND leaf.branch = node.path AND leaf.actions IN (32,33) AND leaf.delegable = 0
      AND leaf.revoked_at IS NULL AND (leaf.expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold designation requires a fresh scoped nondelegable approval grant');
END;

CREATE TRIGGER workflow_hold_authority_working_integration_guard
BEFORE INSERT ON workflow_hold_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'working integration designation cannot also designate a hold controller'); END;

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
      AND EXISTS (SELECT 1 FROM workflow_working_profile_intakes WHERE digest = pin.digest)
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

CREATE TRIGGER workflow_working_closeout_apply AFTER UPDATE OF state ON task_workflow_pins
WHEN OLD.state = 'https://tixology.dev/workflows/reviewed-build#closeout-ready'
 AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#done'
 AND EXISTS (SELECT 1 FROM workflow_working_profile_intakes WHERE digest = NEW.digest)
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

CREATE TRIGGER workflow_working_integration_authorization_guard
BEFORE INSERT ON workflow_working_integration_authorizations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_authorizations prior
    WHERE prior.task_id = NEW.task_id AND (prior.artifact_event_id = NEW.artifact_event_id
        OR NOT EXISTS (SELECT 1 FROM workflow_working_integration_invalidations invalidation
                       WHERE invalidation.authorization_event_id = prior.event_id))
)
OR EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts WHERE task_id = NEW.task_id AND
    (event_id = NEW.event_id OR (actor = NEW.actor AND idempotency_key = NEW.request_id)))
OR NOT EXISTS (
    SELECT 1
    FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1
    JOIN task_work_state work ON work.task_id = pin.task_id
        AND work.effective_revision = NEW.work_revision AND work.pending_revision IS NULL
    JOIN workflow_working_artifacts artifact ON artifact.task_id = pin.task_id
        AND artifact.event_id = NEW.artifact_event_id AND artifact.work_revision = NEW.work_revision
    JOIN workflow_transition_receipts intake ON intake.task_id = pin.task_id
        AND intake.digest = pin.digest AND intake.work_revision = NEW.work_revision
        AND intake.transition = (SELECT intake_transition FROM workflow_working_profile_intakes
            WHERE digest = pin.digest AND ordinal = 1)
    JOIN workflow_working_role_events dispatch ON dispatch.task_id = pin.task_id
        AND dispatch.artifact_event_id = artifact.event_id
        AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
    JOIN workflow_working_role_events decision ON decision.task_id = pin.task_id
        AND decision.event_id = NEW.technical_event_id
        AND decision.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-transition'
        AND decision.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
        AND decision.artifact_event_id = artifact.event_id AND decision.recorded_at <= NEW.recorded_at
    JOIN workflow_working_reviews technical ON technical.task_id = pin.task_id
        AND technical.event_id = decision.event_id AND technical.ontology_event_id = NEW.ontology_event_id
    JOIN workflow_working_reviews ontology ON ontology.task_id = pin.task_id
        AND ontology.event_id = technical.ontology_event_id AND ontology.artifact_event_id = artifact.event_id
    JOIN workflow_working_integration_authority designation ON designation.task_id = pin.task_id
        AND designation.grant_id = NEW.grant_id AND designation.kind = 'maintainer'
        AND designation.recorded_at <= NEW.recorded_at
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.recipient = NEW.actor
        AND grant.tree = 'task' AND grant.branch = node.path AND grant.actions IN (32,33)
        AND grant.delegable = 0 AND grant.parent_id IS NOT NULL AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
    WHERE pin.task_id = NEW.task_id
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#ready-to-push'
      AND NEW.actor NOT IN (artifact.actor, ontology.actor, technical.actor, pin.enrollment_issuer,
                            node.accepted_by, intake.actor, dispatch.actor)
      AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases built
          WHERE built.task_id = NEW.task_id AND built.holder = NEW.actor
            AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder')
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
      AND json_extract(NEW.authority_lineage, '$[0].id') = NEW.grant_id
      AND json_extract(NEW.authority_lineage, '$[0].recipient') = NEW.actor
      AND json_extract(NEW.receipt, '$.approval_digest') = NEW.approval_digest
      AND json_extract(NEW.receipt, '$.artifact_event_id') = NEW.artifact_event_id
      AND json_extract(NEW.receipt, '$.ontology_event_id') = NEW.ontology_event_id
      AND json_extract(NEW.receipt, '$.technical_event_id') = NEW.technical_event_id
      AND json_extract(NEW.receipt, '$.work_revision') = NEW.work_revision
      AND json_extract(NEW.receipt, '$.event_id') = NEW.event_id
      AND json_extract(NEW.receipt, '$.actor') = NEW.actor
      AND json_extract(NEW.receipt, '$.grant_id') = NEW.grant_id
      AND json_extract(NEW.receipt, '$.integration_target.provider') = 'github'
      AND json_extract(NEW.receipt, '$.integration_target.host') = 'github.com'
      AND json_extract(NEW.receipt, '$.artifact_sha256') = artifact.sha256
      AND json_extract(NEW.receipt, '$.pull_request.base') = artifact.base
      AND json_extract(NEW.receipt, '$.pull_request.head') = artifact.head
      AND json_extract(NEW.receipt, '$.pull_request.state') = 'open'
      AND json_extract(NEW.receipt, '$.integration_target.repository_id') = json_extract(NEW.receipt, '$.pull_request.base_repository_id')
      AND json_extract(NEW.receipt, '$.integration_target.repository_id') = json_extract(NEW.receipt, '$.pull_request.head_repository_id')
      AND json_extract(NEW.receipt, '$.integration_target.ref') = json_extract(NEW.receipt, '$.pull_request.target_ref')
)
BEGIN SELECT RAISE(ABORT, 'working integration authorization requires the current reviewed artifact and exact authority'); END;

CREATE TRIGGER workflow_working_event_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.sequence <> COALESCE((SELECT MAX(sequence) FROM workflow_working_role_events
    WHERE task_id = NEW.task_id), 2) + 1
OR EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND (recorded_at > NEW.recorded_at
        OR (actor = NEW.actor AND idempotency_key = NEW.request_id)))
OR EXISTS (SELECT 1 FROM workflow_working_role_events
    WHERE task_id = NEW.task_id AND recorded_at > NEW.recorded_at)
OR EXISTS (SELECT 1 FROM workflow_working_role_renewals
    WHERE task_id = NEW.task_id AND recorded_at > NEW.recorded_at)
OR (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#claim-build-transition' AND EXISTS (
    SELECT 1 FROM workflow_working_builder_hold_proofs proof
    JOIN workflow_working_role_events resume USING (task_id, event_id)
    WHERE resume.task_id = NEW.task_id AND resume.work_revision = NEW.work_revision
      AND resume.request_id = NEW.request_id AND proof.action = 'resume'
))
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1 AND node.accepted_by IS NOT NULL
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
    JOIN workflow_working_role_transitions edge ON edge.transition = NEW.transition
      AND edge.from_state = NEW.from_state AND edge.to_state = NEW.to_state AND edge.role IS NEW.lease_role
    JOIN grants grant ON grant.id = NEW.grant_id
    LEFT JOIN workflow_working_effective_leases lease ON lease.task_id = pin.task_id
      AND lease.role = NEW.lease_role AND lease.generation = NEW.lease_generation
    LEFT JOIN workflow_working_artifacts artifact ON artifact.task_id = pin.task_id
      AND artifact.event_id = NEW.artifact_event_id AND artifact.work_revision = NEW.work_revision
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest AND pin.state = NEW.from_state
      AND EXISTS (SELECT 1 FROM workflow_working_profile_intakes WHERE digest = NEW.digest)
      AND work.effective_revision = NEW.work_revision
      AND (edge.lease_rule IN ('authority', 'builder-hold', 'invalidation') OR NEW.authority_lineage IS NULL)
      AND (CASE edge.lease_rule
        WHEN 'enrollment' THEN NEW.lease_generation IS NULL AND EXISTS (
            SELECT 1 FROM workflow_working_rework_enrollments proof
            JOIN workflow_working_rework_bindings binding USING (task_id, round, generation)
            WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id
              AND proof.digest = NEW.digest AND proof.work_revision = NEW.work_revision
              AND proof.grant_id = NEW.grant_id AND proof.builder = NEW.actor
              AND proof.recorded_at = NEW.recorded_at
              AND binding.generation = (SELECT MAX(generation) FROM workflow_working_rework_bindings
                  WHERE task_id = proof.task_id AND round = proof.round)
          )
        WHEN 'invalidation' THEN NEW.lease_generation IS NULL AND EXISTS (
            SELECT 1 FROM workflow_working_integration_invalidations proof
            JOIN workflow_working_integration_authorizations approval
              ON approval.event_id = proof.authorization_event_id AND approval.task_id = proof.task_id
            WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id
              AND proof.expected_sequence = NEW.sequence AND proof.recorded_at = NEW.recorded_at
              AND approval.artifact_event_id = NEW.artifact_event_id AND approval.work_revision = NEW.work_revision
              AND approval.actor = NEW.actor AND approval.grant_id = NEW.grant_id
              AND approval.authority_lineage = NEW.authority_lineage
          )
        WHEN 'builder-hold' THEN NEW.lease_generation IS NULL
          AND json_extract(NEW.authority_lineage, '$[0].recipient') = NEW.actor
          AND json_extract(NEW.authority_lineage, '$[0].id') = NEW.grant_id
        WHEN 'authority' THEN NEW.lease_generation IS NULL AND (grant.actions & 32) = 32
          AND json_extract(NEW.authority_lineage, '$[0].recipient') = NEW.actor
          AND json_extract(NEW.authority_lineage, '$[0].id') = NEW.grant_id
          AND grant.tree = 'task' AND substr(node.path, 1, length(grant.branch)) = grant.branch
          AND NEW.actor <> artifact.actor
        ELSE lease.work_revision = NEW.work_revision AND lease.digest = NEW.digest
          AND lease.grant_id = NEW.grant_id AND lease.generation = (SELECT MAX(generation)
              FROM workflow_working_role_leases WHERE task_id = NEW.task_id AND role = lease.role)
          AND (CASE edge.lease_rule
            WHEN 'expired' THEN NEW.actor = 'system:staged-builder-expiry'
              AND lease.effective_expires_at <= NEW.recorded_at
            WHEN 'working-expired' THEN NEW.actor = 'system:staged-working-role-expiry'
              AND lease.effective_expires_at <= NEW.recorded_at AND EXISTS (
                SELECT 1 FROM workflow_working_unconfirmed_holds hold
                WHERE hold.task_id = NEW.task_id AND hold.event_id = NEW.event_id
                  AND hold.role = lease.role AND hold.generation = lease.generation
                  AND hold.lease_event_id = lease.event_id AND hold.work_revision = NEW.work_revision
                  AND hold.from_state = NEW.from_state AND hold.recorded_at = NEW.recorded_at
              )
            WHEN 'claim' THEN lease.holder = NEW.actor AND lease.event_id = NEW.event_id
              AND lease.recorded_at = NEW.recorded_at
            WHEN 'held' THEN lease.holder = NEW.actor AND lease.recorded_at <= NEW.recorded_at
              AND NEW.recorded_at < lease.effective_expires_at
            ELSE 0 END) END)
      AND (edge.lease_rule IN ('expired', 'working-expired')
        OR (grant.recipient = NEW.actor AND grant.revoked_at IS NULL
          AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)))
      AND (CASE edge.artifact_rule
        WHEN 'none' THEN NEW.artifact_event_id IS NULL
        WHEN 'new' THEN artifact.event_id = NEW.event_id AND artifact.recorded_at = NEW.recorded_at
          AND artifact.actor = NEW.actor
        WHEN 'latest' THEN artifact.event_id = (SELECT prior.event_id FROM workflow_working_role_events prior
            WHERE prior.task_id = NEW.task_id AND prior.transition =
                'https://tixology.dev/workflows/reviewed-build#submit-transition'
            ORDER BY prior.sequence DESC LIMIT 1)
        ELSE (edge.artifact_rule <> 'request-changes' OR (
          SELECT COUNT(*) FROM workflow_working_rework_rounds WHERE task_id = NEW.task_id
        ) < 7) AND EXISTS (
          SELECT 1 FROM workflow_working_reviews review
          WHERE review.task_id = NEW.task_id AND review.event_id = NEW.event_id
            AND review.role = NEW.lease_role AND review.actor = NEW.actor AND review.grant_id = NEW.grant_id
            AND review.work_revision = NEW.work_revision AND review.disposition = edge.artifact_rule
            AND review.artifact_event_id = NEW.artifact_event_id AND review.recorded_at = NEW.recorded_at
        ) END)
)
BEGIN SELECT RAISE(ABORT, 'working ledger event conflicts with the current pin, lease or evidence'); END;

CREATE TRIGGER workflow_working_integration_approval_history_guard
BEFORE INSERT ON workflow_working_integration_authorizations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_role_leases
    WHERE task_id = NEW.task_id AND holder = NEW.actor
      AND role = 'https://tixology.dev/workflows/reviewed-build#integrator'
)
BEGIN SELECT RAISE(ABORT, 'working integration approval requires independence from prior integrators'); END;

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

CREATE TRIGGER workflow_working_disabled_approval_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition'
BEGIN SELECT RAISE(ABORT, 'working technical approval gate is disabled'); END;

CREATE TRIGGER workflow_working_ontology_resume_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-resume-unconfirmed-transition'
AND NOT EXISTS (SELECT 1 FROM workflow_working_review_hold_proofs proof
    WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id AND proof.action = 'resume')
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

CREATE TRIGGER workflow_working_review_hold_guard BEFORE INSERT ON workflow_working_role_events
BEGIN
    SELECT RAISE(ABORT, 'working review hold proof requires its exact event')
    WHERE EXISTS (
        SELECT 1 FROM workflow_working_review_hold_proofs proof
        WHERE proof.event_id = NEW.event_id
          AND NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-' ||
              CASE proof.action
                WHEN 'ack' THEN 'acknowledge'
                WHEN 'resume' THEN CASE NEW.from_state
                    WHEN 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-confirmed'
                        THEN 'resume-confirmed'
                    ELSE 'resume-unconfirmed' END
                ELSE proof.action END || '-transition'
    );

    SELECT RAISE(ABORT, 'working review hold requires exact scoped evidence and lease')
    WHERE (
        NEW.transition IN (
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-request-transition',
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-acknowledge-transition',
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-expire-transition',
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-force-transition',
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-resume-confirmed-transition')
        OR (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-resume-unconfirmed-transition'
            AND EXISTS (SELECT 1 FROM workflow_working_review_hold_proofs WHERE event_id = NEW.event_id))
    ) AND NOT EXISTS (
        SELECT 1 FROM workflow_working_review_hold_proofs proof
        JOIN workflow_working_lease_fences lease ON lease.task_id = proof.task_id
            AND lease.event_id = proof.lease_event_id AND lease.role = proof.target_role
            AND lease.work_revision = NEW.work_revision AND lease.digest = NEW.digest
        JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
            AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-ontology-review-transition'
            AND claim.artifact_event_id = proof.artifact_event_id
        JOIN grants grant ON grant.id = NEW.grant_id AND grant.recipient = NEW.actor AND grant.revoked_at IS NULL
        JOIN nodes node ON node.id = proof.task_id
        LEFT JOIN workflow_working_review_hold_proofs opened ON opened.event_id = proof.hold_event_id
            AND opened.action = 'request' AND opened.task_id = proof.task_id
            AND opened.lease_event_id = proof.lease_event_id AND opened.artifact_event_id = proof.artifact_event_id
        LEFT JOIN workflow_working_role_events pending ON pending.task_id = opened.task_id
            AND pending.event_id = opened.event_id AND pending.work_revision = NEW.work_revision
        LEFT JOIN workflow_working_review_hold_proofs settled ON settled.event_id = proof.resolution_event_id
            AND settled.task_id = proof.task_id AND settled.hold_event_id = opened.event_id
            AND settled.lease_event_id = proof.lease_event_id AND settled.artifact_event_id = proof.artifact_event_id
        LEFT JOIN workflow_working_role_events resolved ON resolved.task_id = settled.task_id
            AND resolved.event_id = settled.event_id AND resolved.work_revision = NEW.work_revision
        WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id
          AND proof.artifact_event_id = NEW.artifact_event_id
          AND lease.generation = (SELECT MAX(generation) FROM workflow_working_role_leases
              WHERE task_id = proof.task_id AND role = proof.target_role)
          AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
          AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
          AND CASE proof.action
              WHEN 'request' THEN claim.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
              WHEN 'ack' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
                  AND NEW.actor = lease.holder AND NEW.grant_id = lease.grant_id
              WHEN 'force' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
              WHEN 'expire' THEN pending.sequence = NEW.sequence - 1 AND lease.effective_expires_at <= NEW.recorded_at
              WHEN 'resume' THEN resolved.sequence = NEW.sequence - 1 AND lease.active_until <= NEW.recorded_at
                  AND ((settled.action = 'ack' AND NEW.from_state =
                        'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-confirmed')
                       OR (settled.action IN ('expire', 'force') AND NEW.from_state =
                        'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-unconfirmed'))
              ELSE 0 END
          AND CASE proof.action
              WHEN 'ack' THEN proof.checkpoint_event_id = NEW.event_id
              WHEN 'resume' THEN proof.checkpoint_event_id IS settled.checkpoint_event_id
              ELSE proof.checkpoint_event_id IS (
                  SELECT retained.event_id FROM workflow_working_review_hold_proofs retained
                  JOIN workflow_working_role_events recorded USING (task_id, event_id)
                  WHERE retained.task_id = NEW.task_id AND retained.action = 'ack'
                    AND retained.artifact_event_id = NEW.artifact_event_id
                    AND recorded.work_revision = NEW.work_revision AND recorded.digest = NEW.digest
                    AND recorded.sequence < NEW.sequence
                  ORDER BY recorded.sequence DESC LIMIT 1)
              END
          AND (proof.action = 'ack' OR (
              grant.branch = node.path AND grant.tree = 'task' AND grant.actions IN (32, 33)
              AND grant.delegable = 0 AND grant.parent_id IS NOT NULL AND NEW.actor <> lease.holder
              AND EXISTS (SELECT 1 FROM workflow_hold_authority designation
                  WHERE designation.task_id = NEW.task_id AND designation.grant_id = grant.id
                    AND designation.recorded_at <= NEW.recorded_at)))
    );
END;

CREATE TRIGGER workflow_working_review_hold_claim_key_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition IN (
    'https://tixology.dev/workflows/reviewed-build#claim-ontology-review-transition',
    'https://tixology.dev/workflows/reviewed-build#claim-technical-review-transition')
AND EXISTS (
    SELECT 1 FROM workflow_working_review_hold_proofs proof
    JOIN workflow_working_role_events resume USING (task_id, event_id)
    WHERE resume.task_id = NEW.task_id AND resume.work_revision = NEW.work_revision
      AND resume.request_id = NEW.request_id AND proof.action = 'resume'
)
BEGIN SELECT RAISE(ABORT, 'working review claim cannot reuse a hold-resume request key'); END;

CREATE TRIGGER workflow_working_technical_resume_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-resume-unconfirmed-transition'
AND NOT EXISTS (SELECT 1 FROM workflow_working_technical_review_hold_proofs proof
    WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id AND proof.action = 'resume')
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

CREATE TRIGGER workflow_working_technical_review_hold_guard BEFORE INSERT ON workflow_working_role_events
BEGIN
    SELECT RAISE(ABORT, 'working review hold proof requires its exact event')
    WHERE EXISTS (
        SELECT 1 FROM workflow_working_technical_review_hold_proofs proof
        WHERE proof.event_id = NEW.event_id
          AND NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-' ||
              CASE proof.action
                WHEN 'ack' THEN 'acknowledge'
                WHEN 'resume' THEN CASE NEW.from_state
                    WHEN 'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-confirmed'
                        THEN 'resume-confirmed'
                    ELSE 'resume-unconfirmed' END
                ELSE proof.action END || '-transition'
    );

    SELECT RAISE(ABORT, 'working review hold requires exact scoped evidence and lease')
    WHERE (
        NEW.transition IN (
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-request-transition',
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-acknowledge-transition',
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-expire-transition',
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-force-transition',
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-resume-confirmed-transition')
        OR (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-resume-unconfirmed-transition'
            AND EXISTS (SELECT 1 FROM workflow_working_technical_review_hold_proofs WHERE event_id = NEW.event_id))
    ) AND NOT EXISTS (
        SELECT 1 FROM workflow_working_technical_review_hold_proofs proof
        JOIN workflow_working_lease_fences lease ON lease.task_id = proof.task_id
            AND lease.event_id = proof.lease_event_id AND lease.role = proof.target_role
            AND lease.work_revision = NEW.work_revision AND lease.digest = NEW.digest
        JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
            AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-technical-review-transition'
            AND claim.artifact_event_id = proof.artifact_event_id
        JOIN workflow_working_artifacts artifact ON artifact.task_id = proof.task_id
            AND artifact.event_id = proof.artifact_event_id AND artifact.work_revision = NEW.work_revision
        JOIN workflow_working_role_events approved ON approved.task_id = proof.task_id
            AND approved.event_id = proof.ontology_event_id AND approved.artifact_event_id = proof.artifact_event_id
            AND approved.digest = NEW.digest AND approved.work_revision = NEW.work_revision
            AND approved.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
        JOIN workflow_working_reviews ontology ON ontology.task_id = approved.task_id
            AND ontology.event_id = approved.event_id AND ontology.artifact_event_id = proof.artifact_event_id
            AND ontology.work_revision = NEW.work_revision AND ontology.disposition = 'approve'
        JOIN task_work_state work ON work.task_id = proof.task_id
            AND work.effective_revision = NEW.work_revision AND work.pending_revision IS NULL
        JOIN grants grant ON grant.id = NEW.grant_id AND grant.recipient = NEW.actor AND grant.revoked_at IS NULL
        JOIN nodes node ON node.id = proof.task_id
        LEFT JOIN workflow_working_technical_review_hold_proofs opened ON opened.event_id = proof.hold_event_id
            AND opened.action = 'request' AND opened.task_id = proof.task_id
            AND opened.ontology_event_id = proof.ontology_event_id AND opened.lease_event_id = proof.lease_event_id AND opened.artifact_event_id = proof.artifact_event_id
        LEFT JOIN workflow_working_role_events pending ON pending.task_id = opened.task_id
            AND pending.event_id = opened.event_id AND pending.work_revision = NEW.work_revision
        LEFT JOIN workflow_working_technical_review_hold_proofs settled ON settled.event_id = proof.resolution_event_id
            AND settled.task_id = proof.task_id AND settled.hold_event_id = opened.event_id
            AND settled.ontology_event_id = proof.ontology_event_id AND settled.lease_event_id = proof.lease_event_id AND settled.artifact_event_id = proof.artifact_event_id
        LEFT JOIN workflow_working_role_events resolved ON resolved.task_id = settled.task_id
            AND resolved.event_id = settled.event_id AND resolved.work_revision = NEW.work_revision
        WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id
          AND proof.artifact_event_id = NEW.artifact_event_id
          AND approved.sequence < claim.sequence
          AND approved.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
              WHERE task_id = proof.task_id AND artifact_event_id = proof.artifact_event_id
                AND transition = approved.transition)
          AND lease.generation = (SELECT MAX(generation) FROM workflow_working_role_leases
              WHERE task_id = proof.task_id AND role = proof.target_role)
          AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
          AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
          AND CASE proof.action
              WHEN 'request' THEN claim.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
              WHEN 'ack' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
                  AND NEW.actor = lease.holder AND NEW.grant_id = lease.grant_id
              WHEN 'force' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
              WHEN 'expire' THEN pending.sequence = NEW.sequence - 1 AND lease.effective_expires_at <= NEW.recorded_at
              WHEN 'resume' THEN resolved.sequence = NEW.sequence - 1 AND lease.active_until <= NEW.recorded_at
                  AND ((settled.action = 'ack' AND NEW.from_state =
                        'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-confirmed')
                       OR (settled.action IN ('expire', 'force') AND NEW.from_state =
                        'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-unconfirmed'))
              ELSE 0 END
          AND CASE proof.action
              WHEN 'ack' THEN proof.checkpoint_event_id = NEW.event_id
              WHEN 'resume' THEN proof.checkpoint_event_id IS settled.checkpoint_event_id
              ELSE proof.checkpoint_event_id IS (
                  SELECT retained.event_id FROM workflow_working_technical_review_hold_proofs retained
                  JOIN workflow_working_role_events recorded USING (task_id, event_id)
                  WHERE retained.task_id = NEW.task_id AND retained.action = 'ack'
                    AND retained.ontology_event_id = proof.ontology_event_id
                    AND retained.artifact_event_id = NEW.artifact_event_id
                    AND recorded.work_revision = NEW.work_revision AND recorded.digest = NEW.digest
                    AND recorded.sequence < NEW.sequence
                  ORDER BY recorded.sequence DESC LIMIT 1)
              END
          AND (proof.action = 'ack' OR (
              grant.branch = node.path AND grant.tree = 'task' AND grant.actions IN (32, 33)
              AND grant.delegable = 0 AND grant.parent_id IS NOT NULL
              AND NEW.actor NOT IN (lease.holder, approved.actor, artifact.actor)
              AND EXISTS (SELECT 1 FROM workflow_hold_authority designation
                  WHERE designation.task_id = NEW.task_id AND designation.grant_id = grant.id
                    AND designation.recorded_at <= NEW.recorded_at)))
    );
END;

CREATE TRIGGER workflow_working_technical_review_hold_claim_key_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition IN (
    'https://tixology.dev/workflows/reviewed-build#claim-ontology-review-transition',
    'https://tixology.dev/workflows/reviewed-build#claim-technical-review-transition')
AND EXISTS (
    SELECT 1 FROM workflow_working_technical_review_hold_proofs proof
    JOIN workflow_working_role_events resume USING (task_id, event_id)
    WHERE resume.task_id = NEW.task_id AND resume.work_revision = NEW.work_revision
      AND resume.request_id = NEW.request_id AND proof.action = 'resume'
)
BEGIN SELECT RAISE(ABORT, 'working review claim cannot reuse a hold-resume request key'); END;
