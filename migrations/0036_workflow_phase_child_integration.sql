ALTER TABLE workflow_task_integration_targets ADD COLUMN owning_phase_id TEXT REFERENCES workflow_phases(id);
ALTER TABLE workflow_task_integration_targets ADD COLUMN owning_phase_path TEXT;
ALTER TABLE workflow_task_integration_targets ADD COLUMN owning_phase_accepted_at INTEGER;
ALTER TABLE workflow_task_integration_targets ADD COLUMN owning_phase_accepted_by TEXT;

DROP VIEW workflow_role_preview_packages;
CREATE VIEW workflow_role_preview_packages AS
SELECT digest, workflow_id, version,
       version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3',
                   '2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.5',
                   '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10', '2.0.0-role-lease-preview.11') AS supports_review,
       version IN ('2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                   '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10', '2.0.0-role-lease-preview.11') AS supports_rework,
       version IN ('2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10', '2.0.0-role-lease-preview.11') AS supports_integration,
       version = '2.0.0-role-lease-preview.4' AS supports_classic_integration,
       version IN ('2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10', '2.0.0-role-lease-preview.11') AS supports_single_parent_integration,
       version = '2.0.0-role-lease-preview.5' AS supports_hold,
       version = '2.0.0-role-lease-preview.6' AS supports_task_authorization,
       version IN ('2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10', '2.0.0-role-lease-preview.11') AS supports_build_dispatch,
       version IN ('2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10', '2.0.0-role-lease-preview.11') AS supports_workflow_closeout,
       version IN ('2.0.0-role-lease-preview.10', '2.0.0-role-lease-preview.11') AS supports_changed_head,
       version = '2.0.0-role-lease-preview.11' AS supports_phase_child_integration
FROM workflow_packages
WHERE workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
  AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2',
                  '2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                  '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10', '2.0.0-role-lease-preview.11');

CREATE VIEW workflow_integration_target_paths AS
SELECT node.id AS task_id, node.path
FROM nodes node JOIN workflow_task_integration_targets target ON target.task_id = node.id;

-- Membership includes all enclosing phases. A deeper unaccepted phase still owns the child.
CREATE VIEW workflow_nearest_task_phase AS
SELECT member.task_id, phase.id AS phase_id, phase.path AS phase_path,
       phase.accepted_at AS phase_accepted_at, phase.accepted_by AS phase_accepted_by
FROM workflow_phase_members member
JOIN workflow_phases phase ON phase.id = member.phase_id AND phase.path GLOB '/task/?*/'
JOIN nodes node ON node.id = member.task_id AND substr(node.path, 1, length(phase.path)) = phase.path
WHERE NOT EXISTS (
    SELECT 1 FROM workflow_phase_members submember
    JOIN workflow_phases subphase ON subphase.id = submember.phase_id AND subphase.path GLOB '/task/?*/'
    WHERE submember.task_id = member.task_id
      AND length(subphase.path) > length(phase.path)
      AND substr(node.path, 1, length(subphase.path)) = subphase.path
);

CREATE VIEW workflow_phase_child_integration_ownership AS
SELECT target.task_id, target.digest
FROM workflow_task_integration_targets target
JOIN workflow_role_preview_packages package ON package.digest = target.digest AND package.supports_phase_child_integration
JOIN workflow_nearest_task_phase nearest ON nearest.task_id = target.task_id AND nearest.phase_id = target.owning_phase_id
    AND nearest.phase_path = target.owning_phase_path AND nearest.phase_accepted_at = target.owning_phase_accepted_at
    AND nearest.phase_accepted_by = target.owning_phase_accepted_by
JOIN nodes node ON node.id = target.task_id AND node.accepted_by = target.actor
    AND node.accepted_at = target.recorded_at AND node.accepted_implicitly = 0;

CREATE VIEW workflow_phase_child_integration_blockers AS
SELECT target.task_id, target.digest
FROM workflow_task_integration_targets target
WHERE target.owning_phase_id IS NOT NULL
  AND (
      EXISTS (
          SELECT 1 FROM workflow_phase_members member
          JOIN workflow_blocked_phase_edges blocked ON blocked.consumer_id = member.phase_id
          WHERE member.task_id = target.task_id
      )
      OR EXISTS (
          SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
          WHERE edge.from_id = target.task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
      )
  );

DROP TRIGGER workflow_task_integration_targets_guard;
CREATE TRIGGER workflow_task_integration_targets_guard BEFORE INSERT ON workflow_task_integration_targets
WHEN EXISTS (SELECT 1 FROM workflow_task_integration_targets WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM task_workflow_pins WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM task_leases WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM nodes node JOIN workflow_role_preview_packages package ON package.digest = NEW.digest
    WHERE node.id = NEW.task_id AND substr(node.path, 1, 6) = '/task/' AND node.task_open = 1
      AND (
          (NEW.owning_phase_id IS NULL AND NEW.owning_phase_path IS NULL
           AND NEW.owning_phase_accepted_at IS NULL AND NEW.owning_phase_accepted_by IS NULL
           AND (node.accepted_at IS NULL OR node.accepted_implicitly = 1)
           AND NOT EXISTS (SELECT 1 FROM workflow_phase_members WHERE task_id = node.id)
           AND (NOT package.supports_phase_child_integration OR NOT EXISTS (
               SELECT 1 FROM workflow_phases phase
               WHERE phase.path GLOB '/task/?*/' AND substr(node.path, 1, length(phase.path)) = phase.path
           )))
          OR (
              package.supports_phase_child_integration AND NEW.initial_enrollment_issuer IS NOT NULL
              AND node.path GLOB '/task/?*/'
              AND node.accepted_at IS NULL AND node.accepted_by IS NULL AND node.accepted_implicitly = 0
              AND typeof(NEW.owning_phase_accepted_at) = 'integer'
              AND NEW.owning_phase_accepted_at BETWEEN 0 AND NEW.recorded_at
              AND EXISTS (
                  SELECT 1 FROM workflow_nearest_task_phase nearest
                  WHERE nearest.task_id = node.id AND nearest.phase_id = NEW.owning_phase_id
                    AND nearest.phase_path = NEW.owning_phase_path
                    AND nearest.phase_accepted_at = NEW.owning_phase_accepted_at
                    AND nearest.phase_accepted_by = NEW.owning_phase_accepted_by
              )
              AND NOT EXISTS (
                  SELECT 1 FROM workflow_phases phase
                  WHERE phase.path GLOB '/task/?*/' AND substr(node.path, 1, length(phase.path)) = phase.path
                    AND NOT EXISTS (
                        SELECT 1 FROM workflow_phase_members member WHERE member.phase_id = phase.id AND member.task_id = node.id
                    )
              )
              AND NOT EXISTS (
                  SELECT 1 FROM workflow_phase_members member JOIN workflow_phases phase ON phase.id = member.phase_id
                  WHERE member.task_id = node.id
                    AND (phase.path NOT GLOB '/task/?*/' OR substr(node.path, 1, length(phase.path)) <> phase.path)
              )
          )
      )
      AND package.supports_integration
      AND (SELECT digest FROM workflow_activations WHERE workflow_id = package.workflow_id
           ORDER BY generation DESC LIMIT 1) = package.digest
)
BEGIN
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_phase_child_integration
    ) THEN RAISE(ABORT, 'workflow integration target requires exact fresh preview admission and phase ownership')
      ELSE RAISE(ABORT, 'workflow integration target requires exact fresh standalone preview admission') END;
END;

DROP TRIGGER workflow_phase_members_integration_guard;
CREATE TRIGGER workflow_phase_members_integration_guard BEFORE INSERT ON workflow_phase_members
WHEN EXISTS (SELECT 1 FROM workflow_task_integration_targets WHERE task_id = NEW.task_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration target fixes its containing phases');
END;

DROP TRIGGER workflow_phase_members_integration_update_guard;
CREATE TRIGGER workflow_phase_members_integration_update_guard BEFORE UPDATE OF task_id, phase_id ON workflow_phase_members
WHEN EXISTS (SELECT 1 FROM workflow_task_integration_targets WHERE task_id = NEW.task_id)
OR EXISTS (
    SELECT 1 FROM workflow_task_integration_targets target
    WHERE target.task_id = OLD.task_id AND target.owning_phase_id IS NOT NULL
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration target fixes its containing phases');
END;

CREATE TRIGGER workflow_phase_members_integration_delete_guard BEFORE DELETE ON workflow_phase_members
WHEN EXISTS (
    SELECT 1 FROM workflow_task_integration_targets target
    WHERE target.task_id = OLD.task_id AND target.owning_phase_id IS NOT NULL
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration target fixes its containing phases');
END;

-- Bindings freeze the enclosing phase set, including when a raw INSERT creates
-- a path without materializing its membership or replaces the phase at an existing ID.
CREATE TRIGGER workflow_phases_integration_insert_guard BEFORE INSERT ON workflow_phases
WHEN EXISTS (
    SELECT 1 FROM workflow_integration_target_paths target
    WHERE substr(NEW.path, -1) = '/' AND target.path >= NEW.path
      AND target.path < substr(NEW.path, 1, length(NEW.path) - 1) || '0'
)
OR (
    substr(NEW.path, -1) <> '/' AND EXISTS (
        SELECT 1 FROM workflow_task_integration_targets target CROSS JOIN nodes node ON node.id = target.task_id
        WHERE substr(node.path, 1, length(NEW.path)) = NEW.path
    )
)
OR EXISTS (
    SELECT 1 FROM workflow_phase_members member
    JOIN workflow_task_integration_targets target ON target.task_id = member.task_id
    WHERE member.phase_id = NEW.id AND target.owning_phase_id IS NOT NULL
)
BEGIN
    SELECT RAISE(ABORT, 'phase cannot change an integration target''s containing phases');
END;

CREATE TRIGGER workflow_phases_integration_update_guard
BEFORE UPDATE OF id, path, accepted_at, accepted_by ON workflow_phases
WHEN (
    (OLD.id IS NOT NEW.id OR OLD.path IS NOT NEW.path)
    AND (
        EXISTS (
            SELECT 1 FROM workflow_phase_members member
            JOIN workflow_task_integration_targets target ON target.task_id = member.task_id
            WHERE member.phase_id IN (OLD.id, NEW.id) AND target.owning_phase_id IS NOT NULL
        )
        OR EXISTS (
            SELECT 1 FROM workflow_integration_target_paths target
            WHERE substr(NEW.path, -1) = '/' AND target.path >= NEW.path
              AND target.path < substr(NEW.path, 1, length(NEW.path) - 1) || '0'
        )
        OR (
            substr(NEW.path, -1) <> '/' AND EXISTS (
                SELECT 1 FROM workflow_task_integration_targets target CROSS JOIN nodes node ON node.id = target.task_id
                WHERE substr(node.path, 1, length(NEW.path)) = NEW.path
            )
        )
    )
)
OR (
    (OLD.accepted_at IS NOT NEW.accepted_at OR OLD.accepted_by IS NOT NEW.accepted_by)
    AND EXISTS (
        SELECT 1 FROM workflow_task_integration_targets WHERE owning_phase_id = OLD.id
    )
)
BEGIN
    SELECT RAISE(ABORT, 'phase identity and acceptance are fixed for an integration target');
END;

CREATE TRIGGER workflow_phases_integration_delete_guard BEFORE DELETE ON workflow_phases
WHEN EXISTS (
    SELECT 1 FROM workflow_phase_members member
    JOIN workflow_task_integration_targets target ON target.task_id = member.task_id
    WHERE member.phase_id = OLD.id AND target.owning_phase_id IS NOT NULL
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration target fixes its containing phases');
END;

CREATE INDEX workflow_integration_targets_owning_phase
ON workflow_task_integration_targets(owning_phase_id) WHERE owning_phase_id IS NOT NULL;

CREATE TRIGGER nodes_phase_child_integration_update_guard
BEFORE UPDATE OF id, path, accepted_at, accepted_by, accepted_implicitly ON nodes
WHEN EXISTS (
    SELECT 1 FROM workflow_task_integration_targets target
    JOIN workflow_role_preview_packages package ON package.digest = target.digest AND package.supports_phase_child_integration
    WHERE target.task_id IN (OLD.id, NEW.id)
      AND (
          OLD.id IS NOT NEW.id OR OLD.path IS NOT NEW.path
          OR (
              target.owning_phase_id IS NOT NULL
              AND (OLD.accepted_at IS NOT NEW.accepted_at OR OLD.accepted_by IS NOT NEW.accepted_by
                   OR OLD.accepted_implicitly IS NOT NEW.accepted_implicitly)
              AND NOT (
                  OLD.accepted_at IS NULL AND OLD.accepted_by IS NULL AND OLD.accepted_implicitly = 0
                  AND NEW.accepted_at IS target.recorded_at AND NEW.accepted_by IS target.actor
                  AND NEW.accepted_implicitly = 0
              )
          )
      )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration target fixes the node path and phase child acceptance');
END;

-- REPLACE is an INSERT even when recursive triggers are disabled. A real
-- INSERT can never have a preexisting target for its node. An UPSERT's
-- DO UPDATE arm remains available for normal import metadata changes.
CREATE TRIGGER nodes_phase_child_integration_replace_guard AFTER INSERT ON nodes
WHEN EXISTS (
    SELECT 1 FROM workflow_task_integration_targets target
    JOIN workflow_role_preview_packages package ON package.digest = target.digest AND package.supports_phase_child_integration
    WHERE target.task_id = NEW.id
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration node cannot be replaced');
END;

DROP VIEW workflow_attempt_review_authority;
CREATE VIEW workflow_attempt_review_authority AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, stages.state,
       stages.role, package.version, package.supports_rework, attempt.enrollment_event,
       artifact.event_id AS artifact_event, artifact.base, artifact.head, artifact.sha256,
       previous.event_id AS ontology_event,
       COALESCE(previous.recorded_at, dispatch_applied.recorded_at, build.recorded_at) AS prior_recorded_at,
       grant.id AS grant_id, grant.recipient AS actor, grant.expires_at AS grant_expires_at
FROM workflow_attempts attempt
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN workflow_role_preview_packages package ON package.digest = pin.digest
JOIN nodes node ON node.id = pin.task_id
LEFT JOIN task_work_state work ON work.task_id = pin.task_id
JOIN workflow_attempt_builder_evidence evidence ON evidence.task_id = attempt.task_id
    AND evidence.attempt = attempt.attempt AND evidence.enrollment_event = attempt.enrollment_event
JOIN workflow_attempt_receipts build ON build.task_id = attempt.task_id AND build.attempt = attempt.attempt
    AND build.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
    AND build.digest = attempt.digest AND build.work_revision = attempt.work_revision
    AND build.event_id = evidence.event_id AND build.actor = evidence.actor AND build.grant_id = evidence.grant_id
    AND build.generation = evidence.generation AND build.recorded_at = evidence.recorded_at
JOIN workflow_attempt_artifacts artifact ON artifact.task_id = attempt.task_id
    AND artifact.attempt = attempt.attempt AND artifact.event_id = build.artifact_event
JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = attempt.task_id
    AND enrollment.attempt = attempt.attempt AND enrollment.enrollment_event = evidence.enrollment_event
    AND enrollment.actor = evidence.actor AND enrollment.grant_id = evidence.grant_id
JOIN workflow_attempt_review_stages stages ON stages.state = pin.state
LEFT JOIN workflow_attempt_dispatch_receipts dispatch ON package.supports_build_dispatch
    AND dispatch.task_id = attempt.task_id AND dispatch.attempt = attempt.attempt
    AND dispatch.digest = attempt.digest AND dispatch.work_revision = attempt.work_revision
    AND dispatch.enrollment_event = attempt.enrollment_event AND dispatch.generation = build.generation
    AND dispatch.artifact_event = artifact.event_id
    AND dispatch.base = artifact.base AND dispatch.head = artifact.head AND dispatch.sha256 = artifact.sha256
LEFT JOIN workflow_attempt_pin_applications dispatch_applied ON dispatch_applied.task_id = dispatch.task_id
    AND dispatch_applied.attempt = dispatch.attempt AND dispatch_applied.event_id = dispatch.event_id
    AND dispatch_applied.transition = dispatch.transition AND dispatch_applied.recorded_at = dispatch.recorded_at
LEFT JOIN workflow_attempt_review_receipts previous
    ON stages.stage = 'technical' AND previous.task_id = attempt.task_id AND previous.attempt = attempt.attempt
    AND previous.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
    AND previous.digest = attempt.digest AND previous.work_revision = attempt.work_revision
    AND previous.enrollment_event = attempt.enrollment_event AND previous.artifact_event = artifact.event_id
    AND previous.base = artifact.base AND previous.head = artifact.head AND previous.sha256 = artifact.sha256
JOIN workflow_review_authority designation ON designation.stage = stages.stage
JOIN grants grant ON grant.id = designation.grant_id AND grant.tree = 'task' AND (grant.actions & 32) = 32
    AND substr(node.path, 1, length(grant.branch)) = grant.branch AND grant.revoked_at IS NULL
WHERE package.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
  AND package.supports_review
  AND (NOT package.supports_build_dispatch OR dispatch_applied.event_id IS NOT NULL)
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND (stages.stage = 'ontology' OR previous.event_id IS NOT NULL)
  AND grant.recipient NOT IN (evidence.actor, evidence.acceptance_actor, evidence.enrollment_issuer)
  AND (previous.actor IS NULL OR grant.recipient <> previous.actor)
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt)
  AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient)
  AND (
      NOT package.supports_changed_head OR NOT EXISTS (
          SELECT 1 FROM workflow_changed_head_prior_participants participant
          WHERE participant.task_id = attempt.task_id AND participant.invalidated_attempt < attempt.attempt
            AND participant.actor = grant.recipient
      )
  )
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phase_child_integration_blockers blocked
      WHERE blocked.task_id = attempt.task_id AND blocked.digest = attempt.digest
  );

DROP VIEW workflow_current_integration_context;
CREATE VIEW workflow_current_integration_context AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, pin.state, node.path,
       attempt.enrollment_event, artifact.event_id AS artifact_event, artifact.base, artifact.head, artifact.sha256,
       snapshot.actor AS builder, snapshot.authority_lineage AS builder_lineage,
       snapshot.enrollment_issuer, snapshot.acceptance_actor, intake.actor AS intake_actor, intake.authority_lineage AS intake_lineage,
       ontology.event_id AS ontology_event, ontology.actor AS ontology_actor, ontology.authority_lineage AS ontology_lineage,
       technical.event_id AS technical_event, technical.actor AS technical_actor,
       technical.authority_lineage AS technical_lineage, technical.recorded_at AS technical_recorded_at,
       target.provider, target.host, target.repository_id, target.repository_owner, target.repository_name, target.target_ref,
       dispatch.actor AS dispatcher, dispatch.authority_lineage AS dispatch_lineage, dispatch.event_id AS dispatch_event
FROM workflow_attempts attempt
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN workflow_role_preview_packages package ON package.digest = pin.digest AND package.supports_integration
JOIN workflow_task_integration_targets target ON target.task_id = attempt.task_id AND target.digest = attempt.digest
JOIN nodes node ON node.id = pin.task_id
LEFT JOIN task_work_state work ON work.task_id = pin.task_id
JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = attempt.task_id
    AND enrollment.attempt = attempt.attempt AND enrollment.enrollment_event = attempt.enrollment_event
JOIN workflow_attempt_builder_evidence snapshot ON snapshot.task_id = attempt.task_id AND snapshot.attempt = attempt.attempt
    AND snapshot.digest = attempt.digest AND snapshot.work_revision = attempt.work_revision
    AND snapshot.actor = enrollment.actor AND snapshot.grant_id = enrollment.grant_id
    AND snapshot.enrollment_event = enrollment.enrollment_event AND snapshot.intake_event = enrollment.intake_event
    AND snapshot.enrollment_issuer = enrollment.enrollment_issuer AND snapshot.acceptance_actor = enrollment.acceptance_actor
JOIN workflow_transition_receipts intake ON intake.task_id = attempt.task_id AND intake.digest = attempt.digest
    AND intake.work_revision = attempt.work_revision AND intake.event_id = snapshot.intake_event
    AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
JOIN workflow_attempt_receipts build ON build.task_id = attempt.task_id AND build.attempt = attempt.attempt
    AND build.digest = attempt.digest AND build.work_revision = attempt.work_revision
    AND build.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
    AND build.actor = snapshot.actor AND build.grant_id = snapshot.grant_id AND build.generation = snapshot.generation
    AND build.event_id = snapshot.event_id AND build.recorded_at = snapshot.recorded_at
JOIN workflow_attempt_artifacts artifact ON artifact.task_id = attempt.task_id AND artifact.attempt = attempt.attempt
    AND artifact.event_id = build.artifact_event
JOIN workflow_attempt_review_receipts ontology ON ontology.task_id = attempt.task_id AND ontology.attempt = attempt.attempt
    AND ontology.digest = attempt.digest AND ontology.work_revision = attempt.work_revision
    AND ontology.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
    AND ontology.enrollment_event = attempt.enrollment_event AND ontology.artifact_event = artifact.event_id
    AND ontology.base = artifact.base AND ontology.head = artifact.head AND ontology.sha256 = artifact.sha256
JOIN workflow_attempt_review_receipts technical ON technical.task_id = attempt.task_id AND technical.attempt = attempt.attempt
    AND technical.digest = attempt.digest AND technical.work_revision = attempt.work_revision
    AND technical.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-transition'
    AND technical.enrollment_event = attempt.enrollment_event AND technical.artifact_event = artifact.event_id
    AND technical.base = artifact.base AND technical.head = artifact.head AND technical.sha256 = artifact.sha256
    AND technical.ontology_event = ontology.event_id
JOIN workflow_attempt_pin_applications approved ON approved.task_id = technical.task_id AND approved.attempt = technical.attempt
    AND approved.event_id = technical.event_id AND approved.transition = technical.transition
    AND approved.recorded_at = technical.recorded_at
LEFT JOIN workflow_attempt_dispatch_receipts dispatch ON package.supports_single_parent_integration
    AND dispatch.task_id = attempt.task_id AND dispatch.attempt = attempt.attempt
    AND dispatch.digest = attempt.digest AND dispatch.work_revision = attempt.work_revision
    AND dispatch.enrollment_event = attempt.enrollment_event AND dispatch.generation = build.generation
    AND dispatch.artifact_event = artifact.event_id
    AND dispatch.base = artifact.base AND dispatch.head = artifact.head AND dispatch.sha256 = artifact.sha256
    AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
    AND build.recorded_at <= dispatch.recorded_at AND dispatch.recorded_at <= ontology.recorded_at
LEFT JOIN workflow_attempt_pin_applications dispatch_applied ON dispatch_applied.task_id = dispatch.task_id
    AND dispatch_applied.attempt = dispatch.attempt AND dispatch_applied.event_id = dispatch.event_id
    AND dispatch_applied.transition = dispatch.transition AND dispatch_applied.recorded_at = dispatch.recorded_at
WHERE (
    target.owning_phase_id IS NULL OR EXISTS (
        SELECT 1 FROM workflow_phase_child_integration_ownership owner
        WHERE owner.task_id = target.task_id AND owner.digest = target.digest
    )
)
  AND pin.state = 'https://tixology.dev/workflows/reviewed-build#integration-ready'
  AND (NOT package.supports_single_parent_integration OR dispatch_applied.event_id IS NOT NULL)
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);

CREATE VIEW workflow_current_forward_integration_context AS
SELECT context.*
FROM workflow_current_integration_context context
WHERE NOT EXISTS (
    SELECT 1 FROM workflow_phase_child_integration_blockers blocked
    WHERE blocked.task_id = context.task_id AND blocked.digest = context.digest
);

DROP TRIGGER workflow_attempt_integration_authorizations_guard;
CREATE TRIGGER workflow_attempt_integration_authorizations_guard BEFORE INSERT ON workflow_attempt_integration_authorizations
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_integration_authorizations WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_forward_integration_context context
    JOIN workflow_integration_designated_grants leaf ON leaf.task_id = context.task_id AND leaf.branch = context.path
    WHERE context.task_id = NEW.task_id AND context.attempt = NEW.attempt
      AND context.digest = NEW.digest AND context.work_revision = NEW.work_revision
      AND context.artifact_event = NEW.artifact_event AND context.base = NEW.base
      AND context.head = NEW.head AND context.sha256 = NEW.sha256
      AND context.ontology_event = NEW.ontology_event AND context.technical_event = NEW.technical_event
      AND context.repository_id = NEW.repository_id AND context.target_ref = NEW.target_ref
      AND NEW.base_repository_id = context.repository_id AND NEW.head_repository_id = context.repository_id
      AND context.technical_recorded_at <= NEW.recorded_at
      AND leaf.kind = 'maintainer' AND leaf.actor = NEW.actor AND leaf.grant_id = NEW.grant_id
      AND leaf.recorded_at <= NEW.recorded_at
      AND (leaf.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.grant_expires_at)
      AND NEW.actor NOT IN (context.builder, context.enrollment_issuer, context.acceptance_actor,
                           context.intake_actor, context.ontology_actor, context.technical_actor)
      AND NEW.actor IS NOT context.dispatcher
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration authorization needs exact current review and maintainer authority');
END;

DROP VIEW workflow_current_integrator_authority;
CREATE VIEW workflow_current_integrator_authority AS
SELECT context.task_id, context.attempt, context.digest, context.work_revision, context.state,
       context.base, context.head, context.repository_id, context.target_ref,
       authorization.event_id AS authorization_event, authorization.recorded_at AS authorized_at,
       authorization.pull_request_id, authorization.pull_request_number,
       maintainer.grant_expires_at AS maintainer_expires_at,
       integrator.grant_id, integrator.actor, integrator.grant_expires_at, integrator.recorded_at AS designated_at
FROM workflow_current_forward_integration_context context
JOIN workflow_attempt_integration_authorizations authorization ON authorization.task_id = context.task_id
    AND authorization.attempt = context.attempt AND authorization.digest = context.digest
    AND authorization.work_revision = context.work_revision AND authorization.artifact_event = context.artifact_event
    AND authorization.base = context.base AND authorization.head = context.head AND authorization.sha256 = context.sha256
    AND authorization.ontology_event = context.ontology_event AND authorization.technical_event = context.technical_event
    AND authorization.repository_id = context.repository_id AND authorization.target_ref = context.target_ref
JOIN workflow_integration_designated_grants maintainer ON maintainer.task_id = context.task_id
    AND maintainer.kind = 'maintainer' AND maintainer.grant_id = authorization.grant_id
    AND maintainer.actor = authorization.actor AND maintainer.branch = context.path
JOIN workflow_integration_designated_grants integrator ON integrator.task_id = context.task_id
    AND integrator.kind = 'integrator' AND integrator.branch = context.path
WHERE integrator.actor NOT IN (context.builder, context.enrollment_issuer, context.acceptance_actor, context.intake_actor,
                               context.ontology_actor, context.technical_actor, authorization.actor)
  AND authorization.actor IS NOT context.dispatcher AND integrator.actor IS NOT context.dispatcher;

DROP VIEW workflow_current_closeout_context;
CREATE VIEW workflow_current_closeout_context AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, pin.state, node.path,
       attempt.enrollment_event, authorization.artifact_event, authorization.base, authorization.head, authorization.sha256,
       result.repository_id, result.target_ref, result.merge_commit, result.event_id AS integration_event,
       result.recorded_at AS integration_recorded_at, result.generation AS integration_generation,
       result.actor AS integration_actor, result.grant_id AS integration_grant_id, result.authority_lineage AS integration_lineage,
       authorization.event_id AS authorization_event, authorization.actor AS maintainer,
       authorization.authority_lineage AS maintainer_lineage, snapshot.actor AS builder, snapshot.authority_lineage AS builder_lineage,
       snapshot.enrollment_issuer, snapshot.acceptance_actor, intake.actor AS intake_actor, intake.authority_lineage AS intake_lineage,
       dispatch.actor AS dispatcher, dispatch.authority_lineage AS dispatch_lineage,
       ontology.event_id AS ontology_event, ontology.actor AS ontology_actor, ontology.authority_lineage AS ontology_lineage,
       technical.event_id AS technical_event, technical.actor AS technical_actor, technical.authority_lineage AS technical_lineage
FROM workflow_attempt_single_parent_integration_receipts result
JOIN workflow_role_preview_packages package ON package.digest = result.digest AND package.supports_workflow_closeout
JOIN task_workflow_pins pin ON pin.task_id = result.task_id AND pin.digest = result.digest
JOIN nodes node ON node.id = pin.task_id
JOIN task_work_state work ON work.task_id = pin.task_id
JOIN workflow_attempts attempt ON attempt.task_id = result.task_id AND attempt.attempt = result.attempt
    AND attempt.digest = result.digest AND attempt.work_revision = result.work_revision
JOIN workflow_attempt_pin_applications applied ON applied.task_id = result.task_id AND applied.attempt = result.attempt
    AND applied.event_id = result.event_id AND applied.transition = result.transition AND applied.recorded_at = result.recorded_at
JOIN workflow_task_integration_targets target ON target.task_id = result.task_id AND target.digest = result.digest
    AND target.repository_id = result.repository_id AND target.target_ref = result.target_ref
JOIN workflow_attempt_integration_authorizations authorization ON authorization.task_id = result.task_id
    AND authorization.attempt = result.attempt AND authorization.event_id = result.authorization_event
    AND authorization.digest = result.digest AND authorization.work_revision = result.work_revision
    AND authorization.repository_id = result.repository_id AND authorization.target_ref = result.target_ref
    AND authorization.base = result.first_parent AND authorization.head = result.pull_head
    AND authorization.pull_request_id = result.pull_request_id AND authorization.pull_request_number = result.pull_request_number
JOIN workflow_attempt_builder_evidence snapshot ON snapshot.task_id = attempt.task_id AND snapshot.attempt = attempt.attempt
    AND snapshot.digest = attempt.digest AND snapshot.work_revision = attempt.work_revision
    AND snapshot.enrollment_event = attempt.enrollment_event AND snapshot.event_id = authorization.artifact_event
    AND snapshot.enrollment_issuer = pin.enrollment_issuer AND snapshot.acceptance_actor = node.accepted_by
JOIN workflow_transition_receipts intake ON intake.task_id = attempt.task_id AND intake.digest = attempt.digest
    AND intake.work_revision = attempt.work_revision AND intake.event_id = snapshot.intake_event
    AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
    AND intake.acceptance_actor = snapshot.acceptance_actor
JOIN workflow_attempt_dispatch_receipts dispatch ON dispatch.task_id = attempt.task_id AND dispatch.attempt = attempt.attempt
    AND dispatch.digest = attempt.digest AND dispatch.work_revision = attempt.work_revision
    AND dispatch.enrollment_event = attempt.enrollment_event AND dispatch.generation = snapshot.generation
    AND dispatch.artifact_event = authorization.artifact_event
    AND dispatch.base = authorization.base AND dispatch.head = authorization.head AND dispatch.sha256 = authorization.sha256
JOIN workflow_attempt_pin_applications dispatched ON dispatched.task_id = dispatch.task_id AND dispatched.attempt = dispatch.attempt
    AND dispatched.event_id = dispatch.event_id AND dispatched.transition = dispatch.transition AND dispatched.recorded_at = dispatch.recorded_at
JOIN workflow_attempt_review_receipts ontology ON ontology.task_id = attempt.task_id AND ontology.attempt = attempt.attempt
    AND ontology.event_id = authorization.ontology_event AND ontology.digest = attempt.digest AND ontology.work_revision = attempt.work_revision
    AND ontology.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
    AND ontology.enrollment_event = attempt.enrollment_event AND ontology.artifact_event = authorization.artifact_event
    AND ontology.base = authorization.base AND ontology.head = authorization.head AND ontology.sha256 = authorization.sha256
JOIN workflow_attempt_review_receipts technical ON technical.task_id = attempt.task_id AND technical.attempt = attempt.attempt
    AND technical.event_id = authorization.technical_event AND technical.digest = attempt.digest AND technical.work_revision = attempt.work_revision
    AND technical.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-transition'
    AND technical.enrollment_event = attempt.enrollment_event AND technical.artifact_event = authorization.artifact_event
    AND technical.base = authorization.base AND technical.head = authorization.head AND technical.sha256 = authorization.sha256
    AND technical.ontology_event = ontology.event_id
WHERE pin.state = 'https://tixology.dev/workflows/reviewed-build#closeout-ready'
  AND result.transition = 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
  AND result.to_state = pin.state AND node.task_open = 1 AND node.accepted_by IS NOT NULL
  AND work.effective_revision = attempt.work_revision AND work.pending_revision IS NULL
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt)
  AND NOT EXISTS (SELECT 1 FROM task_state completed WHERE completed.task_id = pin.task_id AND completed.completed_at IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM task_leases WHERE task_id = pin.task_id)
  AND NOT EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE task_id = pin.task_id)
  AND (
      (target.owning_phase_id IS NULL AND NOT EXISTS (SELECT 1 FROM workflow_phase_members WHERE task_id = pin.task_id))
      OR EXISTS (
          SELECT 1 FROM workflow_phase_child_integration_ownership owner
          WHERE owner.task_id = pin.task_id AND owner.digest = pin.digest
      )
  )
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phase_child_integration_blockers blocked
      WHERE blocked.task_id = pin.task_id AND blocked.digest = pin.digest
  )
  AND NOT EXISTS (
      SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
      WHERE edge.from_id = pin.task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
  );
