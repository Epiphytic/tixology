DROP VIEW workflow_role_preview_packages;
CREATE VIEW workflow_role_preview_packages AS
SELECT digest, workflow_id, version,
       version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3',
                   '2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.5',
                   '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9') AS supports_review,
       version IN ('2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                   '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9') AS supports_rework,
       version IN ('2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9') AS supports_integration,
       version = '2.0.0-role-lease-preview.4' AS supports_classic_integration,
       version IN ('2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9') AS supports_single_parent_integration,
       version = '2.0.0-role-lease-preview.5' AS supports_hold,
       version = '2.0.0-role-lease-preview.6' AS supports_task_authorization,
       version IN ('2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9') AS supports_build_dispatch,
       version = '2.0.0-role-lease-preview.9' AS supports_workflow_closeout
FROM workflow_packages
WHERE workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
  AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2',
                  '2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                  '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9');

CREATE TABLE workflow_attempt_closeout_receipts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    transition TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    role TEXT NOT NULL,
    integration_event TEXT NOT NULL,
    merge_commit TEXT NOT NULL CHECK (length(merge_commit) = 40 AND merge_commit NOT GLOB '*[^0-9a-f]*'),
    repository_id TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_integration_authority(grant_id),
    authority_lineage TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, digest) REFERENCES workflow_task_integration_targets(task_id, digest),
    FOREIGN KEY (task_id, attempt, integration_event)
        REFERENCES workflow_attempt_single_parent_integration_receipts(task_id, attempt, event_id),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE INDEX workflow_attempt_closeout_receipts_event ON workflow_attempt_closeout_receipts(event_id);

DROP VIEW workflow_integration_operation_keys;
CREATE VIEW workflow_integration_operation_keys AS
SELECT task_id, actor, idempotency_key FROM workflow_attempt_integration_authorizations
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_integration_claims
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_integration_receipts
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_single_parent_integration_receipts
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_closeout_receipts;

DROP VIEW workflow_attempt_operation_events;
CREATE VIEW workflow_attempt_operation_events AS
SELECT event_id FROM (
    SELECT event_id FROM workflow_transition_receipts
    UNION ALL
    SELECT event_id FROM workflow_role_lease_claims
    UNION ALL
    SELECT event_id FROM workflow_attempt_receipts
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_attempt_review_claims
    UNION ALL
    SELECT event_id FROM workflow_attempt_review_receipts
    UNION ALL
    SELECT event_id FROM workflow_rework_enrollments
    UNION ALL
    SELECT workflow_event_id FROM task_handoffs WHERE workflow_event_id IS NOT NULL
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_task_integration_targets
    UNION ALL
    SELECT event_id FROM workflow_integration_authority
    UNION ALL
    SELECT event_id FROM workflow_attempt_integration_authorizations
    UNION ALL
    SELECT event_id FROM workflow_attempt_integration_claims
    UNION ALL
    SELECT event_id FROM (
        SELECT event_id FROM workflow_attempt_integration_receipts
        UNION ALL
        SELECT event_id FROM workflow_attempt_single_parent_integration_receipts
        UNION ALL
        SELECT event_id FROM workflow_attempt_closeout_receipts
    )
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_hold_authority
    UNION ALL
    SELECT event_id FROM workflow_attempt_holds
    UNION ALL
    SELECT event_id FROM workflow_attempt_hold_checkpoints
    UNION ALL
    SELECT event_id FROM workflow_attempt_hold_resolutions WHERE kind = 'expired_unconfirmed'
    UNION ALL
    SELECT event_id FROM workflow_attempt_hold_resumes
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_task_authorization_authority
    UNION ALL
    SELECT event_id FROM workflow_task_authorization_requests
    UNION ALL
    SELECT event_id FROM workflow_task_authorization_decisions
    UNION ALL
    SELECT event_id FROM workflow_attempt_build_starts
    UNION ALL
    SELECT event_id FROM workflow_attempt_dispatch_receipts
);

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
  AND NOT EXISTS (SELECT 1 FROM workflow_phase_members WHERE task_id = pin.task_id)
  AND NOT EXISTS (
      SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
      WHERE edge.from_id = pin.task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
  );

CREATE TRIGGER task_workflow_pins_closeout_admission_guard BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (
    SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_workflow_closeout
)
AND EXISTS (SELECT 1 FROM task_state WHERE task_id = NEW.task_id AND completed_at IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout preview requires an uncompleted task');
END;

CREATE TRIGGER workflow_attempt_closeout_receipts_guard BEFORE INSERT ON workflow_attempt_closeout_receipts
WHEN EXISTS (SELECT 1 FROM workflow_attempt_closeout_receipts WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys WHERE task_id = NEW.task_id AND actor = NEW.actor
      AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_closeout_context context
    JOIN workflow_integration_designated_grants leaf ON leaf.task_id = context.task_id
        AND leaf.kind = 'integrator' AND leaf.branch = context.path
    WHERE context.task_id = NEW.task_id AND context.attempt = NEW.attempt AND context.digest = NEW.digest
      AND context.work_revision = NEW.work_revision AND context.state = NEW.from_state
      AND context.integration_event = NEW.integration_event AND context.merge_commit = NEW.merge_commit
      AND context.repository_id = NEW.repository_id AND context.target_ref = NEW.target_ref
      AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#closeout-transition'
      AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#done'
      AND NEW.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
      AND context.integration_recorded_at <= NEW.recorded_at AND leaf.recorded_at <= NEW.recorded_at
      AND leaf.actor = NEW.actor AND leaf.grant_id = NEW.grant_id
      AND (leaf.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.grant_expires_at)
      AND NEW.actor NOT IN (context.builder, context.enrollment_issuer, context.acceptance_actor, context.intake_actor,
                           context.dispatcher, context.ontology_actor, context.technical_actor, context.maintainer)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout requires exact applied integration and current independent authority');
END;

DROP VIEW workflow_attempt_application_sources;
CREATE VIEW workflow_attempt_application_sources AS
SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at FROM workflow_attempt_receipts
UNION ALL
SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at FROM workflow_attempt_review_receipts
UNION ALL
SELECT task_id, attempt, digest,
       'https://tixology.dev/workflows/reviewed-build#rework-enrollment',
       'https://tixology.dev/workflows/reviewed-build#artifact-ready', event_id,
       'https://tixology.dev/workflows/reviewed-build#enroll-rework-transition', recorded_at
FROM workflow_rework_enrollments
UNION ALL
SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
FROM (
    SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
    FROM workflow_attempt_integration_receipts
    UNION ALL
    SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
    FROM workflow_attempt_single_parent_integration_receipts
    UNION ALL
    SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
    FROM workflow_attempt_dispatch_receipts
    UNION ALL
    SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
    FROM workflow_attempt_closeout_receipts
);

DROP TRIGGER task_workflow_pins_attempt_state_guard;
CREATE TRIGGER task_workflow_pins_attempt_state_guard BEFORE UPDATE OF state ON task_workflow_pins
WHEN NEW.state <> OLD.state
AND EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = OLD.task_id)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_receipts receipt
    JOIN workflow_builder_attempt_authority authority ON authority.task_id = receipt.task_id
        AND authority.attempt = receipt.attempt AND authority.digest = receipt.digest
        AND authority.work_revision = receipt.work_revision AND authority.state = receipt.from_state
        AND authority.holder = receipt.actor AND authority.grant_id = receipt.grant_id
    JOIN workflow_role_lease_claims lease ON lease.task_id = receipt.task_id AND lease.attempt = receipt.attempt
        AND lease.role = receipt.role AND lease.generation = receipt.generation AND lease.holder = receipt.actor
        AND lease.grant_id = receipt.grant_id AND lease.digest = receipt.digest
        AND lease.work_revision = receipt.work_revision AND lease.state = receipt.from_state
    JOIN workflow_attempt_artifacts artifact ON artifact.task_id = receipt.task_id
        AND artifact.attempt = receipt.attempt AND artifact.event_id = receipt.artifact_event
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
      AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
      AND receipt.from_state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
      AND receipt.to_state = CASE WHEN EXISTS (
      SELECT 1 FROM workflow_role_preview_packages WHERE digest = receipt.digest AND supports_build_dispatch
  ) THEN 'https://tixology.dev/workflows/reviewed-build#artifact-committed'
  ELSE 'https://tixology.dev/workflows/reviewed-build#ontology-ready' END
      AND receipt.role = 'https://tixology.dev/workflows/reviewed-build#builder'
      AND receipt.event_id = receipt.artifact_event
      AND (
          NOT EXISTS (SELECT 1 FROM workflow_role_preview_packages WHERE digest = receipt.digest AND supports_build_dispatch)
          OR EXISTS (
          SELECT 1 FROM workflow_build_start_context context
          JOIN workflow_attempt_build_starts start ON start.task_id = context.task_id AND start.attempt = context.attempt
              AND start.generation = context.generation AND start.lease_event = context.lease_event
          WHERE context.task_id = receipt.task_id AND context.attempt = receipt.attempt AND context.digest = receipt.digest
            AND context.work_revision = receipt.work_revision AND context.generation = receipt.generation
            AND context.builder = receipt.actor AND context.builder_grant_id = receipt.grant_id
            AND start.recorded_at <= receipt.recorded_at AND receipt.recorded_at < context.expires_at
            AND (context.grant_expires_at IS NULL OR receipt.recorded_at / 1000000 < context.grant_expires_at)
          )
      )
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
      AND lease.recorded_at <= receipt.recorded_at AND lease.expires_at > receipt.recorded_at
      AND lease.generation = (
          SELECT MAX(generation) FROM workflow_role_lease_claims
          WHERE task_id = receipt.task_id AND attempt = receipt.attempt AND role = receipt.role
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_review_receipts receipt
    JOIN workflow_attempt_review_edges edge ON edge.role = receipt.role AND edge.state = receipt.from_state
        AND edge.transition = receipt.transition AND edge.to_state = receipt.to_state
    JOIN workflow_current_review_lease lease ON lease.task_id = receipt.task_id AND lease.attempt = receipt.attempt
        AND lease.role = receipt.role AND lease.generation = receipt.generation
        AND lease.actor = receipt.actor AND lease.grant_id = receipt.grant_id
        AND lease.authority_lineage = receipt.authority_lineage
        AND lease.digest = receipt.digest AND lease.work_revision = receipt.work_revision
        AND lease.state = receipt.from_state AND (edge.rework = 0 OR (lease.supports_rework AND lease.attempt < 8))
        AND lease.enrollment_event = receipt.enrollment_event AND lease.artifact_event = receipt.artifact_event
        AND lease.base = receipt.base AND lease.head = receipt.head AND lease.sha256 = receipt.sha256
        AND lease.ontology_event IS receipt.ontology_event
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
      AND lease.recorded_at <= receipt.recorded_at AND lease.expires_at > receipt.recorded_at
      AND (lease.grant_expires_at IS NULL OR receipt.recorded_at / 1000000 < lease.grant_expires_at)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_rework_enrollments receipt
    JOIN workflow_attempts attempt ON attempt.task_id = receipt.task_id AND attempt.attempt = receipt.attempt
        AND attempt.digest = receipt.digest AND attempt.work_revision = receipt.work_revision
        AND attempt.enrollment_event = receipt.event_id AND attempt.opened_at = receipt.recorded_at
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND OLD.state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
      AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
      AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_integration_results receipt
    JOIN workflow_role_preview_packages package ON package.digest = receipt.digest
        AND ((package.supports_classic_integration AND receipt.merge_method = 'classic')
             OR (package.supports_single_parent_integration AND receipt.merge_method = 'single_parent'))
    JOIN workflow_current_integration_lease lease ON lease.task_id = receipt.task_id AND lease.attempt = receipt.attempt
        AND lease.digest = receipt.digest AND lease.work_revision = receipt.work_revision AND lease.state = receipt.from_state
        AND lease.role = receipt.role AND lease.generation = receipt.generation
        AND lease.authorization_event = receipt.authorization_event AND lease.actor = receipt.actor
        AND lease.grant_id = receipt.grant_id AND lease.authority_lineage = receipt.authority_lineage
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
      AND receipt.from_state = 'https://tixology.dev/workflows/reviewed-build#integration-ready'
      AND receipt.to_state = 'https://tixology.dev/workflows/reviewed-build#closeout-ready'
      AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
      AND lease.recorded_at <= receipt.recorded_at AND lease.expires_at > receipt.recorded_at
      AND (lease.maintainer_expires_at IS NULL OR receipt.recorded_at / 1000000 < lease.maintainer_expires_at)
      AND (lease.grant_expires_at IS NULL OR receipt.recorded_at / 1000000 < lease.grant_expires_at)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_dispatch_receipts receipt
    JOIN workflow_build_dispatch_context context ON context.task_id = receipt.task_id AND context.attempt = receipt.attempt
        AND context.digest = receipt.digest AND context.work_revision = receipt.work_revision
        AND context.enrollment_event = receipt.enrollment_event AND context.generation = receipt.generation
        AND context.artifact_event = receipt.artifact_event AND context.build_start_event = receipt.build_start_event
        AND context.base = receipt.base AND context.head = receipt.head AND context.sha256 = receipt.sha256
        AND context.destination_role = receipt.destination_role
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest AND receipt.from_state = OLD.state
      AND receipt.to_state = NEW.state AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
      AND receipt.from_state = 'https://tixology.dev/workflows/reviewed-build#artifact-committed'
      AND receipt.to_state = 'https://tixology.dev/workflows/reviewed-build#ontology-ready'
      AND context.committed_at <= receipt.recorded_at
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_closeout_receipts receipt
    JOIN workflow_current_closeout_context context ON context.task_id = receipt.task_id AND context.attempt = receipt.attempt
        AND context.digest = receipt.digest AND context.work_revision = receipt.work_revision
        AND context.integration_event = receipt.integration_event AND context.merge_commit = receipt.merge_commit
        AND context.repository_id = receipt.repository_id AND context.target_ref = receipt.target_ref
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest AND receipt.from_state = OLD.state
      AND receipt.to_state = NEW.state AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#closeout-transition'
      AND receipt.from_state = 'https://tixology.dev/workflows/reviewed-build#closeout-ready'
      AND receipt.to_state = 'https://tixology.dev/workflows/reviewed-build#done'
      AND context.integration_recorded_at <= receipt.recorded_at
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pin requires an exact transition receipt');
END;

-- Projection writes can occur only after their immutable terminal fact is
-- applied to the exact pin. The historical receipt remains the revision evidence.
CREATE VIEW workflow_closeout_completion_witness AS
SELECT receipt.task_id, receipt.attempt, receipt.digest, receipt.work_revision, receipt.event_id,
       receipt.recorded_at, receipt.recorded_at / 1000000 AS completed_at
FROM workflow_attempt_closeout_receipts receipt
JOIN workflow_role_preview_packages package ON package.digest = receipt.digest AND package.supports_workflow_closeout
JOIN task_workflow_pins pin ON pin.task_id = receipt.task_id AND pin.digest = receipt.digest
    AND pin.state = receipt.to_state AND pin.state = 'https://tixology.dev/workflows/reviewed-build#done'
JOIN task_work_state work ON work.task_id = receipt.task_id AND work.effective_revision = receipt.work_revision
    AND work.pending_revision IS NULL
JOIN workflow_attempt_pin_applications applied ON applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt
    AND applied.event_id = receipt.event_id AND applied.transition = receipt.transition AND applied.recorded_at = receipt.recorded_at
WHERE receipt.transition = 'https://tixology.dev/workflows/reviewed-build#closeout-transition';

CREATE TRIGGER task_state_workflow_closeout_insert_guard BEFORE INSERT ON task_state
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_workflow_closeout
    WHERE pin.task_id = NEW.task_id
)
AND (
    EXISTS (SELECT 1 FROM task_state WHERE task_id = NEW.task_id AND completed_at IS NOT NULL)
    OR (NEW.completed_at IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM workflow_closeout_completion_witness witness JOIN nodes node ON node.id = witness.task_id
        WHERE witness.task_id = NEW.task_id AND witness.completed_at IS NEW.completed_at AND node.task_open = 1
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls ordinary completion');
END;

CREATE TRIGGER task_state_workflow_closeout_update_guard BEFORE UPDATE OF task_id, completed_at ON task_state
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_workflow_closeout
    WHERE pin.task_id IN (OLD.task_id, NEW.task_id)
)
AND (
    OLD.task_id IS NOT NEW.task_id
    OR (OLD.completed_at IS NOT NEW.completed_at AND (
        OLD.completed_at IS NOT NULL OR NOT EXISTS (
            SELECT 1 FROM workflow_closeout_completion_witness witness JOIN nodes node ON node.id = witness.task_id
            WHERE witness.task_id = NEW.task_id AND witness.completed_at IS NEW.completed_at AND node.task_open = 1
        )
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls ordinary completion');
END;

CREATE TRIGGER task_state_workflow_closeout_delete_guard BEFORE DELETE ON task_state
WHEN OLD.completed_at IS NOT NULL AND EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_workflow_closeout
    WHERE pin.task_id = OLD.task_id
)
BEGIN
    SELECT RAISE(ABORT, 'workflow completion cannot be removed');
END;

CREATE TRIGGER nodes_workflow_closeout_open_guard BEFORE UPDATE OF task_open ON nodes
WHEN NEW.task_open IS NOT OLD.task_open AND EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_workflow_closeout
    WHERE pin.task_id = OLD.id
)
AND (
    OLD.task_open <> 1 OR NEW.task_open <> 0 OR NOT EXISTS (
        SELECT 1 FROM workflow_closeout_completion_witness witness
        JOIN task_state completion ON completion.task_id = witness.task_id AND completion.completed_at = witness.completed_at
        WHERE witness.task_id = OLD.id
    )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls task openness');
END;

CREATE TRIGGER nodes_workflow_closeout_replace_guard BEFORE INSERT ON nodes
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_workflow_closeout
    JOIN nodes existing ON existing.id = pin.task_id
    WHERE pin.task_id = NEW.id AND existing.task_open IS NOT NEW.task_open
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls task openness');
END;

CREATE TRIGGER workflow_attempt_closeout_receipts_apply AFTER INSERT ON workflow_attempt_closeout_receipts
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 OR NOT EXISTS (
        SELECT 1 FROM task_workflow_pins WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.to_state
    ) THEN RAISE(ABORT, 'workflow closeout did not advance exact pin') END;

    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.event_id, NEW.transition, NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow closeout did not record exact application') END;

    INSERT INTO task_state (task_id, completed_at) VALUES (NEW.task_id, NEW.recorded_at / 1000000)
    ON CONFLICT (task_id) DO UPDATE SET completed_at = excluded.completed_at
    WHERE task_state.completed_at IS NULL;
    SELECT CASE WHEN changes() <> 1 OR NOT EXISTS (
        SELECT 1 FROM task_state WHERE task_id = NEW.task_id AND completed_at = NEW.recorded_at / 1000000
    ) THEN RAISE(ABORT, 'workflow closeout did not complete exact task') END;

    UPDATE nodes SET task_open = 0 WHERE id = NEW.task_id AND task_open = 1;
    SELECT CASE WHEN changes() <> 1 OR NOT EXISTS (
        SELECT 1 FROM nodes WHERE id = NEW.task_id AND task_open = 0
    ) THEN RAISE(ABORT, 'workflow closeout did not close exact task') END;

    UPDATE import_tasks SET local_time = NEW.recorded_at, native_completed = 1 WHERE task_id = NEW.task_id;
    SELECT CASE WHEN changes() <> (SELECT COUNT(*) FROM import_tasks WHERE task_id = NEW.task_id)
        OR EXISTS (
            SELECT 1 FROM import_tasks WHERE task_id = NEW.task_id
              AND (local_time IS NOT NEW.recorded_at OR native_completed <> 1)
        )
        THEN RAISE(ABORT, 'workflow closeout did not record import completion') END;
END;

CREATE TRIGGER workflow_attempt_closeout_receipts_no_update BEFORE UPDATE ON workflow_attempt_closeout_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout is immutable');
END;

CREATE TRIGGER workflow_attempt_closeout_receipts_no_delete BEFORE DELETE ON workflow_attempt_closeout_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout is immutable');
END;
