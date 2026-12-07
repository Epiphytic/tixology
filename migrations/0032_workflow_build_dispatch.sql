DROP VIEW workflow_role_preview_packages;
CREATE VIEW workflow_role_preview_packages AS
SELECT digest, workflow_id, version,
       version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3',
                   '2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.5',
                   '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7') AS supports_review,
       version IN ('2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                   '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7') AS supports_rework,
       version = '2.0.0-role-lease-preview.4' AS supports_integration,
       version = '2.0.0-role-lease-preview.5' AS supports_hold,
       version = '2.0.0-role-lease-preview.6' AS supports_task_authorization,
       version = '2.0.0-role-lease-preview.7' AS supports_build_dispatch
FROM workflow_packages
WHERE workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
  AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2',
                  '2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                  '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7');

CREATE TABLE workflow_attempt_build_starts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    role TEXT NOT NULL,
    generation INTEGER NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    state TEXT NOT NULL,
    enrollment_event TEXT NOT NULL,
    lease_event TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt, generation),
    UNIQUE (task_id, attempt, generation, event_id),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt, role, generation)
        REFERENCES workflow_role_lease_claims(task_id, attempt, role, generation),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_attempt_dispatch_receipts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    transition TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    role TEXT NOT NULL,
    destination_role TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL,
    enrollment_event TEXT NOT NULL,
    artifact_event TEXT NOT NULL,
    build_start_event TEXT NOT NULL,
    generation INTEGER NOT NULL,
    base TEXT NOT NULL,
    head TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt, artifact_event)
        REFERENCES workflow_attempt_artifacts(task_id, attempt, event_id),
    FOREIGN KEY (task_id, attempt, generation, build_start_event)
        REFERENCES workflow_attempt_build_starts(task_id, attempt, generation, event_id),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE INDEX workflow_attempt_build_start_event ON workflow_attempt_build_starts(event_id);
CREATE INDEX workflow_attempt_dispatch_event ON workflow_attempt_dispatch_receipts(event_id);

CREATE VIEW workflow_build_dispatch_operation_keys AS
SELECT task_id, actor, idempotency_key FROM workflow_attempt_build_starts
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_dispatch_receipts;

DROP VIEW workflow_attempt_operation_keys;
CREATE VIEW workflow_attempt_operation_keys AS
SELECT task_id, actor, idempotency_key FROM (
    SELECT task_id, actor, idempotency_key FROM workflow_transition_receipts
    UNION ALL
    SELECT task_id, holder, idempotency_key FROM workflow_role_lease_claims
    UNION ALL
    SELECT task_id, actor, idempotency_key FROM workflow_attempt_receipts
)
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_review_keys
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_rework_operation_keys
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_integration_operation_keys
UNION ALL
SELECT task_id, actor, idempotency_key FROM (
    SELECT task_id, actor, idempotency_key FROM workflow_hold_operation_keys
    UNION ALL
    SELECT task_id, actor, idempotency_key FROM workflow_task_authorization_operation_keys
    UNION ALL
    SELECT task_id, actor, idempotency_key FROM workflow_build_dispatch_operation_keys
);

-- Keep each compound SELECT within Workerd's five-term limit. Acknowledgment
-- resolutions use the checkpoint event already present in this view.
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
    SELECT event_id FROM workflow_attempt_integration_receipts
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

CREATE VIEW workflow_build_start_context AS
SELECT authority.task_id, authority.attempt, authority.digest, authority.work_revision, authority.state, node.path,
       enrollment.enrollment_event, authority.holder AS builder, authority.grant_id AS builder_grant_id,
       enrollment.authority_lineage AS builder_lineage, enrollment.acceptance_actor, enrollment.enrollment_issuer,
       lease.role, lease.generation, lease.event_id AS lease_event, lease.recorded_at AS lease_recorded_at,
       lease.expires_at, authority.grant_expires_at
FROM workflow_builder_attempt_authority authority
JOIN workflow_role_preview_packages package ON package.digest = authority.digest AND package.supports_build_dispatch
JOIN nodes node ON node.id = authority.task_id
JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = authority.task_id
    AND enrollment.attempt = authority.attempt AND enrollment.digest = authority.digest
    AND enrollment.work_revision = authority.work_revision AND enrollment.actor = authority.holder
    AND enrollment.grant_id = authority.grant_id
JOIN workflow_role_lease_claims lease ON lease.task_id = authority.task_id AND lease.attempt = authority.attempt
    AND lease.role = 'https://tixology.dev/workflows/reviewed-build#builder'
    AND lease.digest = authority.digest AND lease.work_revision = authority.work_revision AND lease.state = authority.state
    AND lease.holder = authority.holder AND lease.grant_id = authority.grant_id
WHERE lease.generation = (
    SELECT MAX(generation) FROM workflow_role_lease_claims
    WHERE task_id = authority.task_id AND attempt = authority.attempt AND role = lease.role
)
AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = authority.holder)
AND NOT EXISTS (
    SELECT 1 FROM workflow_phase_members member JOIN workflow_blocked_phase_edges edge ON edge.consumer_id = member.phase_id
    WHERE member.task_id = authority.task_id
)
AND NOT EXISTS (
    SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
    WHERE edge.from_id = authority.task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
);

CREATE VIEW workflow_current_build_execution AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, pin.state, attempt.enrollment_event,
       lease.generation, lease.event_id AS lease_event, lease.recorded_at AS lease_recorded_at, lease.expires_at,
       start.event_id AS start_event, start.recorded_at AS started_at,
       artifact.event_id AS artifact_event, artifact.base, artifact.head, artifact.sha256, artifact.bytes,
       build_applied.recorded_at AS committed_at, dispatch_applied.event_id AS dispatch_event,
       dispatch_applied.recorded_at AS dispatched_at,
       'https://tixology.dev/workflows/reviewed-build#ontology-reviewer' AS destination_role
FROM workflow_attempts attempt
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN workflow_role_preview_packages package ON package.digest = attempt.digest AND package.supports_build_dispatch
LEFT JOIN workflow_role_lease_claims lease ON lease.task_id = attempt.task_id AND lease.attempt = attempt.attempt
    AND lease.role = 'https://tixology.dev/workflows/reviewed-build#builder'
    AND lease.digest = attempt.digest AND lease.work_revision = attempt.work_revision
    AND lease.generation = (
        SELECT MAX(generation) FROM workflow_role_lease_claims
        WHERE task_id = attempt.task_id AND attempt = attempt.attempt
          AND role = 'https://tixology.dev/workflows/reviewed-build#builder'
    )
LEFT JOIN workflow_attempt_build_starts start ON start.task_id = lease.task_id AND start.attempt = lease.attempt
    AND start.generation = lease.generation AND start.lease_event = lease.event_id AND start.enrollment_event = attempt.enrollment_event
LEFT JOIN workflow_attempt_receipts build ON build.task_id = start.task_id AND build.attempt = start.attempt
    AND build.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
    AND build.to_state = 'https://tixology.dev/workflows/reviewed-build#artifact-committed'
    AND build.digest = start.digest AND build.work_revision = start.work_revision AND build.generation = start.generation
    AND build.actor = start.actor AND build.grant_id = start.grant_id
LEFT JOIN workflow_attempt_pin_applications build_applied ON build_applied.task_id = build.task_id
    AND build_applied.attempt = build.attempt AND build_applied.event_id = build.event_id
    AND build_applied.transition = build.transition AND build_applied.recorded_at = build.recorded_at
LEFT JOIN workflow_attempt_artifacts artifact ON artifact.task_id = build_applied.task_id
    AND artifact.attempt = build_applied.attempt AND artifact.event_id = build.artifact_event
LEFT JOIN workflow_attempt_dispatch_receipts dispatch ON dispatch.task_id = artifact.task_id
    AND dispatch.attempt = artifact.attempt AND dispatch.artifact_event = artifact.event_id
    AND dispatch.enrollment_event = attempt.enrollment_event AND dispatch.build_start_event = start.event_id
LEFT JOIN workflow_attempt_pin_applications dispatch_applied ON dispatch_applied.task_id = dispatch.task_id
    AND dispatch_applied.attempt = dispatch.attempt AND dispatch_applied.event_id = dispatch.event_id
    AND dispatch_applied.transition = dispatch.transition AND dispatch_applied.recorded_at = dispatch.recorded_at
WHERE NOT EXISTS (
    SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt
);

CREATE VIEW workflow_build_dispatch_context AS
SELECT execution.task_id, execution.attempt, execution.digest, execution.work_revision, execution.state, node.path,
       execution.enrollment_event, evidence.actor AS builder, evidence.grant_id AS builder_grant_id,
       evidence.authority_lineage AS builder_lineage, evidence.acceptance_actor, evidence.enrollment_issuer,
       execution.generation, execution.lease_event, execution.start_event AS build_start_event,
       execution.artifact_event, execution.base, execution.head, execution.sha256, execution.bytes,
       execution.committed_at, execution.destination_role
FROM workflow_current_build_execution execution
JOIN workflow_attempt_builder_evidence evidence ON evidence.task_id = execution.task_id
    AND evidence.attempt = execution.attempt AND evidence.digest = execution.digest
    AND evidence.work_revision = execution.work_revision AND evidence.enrollment_event = execution.enrollment_event
    AND evidence.generation = execution.generation AND evidence.event_id = execution.artifact_event
    AND evidence.recorded_at = execution.committed_at
JOIN nodes node ON node.id = execution.task_id
LEFT JOIN task_work_state work ON work.task_id = execution.task_id
WHERE execution.state = 'https://tixology.dev/workflows/reviewed-build#artifact-committed'
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = execution.work_revision
AND NOT EXISTS (
    SELECT 1 FROM workflow_phase_members member JOIN workflow_blocked_phase_edges edge ON edge.consumer_id = member.phase_id
    WHERE member.task_id = execution.task_id
)
AND NOT EXISTS (
    SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
    WHERE edge.from_id = execution.task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
);

CREATE TRIGGER task_workflow_pins_build_dispatch_initial_guard BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (
    SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_build_dispatch
)
AND (NEW.state <> 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review' OR NEW.enrollment_issuer IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'build dispatch preview requires its exact initial pin and enrollment issuer');
END;

CREATE TRIGGER task_workflow_pins_build_dispatch_preattempt_guard BEFORE UPDATE OF state ON task_workflow_pins
WHEN NEW.state <> OLD.state
AND EXISTS (
    SELECT 1 FROM workflow_role_preview_packages WHERE digest = OLD.digest AND supports_build_dispatch
)
AND NOT EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = OLD.task_id)
AND NOT (
    (OLD.state = 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'
     AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#enrollment')
    OR (OLD.state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
        AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready')
)
BEGIN
    SELECT RAISE(ABORT, 'build dispatch preview requires its exact intake and enrollment progression');
END;

CREATE TRIGGER workflow_attempt_build_starts_guard BEFORE INSERT ON workflow_attempt_build_starts
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_build_starts
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND generation = NEW.generation
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_build_start_context context
    WHERE context.task_id = NEW.task_id AND context.attempt = NEW.attempt AND context.digest = NEW.digest
      AND context.work_revision = NEW.work_revision AND context.state = NEW.state AND context.role = NEW.role
      AND context.enrollment_event = NEW.enrollment_event AND context.generation = NEW.generation
      AND context.builder = NEW.actor AND context.builder_grant_id = NEW.grant_id AND context.lease_event = NEW.lease_event
      AND context.lease_recorded_at <= NEW.recorded_at AND NEW.recorded_at < context.expires_at
      AND (context.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < context.grant_expires_at)
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow build start requires the exact current builder lease and a fresh operation');
END;

-- A staged artifact has no clock or generation. Its evidence and receipt
-- still have to prove the exact current start at the signed commit time.
CREATE TRIGGER workflow_attempt_artifacts_build_start_guard BEFORE INSERT ON workflow_attempt_artifacts
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN workflow_role_preview_packages package ON package.digest = pin.digest AND package.supports_build_dispatch
    WHERE pin.task_id = NEW.task_id
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_build_start_context context
    JOIN workflow_attempt_build_starts start ON start.task_id = context.task_id AND start.attempt = context.attempt
        AND start.generation = context.generation AND start.lease_event = context.lease_event
    WHERE context.task_id = NEW.task_id AND context.attempt = NEW.attempt
)
BEGIN
    SELECT RAISE(ABORT, 'workflow artifact staging requires a start for the latest builder lease');
END;

CREATE TRIGGER workflow_attempt_builder_evidence_build_start_guard BEFORE INSERT ON workflow_attempt_builder_evidence
WHEN EXISTS (
    SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_build_dispatch
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_build_start_context context
    JOIN workflow_attempt_build_starts start ON start.task_id = context.task_id AND start.attempt = context.attempt
        AND start.generation = context.generation AND start.lease_event = context.lease_event
    WHERE context.task_id = NEW.task_id AND context.attempt = NEW.attempt AND context.digest = NEW.digest
      AND context.work_revision = NEW.work_revision AND context.enrollment_event = NEW.enrollment_event
      AND context.generation = NEW.generation AND context.builder = NEW.actor AND context.builder_grant_id = NEW.grant_id
      AND start.recorded_at <= NEW.recorded_at AND NEW.recorded_at < context.expires_at
      AND (context.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < context.grant_expires_at)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow builder evidence requires a current signed build start');
END;

DROP TRIGGER workflow_attempt_receipts_guard;
CREATE TRIGGER workflow_attempt_receipts_guard BEFORE INSERT ON workflow_attempt_receipts
WHEN NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#submit-transition'
  OR NEW.to_state <> CASE WHEN EXISTS (
      SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_build_dispatch
  ) THEN 'https://tixology.dev/workflows/reviewed-build#artifact-committed'
  ELSE 'https://tixology.dev/workflows/reviewed-build#ontology-ready' END
  OR NEW.role <> 'https://tixology.dev/workflows/reviewed-build#builder'
  OR NEW.artifact_event <> NEW.event_id
OR (
    EXISTS (SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_build_dispatch)
    AND NOT EXISTS (
          SELECT 1 FROM workflow_build_start_context context
          JOIN workflow_attempt_build_starts start ON start.task_id = context.task_id AND start.attempt = context.attempt
              AND start.generation = context.generation AND start.lease_event = context.lease_event
          WHERE context.task_id = NEW.task_id AND context.attempt = NEW.attempt AND context.digest = NEW.digest
            AND context.work_revision = NEW.work_revision AND context.generation = NEW.generation
            AND context.builder = NEW.actor AND context.builder_grant_id = NEW.grant_id
            AND start.recorded_at <= NEW.recorded_at AND NEW.recorded_at < context.expires_at
            AND (context.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < context.grant_expires_at)
    )
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_builder_attempt_authority authority
    JOIN workflow_role_lease_claims lease ON lease.task_id = authority.task_id
        AND lease.attempt = authority.attempt
    JOIN workflow_attempt_artifacts artifact ON artifact.task_id = authority.task_id
        AND artifact.attempt = authority.attempt
    WHERE authority.task_id = NEW.task_id AND authority.attempt = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.state = NEW.from_state AND authority.holder = NEW.actor AND authority.grant_id = NEW.grant_id
      AND (authority.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < authority.grant_expires_at)
      AND lease.digest = NEW.digest AND lease.work_revision = NEW.work_revision AND lease.state = NEW.from_state
      AND lease.role = NEW.role AND lease.holder = NEW.actor AND lease.grant_id = NEW.grant_id
      AND lease.generation = NEW.generation AND lease.recorded_at <= NEW.recorded_at AND lease.expires_at > NEW.recorded_at
      AND lease.generation = (
          SELECT MAX(generation) FROM workflow_role_lease_claims
          WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
      )
      AND artifact.event_id = NEW.artifact_event
      AND (
          EXISTS (
              SELECT 1 FROM workflow_packages package WHERE package.digest = NEW.digest
                AND package.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
                AND package.version = '2.0.0-role-lease-preview.1'
          )
          OR EXISTS (
              SELECT 1 FROM workflow_attempt_builder_evidence evidence
              WHERE evidence.task_id = NEW.task_id AND evidence.attempt = NEW.attempt
                AND evidence.digest = NEW.digest AND evidence.work_revision = NEW.work_revision
                AND evidence.generation = NEW.generation AND evidence.actor = NEW.actor
                AND evidence.grant_id = NEW.grant_id AND evidence.event_id = NEW.event_id
                AND evidence.recorded_at = NEW.recorded_at
          )
      )
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_receipts
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND transition = NEW.transition
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (
    SELECT 1 FROM workflow_role_lease_claims
    WHERE task_id = NEW.task_id AND holder = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt receipt conflicts with current authority, lease, artifact or prior operation');
END;

CREATE TRIGGER workflow_attempt_dispatch_receipts_guard BEFORE INSERT ON workflow_attempt_dispatch_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_dispatch_receipts WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_build_dispatch_context context
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.tree = 'task' AND grant.recipient = NEW.actor
        AND (grant.actions & 32) <> 0 AND substr(context.path, 1, length(grant.branch)) = grant.branch
    WHERE context.task_id = NEW.task_id AND context.attempt = NEW.attempt AND context.digest = NEW.digest
      AND context.work_revision = NEW.work_revision AND context.state = NEW.from_state
      AND context.enrollment_event = NEW.enrollment_event AND context.generation = NEW.generation
      AND context.artifact_event = NEW.artifact_event AND context.build_start_event = NEW.build_start_event
      AND context.base = NEW.base AND context.head = NEW.head AND context.sha256 = NEW.sha256
      AND context.destination_role = NEW.destination_role
      AND NEW.role = 'https://tixology.dev/workflows/reviewed-build#phase-reviewer'
      AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
      AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#ontology-ready'
      AND context.committed_at <= NEW.recorded_at AND context.builder <> NEW.actor
      AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
      AND (
          EXISTS (SELECT 1 FROM workflow_phase_authority WHERE grant_id = grant.id AND designated_at <= NEW.recorded_at)
          OR (grant.branch = '/task/' AND grant.parent_id IS NULL AND COALESCE(grant.deployment_depth, grant.depth) = 1)
      )
      AND NOT EXISTS (SELECT 1 FROM workflow_review_authority WHERE grant_id = grant.id)
      AND NOT EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = grant.id)
      AND NOT EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = grant.id)
      AND NOT EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = grant.id)
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow dispatch requires the exact committed artifact and independent phase authority');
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
FROM workflow_attempt_integration_receipts
UNION ALL
SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
FROM workflow_attempt_dispatch_receipts;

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
    SELECT 1 FROM workflow_attempt_integration_receipts receipt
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
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pin requires an exact transition receipt');
END;

CREATE TRIGGER workflow_attempt_dispatch_receipts_apply AFTER INSERT ON workflow_attempt_dispatch_receipts
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 OR NOT EXISTS (
        SELECT 1 FROM task_workflow_pins WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.to_state
    ) THEN RAISE(ABORT, 'workflow dispatch did not advance exact pin') END;
    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.event_id, NEW.transition, NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow dispatch did not record exact pin application') END;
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
  AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient);

CREATE TRIGGER workflow_transition_receipts_build_dispatch_key_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_build_dispatch_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow build or dispatch operation key was already used');
END;

CREATE TRIGGER workflow_role_lease_claims_build_dispatch_key_guard BEFORE INSERT ON workflow_role_lease_claims
WHEN EXISTS (
    SELECT 1 FROM workflow_build_dispatch_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.holder AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow build or dispatch operation key was already used');
END;

CREATE TRIGGER workflow_attempt_receipts_build_dispatch_key_guard BEFORE INSERT ON workflow_attempt_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_build_dispatch_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow build or dispatch operation key was already used');
END;

CREATE TRIGGER workflow_attempt_build_starts_no_update BEFORE UPDATE ON workflow_attempt_build_starts
BEGIN
    SELECT RAISE(ABORT, 'workflow build or dispatch history is immutable');
END;

CREATE TRIGGER workflow_attempt_build_starts_no_delete BEFORE DELETE ON workflow_attempt_build_starts
BEGIN
    SELECT RAISE(ABORT, 'workflow build or dispatch history is immutable');
END;

CREATE TRIGGER workflow_attempt_dispatch_receipts_no_update BEFORE UPDATE ON workflow_attempt_dispatch_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow build or dispatch history is immutable');
END;

CREATE TRIGGER workflow_attempt_dispatch_receipts_no_delete BEFORE DELETE ON workflow_attempt_dispatch_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow build or dispatch history is immutable');
END;
