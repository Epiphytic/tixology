DROP VIEW workflow_role_preview_packages;
CREATE VIEW workflow_role_preview_packages AS
SELECT digest, workflow_id, version,
       version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3',
                   '2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.5',
                   '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10') AS supports_review,
       version IN ('2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                   '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10') AS supports_rework,
       version IN ('2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10') AS supports_integration,
       version = '2.0.0-role-lease-preview.4' AS supports_classic_integration,
       version IN ('2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10') AS supports_single_parent_integration,
       version = '2.0.0-role-lease-preview.5' AS supports_hold,
       version = '2.0.0-role-lease-preview.6' AS supports_task_authorization,
       version IN ('2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10') AS supports_build_dispatch,
       version IN ('2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10') AS supports_workflow_closeout,
       version = '2.0.0-role-lease-preview.10' AS supports_changed_head
FROM workflow_packages
WHERE workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
  AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2',
                  '2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                  '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6', '2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8', '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10');

CREATE TABLE workflow_attempt_changed_head_receipts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (typeof(attempt) = 'integer' AND attempt BETWEEN 1 AND 7),
    transition TEXT NOT NULL,
    digest TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    role TEXT NOT NULL,
    authorization_event TEXT NOT NULL,
    repository_id TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    base_repository_id TEXT NOT NULL,
    head_repository_id TEXT NOT NULL,
    pull_request_id TEXT NOT NULL,
    pull_request_number TEXT NOT NULL,
    pull_state TEXT NOT NULL CHECK (pull_state = 'open'),
    pull_merged INTEGER NOT NULL CHECK (pull_merged = 0),
    pull_draft INTEGER NOT NULL CHECK (pull_draft = 0),
    expected_base TEXT NOT NULL CHECK (length(expected_base) = 40 AND expected_base NOT GLOB '*[^0-9a-f]*'),
    expected_head TEXT NOT NULL CHECK (length(expected_head) = 40 AND expected_head NOT GLOB '*[^0-9a-f]*'),
    observed_base TEXT NOT NULL CHECK (observed_base = expected_base),
    observed_head TEXT NOT NULL CHECK (
        length(observed_head) = 40 AND observed_head NOT GLOB '*[^0-9a-f]*' AND observed_head <> expected_head
    ),
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_integration_authority(grant_id),
    authority_lineage TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt),
    UNIQUE (task_id, attempt, event_id),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, digest) REFERENCES workflow_task_integration_targets(task_id, digest),
    FOREIGN KEY (task_id, attempt, authorization_event)
        REFERENCES workflow_attempt_integration_authorizations(task_id, attempt, event_id),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE INDEX workflow_attempt_changed_head_receipts_event ON workflow_attempt_changed_head_receipts(event_id);

CREATE TABLE workflow_changed_head_rework_grant_bindings (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    invalidated_attempt INTEGER NOT NULL,
    invalidation_event TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    issuer TEXT NOT NULL,
    builder TEXT NOT NULL,
    grant_id TEXT NOT NULL UNIQUE REFERENCES grants(id),
    scoped_grants TEXT NOT NULL,
    provision_key TEXT NOT NULL,
    provision_event TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt, generation),
    FOREIGN KEY (task_id, invalidated_attempt, invalidation_event)
        REFERENCES workflow_attempt_changed_head_receipts(task_id, attempt, event_id),
    FOREIGN KEY (issuer, provision_key) REFERENCES task_handoffs(principal, idempotency_key)
);

CREATE TABLE workflow_changed_head_rework_enrollments (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    binding_generation INTEGER NOT NULL,
    invalidated_attempt INTEGER NOT NULL,
    invalidation_event TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    enrollment_issuer TEXT NOT NULL,
    intake_event TEXT NOT NULL,
    acceptance_actor TEXT NOT NULL,
    authority_lineage TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt, binding_generation)
        REFERENCES workflow_changed_head_rework_grant_bindings(task_id, attempt, generation),
    FOREIGN KEY (task_id, invalidated_attempt, invalidation_event)
        REFERENCES workflow_attempt_changed_head_receipts(task_id, attempt, event_id)
);

CREATE INDEX workflow_changed_head_rework_enrollments_event ON workflow_changed_head_rework_enrollments(event_id);

CREATE VIEW workflow_rework_binding_history AS
SELECT task_id, attempt, generation, rejected_attempt AS prior_attempt, rejection_event AS cause_event,
       'review_rejection' AS cause, digest, work_revision, issuer, builder, grant_id, scoped_grants,
       provision_key, provision_event, recorded_at
FROM workflow_rework_grant_bindings
UNION ALL
SELECT task_id, attempt, generation, invalidated_attempt, invalidation_event, 'changed_head', digest,
       work_revision, issuer, builder, grant_id, scoped_grants, provision_key, provision_event, recorded_at
FROM workflow_changed_head_rework_grant_bindings;

CREATE VIEW workflow_rework_enrollment_history AS
SELECT task_id, attempt, binding_generation, rejected_attempt AS prior_attempt, rejection_event AS cause_event,
       'review_rejection' AS cause, digest, work_revision, actor, grant_id, enrollment_issuer,
       intake_event, acceptance_actor, authority_lineage, event_id, idempotency_key, request_digest, evidence_digest, recorded_at
FROM workflow_rework_enrollments
UNION ALL
SELECT task_id, attempt, binding_generation, invalidated_attempt, invalidation_event, 'changed_head',
       digest, work_revision, actor, grant_id, enrollment_issuer, intake_event, acceptance_actor,
       authority_lineage, event_id, idempotency_key, request_digest, evidence_digest, recorded_at
FROM workflow_changed_head_rework_enrollments;

CREATE VIEW workflow_latest_changed_head_rework_bindings AS
SELECT binding.*
FROM workflow_changed_head_rework_grant_bindings binding
WHERE NOT EXISTS (
    SELECT 1 FROM workflow_changed_head_rework_grant_bindings newer
    WHERE newer.task_id = binding.task_id AND newer.attempt = binding.attempt AND newer.generation > binding.generation
);

-- This lookup retains earlier enrollment authority for exact authorized replay.
-- Fresh writes also require the current attempt and valid current grant.
DROP VIEW workflow_attempt_effective_enrollments;
CREATE VIEW workflow_attempt_effective_enrollments AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, attempt.enrollment_event,
       receipt.actor, receipt.authority_grant AS grant_id, pin.enrollment_issuer,
       intake.event_id AS intake_event, intake.acceptance_actor, receipt.authority_lineage
FROM workflow_attempts attempt
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN workflow_transition_receipts receipt ON receipt.task_id = attempt.task_id AND receipt.digest = attempt.digest
    AND receipt.work_revision = attempt.work_revision AND receipt.event_id = attempt.enrollment_event
    AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
JOIN workflow_enrollment_grants binding ON binding.grant_id = receipt.authority_grant
    AND binding.task_id = attempt.task_id AND binding.digest = attempt.digest AND binding.work_revision = attempt.work_revision
LEFT JOIN workflow_transition_receipts intake ON intake.task_id = attempt.task_id AND intake.digest = attempt.digest
    AND intake.work_revision = attempt.work_revision
    AND intake.event_id = json_extract(CASE WHEN json_valid(receipt.evidence) THEN receipt.evidence ELSE '{}' END, '$.intake_event_id')
    AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
    AND intake.to_state = receipt.from_state
WHERE attempt.attempt = 1
UNION ALL
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, attempt.enrollment_event,
       receipt.actor, receipt.grant_id, receipt.enrollment_issuer, receipt.intake_event, receipt.acceptance_actor,
       receipt.authority_lineage
FROM workflow_attempts attempt
JOIN workflow_rework_enrollment_history receipt ON receipt.task_id = attempt.task_id AND receipt.attempt = attempt.attempt
    AND receipt.digest = attempt.digest AND receipt.work_revision = attempt.work_revision
    AND receipt.event_id = attempt.enrollment_event
WHERE attempt.attempt > 1;

CREATE VIEW workflow_current_changed_head_context AS
SELECT context.*, authorization.event_id AS authorization_event, authorization.recorded_at AS authorized_at,
       authorization.actor AS authorizer, authorization.authority_lineage AS authorizer_lineage,
       authorization.base_repository_id, authorization.head_repository_id,
       authorization.pull_request_id, authorization.pull_request_number,
       claim.actor AS integrator, claim.authority_lineage AS integrator_lineage,
       claim.event_id AS integration_claim_event, claim.generation AS integration_generation,
       claim.expires_at AS integration_expires_at, claim.recorded_at AS integration_claim_recorded_at
FROM workflow_current_integration_context context
JOIN workflow_role_preview_packages package ON package.digest = context.digest AND package.supports_changed_head
JOIN workflow_attempt_integration_authorizations authorization ON authorization.task_id = context.task_id
    AND authorization.attempt = context.attempt AND authorization.digest = context.digest
    AND authorization.work_revision = context.work_revision
    AND authorization.artifact_event = context.artifact_event AND authorization.base = context.base
    AND authorization.head = context.head AND authorization.sha256 = context.sha256
    AND authorization.ontology_event = context.ontology_event AND authorization.technical_event = context.technical_event
    AND authorization.repository_id = context.repository_id AND authorization.target_ref = context.target_ref
    AND authorization.base_repository_id = context.repository_id AND authorization.head_repository_id = context.repository_id
LEFT JOIN workflow_attempt_integration_claims claim ON claim.task_id = authorization.task_id
    AND claim.attempt = authorization.attempt AND claim.authorization_event = authorization.event_id
    AND claim.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
    AND claim.generation = (
        SELECT MAX(generation) FROM workflow_attempt_integration_claims
        WHERE task_id = authorization.task_id AND attempt = authorization.attempt
          AND role = 'https://tixology.dev/workflows/reviewed-build#integrator'
    );

CREATE VIEW workflow_changed_head_prior_participants AS
SELECT receipt.task_id, receipt.attempt AS invalidated_attempt, receipt.actor, receipt.authority_lineage
FROM workflow_attempt_changed_head_receipts receipt
UNION ALL
SELECT receipt.task_id, receipt.attempt, authorization.actor, authorization.authority_lineage
FROM workflow_attempt_changed_head_receipts receipt
JOIN workflow_attempt_integration_authorizations authorization ON authorization.task_id = receipt.task_id
    AND authorization.attempt = receipt.attempt AND authorization.event_id = receipt.authorization_event
UNION ALL
SELECT receipt.task_id, receipt.attempt, claim.actor, claim.authority_lineage
FROM workflow_attempt_changed_head_receipts receipt
JOIN workflow_attempt_integration_claims claim ON claim.task_id = receipt.task_id
    AND claim.attempt = receipt.attempt AND claim.authorization_event = receipt.authorization_event;

CREATE VIEW workflow_current_rework_gate AS
SELECT task_id, rejected_attempt AS prior_attempt, rejection_event AS cause_event,
       'review_rejection' AS cause, digest, work_revision, enrollment_issuer, intake_event,
       acceptance_actor, rejected_at AS cause_recorded_at, path
FROM workflow_rework_authority
UNION ALL
SELECT attempt.task_id, attempt.attempt, receipt.event_id, 'changed_head', attempt.digest, attempt.work_revision,
       enrollment.enrollment_issuer, enrollment.intake_event, enrollment.acceptance_actor, receipt.recorded_at, node.path
FROM workflow_attempt_changed_head_receipts receipt
JOIN workflow_attempts attempt ON attempt.task_id = receipt.task_id AND attempt.attempt = receipt.attempt
    AND attempt.digest = receipt.digest AND attempt.work_revision = receipt.work_revision
JOIN workflow_attempt_pin_applications applied ON applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt
    AND applied.event_id = receipt.event_id AND applied.transition = receipt.transition
    AND applied.recorded_at = receipt.recorded_at
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN workflow_role_preview_packages package ON package.digest = pin.digest AND package.supports_changed_head
JOIN nodes node ON node.id = pin.task_id
LEFT JOIN task_work_state work ON work.task_id = pin.task_id
JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = attempt.task_id
    AND enrollment.attempt = attempt.attempt AND enrollment.digest = attempt.digest
    AND enrollment.work_revision = attempt.work_revision AND enrollment.enrollment_event = attempt.enrollment_event
    AND enrollment.enrollment_issuer = pin.enrollment_issuer
WHERE pin.state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
  AND receipt.to_state = pin.state AND attempt.attempt < 8
  AND enrollment.intake_event IS NOT NULL AND enrollment.acceptance_actor IS NOT NULL
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);

-- The exact reviewed artifact remains eligible as evidence for a fresh
-- changed-head attempt after an applied invalidation. The old approvals stay scoped to the old attempt.
CREATE VIEW workflow_changed_head_reusable_artifacts AS
SELECT artifact.task_id, artifact.attempt, artifact.event_id, artifact.base, artifact.head, artifact.sha256
FROM workflow_attempt_changed_head_receipts receipt
JOIN workflow_attempt_integration_authorizations authorization ON authorization.task_id = receipt.task_id
    AND authorization.attempt = receipt.attempt AND authorization.event_id = receipt.authorization_event
JOIN workflow_attempt_artifacts artifact ON artifact.task_id = authorization.task_id
    AND artifact.attempt = authorization.attempt AND artifact.event_id = authorization.artifact_event
JOIN workflow_attempt_pin_applications applied ON applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt
    AND applied.event_id = receipt.event_id AND applied.transition = receipt.transition
    AND applied.recorded_at = receipt.recorded_at;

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
SELECT task_id, actor, idempotency_key FROM (
    SELECT task_id, actor, idempotency_key FROM workflow_attempt_closeout_receipts
    UNION ALL
    SELECT task_id, actor, idempotency_key FROM workflow_attempt_changed_head_receipts
);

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
    SELECT event_id FROM workflow_rework_enrollment_history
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
        UNION ALL
        SELECT event_id FROM workflow_attempt_changed_head_receipts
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

DROP VIEW workflow_rework_operation_keys;
CREATE VIEW workflow_rework_operation_keys AS
SELECT workflow_task_id AS task_id, principal AS actor, workflow_operation_key AS idempotency_key
FROM task_handoffs WHERE workflow_task_id IS NOT NULL
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_rework_enrollment_history;

DROP TRIGGER workflow_attempts_guard;
CREATE TRIGGER workflow_attempts_guard BEFORE INSERT ON workflow_attempts
WHEN (NEW.attempt = 1 AND (
EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = NEW.task_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN workflow_role_preview_packages package ON package.digest = pin.digest
    JOIN workflow_transition_receipts enrollment ON enrollment.task_id = pin.task_id
    JOIN nodes node ON node.id = pin.task_id
    LEFT JOIN task_work_state work ON work.task_id = pin.task_id
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
      AND enrollment.digest = NEW.digest AND enrollment.event_id = NEW.enrollment_event
      AND enrollment.work_revision = NEW.work_revision
      AND enrollment.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
      AND enrollment.from_state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
      AND enrollment.to_state = pin.state
      AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
      AND COALESCE(work.effective_revision, node.version) = NEW.work_revision
)))
OR (NEW.attempt <> 1 AND NOT EXISTS (
    SELECT 1 FROM workflow_rework_enrollment_history enrollment
    JOIN workflow_current_rework_gate authority ON authority.task_id = enrollment.task_id
        AND authority.prior_attempt = enrollment.prior_attempt AND authority.cause_event = enrollment.cause_event
        AND authority.cause = enrollment.cause
        AND authority.digest = enrollment.digest AND authority.work_revision = enrollment.work_revision
    WHERE enrollment.task_id = NEW.task_id AND enrollment.attempt = NEW.attempt
      AND enrollment.digest = NEW.digest AND enrollment.work_revision = NEW.work_revision
      AND enrollment.event_id = NEW.enrollment_event AND enrollment.recorded_at = NEW.opened_at
      AND NEW.attempt = authority.prior_attempt + 1 AND NEW.attempt BETWEEN 2 AND 8
))
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt requires exact preview enrollment');
END;

DROP TRIGGER workflow_attempt_artifacts_rework_guard;
CREATE TRIGGER workflow_attempt_artifacts_rework_guard BEFORE INSERT ON workflow_attempt_artifacts
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package ON package.digest = pin.digest
    WHERE pin.task_id = NEW.task_id AND package.supports_rework
)
AND (
    NOT EXISTS (
        SELECT 1 FROM workflow_builder_attempt_authority authority
        WHERE authority.task_id = NEW.task_id AND authority.attempt = NEW.attempt
    )
    OR (
        (length(NEW.base) <> 40 OR length(NEW.head) <> 40)
        AND EXISTS (
            SELECT 1 FROM task_workflow_pins pin
            JOIN workflow_role_preview_packages package ON package.digest = pin.digest
            WHERE pin.task_id = NEW.task_id AND package.supports_integration
        )
    )
    OR EXISTS (
        SELECT 1 FROM workflow_attempt_artifacts artifact
        WHERE artifact.task_id = NEW.task_id AND (artifact.head = NEW.head OR artifact.sha256 = NEW.sha256)
          AND NOT (
              EXISTS (
                  SELECT 1 FROM workflow_changed_head_rework_enrollments enrollment
                  JOIN workflow_attempts attempt ON attempt.task_id = enrollment.task_id AND attempt.attempt = enrollment.attempt
                      AND attempt.enrollment_event = enrollment.event_id
                  WHERE enrollment.task_id = NEW.task_id AND enrollment.attempt = NEW.attempt
              )
              AND EXISTS (
                  SELECT 1 FROM workflow_changed_head_reusable_artifacts reusable
                  WHERE reusable.task_id = artifact.task_id AND reusable.attempt = artifact.attempt
                    AND reusable.event_id = artifact.event_id
                    AND reusable.base = NEW.base AND reusable.head = NEW.head AND reusable.sha256 = NEW.sha256
              )
          )
    )
    OR NEW.bytes + COALESCE((
        SELECT SUM(bytes) FROM workflow_attempt_artifacts WHERE task_id = NEW.task_id
    ), 0) > 262144
)
BEGIN
    SELECT RAISE(ABORT, 'workflow replacement artifact requires current attempt and new head and patch within budget');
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
FROM workflow_rework_enrollment_history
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
    UNION ALL
    SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at
    FROM workflow_attempt_changed_head_receipts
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
    SELECT 1 FROM workflow_rework_enrollment_history receipt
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
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_changed_head_receipts receipt
    JOIN workflow_current_changed_head_context context ON context.task_id = receipt.task_id
        AND context.attempt = receipt.attempt AND context.digest = receipt.digest
        AND context.work_revision = receipt.work_revision
        AND context.authorization_event = receipt.authorization_event AND context.state = receipt.from_state
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
      AND receipt.from_state = 'https://tixology.dev/workflows/reviewed-build#integration-ready'
      AND receipt.to_state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
      AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#invalidate-integration-head-transition'
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_pin_applications applied
          WHERE applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt AND applied.event_id = receipt.event_id
      )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pin requires an exact transition receipt');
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
  );

CREATE TRIGGER workflow_attempt_changed_head_receipts_guard BEFORE INSERT ON workflow_attempt_changed_head_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_changed_head_receipts WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys WHERE task_id = NEW.task_id AND actor = NEW.actor
      AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_changed_head_context context
    JOIN workflow_integration_designated_grants leaf ON leaf.task_id = context.task_id
        AND leaf.kind = 'maintainer' AND leaf.branch = context.path
    WHERE context.task_id = NEW.task_id AND context.attempt = NEW.attempt
      AND context.digest = NEW.digest AND context.work_revision = NEW.work_revision
      AND context.state = NEW.from_state AND context.authorization_event = NEW.authorization_event
      AND context.repository_id = NEW.repository_id AND context.target_ref = NEW.target_ref
      AND context.base_repository_id = NEW.base_repository_id AND context.head_repository_id = NEW.head_repository_id
      AND context.pull_request_id = NEW.pull_request_id AND context.pull_request_number = NEW.pull_request_number
      AND context.base = NEW.expected_base AND context.head = NEW.expected_head
      AND NEW.from_state = 'https://tixology.dev/workflows/reviewed-build#integration-ready'
      AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
      AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#invalidate-integration-head-transition'
      AND NEW.role = 'https://tixology.dev/workflows/reviewed-build#maintainer'
      AND context.authorized_at <= NEW.recorded_at AND leaf.recorded_at <= NEW.recorded_at
      AND COALESCE(context.integration_claim_recorded_at, context.authorized_at) <= NEW.recorded_at
      AND leaf.actor = NEW.actor AND leaf.grant_id = NEW.grant_id
      AND (leaf.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.grant_expires_at)
      AND NEW.actor NOT IN (context.builder, context.enrollment_issuer, context.acceptance_actor, context.intake_actor,
                           context.dispatcher, context.ontology_actor, context.technical_actor)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_integration_claims claim
          WHERE claim.task_id = NEW.task_id AND claim.attempt = NEW.attempt
            AND claim.authorization_event = NEW.authorization_event AND claim.actor = NEW.actor
      )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow changed head requires the exact current open pull request and independent maintainer');
END;

CREATE TRIGGER workflow_attempt_changed_head_receipts_apply AFTER INSERT ON workflow_attempt_changed_head_receipts
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow changed head did not advance exact pin') END;

    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.event_id, NEW.transition, NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow changed head did not record exact application') END;
END;

CREATE TRIGGER workflow_attempt_changed_head_receipts_no_update BEFORE UPDATE ON workflow_attempt_changed_head_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow changed-head receipt is immutable');
END;

CREATE TRIGGER workflow_attempt_changed_head_receipts_no_delete BEFORE DELETE ON workflow_attempt_changed_head_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow changed-head receipt is immutable');
END;

CREATE TRIGGER workflow_changed_head_rework_grant_bindings_guard BEFORE INSERT ON workflow_changed_head_rework_grant_bindings
WHEN typeof(NEW.generation) <> 'integer' OR NEW.generation <= 0
OR typeof(NEW.recorded_at) <> 'integer' OR NEW.recorded_at < 0
OR EXISTS (SELECT 1 FROM workflow_changed_head_rework_grant_bindings WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_enrollment_grants WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_rework_grant_bindings WHERE grant_id = NEW.grant_id)
OR EXISTS (
    SELECT 1 FROM workflow_changed_head_prior_participants participant
    WHERE participant.task_id = NEW.task_id AND participant.invalidated_attempt <= NEW.invalidated_attempt
      AND participant.actor IN (NEW.issuer, NEW.builder)
)
OR NEW.generation <> COALESCE((
    SELECT generation FROM workflow_latest_changed_head_rework_bindings WHERE task_id = NEW.task_id AND attempt = NEW.attempt
), 0) + 1
OR EXISTS (
    SELECT 1 FROM workflow_latest_changed_head_rework_bindings previous JOIN grants leaf ON leaf.id = previous.grant_id
    WHERE previous.task_id = NEW.task_id AND previous.attempt = NEW.attempt
      AND (previous.recorded_at > NEW.recorded_at
           OR (leaf.revoked_at IS NULL AND (leaf.expires_at IS NULL OR leaf.expires_at > NEW.recorded_at / 1000000)))
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_rework_gate authority
    JOIN task_handoffs provision ON provision.principal = NEW.issuer AND provision.idempotency_key = NEW.provision_key
    JOIN grants leaf ON leaf.id = NEW.grant_id
    WHERE authority.task_id = NEW.task_id AND authority.cause = 'changed_head'
      AND authority.prior_attempt = NEW.invalidated_attempt
      AND authority.cause_event = NEW.invalidation_event AND authority.prior_attempt + 1 = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.enrollment_issuer = NEW.issuer AND authority.cause_recorded_at <= NEW.recorded_at
      AND provision.workflow_task_id = NEW.task_id AND provision.workflow_event_id = NEW.provision_event
      AND provision.idempotency_key = 'workflow-rework:' || json_array(NEW.task_id, provision.workflow_operation_key)
      AND leaf.issuer = NEW.issuer AND leaf.recipient = NEW.builder AND leaf.tree = 'task'
      AND leaf.branch = authority.path AND leaf.actions = 4 AND leaf.delegable = 0 AND leaf.revoked_at IS NULL
      AND (leaf.expires_at IS NULL OR leaf.expires_at > NEW.recorded_at / 1000000)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient)
      AND CASE WHEN json_valid(NEW.scoped_grants) AND json_valid(provision.response) THEN
          json_type(NEW.scoped_grants) = 'array'
          AND EXISTS (SELECT 1 FROM json_each(NEW.scoped_grants) WHERE value = NEW.grant_id)
          AND NOT EXISTS (
              SELECT 1 FROM json_each(NEW.scoped_grants) AS scoped
              WHERE NOT EXISTS (
                  SELECT 1 FROM json_each(provision.response, '$.grants') AS issued
                  WHERE json_extract(issued.value, '$.id') = scoped.value
              )
          )
          AND EXISTS (
              SELECT 1 FROM json_each(NEW.scoped_grants) scope JOIN grants read ON read.id = scope.value
              WHERE read.issuer = NEW.issuer AND read.recipient = NEW.builder AND read.tree = 'task'
                AND read.branch = authority.path AND read.actions = 1 AND read.delegable = 0 AND read.revoked_at IS NULL
                AND (read.expires_at IS NULL OR read.expires_at > NEW.recorded_at / 1000000)
          )
      ELSE 0 END
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework provision requires the current invalidation and a new binding generation');
END;

CREATE TRIGGER workflow_changed_head_rework_enrollments_guard BEFORE INSERT ON workflow_changed_head_rework_enrollments
WHEN typeof(NEW.recorded_at) <> 'integer' OR NEW.recorded_at < 0
OR EXISTS (SELECT 1 FROM workflow_changed_head_rework_enrollments WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys WHERE task_id = NEW.task_id AND actor = NEW.actor
      AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_rework_gate authority
    JOIN workflow_latest_changed_head_rework_bindings binding ON binding.task_id = authority.task_id AND binding.attempt = NEW.attempt
    JOIN grants leaf ON leaf.id = binding.grant_id
    WHERE authority.task_id = NEW.task_id AND authority.cause = 'changed_head'
      AND authority.prior_attempt = NEW.invalidated_attempt
      AND authority.cause_event = NEW.invalidation_event AND authority.prior_attempt + 1 = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.enrollment_issuer = NEW.enrollment_issuer AND authority.intake_event = NEW.intake_event
      AND authority.acceptance_actor = NEW.acceptance_actor
      AND binding.generation = NEW.binding_generation AND binding.grant_id = NEW.grant_id AND binding.builder = NEW.actor
      AND binding.digest = NEW.digest AND binding.work_revision = NEW.work_revision AND binding.issuer = NEW.enrollment_issuer
      AND binding.invalidated_attempt = NEW.invalidated_attempt AND binding.invalidation_event = NEW.invalidation_event
      AND binding.recorded_at <= NEW.recorded_at
      AND leaf.issuer = NEW.enrollment_issuer AND leaf.recipient = NEW.actor AND leaf.tree = 'task'
      AND leaf.branch = authority.path AND leaf.actions = 4 AND leaf.delegable = 0 AND leaf.revoked_at IS NULL
      AND (leaf.expires_at IS NULL OR leaf.expires_at > NEW.recorded_at / 1000000)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient)
      AND CASE WHEN json_valid(NEW.authority_lineage) THEN
          json_type(NEW.authority_lineage) = 'array'
          AND json_extract(NEW.authority_lineage, '$[0].id') IS NEW.grant_id
          AND json_extract(NEW.authority_lineage, '$[0].recipient') IS NEW.actor
      ELSE 0 END
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework enrollment requires the current invalidation and exact latest live binding');
END;

CREATE TRIGGER workflow_changed_head_rework_enrollments_apply AFTER INSERT ON workflow_changed_head_rework_enrollments
BEGIN
    INSERT INTO workflow_attempts (task_id, attempt, digest, work_revision, enrollment_event, opened_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.digest, NEW.work_revision, NEW.event_id, NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow changed-head rework enrollment did not open exact next attempt') END;
    UPDATE task_workflow_pins SET state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment';
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow changed-head rework enrollment did not advance exact pin') END;
    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.event_id, 'https://tixology.dev/workflows/reviewed-build#enroll-rework-transition', NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow changed-head rework enrollment did not record exact pin application') END;
END;
CREATE TRIGGER workflow_changed_head_rework_grant_bindings_no_update BEFORE UPDATE ON workflow_changed_head_rework_grant_bindings
BEGIN
    SELECT RAISE(ABORT, 'workflow changed-head rework evidence is immutable');
END;

CREATE TRIGGER workflow_changed_head_rework_grant_bindings_no_delete BEFORE DELETE ON workflow_changed_head_rework_grant_bindings
BEGIN
    SELECT RAISE(ABORT, 'workflow changed-head rework evidence is immutable');
END;

CREATE TRIGGER workflow_changed_head_rework_enrollments_no_update BEFORE UPDATE ON workflow_changed_head_rework_enrollments
BEGIN
    SELECT RAISE(ABORT, 'workflow changed-head rework evidence is immutable');
END;

CREATE TRIGGER workflow_changed_head_rework_enrollments_no_delete BEFORE DELETE ON workflow_changed_head_rework_enrollments
BEGIN
    SELECT RAISE(ABORT, 'workflow changed-head rework evidence is immutable');
END;

-- The sibling writes already refuse an earlier binding's leaf. Keep that exclusion symmetric.
CREATE TRIGGER workflow_rework_grant_bindings_changed_head_guard BEFORE INSERT ON workflow_rework_grant_bindings
WHEN EXISTS (SELECT 1 FROM workflow_changed_head_rework_grant_bindings WHERE grant_id = NEW.grant_id)
OR (
    EXISTS (SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_changed_head)
    AND EXISTS (
        SELECT 1 FROM workflow_changed_head_prior_participants participant
        WHERE participant.task_id = NEW.task_id AND participant.invalidated_attempt <= NEW.rejected_attempt
          AND participant.actor IN (NEW.issuer, NEW.builder)
    )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework grant must be independent of earlier integration evidence');
END;

-- A replacement can reuse reviewed bytes, with a fresh event and one artifact slot per attempt.
CREATE TRIGGER workflow_attempt_artifacts_changed_head_guard BEFORE INSERT ON workflow_attempt_artifacts
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_changed_head
    WHERE pin.task_id = NEW.task_id
)
AND (
    EXISTS (
        SELECT 1 FROM workflow_attempt_artifacts artifact
        WHERE artifact.task_id = NEW.task_id AND artifact.attempt = NEW.attempt
    )
    OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow changed-head artifact requires a fresh exact attempt and event');
END;
