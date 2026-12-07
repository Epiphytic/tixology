ALTER TABLE task_handoffs ADD COLUMN workflow_task_id TEXT REFERENCES task_workflow_pins(task_id);
ALTER TABLE task_handoffs ADD COLUMN workflow_operation_key TEXT;
ALTER TABLE task_handoffs ADD COLUMN workflow_event_id TEXT;

CREATE UNIQUE INDEX task_handoffs_workflow_key
ON task_handoffs (workflow_task_id, principal, workflow_operation_key)
WHERE workflow_task_id IS NOT NULL;

CREATE TABLE workflow_rework_grant_bindings (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    rejected_attempt INTEGER NOT NULL,
    rejection_event TEXT NOT NULL,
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
    FOREIGN KEY (task_id, rejected_attempt, rejection_event)
        REFERENCES workflow_attempt_review_receipts(task_id, attempt, event_id),
    FOREIGN KEY (issuer, provision_key) REFERENCES task_handoffs(principal, idempotency_key)
);

CREATE TABLE workflow_rework_enrollments (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    binding_generation INTEGER NOT NULL,
    rejected_attempt INTEGER NOT NULL,
    rejection_event TEXT NOT NULL,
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
        REFERENCES workflow_rework_grant_bindings(task_id, attempt, generation),
    FOREIGN KEY (task_id, rejected_attempt, rejection_event)
        REFERENCES workflow_attempt_review_receipts(task_id, attempt, event_id)
);

CREATE TABLE workflow_attempt_pin_applications (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    transition TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt, event_id),
    FOREIGN KEY (task_id, attempt) REFERENCES workflow_attempts(task_id, attempt)
);

CREATE VIEW workflow_role_preview_packages AS
SELECT digest, version
FROM workflow_packages
WHERE workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
  AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3');

-- This lookup retains earlier enrollment authority for exact authorized replay.
-- Fresh writes also require the current attempt and valid current grant.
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
JOIN workflow_rework_enrollments receipt ON receipt.task_id = attempt.task_id AND receipt.attempt = attempt.attempt
    AND receipt.digest = attempt.digest AND receipt.work_revision = attempt.work_revision
    AND receipt.event_id = attempt.enrollment_event
WHERE attempt.attempt > 1;

CREATE VIEW workflow_rework_authority AS
SELECT attempt.task_id, attempt.attempt AS rejected_attempt, rejection.event_id AS rejection_event,
       attempt.digest, attempt.work_revision, enrollment.enrollment_issuer, enrollment.intake_event,
       enrollment.acceptance_actor, rejection.recorded_at AS rejected_at, node.path
FROM workflow_attempts attempt
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN workflow_role_preview_packages package ON package.digest = pin.digest
JOIN nodes node ON node.id = pin.task_id
LEFT JOIN task_work_state work ON work.task_id = pin.task_id
JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = attempt.task_id
    AND enrollment.attempt = attempt.attempt AND enrollment.digest = attempt.digest
    AND enrollment.work_revision = attempt.work_revision AND enrollment.enrollment_issuer = pin.enrollment_issuer
JOIN workflow_attempt_review_receipts rejection ON rejection.task_id = attempt.task_id AND rejection.attempt = attempt.attempt
    AND rejection.digest = attempt.digest AND rejection.work_revision = attempt.work_revision
    AND rejection.enrollment_event = attempt.enrollment_event
JOIN workflow_attempt_pin_applications applied ON applied.task_id = rejection.task_id AND applied.attempt = rejection.attempt
    AND applied.event_id = rejection.event_id AND applied.transition = rejection.transition
    AND applied.recorded_at = rejection.recorded_at
WHERE package.version = '2.0.0-role-lease-preview.3'
  AND pin.state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
  AND rejection.to_state = pin.state
  AND rejection.transition IN ('https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition',
                               'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition')
  AND attempt.attempt < 8 AND enrollment.intake_event IS NOT NULL AND enrollment.acceptance_actor IS NOT NULL
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);

CREATE VIEW workflow_latest_rework_bindings AS
SELECT binding.*
FROM workflow_rework_grant_bindings binding
WHERE NOT EXISTS (
    SELECT 1 FROM workflow_rework_grant_bindings newer
    WHERE newer.task_id = binding.task_id AND newer.attempt = binding.attempt AND newer.generation > binding.generation
);

CREATE VIEW workflow_rework_operation_keys AS
SELECT workflow_task_id AS task_id, principal AS actor, workflow_operation_key AS idempotency_key
FROM task_handoffs WHERE workflow_task_id IS NOT NULL
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_rework_enrollments;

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
SELECT task_id, actor, idempotency_key FROM workflow_rework_operation_keys;

CREATE INDEX workflow_transition_receipts_event ON workflow_transition_receipts(event_id);
CREATE INDEX workflow_role_lease_claims_event ON workflow_role_lease_claims(event_id);
CREATE INDEX workflow_attempt_receipts_event ON workflow_attempt_receipts(event_id);
CREATE INDEX workflow_attempt_review_claims_event ON workflow_attempt_review_claims(event_id);
CREATE INDEX workflow_attempt_review_receipts_event ON workflow_attempt_review_receipts(event_id);
CREATE INDEX workflow_rework_enrollments_event ON workflow_rework_enrollments(event_id);
CREATE INDEX task_handoffs_workflow_event ON task_handoffs(workflow_event_id)
WHERE workflow_event_id IS NOT NULL;

-- Keep each compound SELECT within Workerd's five-term limit.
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
);

CREATE TRIGGER task_handoffs_workflow_guard BEFORE INSERT ON task_handoffs
WHEN (
    EXISTS (
        SELECT 1 FROM task_handoffs
        WHERE principal = NEW.principal AND idempotency_key = NEW.idempotency_key AND workflow_task_id IS NOT NULL
    )
    OR (
        (NEW.workflow_task_id IS NOT NULL OR NEW.workflow_operation_key IS NOT NULL OR NEW.workflow_event_id IS NOT NULL)
        AND (
            NEW.workflow_task_id IS NULL OR NEW.workflow_operation_key IS NULL OR NEW.workflow_event_id IS NULL
            OR EXISTS (
                SELECT 1 FROM task_handoffs
                WHERE principal = NEW.principal AND idempotency_key = NEW.idempotency_key
            )
            OR NOT EXISTS (
                SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package ON package.digest = pin.digest
                WHERE pin.task_id = NEW.workflow_task_id AND package.version = '2.0.0-role-lease-preview.3'
                  AND pin.enrollment_issuer = NEW.principal
                  AND (
                      (pin.state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
                       AND NEW.idempotency_key = 'workflow-enrollment:' || json_array(NEW.workflow_task_id, NEW.workflow_operation_key))
                      OR (pin.state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
                          AND NEW.idempotency_key = 'workflow-rework:' || json_array(NEW.workflow_task_id, NEW.workflow_operation_key))
                  )
            )
            OR EXISTS (
                SELECT 1 FROM workflow_attempt_operation_keys
                WHERE task_id = NEW.workflow_task_id AND actor = NEW.principal AND idempotency_key = NEW.workflow_operation_key
            )
            OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.workflow_event_id)
        )
    )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow provision receipt conflicts with exact scope or existing evidence');
END;

CREATE TRIGGER task_handoffs_workflow_no_update BEFORE UPDATE ON task_handoffs
WHEN OLD.workflow_task_id IS NOT NULL OR NEW.workflow_task_id IS NOT NULL
  OR NEW.workflow_operation_key IS NOT NULL OR NEW.workflow_event_id IS NOT NULL
  OR EXISTS (
      SELECT 1 FROM task_handoffs
      WHERE principal = NEW.principal AND idempotency_key = NEW.idempotency_key AND workflow_task_id IS NOT NULL
  )
BEGIN
    SELECT RAISE(ABORT, 'workflow provision receipts are immutable');
END;

CREATE TRIGGER task_handoffs_workflow_no_delete BEFORE DELETE ON task_handoffs
WHEN OLD.workflow_task_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'workflow provision receipts are immutable');
END;

CREATE TRIGGER workflow_rework_grant_bindings_guard BEFORE INSERT ON workflow_rework_grant_bindings
WHEN typeof(NEW.generation) <> 'integer' OR NEW.generation <= 0
OR typeof(NEW.recorded_at) <> 'integer' OR NEW.recorded_at < 0
OR EXISTS (SELECT 1 FROM workflow_rework_grant_bindings WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_enrollment_grants WHERE grant_id = NEW.grant_id)
OR NEW.generation <> COALESCE((
    SELECT generation FROM workflow_latest_rework_bindings WHERE task_id = NEW.task_id AND attempt = NEW.attempt
), 0) + 1
OR EXISTS (
    SELECT 1 FROM workflow_latest_rework_bindings previous JOIN grants leaf ON leaf.id = previous.grant_id
    WHERE previous.task_id = NEW.task_id AND previous.attempt = NEW.attempt
      AND (previous.recorded_at > NEW.recorded_at
           OR (leaf.revoked_at IS NULL AND (leaf.expires_at IS NULL OR leaf.expires_at > NEW.recorded_at / 1000000)))
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_rework_authority authority
    JOIN task_handoffs provision ON provision.principal = NEW.issuer AND provision.idempotency_key = NEW.provision_key
    JOIN grants leaf ON leaf.id = NEW.grant_id
    WHERE authority.task_id = NEW.task_id AND authority.rejected_attempt = NEW.rejected_attempt
      AND authority.rejection_event = NEW.rejection_event AND authority.rejected_attempt + 1 = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.enrollment_issuer = NEW.issuer AND authority.rejected_at <= NEW.recorded_at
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
    SELECT RAISE(ABORT, 'workflow rework provision requires the current rejection and a new binding generation');
END;

CREATE TRIGGER workflow_rework_enrollments_guard BEFORE INSERT ON workflow_rework_enrollments
WHEN typeof(NEW.recorded_at) <> 'integer' OR NEW.recorded_at < 0
OR EXISTS (SELECT 1 FROM workflow_rework_enrollments WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys WHERE task_id = NEW.task_id AND actor = NEW.actor
      AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_rework_authority authority
    JOIN workflow_latest_rework_bindings binding ON binding.task_id = authority.task_id AND binding.attempt = NEW.attempt
    JOIN grants leaf ON leaf.id = binding.grant_id
    WHERE authority.task_id = NEW.task_id AND authority.rejected_attempt = NEW.rejected_attempt
      AND authority.rejection_event = NEW.rejection_event AND authority.rejected_attempt + 1 = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.enrollment_issuer = NEW.enrollment_issuer AND authority.intake_event = NEW.intake_event
      AND authority.acceptance_actor = NEW.acceptance_actor
      AND binding.generation = NEW.binding_generation AND binding.grant_id = NEW.grant_id AND binding.builder = NEW.actor
      AND binding.digest = NEW.digest AND binding.work_revision = NEW.work_revision AND binding.issuer = NEW.enrollment_issuer
      AND binding.rejected_attempt = NEW.rejected_attempt AND binding.rejection_event = NEW.rejection_event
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
    SELECT RAISE(ABORT, 'workflow rework enrollment requires the current rejection and exact latest live binding');
END;

DROP TRIGGER task_workflow_pins_review_activation_guard;
CREATE TRIGGER task_workflow_pins_review_activation_guard BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (
    SELECT 1 FROM workflow_packages package
    WHERE package.digest = NEW.digest
      AND package.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
      AND package.version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3')
)
AND (
    SELECT activation.digest FROM workflow_activations activation
    WHERE activation.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
    ORDER BY activation.generation DESC LIMIT 1
) IS NOT NEW.digest
BEGIN
    SELECT RAISE(ABORT, 'workflow review preview requires current activation');
END;
DROP TRIGGER workflow_pin_migrations_attempt_guard;
CREATE TRIGGER workflow_pin_migrations_attempt_guard BEFORE INSERT ON workflow_pin_migrations
WHEN EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = NEW.task_id)
OR EXISTS (
    SELECT 1 FROM workflow_packages
    WHERE digest IN (NEW.old_digest, NEW.new_digest)
      AND workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
      AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3')
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pins do not support migration');
END;
DROP TRIGGER workflow_attempts_guard;
CREATE TRIGGER workflow_attempts_guard BEFORE INSERT ON workflow_attempts
WHEN (NEW.attempt = 1 AND (
EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = NEW.task_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN workflow_packages package ON package.digest = pin.digest
    JOIN workflow_transition_receipts enrollment ON enrollment.task_id = pin.task_id
    JOIN nodes node ON node.id = pin.task_id
    LEFT JOIN task_work_state work ON work.task_id = pin.task_id
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest
      AND package.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
      AND package.version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3')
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
    SELECT 1 FROM workflow_rework_enrollments enrollment
    JOIN workflow_rework_authority authority ON authority.task_id = enrollment.task_id
        AND authority.rejected_attempt = enrollment.rejected_attempt AND authority.rejection_event = enrollment.rejection_event
        AND authority.digest = enrollment.digest AND authority.work_revision = enrollment.work_revision
    WHERE enrollment.task_id = NEW.task_id AND enrollment.attempt = NEW.attempt
      AND enrollment.digest = NEW.digest AND enrollment.work_revision = NEW.work_revision
      AND enrollment.event_id = NEW.enrollment_event AND enrollment.recorded_at = NEW.opened_at
      AND NEW.attempt = authority.rejected_attempt + 1 AND NEW.attempt BETWEEN 2 AND 8
))
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt requires exact preview enrollment');
END;
DROP VIEW workflow_builder_attempt_authority;
CREATE VIEW workflow_builder_attempt_authority AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, pin.state,
       grant.id AS grant_id, grant.recipient AS holder, grant.expires_at AS grant_expires_at
FROM workflow_attempts attempt
JOIN workflow_role_preview_packages package ON package.digest = attempt.digest
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN nodes node ON node.id = pin.task_id
LEFT JOIN task_work_state work ON work.task_id = pin.task_id
JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = attempt.task_id
    AND enrollment.attempt = attempt.attempt AND enrollment.enrollment_event = attempt.enrollment_event
JOIN grants grant ON grant.id = enrollment.grant_id AND grant.recipient = enrollment.actor
    AND grant.issuer = pin.enrollment_issuer AND grant.tree = 'task' AND grant.branch = node.path
    AND grant.actions = 4 AND grant.delegable = 0 AND grant.revoked_at IS NULL
WHERE pin.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND (package.version <> '2.0.0-role-lease-preview.3' OR enrollment.intake_event IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);
DROP TRIGGER workflow_attempt_builder_evidence_guard;
CREATE TRIGGER workflow_attempt_builder_evidence_guard BEFORE INSERT ON workflow_attempt_builder_evidence
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_builder_evidence WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_builder_attempt_authority authority
    JOIN workflow_packages package ON package.digest = authority.digest
    JOIN workflow_attempts attempt ON attempt.task_id = authority.task_id AND attempt.attempt = authority.attempt
    JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
    JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = attempt.task_id
        AND enrollment.attempt = attempt.attempt AND enrollment.enrollment_event = attempt.enrollment_event
    JOIN workflow_role_lease_claims claim ON claim.task_id = attempt.task_id AND claim.attempt = attempt.attempt
        AND claim.role = 'https://tixology.dev/workflows/reviewed-build#builder'
        AND claim.generation = NEW.generation
    JOIN workflow_attempt_artifacts artifact ON artifact.task_id = attempt.task_id AND artifact.attempt = attempt.attempt
        AND artifact.event_id = NEW.event_id
    WHERE authority.task_id = NEW.task_id AND authority.attempt = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.holder = NEW.actor AND authority.grant_id = NEW.grant_id
      AND (authority.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < authority.grant_expires_at)
      AND package.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
      AND package.version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3')
      AND enrollment.enrollment_event = NEW.enrollment_event
      AND enrollment.digest = NEW.digest AND enrollment.work_revision = NEW.work_revision
      AND enrollment.enrollment_issuer = NEW.enrollment_issuer AND pin.enrollment_issuer = NEW.enrollment_issuer
      AND enrollment.intake_event = NEW.intake_event AND enrollment.acceptance_actor = NEW.acceptance_actor
      AND (
          attempt.attempt > 1 OR EXISTS (
              SELECT 1 FROM workflow_transition_receipts legacy
              WHERE legacy.task_id = attempt.task_id AND legacy.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
                AND legacy.event_id = NEW.enrollment_event
                AND json_extract(legacy.evidence, '$.issuer') = NEW.enrollment_issuer
          )
      )
      AND claim.digest = NEW.digest AND claim.work_revision = NEW.work_revision AND claim.state = authority.state
      AND claim.holder = NEW.actor AND claim.grant_id = NEW.grant_id
      AND claim.recorded_at <= NEW.recorded_at AND claim.expires_at > NEW.recorded_at
      AND claim.generation = (
          SELECT MAX(generation) FROM workflow_role_lease_claims
          WHERE task_id = claim.task_id AND attempt = claim.attempt AND role = claim.role
      )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow builder evidence must match the current submission');
END;
-- The builder receipt retains the exact evidence and timing checks from migration 27.

CREATE TRIGGER workflow_attempt_artifacts_rework_guard BEFORE INSERT ON workflow_attempt_artifacts
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package ON package.digest = pin.digest
    WHERE pin.task_id = NEW.task_id AND package.version = '2.0.0-role-lease-preview.3'
)
AND (
    NOT EXISTS (
        SELECT 1 FROM workflow_builder_attempt_authority authority
        WHERE authority.task_id = NEW.task_id AND authority.attempt = NEW.attempt
    )
    OR EXISTS (
        SELECT 1 FROM workflow_attempt_artifacts artifact
        WHERE artifact.task_id = NEW.task_id AND (artifact.head = NEW.head OR artifact.sha256 = NEW.sha256)
    )
    OR NEW.bytes + COALESCE((
        SELECT SUM(bytes) FROM workflow_attempt_artifacts WHERE task_id = NEW.task_id
    ), 0) > 262144
)
BEGIN
    SELECT RAISE(ABORT, 'workflow replacement artifact requires current attempt and new head and patch within budget');
END;

CREATE VIEW workflow_attempt_review_stages (stage, role, state) AS
VALUES ('ontology', 'https://tixology.dev/workflows/reviewed-build#ontology-reviewer',
                    'https://tixology.dev/workflows/reviewed-build#ontology-ready'),
       ('technical', 'https://tixology.dev/workflows/reviewed-build#technical-reviewer',
                     'https://tixology.dev/workflows/reviewed-build#technical-review-ready');

DROP VIEW workflow_attempt_review_edges;
CREATE VIEW workflow_attempt_review_edges (role, state, transition, to_state, rework) AS
VALUES ('https://tixology.dev/workflows/reviewed-build#ontology-reviewer', 'https://tixology.dev/workflows/reviewed-build#ontology-ready',
        'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition', 'https://tixology.dev/workflows/reviewed-build#technical-review-ready', 0),
       ('https://tixology.dev/workflows/reviewed-build#technical-reviewer', 'https://tixology.dev/workflows/reviewed-build#technical-review-ready',
        'https://tixology.dev/workflows/reviewed-build#approve-technical-transition', 'https://tixology.dev/workflows/reviewed-build#integration-ready', 0),
       ('https://tixology.dev/workflows/reviewed-build#ontology-reviewer', 'https://tixology.dev/workflows/reviewed-build#ontology-ready',
        'https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition', 'https://tixology.dev/workflows/reviewed-build#rework-enrollment', 1),
       ('https://tixology.dev/workflows/reviewed-build#technical-reviewer', 'https://tixology.dev/workflows/reviewed-build#technical-review-ready',
        'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition', 'https://tixology.dev/workflows/reviewed-build#rework-enrollment', 1);
DROP VIEW workflow_attempt_review_authority;
CREATE VIEW workflow_attempt_review_authority AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, stages.state,
       stages.role, package.version, attempt.enrollment_event,
       artifact.event_id AS artifact_event, artifact.base, artifact.head, artifact.sha256,
       previous.event_id AS ontology_event,
       COALESCE(previous.recorded_at, build.recorded_at) AS prior_recorded_at,
       grant.id AS grant_id, grant.recipient AS actor, grant.expires_at AS grant_expires_at
FROM workflow_attempts attempt
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN workflow_packages package ON package.digest = pin.digest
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
  AND package.version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3')
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND (stages.stage = 'ontology' OR previous.event_id IS NOT NULL)
  AND grant.recipient NOT IN (evidence.actor, evidence.acceptance_actor, evidence.enrollment_issuer)
  AND (previous.actor IS NULL OR grant.recipient <> previous.actor)
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt)
  AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient);
DROP VIEW workflow_current_review_lease;
CREATE VIEW workflow_current_review_lease AS
SELECT claim.*, authority.version, authority.grant_expires_at
FROM workflow_attempt_review_claims claim
JOIN workflow_attempt_review_authority authority
    ON authority.task_id = claim.task_id AND authority.attempt = claim.attempt
    AND authority.role = claim.role AND authority.digest = claim.digest AND authority.work_revision = claim.work_revision
    AND authority.state = claim.state AND authority.actor = claim.actor AND authority.grant_id = claim.grant_id
    AND authority.enrollment_event = claim.enrollment_event AND authority.artifact_event = claim.artifact_event
    AND authority.base = claim.base AND authority.head = claim.head AND authority.sha256 = claim.sha256
    AND authority.ontology_event IS claim.ontology_event
WHERE claim.generation = (
    SELECT MAX(generation) FROM workflow_attempt_review_claims
    WHERE task_id = claim.task_id AND attempt = claim.attempt AND role = claim.role
);
DROP TRIGGER workflow_attempt_review_receipts_guard;
CREATE TRIGGER workflow_attempt_review_receipts_guard BEFORE INSERT ON workflow_attempt_review_receipts
WHEN NOT EXISTS (
    SELECT 1 FROM workflow_current_review_lease lease
    JOIN workflow_attempt_review_edges edge ON edge.role = lease.role AND edge.state = lease.state
        AND edge.transition = NEW.transition AND edge.to_state = NEW.to_state
        AND (edge.rework = 0 OR (lease.version = '2.0.0-role-lease-preview.3' AND lease.attempt < 8))
    WHERE lease.task_id = NEW.task_id AND lease.attempt = NEW.attempt
      AND lease.role = NEW.role AND lease.generation = NEW.generation
      AND lease.actor = NEW.actor AND lease.grant_id = NEW.grant_id AND lease.authority_lineage = NEW.authority_lineage
      AND lease.digest = NEW.digest AND lease.work_revision = NEW.work_revision
      AND lease.state = NEW.from_state
      AND lease.enrollment_event = NEW.enrollment_event AND lease.artifact_event = NEW.artifact_event
      AND lease.base = NEW.base AND lease.head = NEW.head AND lease.sha256 = NEW.sha256
      AND lease.ontology_event IS NEW.ontology_event
      AND lease.recorded_at <= NEW.recorded_at AND lease.expires_at > NEW.recorded_at
      AND (lease.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < lease.grant_expires_at)
)
OR NEW.event_id IN (NEW.enrollment_event, NEW.artifact_event)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_review_receipts
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND (role = NEW.role OR transition = NEW.transition OR event_id = NEW.event_id)
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow review receipt conflicts with authority, evidence, lease or operation key');
END;

CREATE TRIGGER workflow_transition_receipts_rework_guard BEFORE INSERT ON workflow_transition_receipts
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.version = '2.0.0-role-lease-preview.3'
    )
    AND EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
)
OR EXISTS (
    SELECT 1 FROM workflow_rework_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework event or operation key was already used');
END;

CREATE TRIGGER workflow_role_lease_claims_rework_guard BEFORE INSERT ON workflow_role_lease_claims
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.version = '2.0.0-role-lease-preview.3'
    )
    AND (
        EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
        OR NOT EXISTS (
            SELECT 1 FROM workflow_attempts attempt
            WHERE attempt.task_id = NEW.task_id AND attempt.attempt = NEW.attempt AND attempt.digest = NEW.digest
              AND attempt.opened_at <= NEW.recorded_at
        )
    )
)
OR EXISTS (
    SELECT 1 FROM workflow_rework_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.holder AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow builder claim conflicts with the enrollment clock, event or operation key');
END;

CREATE TRIGGER workflow_attempt_receipts_rework_guard BEFORE INSERT ON workflow_attempt_receipts
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.version = '2.0.0-role-lease-preview.3'
    )
    AND EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
)
OR EXISTS (
    SELECT 1 FROM workflow_rework_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework event or operation key was already used');
END;

CREATE TRIGGER workflow_attempt_review_claims_rework_guard BEFORE INSERT ON workflow_attempt_review_claims
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.version = '2.0.0-role-lease-preview.3'
    )
    AND EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework event or operation key was already used');
END;

CREATE TRIGGER workflow_attempt_review_receipts_rework_guard BEFORE INSERT ON workflow_attempt_review_receipts
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.version = '2.0.0-role-lease-preview.3'
    )
    AND EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework event or operation key was already used');
END;

CREATE VIEW workflow_attempt_application_sources AS
SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at FROM workflow_attempt_receipts
UNION ALL
SELECT task_id, attempt, digest, from_state, to_state, event_id, transition, recorded_at FROM workflow_attempt_review_receipts
UNION ALL
SELECT task_id, attempt, digest,
       'https://tixology.dev/workflows/reviewed-build#rework-enrollment',
       'https://tixology.dev/workflows/reviewed-build#artifact-ready', event_id,
       'https://tixology.dev/workflows/reviewed-build#enroll-rework-transition', recorded_at
FROM workflow_rework_enrollments;

CREATE TRIGGER workflow_attempt_pin_applications_guard BEFORE INSERT ON workflow_attempt_pin_applications
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_pin_applications
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND event_id = NEW.event_id
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_attempt_application_sources receipt
    JOIN workflow_attempts attempt ON attempt.task_id = receipt.task_id AND attempt.attempt = receipt.attempt
        AND attempt.digest = receipt.digest
    JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
    JOIN workflow_role_preview_packages package ON package.digest = pin.digest
    WHERE receipt.task_id = NEW.task_id AND receipt.attempt = NEW.attempt AND receipt.event_id = NEW.event_id
      AND receipt.transition = NEW.transition AND receipt.recorded_at = NEW.recorded_at AND receipt.to_state = pin.state
      AND package.version = '2.0.0-role-lease-preview.3'
      AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt application requires the exact newly applied receipt');
END;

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
      AND receipt.to_state = 'https://tixology.dev/workflows/reviewed-build#ontology-ready'
      AND receipt.role = 'https://tixology.dev/workflows/reviewed-build#builder'
      AND receipt.event_id = receipt.artifact_event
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
        AND lease.state = receipt.from_state AND (edge.rework = 0 OR (lease.version = '2.0.0-role-lease-preview.3' AND lease.attempt < 8))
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
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pin requires an exact transition receipt');
END;
DROP TRIGGER workflow_attempt_receipts_apply;
CREATE TRIGGER workflow_attempt_receipts_apply AFTER INSERT ON workflow_attempt_receipts
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow receipt did not advance exact pin') END;
    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    SELECT NEW.task_id, NEW.attempt, NEW.event_id, NEW.transition, NEW.recorded_at
    WHERE EXISTS (
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND version = '2.0.0-role-lease-preview.3'
    );
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND version = '2.0.0-role-lease-preview.3'
    ) AND changes() <> 1 THEN RAISE(ABORT, 'workflow receipt did not record exact pin application') END;
END;

DROP TRIGGER workflow_attempt_review_receipts_apply;
CREATE TRIGGER workflow_attempt_review_receipts_apply AFTER INSERT ON workflow_attempt_review_receipts
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow receipt did not advance exact pin') END;
    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    SELECT NEW.task_id, NEW.attempt, NEW.event_id, NEW.transition, NEW.recorded_at
    WHERE EXISTS (
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND version = '2.0.0-role-lease-preview.3'
    );
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND version = '2.0.0-role-lease-preview.3'
    ) AND changes() <> 1 THEN RAISE(ABORT, 'workflow receipt did not record exact pin application') END;
END;

CREATE TRIGGER workflow_rework_enrollments_apply AFTER INSERT ON workflow_rework_enrollments
BEGIN
    INSERT INTO workflow_attempts (task_id, attempt, digest, work_revision, enrollment_event, opened_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.digest, NEW.work_revision, NEW.event_id, NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow rework enrollment did not open exact next attempt') END;
    UPDATE task_workflow_pins SET state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment';
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow rework enrollment did not advance exact pin') END;
    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.event_id, 'https://tixology.dev/workflows/reviewed-build#enroll-rework-transition', NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow rework enrollment did not record exact pin application') END;
END;
CREATE TRIGGER workflow_rework_grant_bindings_no_update BEFORE UPDATE ON workflow_rework_grant_bindings
BEGIN
    SELECT RAISE(ABORT, 'workflow rework evidence is immutable');
END;

CREATE TRIGGER workflow_rework_grant_bindings_no_delete BEFORE DELETE ON workflow_rework_grant_bindings
BEGIN
    SELECT RAISE(ABORT, 'workflow rework evidence is immutable');
END;

CREATE TRIGGER workflow_rework_enrollments_no_update BEFORE UPDATE ON workflow_rework_enrollments
BEGIN
    SELECT RAISE(ABORT, 'workflow rework evidence is immutable');
END;

CREATE TRIGGER workflow_rework_enrollments_no_delete BEFORE DELETE ON workflow_rework_enrollments
BEGIN
    SELECT RAISE(ABORT, 'workflow rework evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_pin_applications_no_update BEFORE UPDATE ON workflow_attempt_pin_applications
BEGIN
    SELECT RAISE(ABORT, 'workflow rework evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_pin_applications_no_delete BEFORE DELETE ON workflow_attempt_pin_applications
BEGIN
    SELECT RAISE(ABORT, 'workflow rework evidence is immutable');
END;
