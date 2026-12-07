CREATE TABLE workflow_task_integration_targets (
    task_id TEXT NOT NULL PRIMARY KEY REFERENCES nodes(id),
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    provider TEXT NOT NULL CHECK (provider = 'github'),
    host TEXT NOT NULL CHECK (host = 'github.com'),
    repository_id TEXT NOT NULL CHECK (
        length(repository_id) BETWEEN 1 AND 20 AND repository_id GLOB '[1-9]*'
        AND repository_id NOT GLOB '*[^0-9]*'
        AND (length(repository_id) < 20 OR repository_id <= '18446744073709551615')
    ),
    repository_owner TEXT NOT NULL CHECK (
        length(repository_owner) BETWEEN 1 AND 100 AND repository_owner NOT GLOB '*[^a-z0-9-]*'
    ),
    repository_name TEXT NOT NULL CHECK (
        length(repository_name) BETWEEN 1 AND 100 AND repository_name NOT GLOB '*[^a-z0-9_.-]*'
        AND repository_name NOT IN ('.', '..')
    ),
    target_ref TEXT NOT NULL CHECK (
        length(CAST(target_ref AS BLOB)) BETWEEN 12 AND 1024 AND substr(target_ref, 1, 11) = 'refs/heads/'
    ),
    initial_enrollment_issuer TEXT,
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    UNIQUE (task_id, digest)
);

CREATE TABLE workflow_integration_authority (
    grant_id TEXT NOT NULL PRIMARY KEY REFERENCES grants(id),
    task_id TEXT NOT NULL REFERENCES workflow_task_integration_targets(task_id),
    kind TEXT NOT NULL CHECK (kind IN ('maintainer', 'integrator')),
    designated_by TEXT NOT NULL,
    event_id TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0)
);

CREATE TABLE workflow_attempt_integration_authorizations (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    digest TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    artifact_event TEXT NOT NULL,
    base TEXT NOT NULL,
    head TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    ontology_event TEXT NOT NULL,
    technical_event TEXT NOT NULL,
    repository_id TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    base_repository_id TEXT NOT NULL,
    head_repository_id TEXT NOT NULL,
    pull_request_id TEXT NOT NULL CHECK (
        length(pull_request_id) BETWEEN 1 AND 20 AND pull_request_id GLOB '[1-9]*'
        AND pull_request_id NOT GLOB '*[^0-9]*'
        AND (length(pull_request_id) < 20 OR pull_request_id <= '18446744073709551615')
    ),
    pull_request_number TEXT NOT NULL CHECK (
        length(pull_request_number) BETWEEN 1 AND 20 AND pull_request_number GLOB '[1-9]*'
        AND pull_request_number NOT GLOB '*[^0-9]*'
        AND (length(pull_request_number) < 20 OR pull_request_number <= '18446744073709551615')
    ),
    pull_state TEXT NOT NULL DEFAULT 'open' CHECK (pull_state = 'open'),
    pull_merged INTEGER NOT NULL DEFAULT 0 CHECK (pull_merged = 0),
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
    FOREIGN KEY (task_id, attempt, artifact_event)
        REFERENCES workflow_attempt_artifacts(task_id, attempt, event_id),
    FOREIGN KEY (task_id, attempt, ontology_event)
        REFERENCES workflow_attempt_review_receipts(task_id, attempt, event_id),
    FOREIGN KEY (task_id, attempt, technical_event)
        REFERENCES workflow_attempt_review_receipts(task_id, attempt, event_id),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_attempt_integration_claims (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    role TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation >= 1),
    digest TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    state TEXT NOT NULL,
    authorization_event TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_integration_authority(grant_id),
    authority_lineage TEXT NOT NULL,
    authority_expires_at INTEGER CHECK (authority_expires_at IS NULL OR typeof(authority_expires_at) = 'integer'),
    expires_at INTEGER NOT NULL CHECK (typeof(expires_at) = 'integer' AND expires_at > recorded_at),
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt, role, generation),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt, authorization_event)
        REFERENCES workflow_attempt_integration_authorizations(task_id, attempt, event_id),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_attempt_integration_receipts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    transition TEXT NOT NULL,
    digest TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    role TEXT NOT NULL,
    generation INTEGER NOT NULL,
    authorization_event TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_integration_authority(grant_id),
    authority_lineage TEXT NOT NULL,
    repository_id TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    base_repository_id TEXT NOT NULL,
    head_repository_id TEXT NOT NULL,
    pull_request_id TEXT NOT NULL,
    pull_request_number TEXT NOT NULL,
    pull_state TEXT NOT NULL DEFAULT 'closed' CHECK (pull_state = 'closed'),
    pull_merged INTEGER NOT NULL DEFAULT 1 CHECK (pull_merged = 1),
    pull_head TEXT NOT NULL,
    merge_commit TEXT NOT NULL CHECK (length(merge_commit) = 40 AND merge_commit NOT GLOB '*[^0-9a-f]*'),
    first_parent TEXT NOT NULL,
    second_parent TEXT NOT NULL,
    merge_parent_count INTEGER NOT NULL CHECK (merge_parent_count = 2),
    merge_tree TEXT NOT NULL CHECK (length(merge_tree) = 40 AND merge_tree NOT GLOB '*[^0-9a-f]*'),
    reviewed_head_tree TEXT NOT NULL CHECK (reviewed_head_tree = merge_tree),
    target_tip TEXT NOT NULL CHECK (length(target_tip) = 40 AND target_tip NOT GLOB '*[^0-9a-f]*'),
    target_contains_merge INTEGER NOT NULL CHECK (target_contains_merge = 1),
    report_merged_at INTEGER NOT NULL CHECK (
        typeof(report_merged_at) = 'integer' AND report_merged_at >= 0 AND report_merged_at % 1000000 = 0
    ),
    verification_method TEXT NOT NULL CHECK (verification_method = 'githubMergeCommitAttestation'),
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt),
    UNIQUE (task_id, attempt, event_id),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt, authorization_event)
        REFERENCES workflow_attempt_integration_authorizations(task_id, attempt, event_id),
    FOREIGN KEY (task_id, attempt, role, generation)
        REFERENCES workflow_attempt_integration_claims(task_id, attempt, role, generation)
);

CREATE INDEX workflow_task_integration_targets_event ON workflow_task_integration_targets(event_id);
CREATE INDEX workflow_integration_authority_event ON workflow_integration_authority(event_id);
CREATE INDEX workflow_integration_authority_task ON workflow_integration_authority(task_id, kind);
CREATE INDEX workflow_attempt_integration_authorizations_event ON workflow_attempt_integration_authorizations(event_id);
CREATE INDEX workflow_attempt_integration_claims_event ON workflow_attempt_integration_claims(event_id);
CREATE INDEX workflow_attempt_integration_receipts_event ON workflow_attempt_integration_receipts(event_id);

CREATE VIEW workflow_integration_operation_keys AS
SELECT task_id, actor, idempotency_key FROM workflow_attempt_integration_authorizations
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_integration_claims
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_integration_receipts;

DROP VIEW workflow_role_preview_packages;
CREATE VIEW workflow_role_preview_packages AS
SELECT digest, workflow_id, version,
       version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4') AS supports_review,
       version IN ('2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4') AS supports_rework,
       version = '2.0.0-role-lease-preview.4' AS supports_integration
FROM workflow_packages
WHERE workflow_id = 'https://tixology.dev/workflows/predetermined-tree' AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4');

DROP VIEW workflow_rework_authority;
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
WHERE package.supports_rework
  AND pin.state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
  AND rejection.to_state = pin.state
  AND rejection.transition IN ('https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition',
                               'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition')
  AND attempt.attempt < 8 AND enrollment.intake_event IS NOT NULL AND enrollment.acceptance_actor IS NOT NULL
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);

DROP TRIGGER task_handoffs_workflow_guard;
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
                WHERE pin.task_id = NEW.workflow_task_id AND package.supports_rework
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

DROP TRIGGER task_workflow_pins_review_activation_guard;
CREATE TRIGGER task_workflow_pins_review_activation_guard BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (
    SELECT 1 FROM workflow_role_preview_packages package
    WHERE package.digest = NEW.digest
      AND package.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
      AND package.supports_review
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
    SELECT 1 FROM workflow_role_preview_packages WHERE digest IN (NEW.old_digest, NEW.new_digest)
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
  AND (NOT package.supports_rework OR enrollment.intake_event IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);

DROP TRIGGER workflow_attempt_builder_evidence_guard;
CREATE TRIGGER workflow_attempt_builder_evidence_guard BEFORE INSERT ON workflow_attempt_builder_evidence
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_builder_evidence WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_builder_attempt_authority authority
    JOIN workflow_role_preview_packages package ON package.digest = authority.digest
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
      AND package.supports_review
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
    )
    OR NEW.bytes + COALESCE((
        SELECT SUM(bytes) FROM workflow_attempt_artifacts WHERE task_id = NEW.task_id
    ), 0) > 262144
)
BEGIN
    SELECT RAISE(ABORT, 'workflow replacement artifact requires current attempt and new head and patch within budget');
END;

DROP VIEW workflow_attempt_review_authority;
CREATE VIEW workflow_attempt_review_authority AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, stages.state,
       stages.role, package.version, package.supports_rework, attempt.enrollment_event,
       artifact.event_id AS artifact_event, artifact.base, artifact.head, artifact.sha256,
       previous.event_id AS ontology_event,
       COALESCE(previous.recorded_at, build.recorded_at) AS prior_recorded_at,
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
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND (stages.stage = 'ontology' OR previous.event_id IS NOT NULL)
  AND grant.recipient NOT IN (evidence.actor, evidence.acceptance_actor, evidence.enrollment_issuer)
  AND (previous.actor IS NULL OR grant.recipient <> previous.actor)
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt)
  AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient);

DROP VIEW workflow_current_review_lease;
CREATE VIEW workflow_current_review_lease AS
SELECT claim.*, authority.version, authority.supports_rework, authority.grant_expires_at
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
        AND (edge.rework = 0 OR (lease.supports_rework AND lease.attempt < 8))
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

DROP TRIGGER workflow_transition_receipts_rework_guard;
CREATE TRIGGER workflow_transition_receipts_rework_guard BEFORE INSERT ON workflow_transition_receipts
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.supports_rework
    )
    AND EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
)
OR EXISTS (
    SELECT 1 FROM workflow_rework_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (
    SELECT 1 FROM workflow_integration_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework event or operation key was already used');
END;

DROP TRIGGER workflow_role_lease_claims_rework_guard;
CREATE TRIGGER workflow_role_lease_claims_rework_guard BEFORE INSERT ON workflow_role_lease_claims
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.supports_rework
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
OR EXISTS (
    SELECT 1 FROM workflow_integration_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.holder AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow builder claim conflicts with the enrollment clock, event or operation key');
END;

DROP TRIGGER workflow_attempt_receipts_rework_guard;
CREATE TRIGGER workflow_attempt_receipts_rework_guard BEFORE INSERT ON workflow_attempt_receipts
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.supports_rework
    )
    AND EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
)
OR EXISTS (
    SELECT 1 FROM workflow_rework_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (
    SELECT 1 FROM workflow_integration_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework event or operation key was already used');
END;

DROP TRIGGER workflow_attempt_review_claims_rework_guard;
CREATE TRIGGER workflow_attempt_review_claims_rework_guard BEFORE INSERT ON workflow_attempt_review_claims
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.supports_rework
    )
    AND EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework event or operation key was already used');
END;

DROP TRIGGER workflow_attempt_review_receipts_rework_guard;
CREATE TRIGGER workflow_attempt_review_receipts_rework_guard BEFORE INSERT ON workflow_attempt_review_receipts
WHEN (
    EXISTS (
        SELECT 1 FROM workflow_role_preview_packages package
        WHERE package.digest = NEW.digest AND package.supports_rework
    )
    AND EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow rework event or operation key was already used');
END;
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
SELECT task_id, actor, idempotency_key FROM workflow_integration_operation_keys;

-- Keep each SELECT group within Workerd's compound SELECT limit.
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
);

CREATE TRIGGER workflow_task_integration_targets_guard BEFORE INSERT ON workflow_task_integration_targets
WHEN EXISTS (SELECT 1 FROM workflow_task_integration_targets WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM task_workflow_pins WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM workflow_phase_members WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM task_leases WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM nodes node JOIN workflow_role_preview_packages package ON package.digest = NEW.digest
    WHERE node.id = NEW.task_id AND substr(node.path, 1, 6) = '/task/' AND node.task_open = 1
      AND (node.accepted_at IS NULL OR node.accepted_implicitly = 1)
      AND package.supports_integration
      AND (SELECT digest FROM workflow_activations WHERE workflow_id = package.workflow_id
           ORDER BY generation DESC LIMIT 1) = package.digest
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration target requires exact fresh standalone preview admission');
END;

CREATE TRIGGER task_workflow_pins_integration_target_guard BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (
    SELECT 1 FROM workflow_role_preview_packages package WHERE digest = NEW.digest AND supports_integration
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_task_integration_targets target JOIN nodes node ON node.id = target.task_id
    WHERE target.task_id = NEW.task_id AND target.digest = NEW.digest
      AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'
      AND NEW.enrollment_issuer IS target.initial_enrollment_issuer
      AND node.accepted_by = target.actor AND node.accepted_at = target.recorded_at AND node.accepted_implicitly = 0
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration preview pin requires its exact target and acceptance');
END;

CREATE TRIGGER workflow_task_integration_targets_accept AFTER INSERT ON workflow_task_integration_targets
BEGIN
    UPDATE nodes SET accepted_at = NEW.recorded_at, accepted_by = NEW.actor, accepted_implicitly = 0
    WHERE id = NEW.task_id AND task_open = 1 AND (accepted_at IS NULL OR accepted_implicitly = 1);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow integration target did not accept exact task') END;
    INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer)
    VALUES (NEW.task_id, NEW.digest, 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review',
            NEW.initial_enrollment_issuer);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow integration target did not create exact pin') END;
    INSERT INTO task_queue_dirty (task_id) VALUES (NEW.task_id) ON CONFLICT DO NOTHING;
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM task_queue_dirty WHERE task_id = NEW.task_id
    ) THEN RAISE(ABORT, 'workflow integration target did not record acceptance') END;
END;

CREATE TRIGGER workflow_phase_members_integration_guard BEFORE INSERT ON workflow_phase_members
WHEN EXISTS (SELECT 1 FROM workflow_task_integration_targets WHERE task_id = NEW.task_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration preview requires a standalone task');
END;

CREATE TRIGGER workflow_phase_members_integration_update_guard BEFORE UPDATE OF task_id ON workflow_phase_members
WHEN EXISTS (SELECT 1 FROM workflow_task_integration_targets WHERE task_id = NEW.task_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration preview requires a standalone task');
END;

CREATE TRIGGER workflow_integration_authority_guard BEFORE INSERT ON workflow_integration_authority
WHEN EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_review_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_task_integration_targets target
    JOIN task_workflow_pins pin ON pin.task_id = target.task_id AND pin.digest = target.digest
    JOIN nodes node ON node.id = pin.task_id
    JOIN grants grant ON grant.id = NEW.grant_id
    WHERE target.task_id = NEW.task_id AND node.task_open = 1 AND target.recorded_at <= NEW.recorded_at
      AND grant.tree = 'task' AND grant.branch = node.path AND grant.actions IN (32,33) AND grant.revoked_at IS NULL
      AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration designation requires a fresh task-scoped approval grant');
END;

CREATE TRIGGER workflow_review_authority_integration_guard BEFORE INSERT ON workflow_review_authority
WHEN EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration grant cannot also designate a reviewer');
END;

CREATE TRIGGER workflow_review_authority_integration_update_guard BEFORE UPDATE OF grant_id ON workflow_review_authority
WHEN EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration grant cannot also designate a reviewer');
END;

CREATE VIEW workflow_current_integration_context AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, pin.state, node.path,
       attempt.enrollment_event, artifact.event_id AS artifact_event, artifact.base, artifact.head, artifact.sha256,
       snapshot.actor AS builder, snapshot.authority_lineage AS builder_lineage,
       snapshot.enrollment_issuer, snapshot.acceptance_actor, intake.actor AS intake_actor, intake.authority_lineage AS intake_lineage,
       ontology.event_id AS ontology_event, ontology.actor AS ontology_actor, ontology.authority_lineage AS ontology_lineage,
       technical.event_id AS technical_event, technical.actor AS technical_actor,
       technical.authority_lineage AS technical_lineage, technical.recorded_at AS technical_recorded_at,
       target.provider, target.host, target.repository_id, target.repository_owner, target.repository_name, target.target_ref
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
WHERE pin.state = 'https://tixology.dev/workflows/reviewed-build#integration-ready'
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);

-- Each host checks full live lineages. SQL checks the exact designated leaf.
CREATE VIEW workflow_integration_designated_grants AS
SELECT designation.task_id, designation.kind, designation.grant_id, designation.recorded_at,
       grant.recipient AS actor, grant.branch, grant.expires_at AS grant_expires_at
FROM workflow_integration_authority designation JOIN grants grant ON grant.id = designation.grant_id
WHERE grant.tree = 'task' AND grant.actions IN (32,33) AND grant.revoked_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient);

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
    SELECT 1 FROM workflow_current_integration_context context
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
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration authorization needs exact current review and maintainer authority');
END;

CREATE VIEW workflow_current_integrator_authority AS
SELECT context.task_id, context.attempt, context.digest, context.work_revision, context.state,
       context.base, context.head, context.repository_id, context.target_ref,
       authorization.event_id AS authorization_event, authorization.recorded_at AS authorized_at,
       authorization.pull_request_id, authorization.pull_request_number,
       maintainer.grant_expires_at AS maintainer_expires_at,
       integrator.grant_id, integrator.actor, integrator.grant_expires_at, integrator.recorded_at AS designated_at
FROM workflow_current_integration_context context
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
                               context.ontology_actor, context.technical_actor, authorization.actor);

CREATE TRIGGER workflow_attempt_integration_claims_guard BEFORE INSERT ON workflow_attempt_integration_claims
WHEN NEW.role <> 'https://tixology.dev/workflows/reviewed-build#integrator'
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_integrator_authority authority
    WHERE authority.task_id = NEW.task_id AND authority.attempt = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.state = NEW.state AND authority.authorization_event = NEW.authorization_event
      AND authority.actor = NEW.actor AND authority.grant_id = NEW.grant_id
      AND authority.authorized_at <= NEW.recorded_at AND authority.designated_at <= NEW.recorded_at
      AND (authority.maintainer_expires_at IS NULL OR NEW.recorded_at / 1000000 < authority.maintainer_expires_at)
      AND (authority.grant_expires_at IS NULL OR NEW.authority_expires_at <= authority.grant_expires_at)
      AND (NEW.authority_expires_at IS NULL OR (NEW.expires_at - 1) / 1000000 < NEW.authority_expires_at)
      AND (NEW.expires_at - NEW.recorded_at BETWEEN 1000000 AND 300000000
           OR (NEW.expires_at - NEW.recorded_at BETWEEN 1 AND 999999 AND NEW.expires_at % 1000000 = 0
               AND NEW.expires_at / 1000000 = NEW.authority_expires_at))
)
OR NEW.generation - 1 <> COALESCE((
    SELECT MAX(generation) FROM workflow_attempt_integration_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
), 0)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_integration_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
      AND generation = NEW.generation - 1 AND expires_at > NEW.recorded_at
)
OR EXISTS (SELECT 1 FROM workflow_attempt_integration_receipts WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration lease conflicts with current authority, generation or operation key');
END;

CREATE VIEW workflow_current_integration_lease AS
SELECT claim.*, authority.repository_id, authority.target_ref, authority.base, authority.head,
       authority.pull_request_id, authority.pull_request_number, authority.authorized_at,
       authority.maintainer_expires_at, authority.grant_expires_at
FROM workflow_attempt_integration_claims claim
JOIN workflow_current_integrator_authority authority ON authority.task_id = claim.task_id AND authority.attempt = claim.attempt
    AND authority.digest = claim.digest AND authority.work_revision = claim.work_revision AND authority.state = claim.state
    AND authority.authorization_event = claim.authorization_event AND authority.actor = claim.actor
    AND authority.grant_id = claim.grant_id
WHERE claim.generation = (
    SELECT MAX(generation) FROM workflow_attempt_integration_claims
    WHERE task_id = claim.task_id AND attempt = claim.attempt AND role = claim.role
);

CREATE TRIGGER workflow_attempt_integration_receipts_guard BEFORE INSERT ON workflow_attempt_integration_receipts
WHEN NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
OR NEW.role <> 'https://tixology.dev/workflows/reviewed-build#integrator'
OR NEW.to_state <> 'https://tixology.dev/workflows/reviewed-build#closeout-ready'
OR EXISTS (SELECT 1 FROM workflow_attempt_integration_receipts WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_current_integration_lease lease
    WHERE lease.task_id = NEW.task_id AND lease.attempt = NEW.attempt
      AND lease.digest = NEW.digest AND lease.work_revision = NEW.work_revision AND lease.state = NEW.from_state
      AND lease.role = NEW.role AND lease.generation = NEW.generation AND lease.authorization_event = NEW.authorization_event
      AND lease.actor = NEW.actor AND lease.grant_id = NEW.grant_id AND lease.authority_lineage = NEW.authority_lineage
      AND lease.repository_id = NEW.repository_id AND lease.target_ref = NEW.target_ref
      AND lease.repository_id = NEW.base_repository_id AND lease.repository_id = NEW.head_repository_id
      AND lease.pull_request_id = NEW.pull_request_id AND lease.pull_request_number = NEW.pull_request_number
      AND lease.head = NEW.pull_head AND lease.base = NEW.first_parent AND lease.head = NEW.second_parent
      AND NEW.merge_commit NOT IN (lease.base, lease.head)
      AND lease.authorized_at < NEW.report_merged_at AND NEW.report_merged_at <= NEW.recorded_at
      AND lease.recorded_at <= NEW.recorded_at AND lease.expires_at > NEW.recorded_at
      AND (lease.maintainer_expires_at IS NULL OR NEW.recorded_at / 1000000 < lease.maintainer_expires_at)
      AND (lease.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < lease.grant_expires_at)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow integration proof requires exact current authorization, lease and merge');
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
FROM workflow_attempt_integration_receipts;

DROP TRIGGER workflow_attempt_pin_applications_guard;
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
      AND package.supports_rework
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
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_rework
    );
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_rework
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
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_rework
    );
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_rework
    ) AND changes() <> 1 THEN RAISE(ABORT, 'workflow receipt did not record exact pin application') END;
END;

CREATE TRIGGER workflow_attempt_integration_receipts_apply AFTER INSERT ON workflow_attempt_integration_receipts
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow integration receipt did not advance exact pin') END;
    INSERT INTO workflow_attempt_pin_applications (task_id, attempt, event_id, transition, recorded_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.event_id, NEW.transition, NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow integration receipt did not record exact application') END;
END;

CREATE TRIGGER workflow_task_integration_targets_no_update BEFORE UPDATE ON workflow_task_integration_targets
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;

CREATE TRIGGER workflow_task_integration_targets_no_delete BEFORE DELETE ON workflow_task_integration_targets
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;

CREATE TRIGGER workflow_integration_authority_no_update BEFORE UPDATE ON workflow_integration_authority
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;

CREATE TRIGGER workflow_integration_authority_no_delete BEFORE DELETE ON workflow_integration_authority
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_integration_authorizations_no_update BEFORE UPDATE ON workflow_attempt_integration_authorizations
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_integration_authorizations_no_delete BEFORE DELETE ON workflow_attempt_integration_authorizations
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_integration_claims_no_update BEFORE UPDATE ON workflow_attempt_integration_claims
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_integration_claims_no_delete BEFORE DELETE ON workflow_attempt_integration_claims
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_integration_receipts_no_update BEFORE UPDATE ON workflow_attempt_integration_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_integration_receipts_no_delete BEFORE DELETE ON workflow_attempt_integration_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow integration evidence is immutable');
END;
