CREATE TABLE workflow_attempt_builder_evidence (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    event_id TEXT NOT NULL,
    enrollment_event TEXT NOT NULL,
    intake_event TEXT NOT NULL,
    acceptance_actor TEXT NOT NULL,
    enrollment_issuer TEXT NOT NULL,
    authority_lineage TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt),
    FOREIGN KEY (task_id, attempt, event_id)
        REFERENCES workflow_attempt_artifacts(task_id, attempt, event_id),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_attempt_review_claims (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    role TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 1),
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    state TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL,
    authority_expires_at INTEGER CHECK (authority_expires_at IS NULL OR typeof(authority_expires_at) = 'integer'),
    expires_at INTEGER NOT NULL CHECK (typeof(expires_at) = 'integer' AND expires_at > recorded_at),
    enrollment_event TEXT NOT NULL,
    artifact_event TEXT NOT NULL,
    base TEXT NOT NULL,
    head TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    ontology_event TEXT,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt, role, generation),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt) REFERENCES workflow_attempts(task_id, attempt),
    FOREIGN KEY (task_id, attempt, artifact_event)
        REFERENCES workflow_attempt_artifacts(task_id, attempt, event_id),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_attempt_review_receipts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    transition TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    role TEXT NOT NULL,
    generation INTEGER NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL,
    enrollment_event TEXT NOT NULL,
    artifact_event TEXT NOT NULL,
    base TEXT NOT NULL,
    head TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    ontology_event TEXT,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    verification TEXT NOT NULL CHECK (verification = 'localGitDiff'),
    findings TEXT NOT NULL CHECK (length(CAST(findings AS BLOB)) BETWEEN 1 AND 4096),
    evidence_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt, transition),
    UNIQUE (task_id, actor, idempotency_key),
    UNIQUE (task_id, attempt, event_id),
    FOREIGN KEY (task_id, attempt, role, generation)
        REFERENCES workflow_attempt_review_claims(task_id, attempt, role, generation),
    FOREIGN KEY (task_id, attempt, artifact_event)
        REFERENCES workflow_attempt_artifacts(task_id, attempt, event_id),
    FOREIGN KEY (task_id, attempt, ontology_event)
        REFERENCES workflow_attempt_review_receipts(task_id, attempt, event_id)
);

-- Registration and signature checks remain in the host. A fresh preview.2
-- pin also requires its exact stored digest at the current activation head.
CREATE TRIGGER task_workflow_pins_review_activation_guard BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (
    SELECT 1 FROM workflow_packages package
    WHERE package.digest = NEW.digest
      AND package.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
      AND package.version = '2.0.0-role-lease-preview.2'
)
AND (
    SELECT activation.digest FROM workflow_activations activation
    WHERE activation.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
    ORDER BY activation.generation DESC LIMIT 1
) IS NOT NEW.digest
BEGIN
    SELECT RAISE(ABORT, 'workflow review preview requires current activation');
END;

DROP TRIGGER workflow_attempts_guard;
CREATE TRIGGER workflow_attempts_guard BEFORE INSERT ON workflow_attempts
WHEN NEW.attempt <> 1
OR EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = NEW.task_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN workflow_packages package ON package.digest = pin.digest
    JOIN workflow_transition_receipts enrollment ON enrollment.task_id = pin.task_id
    JOIN nodes node ON node.id = pin.task_id
    LEFT JOIN task_work_state work ON work.task_id = pin.task_id
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest
      AND package.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
      AND package.version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2')
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
      AND enrollment.digest = NEW.digest AND enrollment.event_id = NEW.enrollment_event
      AND enrollment.work_revision = NEW.work_revision
      AND enrollment.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
      AND enrollment.from_state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
      AND enrollment.to_state = pin.state
      AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
      AND COALESCE(work.effective_revision, node.version) = NEW.work_revision
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt requires the first preview enrollment');
END;

DROP VIEW workflow_builder_attempt_authority;
CREATE VIEW workflow_builder_attempt_authority AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, pin.state,
       grant.id AS grant_id, grant.recipient AS holder, grant.expires_at AS grant_expires_at
FROM workflow_attempts attempt
JOIN workflow_packages package ON package.digest = attempt.digest
    AND package.workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
    AND package.version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2')
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN nodes node ON node.id = pin.task_id
LEFT JOIN task_work_state work ON work.task_id = pin.task_id
JOIN workflow_transition_receipts enrollment ON enrollment.task_id = attempt.task_id
    AND enrollment.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
    AND enrollment.event_id = attempt.enrollment_event
JOIN workflow_enrollment_grants binding ON binding.grant_id = enrollment.authority_grant
    AND binding.task_id = attempt.task_id AND binding.digest = attempt.digest
    AND binding.work_revision = attempt.work_revision
JOIN grants grant ON grant.id = binding.grant_id AND grant.recipient = enrollment.actor
    AND grant.issuer = pin.enrollment_issuer AND grant.tree = 'task' AND grant.branch = node.path
    AND grant.actions = 4 AND grant.delegable = 0 AND grant.revoked_at IS NULL
WHERE pin.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision;

DROP TRIGGER workflow_pin_migrations_attempt_guard;
CREATE TRIGGER workflow_pin_migrations_attempt_guard BEFORE INSERT ON workflow_pin_migrations
WHEN EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = NEW.task_id)
OR EXISTS (
    SELECT 1 FROM workflow_packages
    WHERE digest IN (NEW.old_digest, NEW.new_digest)
      AND workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
      AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2')
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pins do not support migration');
END;

CREATE TRIGGER workflow_attempt_builder_evidence_guard BEFORE INSERT ON workflow_attempt_builder_evidence
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_builder_evidence WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_builder_attempt_authority authority
    JOIN workflow_packages package ON package.digest = authority.digest
    JOIN workflow_attempts attempt ON attempt.task_id = authority.task_id AND attempt.attempt = authority.attempt
    JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
    JOIN workflow_transition_receipts enrollment ON enrollment.task_id = attempt.task_id
        AND enrollment.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
        AND enrollment.event_id = attempt.enrollment_event
    JOIN workflow_transition_receipts intake ON intake.task_id = attempt.task_id
        AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
        AND intake.event_id = json_extract(enrollment.evidence, '$.intake_event_id')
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
      AND package.version = '2.0.0-role-lease-preview.2'
      AND enrollment.event_id = NEW.enrollment_event
      AND enrollment.digest = NEW.digest AND enrollment.work_revision = NEW.work_revision
      AND json_extract(enrollment.evidence, '$.issuer') = NEW.enrollment_issuer
      AND pin.enrollment_issuer = NEW.enrollment_issuer
      AND intake.event_id = NEW.intake_event AND intake.acceptance_actor = NEW.acceptance_actor
      AND intake.digest = NEW.digest AND intake.work_revision = NEW.work_revision
      AND intake.to_state = enrollment.from_state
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

CREATE TRIGGER workflow_attempt_builder_evidence_no_update BEFORE UPDATE ON workflow_attempt_builder_evidence
BEGIN
    SELECT RAISE(ABORT, 'workflow builder evidence is immutable');
END;

CREATE TRIGGER workflow_attempt_builder_evidence_no_delete BEFORE DELETE ON workflow_attempt_builder_evidence
BEGIN
    SELECT RAISE(ABORT, 'workflow builder evidence is immutable');
END;

DROP TRIGGER workflow_attempt_receipts_guard;
CREATE TRIGGER workflow_attempt_receipts_guard BEFORE INSERT ON workflow_attempt_receipts
WHEN NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#submit-transition'
  OR NEW.to_state <> 'https://tixology.dev/workflows/reviewed-build#ontology-ready'
  OR NEW.role <> 'https://tixology.dev/workflows/reviewed-build#builder'
  OR NEW.artifact_event <> NEW.event_id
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

CREATE VIEW workflow_attempt_review_edges (stage, role, state, transition, to_state) AS
SELECT 'ontology',
       'https://tixology.dev/workflows/reviewed-build#ontology-reviewer',
       'https://tixology.dev/workflows/reviewed-build#ontology-ready',
       'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition',
       'https://tixology.dev/workflows/reviewed-build#technical-review-ready'
UNION ALL
SELECT 'technical',
       'https://tixology.dev/workflows/reviewed-build#technical-reviewer',
       'https://tixology.dev/workflows/reviewed-build#technical-review-ready',
       'https://tixology.dev/workflows/reviewed-build#approve-technical-transition',
       'https://tixology.dev/workflows/reviewed-build#integration-ready';

-- Review rights are current. Builder and prior reviewer evidence is historical.
CREATE VIEW workflow_attempt_review_authority AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, stages.state,
       stages.role, stages.transition, stages.to_state, attempt.enrollment_event,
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
JOIN workflow_attempt_review_edges stages ON stages.state = pin.state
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
  AND package.version = '2.0.0-role-lease-preview.2'
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND (stages.stage = 'ontology' OR previous.event_id IS NOT NULL)
  AND grant.recipient NOT IN (evidence.actor, evidence.acceptance_actor, evidence.enrollment_issuer)
  AND (previous.actor IS NULL OR grant.recipient <> previous.actor)
  AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient);

CREATE VIEW workflow_current_review_lease AS
SELECT claim.*, authority.transition, authority.to_state, authority.grant_expires_at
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

CREATE VIEW workflow_attempt_review_keys AS
SELECT task_id, actor, idempotency_key FROM workflow_attempt_review_claims
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_review_receipts;

CREATE VIEW workflow_attempt_operation_keys AS
SELECT task_id, actor, idempotency_key FROM workflow_transition_receipts
UNION ALL
SELECT task_id, holder, idempotency_key FROM workflow_role_lease_claims
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_receipts
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_review_keys;

CREATE TRIGGER workflow_attempt_review_claims_guard BEFORE INSERT ON workflow_attempt_review_claims
WHEN NOT EXISTS (
    SELECT 1 FROM workflow_attempt_review_authority authority
    WHERE authority.task_id = NEW.task_id AND authority.attempt = NEW.attempt
      AND authority.role = NEW.role AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.state = NEW.state AND authority.actor = NEW.actor AND authority.grant_id = NEW.grant_id
      AND authority.enrollment_event = NEW.enrollment_event AND authority.artifact_event = NEW.artifact_event
      AND authority.base = NEW.base AND authority.head = NEW.head AND authority.sha256 = NEW.sha256
      AND authority.ontology_event IS NEW.ontology_event AND authority.prior_recorded_at <= NEW.recorded_at
      AND (authority.grant_expires_at IS NULL OR NEW.authority_expires_at <= authority.grant_expires_at)
      -- Grant deadlines are in seconds. Divide the microsecond deadline to avoid overflow.
      AND (NEW.authority_expires_at IS NULL OR (NEW.expires_at - 1) / 1000000 < NEW.authority_expires_at)
      AND (NEW.expires_at - NEW.recorded_at BETWEEN 1000000 AND 300000000
           OR (NEW.expires_at - NEW.recorded_at BETWEEN 1 AND 999999 AND NEW.expires_at % 1000000 = 0
               AND NEW.expires_at / 1000000 = NEW.authority_expires_at))
)
OR NEW.generation - 1 <> COALESCE((
    SELECT MAX(generation) FROM workflow_attempt_review_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
), 0)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_review_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
      AND generation = NEW.generation - 1 AND expires_at > NEW.recorded_at
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_review_receipts
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow review lease conflicts with authority, evidence, generation or operation key');
END;

CREATE TRIGGER workflow_attempt_review_receipts_guard BEFORE INSERT ON workflow_attempt_review_receipts
WHEN NOT EXISTS (
    SELECT 1 FROM workflow_current_review_lease lease
    WHERE lease.task_id = NEW.task_id AND lease.attempt = NEW.attempt
      AND lease.role = NEW.role AND lease.generation = NEW.generation
      AND lease.actor = NEW.actor AND lease.grant_id = NEW.grant_id AND lease.authority_lineage = NEW.authority_lineage
      AND lease.digest = NEW.digest AND lease.work_revision = NEW.work_revision
      AND lease.transition = NEW.transition AND lease.state = NEW.from_state AND lease.to_state = NEW.to_state
      AND lease.enrollment_event = NEW.enrollment_event AND lease.artifact_event = NEW.artifact_event
      AND lease.base = NEW.base AND lease.head = NEW.head AND lease.sha256 = NEW.sha256
      AND lease.ontology_event IS NEW.ontology_event
      AND lease.recorded_at <= NEW.recorded_at AND lease.expires_at > NEW.recorded_at
      AND (lease.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < lease.grant_expires_at)
)
OR NEW.event_id IN (NEW.enrollment_event, NEW.artifact_event)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_review_receipts
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND (transition = NEW.transition OR event_id = NEW.event_id)
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow review receipt conflicts with authority, evidence, lease or operation key');
END;

-- The insert guards also fence REPLACE when SQLite does not run its DELETE triggers.
CREATE TRIGGER workflow_attempt_review_claims_no_update BEFORE UPDATE ON workflow_attempt_review_claims
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt review claims are immutable');
END;

CREATE TRIGGER workflow_attempt_review_claims_no_delete BEFORE DELETE ON workflow_attempt_review_claims
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt review claims are immutable');
END;

CREATE TRIGGER workflow_attempt_review_receipts_no_update BEFORE UPDATE ON workflow_attempt_review_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt review receipts are immutable');
END;

CREATE TRIGGER workflow_attempt_review_receipts_no_delete BEFORE DELETE ON workflow_attempt_review_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt review receipts are immutable');
END;

CREATE TRIGGER workflow_transition_receipts_review_key_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_review_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow review operation key was already used');
END;

CREATE TRIGGER workflow_role_lease_claims_review_key_guard BEFORE INSERT ON workflow_role_lease_claims
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_review_keys
    WHERE task_id = NEW.task_id AND actor = NEW.holder AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow review operation key was already used');
END;

CREATE TRIGGER workflow_attempt_receipts_review_key_guard BEFORE INSERT ON workflow_attempt_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_review_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow review operation key was already used');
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
      AND lease.recorded_at <= receipt.recorded_at AND lease.expires_at > receipt.recorded_at
      AND lease.generation = (
          SELECT MAX(generation) FROM workflow_role_lease_claims
          WHERE task_id = receipt.task_id AND attempt = receipt.attempt AND role = receipt.role
      )
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_attempt_review_receipts receipt
    JOIN workflow_current_review_lease lease ON lease.task_id = receipt.task_id AND lease.attempt = receipt.attempt
        AND lease.role = receipt.role AND lease.generation = receipt.generation
        AND lease.actor = receipt.actor AND lease.grant_id = receipt.grant_id
        AND lease.authority_lineage = receipt.authority_lineage
        AND lease.digest = receipt.digest AND lease.work_revision = receipt.work_revision
        AND lease.transition = receipt.transition AND lease.state = receipt.from_state AND lease.to_state = receipt.to_state
        AND lease.enrollment_event = receipt.enrollment_event AND lease.artifact_event = receipt.artifact_event
        AND lease.base = receipt.base AND lease.head = receipt.head AND lease.sha256 = receipt.sha256
        AND lease.ontology_event IS receipt.ontology_event
    WHERE receipt.task_id = OLD.task_id AND receipt.digest = OLD.digest
      AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
      AND lease.recorded_at <= receipt.recorded_at AND lease.expires_at > receipt.recorded_at
      AND (lease.grant_expires_at IS NULL OR receipt.recorded_at / 1000000 < lease.grant_expires_at)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pin requires an exact transition receipt');
END;

CREATE TRIGGER workflow_attempt_review_receipts_apply AFTER INSERT ON workflow_attempt_review_receipts
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state WHERE task_id = NEW.task_id;
END;
