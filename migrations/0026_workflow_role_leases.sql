CREATE TABLE workflow_attempts (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    enrollment_event TEXT NOT NULL,
    opened_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt)
);

CREATE TABLE workflow_role_lease_claims (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    role TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 1),
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    state TEXT NOT NULL,
    holder TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    expires_at INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt, role, generation),
    UNIQUE (task_id, holder, idempotency_key),
    FOREIGN KEY (task_id, attempt) REFERENCES workflow_attempts(task_id, attempt),
    CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    CHECK (typeof(expires_at) = 'integer' AND expires_at > recorded_at)
);

CREATE TABLE workflow_attempt_artifacts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    base TEXT NOT NULL CHECK (length(base) IN (40, 64) AND base NOT GLOB '*[^0-9a-f]*'),
    head TEXT NOT NULL CHECK (length(head) = length(base) AND head NOT GLOB '*[^0-9a-f]*' AND head <> base),
    bytes INTEGER NOT NULL CHECK (bytes BETWEEN 1 AND 32768),
    patch TEXT NOT NULL CHECK (length(CAST(patch AS BLOB)) = bytes),
    PRIMARY KEY (task_id, attempt),
    UNIQUE (task_id, attempt, event_id),
    FOREIGN KEY (task_id, attempt) REFERENCES workflow_attempts(task_id, attempt)
);

CREATE TABLE workflow_attempt_receipts (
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
    event_id TEXT NOT NULL,
    artifact_event TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt, transition),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt) REFERENCES workflow_attempts(task_id, attempt),
    FOREIGN KEY (task_id, attempt, role, generation)
        REFERENCES workflow_role_lease_claims(task_id, attempt, role, generation),
    FOREIGN KEY (task_id, attempt, artifact_event)
        REFERENCES workflow_attempt_artifacts(task_id, attempt, event_id)
);

-- INSERT guards also reject REPLACE, which can bypass DELETE triggers.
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
      AND package.version = '2.0.0-role-lease-preview.1'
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

CREATE TRIGGER workflow_attempts_no_update BEFORE UPDATE ON workflow_attempts
BEGIN
    SELECT RAISE(ABORT, 'workflow attempts are immutable');
END;

CREATE TRIGGER workflow_attempts_no_delete BEFORE DELETE ON workflow_attempts
BEGIN
    SELECT RAISE(ABORT, 'workflow attempts are immutable');
END;

-- The host checks the full grant lineage. SQL checks the exact enrolled leaf.
CREATE VIEW workflow_builder_attempt_authority AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, pin.state,
       grant.id AS grant_id, grant.recipient AS holder, grant.expires_at AS grant_expires_at
FROM workflow_attempts attempt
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

CREATE TRIGGER workflow_role_lease_claims_guard BEFORE INSERT ON workflow_role_lease_claims
WHEN NEW.role <> 'https://tixology.dev/workflows/reviewed-build#builder'
OR NOT EXISTS (
    SELECT 1 FROM workflow_builder_attempt_authority authority
    WHERE authority.task_id = NEW.task_id AND authority.attempt = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.state = NEW.state AND authority.holder = NEW.holder AND authority.grant_id = NEW.grant_id
      -- Grant deadlines are in seconds. Divide the microsecond deadline to avoid overflow.
      AND (authority.grant_expires_at IS NULL OR (NEW.expires_at - 1) / 1000000 < authority.grant_expires_at)
      AND (NEW.expires_at - NEW.recorded_at BETWEEN 1000000 AND 300000000
           OR (NEW.expires_at - NEW.recorded_at BETWEEN 1 AND 999999
               AND NEW.expires_at % 1000000 = 0 AND NEW.expires_at / 1000000 = authority.grant_expires_at))
)
OR NEW.generation - 1 <> COALESCE((
    SELECT MAX(generation) FROM workflow_role_lease_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
), 0)
OR EXISTS (
    SELECT 1 FROM workflow_role_lease_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
      AND generation = NEW.generation - 1 AND expires_at > NEW.recorded_at
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_receipts WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
OR EXISTS (
    SELECT 1 FROM workflow_role_lease_claims
    WHERE task_id = NEW.task_id AND holder = NEW.holder AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.holder AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.holder AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow lease claim conflicts with current authority, generation or prior operation');
END;

CREATE TRIGGER workflow_role_lease_claims_no_update BEFORE UPDATE ON workflow_role_lease_claims
BEGIN
    SELECT RAISE(ABORT, 'workflow lease claims are immutable');
END;

CREATE TRIGGER workflow_role_lease_claims_no_delete BEFORE DELETE ON workflow_role_lease_claims
BEGIN
    SELECT RAISE(ABORT, 'workflow lease claims are immutable');
END;

CREATE TRIGGER workflow_attempt_artifacts_no_replace BEFORE INSERT ON workflow_attempt_artifacts
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_artifacts WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt artifacts are immutable');
END;

CREATE TRIGGER workflow_attempt_artifacts_no_update BEFORE UPDATE ON workflow_attempt_artifacts
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt artifacts are immutable');
END;

CREATE TRIGGER workflow_attempt_artifacts_no_delete BEFORE DELETE ON workflow_attempt_artifacts
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt artifacts are immutable');
END;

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

CREATE TRIGGER workflow_attempt_receipts_no_update BEFORE UPDATE ON workflow_attempt_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt receipts are immutable');
END;

CREATE TRIGGER workflow_attempt_receipts_no_delete BEFORE DELETE ON workflow_attempt_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt receipts are immutable');
END;

-- Only the receipt insert can advance the pin. The preview has no return edge.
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
      AND receipt.event_id = receipt.artifact_event
      AND lease.recorded_at <= receipt.recorded_at AND lease.expires_at > receipt.recorded_at
      AND lease.generation = (
          SELECT MAX(generation) FROM workflow_role_lease_claims
          WHERE task_id = receipt.task_id AND attempt = receipt.attempt AND role = receipt.role
      )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pin requires an exact transition receipt');
END;

CREATE TRIGGER workflow_attempt_receipts_apply AFTER INSERT ON workflow_attempt_receipts
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state WHERE task_id = NEW.task_id;
END;

CREATE TRIGGER workflow_transition_receipts_attempt_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = NEW.task_id)
OR EXISTS (
    SELECT 1 FROM workflow_role_lease_claims
    WHERE task_id = NEW.task_id AND holder = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt requires its own transition receipts');
END;

CREATE TRIGGER workflow_pin_migrations_attempt_guard BEFORE INSERT ON workflow_pin_migrations
WHEN EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = NEW.task_id)
OR EXISTS (
    SELECT 1 FROM workflow_packages
    WHERE digest IN (NEW.old_digest, NEW.new_digest)
      AND workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
      AND version = '2.0.0-role-lease-preview.1'
)
BEGIN
    SELECT RAISE(ABORT, 'workflow attempt pins do not support migration');
END;
