DROP VIEW workflow_role_preview_packages;
CREATE VIEW workflow_role_preview_packages AS
SELECT digest, workflow_id, version,
       version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3',
                   '2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.5') AS supports_review,
       version IN ('2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                   '2.0.0-role-lease-preview.5') AS supports_rework,
       version = '2.0.0-role-lease-preview.4' AS supports_integration,
       version = '2.0.0-role-lease-preview.5' AS supports_hold
FROM workflow_packages
WHERE workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
  AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2',
                  '2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.5');

CREATE TABLE workflow_hold_authority (
    grant_id TEXT NOT NULL PRIMARY KEY REFERENCES grants(id),
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    designated_by TEXT NOT NULL,
    event_id TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0)
);

CREATE TABLE workflow_attempt_holds (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    hold_sequence INTEGER NOT NULL CHECK (typeof(hold_sequence) = 'integer' AND hold_sequence > 0),
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    enrollment_event TEXT NOT NULL,
    role TEXT NOT NULL,
    observed_generation INTEGER NOT NULL CHECK (typeof(observed_generation) = 'integer' AND observed_generation >= 0),
    active_generation INTEGER,
    deadline_micros INTEGER,
    reason TEXT NOT NULL CHECK (length(CAST(reason AS BLOB)) BETWEEN 1 AND 1024),
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_hold_authority(grant_id),
    authority_lineage TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt, hold_sequence),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt) REFERENCES workflow_attempts(task_id, attempt),
    FOREIGN KEY (task_id, attempt, role, active_generation)
        REFERENCES workflow_role_lease_claims(task_id, attempt, role, generation),
    CHECK (CASE WHEN active_generation IS NULL THEN deadline_micros IS NULL ELSE
        active_generation = observed_generation AND active_generation > 0
        AND typeof(deadline_micros) = 'integer' AND deadline_micros > recorded_at END),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_attempt_hold_checkpoints (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    hold_sequence INTEGER NOT NULL,
    role TEXT NOT NULL,
    lease_generation INTEGER NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('patch', 'no_progress')),
    base TEXT,
    head TEXT,
    sha256 TEXT,
    bytes INTEGER,
    patch TEXT,
    checkpoint_digest TEXT NOT NULL CHECK (
        length(checkpoint_digest) = 64 AND checkpoint_digest NOT GLOB '*[^0-9a-f]*'
    ),
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt, hold_sequence),
    UNIQUE (task_id, attempt, hold_sequence, event_id),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt, hold_sequence)
        REFERENCES workflow_attempt_holds(task_id, attempt, hold_sequence),
    FOREIGN KEY (task_id, attempt, role, lease_generation)
        REFERENCES workflow_role_lease_claims(task_id, attempt, role, generation),
    CHECK (CASE WHEN kind = 'patch' THEN
        base IS NOT NULL AND head IS NOT NULL AND sha256 IS NOT NULL AND patch IS NOT NULL
        AND length(base) IN (40, 64) AND length(head) = length(base) AND head <> base
        AND base NOT GLOB '*[^0-9a-f]*' AND head NOT GLOB '*[^0-9a-f]*'
        AND length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'
        AND bytes IS NOT NULL AND bytes BETWEEN 1 AND 32768 AND length(CAST(patch AS BLOB)) = bytes
    ELSE
        base IS NULL AND head IS NULL AND sha256 IS NULL AND patch IS NULL AND bytes IS NULL
    END),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_attempt_hold_resolutions (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    hold_sequence INTEGER NOT NULL,
    role TEXT NOT NULL,
    fenced_generation INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('acknowledged', 'expired_unconfirmed')),
    checkpoint_event TEXT,
    last_verified_checkpoint_sequence INTEGER,
    event_id TEXT NOT NULL,
    deadline_micros INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt, hold_sequence),
    UNIQUE (task_id, attempt, role, fenced_generation),
    UNIQUE (task_id, attempt, hold_sequence, event_id),
    FOREIGN KEY (task_id, attempt, hold_sequence)
        REFERENCES workflow_attempt_holds(task_id, attempt, hold_sequence),
    FOREIGN KEY (task_id, attempt, role, fenced_generation)
        REFERENCES workflow_role_lease_claims(task_id, attempt, role, generation),
    FOREIGN KEY (task_id, attempt, hold_sequence, checkpoint_event)
        REFERENCES workflow_attempt_hold_checkpoints(task_id, attempt, hold_sequence, event_id),
    FOREIGN KEY (task_id, attempt, last_verified_checkpoint_sequence)
        REFERENCES workflow_attempt_hold_checkpoints(task_id, attempt, hold_sequence)
);

CREATE TABLE workflow_attempt_hold_resumes (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    hold_sequence INTEGER NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    role TEXT NOT NULL,
    resolution_event TEXT,
    last_verified_checkpoint_sequence INTEGER,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_hold_authority(grant_id),
    authority_lineage TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, attempt, hold_sequence),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, attempt, hold_sequence)
        REFERENCES workflow_attempt_holds(task_id, attempt, hold_sequence),
    FOREIGN KEY (task_id, attempt, hold_sequence, resolution_event)
        REFERENCES workflow_attempt_hold_resolutions(task_id, attempt, hold_sequence, event_id),
    FOREIGN KEY (task_id, attempt, last_verified_checkpoint_sequence)
        REFERENCES workflow_attempt_hold_checkpoints(task_id, attempt, hold_sequence),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_attempt_hold_current (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    hold_sequence INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'held', 'resumed')),
    deadline_micros INTEGER,
    last_verified_checkpoint_sequence INTEGER,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt),
    FOREIGN KEY (task_id, attempt, hold_sequence)
        REFERENCES workflow_attempt_holds(task_id, attempt, hold_sequence),
    FOREIGN KEY (task_id, attempt, last_verified_checkpoint_sequence)
        REFERENCES workflow_attempt_hold_checkpoints(task_id, attempt, hold_sequence),
    CHECK ((status = 'pending') = (deadline_micros IS NOT NULL))
);

CREATE INDEX workflow_attempt_hold_due
ON workflow_attempt_hold_current (deadline_micros, task_id, attempt, hold_sequence) WHERE status = 'pending';
CREATE INDEX workflow_hold_authority_event ON workflow_hold_authority(event_id);
CREATE INDEX workflow_attempt_holds_event ON workflow_attempt_holds(event_id);
CREATE INDEX workflow_attempt_hold_checkpoints_event ON workflow_attempt_hold_checkpoints(event_id);
CREATE INDEX workflow_attempt_hold_expiry_event
ON workflow_attempt_hold_resolutions(event_id) WHERE kind = 'expired_unconfirmed';
CREATE INDEX workflow_attempt_hold_resumes_event ON workflow_attempt_hold_resumes(event_id);

CREATE VIEW workflow_hold_operation_keys AS
SELECT task_id, actor, idempotency_key FROM workflow_attempt_holds
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_hold_checkpoints
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_hold_resumes;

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
SELECT task_id, actor, idempotency_key FROM workflow_hold_operation_keys;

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
);

-- A pending new revision does not prevent saving the original effective one.
CREATE VIEW workflow_hold_builder_context AS
SELECT attempt.task_id, attempt.attempt, attempt.digest, attempt.work_revision, attempt.enrollment_event,
       node.path, enrollment.actor AS builder, enrollment.grant_id AS builder_grant_id,
       enrollment.authority_lineage AS builder_lineage, enrollment.enrollment_issuer, enrollment.acceptance_actor,
       intake.actor AS intake_actor, intake.authority_lineage AS intake_lineage
FROM workflow_attempts attempt
JOIN task_workflow_pins pin ON pin.task_id = attempt.task_id AND pin.digest = attempt.digest
JOIN workflow_role_preview_packages package ON package.digest = pin.digest AND package.supports_hold
JOIN nodes node ON node.id = pin.task_id
LEFT JOIN task_work_state work ON work.task_id = pin.task_id
JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = attempt.task_id
    AND enrollment.attempt = attempt.attempt AND enrollment.enrollment_event = attempt.enrollment_event
JOIN workflow_transition_receipts intake ON intake.task_id = attempt.task_id AND intake.digest = attempt.digest
    AND intake.work_revision = attempt.work_revision AND intake.event_id = enrollment.intake_event
    AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
WHERE attempt.attempt = 1 AND pin.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL
  AND enrollment.enrollment_issuer IS NOT NULL AND enrollment.acceptance_actor IS NOT NULL
  AND COALESCE(work.effective_revision, node.version) = attempt.work_revision
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);

CREATE TRIGGER workflow_hold_authority_guard BEFORE INSERT ON workflow_hold_authority
WHEN EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_review_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_hold
    JOIN nodes node ON node.id = pin.task_id
    JOIN grants leaf ON leaf.id = NEW.grant_id
    WHERE pin.task_id = NEW.task_id AND node.task_open = 1
      AND leaf.tree = 'task' AND leaf.branch = node.path AND leaf.actions IN (32,33) AND leaf.delegable = 0
      AND leaf.revoked_at IS NULL AND (leaf.expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold designation requires a fresh scoped nondelegable approval grant');
END;

CREATE TRIGGER workflow_review_authority_hold_guard BEFORE INSERT ON workflow_review_authority
WHEN EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold grant cannot also designate a reviewer');
END;

CREATE TRIGGER workflow_review_authority_hold_update_guard BEFORE UPDATE OF grant_id ON workflow_review_authority
WHEN EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold grant cannot also designate a reviewer');
END;

CREATE TRIGGER workflow_integration_authority_hold_guard BEFORE INSERT ON workflow_integration_authority
WHEN EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold grant cannot also designate an integration role');
END;

CREATE VIEW workflow_hold_controller_context AS
SELECT context.*, leaf.id AS grant_id, leaf.recipient AS actor,
       leaf.expires_at AS grant_expires_at, designation.recorded_at AS designated_at
FROM workflow_hold_builder_context context
JOIN workflow_hold_authority designation ON designation.task_id = context.task_id
JOIN grants leaf ON leaf.id = designation.grant_id AND leaf.tree = 'task' AND leaf.branch = context.path
    AND leaf.actions IN (32,33) AND leaf.delegable = 0 AND leaf.revoked_at IS NULL
WHERE leaf.recipient NOT IN (context.builder, context.enrollment_issuer, context.acceptance_actor, context.intake_actor)
  AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient);

CREATE TRIGGER workflow_attempt_holds_guard BEFORE INSERT ON workflow_attempt_holds
WHEN NEW.role <> 'https://tixology.dev/workflows/reviewed-build#builder'
OR NEW.hold_sequence <> COALESCE((
    SELECT hold_sequence FROM workflow_attempt_hold_current WHERE task_id = NEW.task_id AND attempt = NEW.attempt
), 0) + 1
OR EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current current
    WHERE current.task_id = NEW.task_id AND current.attempt = NEW.attempt
      AND (current.status <> 'resumed' OR current.recorded_at > NEW.recorded_at)
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_hold_controller_context authority
    JOIN workflow_attempts attempt ON attempt.task_id = authority.task_id AND attempt.attempt = authority.attempt
    WHERE authority.task_id = NEW.task_id AND authority.attempt = NEW.attempt
      AND authority.digest = NEW.digest AND authority.work_revision = NEW.work_revision
      AND authority.enrollment_event = NEW.enrollment_event AND authority.actor = NEW.actor AND authority.grant_id = NEW.grant_id
      AND attempt.opened_at <= NEW.recorded_at AND authority.designated_at <= NEW.recorded_at
      AND (authority.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < authority.grant_expires_at)
)
OR EXISTS (SELECT 1 FROM workflow_attempt_artifacts WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR EXISTS (SELECT 1 FROM workflow_attempt_receipts WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
OR NEW.observed_generation <> COALESCE((
    SELECT MAX(generation) FROM workflow_role_lease_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role
), 0)
OR EXISTS (
    SELECT 1 FROM workflow_role_lease_claims lease
    WHERE lease.task_id = NEW.task_id AND lease.attempt = NEW.attempt AND lease.role = NEW.role
      AND lease.generation = NEW.observed_generation AND lease.recorded_at > NEW.recorded_at
)
OR NEW.active_generation IS NOT (
    SELECT lease.generation FROM workflow_role_lease_claims lease
    WHERE lease.task_id = NEW.task_id AND lease.attempt = NEW.attempt AND lease.role = NEW.role
      AND lease.generation = NEW.observed_generation AND lease.expires_at > NEW.recorded_at
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_hold_resolutions fence WHERE fence.task_id = lease.task_id
            AND fence.attempt = lease.attempt AND fence.role = lease.role AND fence.fenced_generation = lease.generation
      )
)
OR NEW.deadline_micros IS NOT (
    SELECT expires_at FROM workflow_role_lease_claims
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND role = NEW.role AND generation = NEW.active_generation
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys WHERE task_id = NEW.task_id AND actor = NEW.actor
      AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold requires exact current controller, task and lease snapshot');
END;

CREATE TRIGGER workflow_attempt_hold_checkpoints_guard BEFORE INSERT ON workflow_attempt_hold_checkpoints
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_hold_checkpoints
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND hold_sequence = NEW.hold_sequence
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current current
    JOIN workflow_attempt_holds hold ON hold.task_id = current.task_id AND hold.attempt = current.attempt
        AND hold.hold_sequence = current.hold_sequence
    JOIN workflow_hold_builder_context context ON context.task_id = hold.task_id AND context.attempt = hold.attempt
        AND context.digest = hold.digest AND context.work_revision = hold.work_revision AND context.enrollment_event = hold.enrollment_event
    JOIN workflow_role_lease_claims lease ON lease.task_id = hold.task_id AND lease.attempt = hold.attempt
        AND lease.role = hold.role AND lease.generation = hold.active_generation
    JOIN grants leaf ON leaf.id = context.builder_grant_id AND leaf.recipient = context.builder
        AND leaf.tree = 'task' AND leaf.branch = context.path AND leaf.issuer = context.enrollment_issuer
        AND leaf.actions = 4 AND leaf.delegable = 0 AND leaf.revoked_at IS NULL
    WHERE current.task_id = NEW.task_id AND current.attempt = NEW.attempt AND current.hold_sequence = NEW.hold_sequence
      AND current.status = 'pending' AND hold.digest = NEW.digest AND hold.work_revision = NEW.work_revision
      AND hold.role = NEW.role AND hold.active_generation = NEW.lease_generation
      AND lease.digest = NEW.digest AND lease.work_revision = NEW.work_revision
      AND lease.holder = NEW.actor AND lease.grant_id = NEW.grant_id AND lease.grant_id = leaf.id
      AND lease.expires_at = hold.deadline_micros AND lease.expires_at > NEW.recorded_at
      AND hold.recorded_at <= NEW.recorded_at
      AND (leaf.expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient)
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys WHERE task_id = NEW.task_id AND actor = NEW.actor
      AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow checkpoint requires exact pending hold and live assigned builder generation');
END;

CREATE TRIGGER workflow_attempt_hold_resolutions_guard BEFORE INSERT ON workflow_attempt_hold_resolutions
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_hold_resolutions WHERE task_id = NEW.task_id AND attempt = NEW.attempt
      AND (hold_sequence = NEW.hold_sequence OR (role = NEW.role AND fenced_generation = NEW.fenced_generation))
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current current
    JOIN workflow_attempt_holds hold ON hold.task_id = current.task_id AND hold.attempt = current.attempt
        AND hold.hold_sequence = current.hold_sequence
    LEFT JOIN workflow_attempt_hold_checkpoints checkpoint ON checkpoint.task_id = hold.task_id
        AND checkpoint.attempt = hold.attempt AND checkpoint.hold_sequence = hold.hold_sequence
    WHERE current.task_id = NEW.task_id AND current.attempt = NEW.attempt AND current.hold_sequence = NEW.hold_sequence
      AND current.status = 'pending' AND NEW.role = hold.role AND NEW.fenced_generation = hold.active_generation
      AND NEW.deadline_micros = hold.deadline_micros AND hold.recorded_at <= NEW.recorded_at
      AND (
          (NEW.kind = 'acknowledged' AND NEW.checkpoint_event = checkpoint.event_id AND NEW.event_id = checkpoint.event_id
           AND NEW.recorded_at = checkpoint.recorded_at AND NEW.recorded_at < hold.deadline_micros
           AND NEW.last_verified_checkpoint_sequence IS
               CASE WHEN checkpoint.kind = 'patch' THEN NEW.hold_sequence ELSE current.last_verified_checkpoint_sequence END)
          OR (NEW.kind = 'expired_unconfirmed' AND NEW.checkpoint_event IS NULL AND checkpoint.event_id IS NULL
              AND NEW.recorded_at >= hold.deadline_micros
              AND NEW.last_verified_checkpoint_sequence IS current.last_verified_checkpoint_sequence
              AND NEW.event_id = 'system-hold-expiry:' ||
                  json_array(NEW.task_id, NEW.attempt, NEW.hold_sequence, NEW.fenced_generation, NEW.deadline_micros)
              AND NOT EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id))
      )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold resolution requires exact pending generation, evidence and deadline');
END;

CREATE TRIGGER workflow_attempt_hold_resumes_guard BEFORE INSERT ON workflow_attempt_hold_resumes
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_hold_resumes WHERE task_id = NEW.task_id
      AND attempt = NEW.attempt AND hold_sequence = NEW.hold_sequence
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current current
    JOIN workflow_attempt_holds hold ON hold.task_id = current.task_id AND hold.attempt = current.attempt
        AND hold.hold_sequence = current.hold_sequence
    JOIN workflow_hold_controller_context authority ON authority.task_id = hold.task_id AND authority.attempt = hold.attempt
        AND authority.digest = hold.digest AND authority.work_revision = hold.work_revision AND authority.enrollment_event = hold.enrollment_event
    JOIN workflow_builder_attempt_authority builder ON builder.task_id = hold.task_id AND builder.attempt = hold.attempt
        AND builder.digest = hold.digest AND builder.work_revision = hold.work_revision
    LEFT JOIN workflow_attempt_hold_resolutions resolution ON resolution.task_id = hold.task_id
        AND resolution.attempt = hold.attempt AND resolution.hold_sequence = hold.hold_sequence
    WHERE current.task_id = NEW.task_id AND current.attempt = NEW.attempt AND current.hold_sequence = NEW.hold_sequence
      AND current.status = 'held' AND hold.digest = NEW.digest AND hold.work_revision = NEW.work_revision AND hold.role = NEW.role
      AND current.recorded_at <= NEW.recorded_at AND authority.designated_at <= NEW.recorded_at
      AND authority.actor = NEW.actor AND authority.grant_id = NEW.grant_id
      AND (authority.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < authority.grant_expires_at)
      AND builder.grant_id = authority.builder_grant_id AND builder.holder = authority.builder
      AND (builder.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < builder.grant_expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = builder.holder)
      AND NEW.last_verified_checkpoint_sequence IS current.last_verified_checkpoint_sequence
      AND NEW.resolution_event IS resolution.event_id
      AND (hold.active_generation IS NULL OR resolution.fenced_generation = hold.active_generation)
      AND NOT EXISTS (SELECT 1 FROM workflow_attempt_artifacts WHERE task_id = NEW.task_id AND attempt = NEW.attempt)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_phase_members member JOIN workflow_blocked_phase_edges edge ON edge.consumer_id = member.phase_id
          WHERE member.task_id = NEW.task_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
          WHERE edge.from_id = NEW.task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
      )
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys WHERE task_id = NEW.task_id AND actor = NEW.actor
      AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow resume requires current held overlay, frozen revision and live authority');
END;

CREATE TRIGGER workflow_attempt_hold_current_insert_guard BEFORE INSERT ON workflow_attempt_hold_current
WHEN NEW.hold_sequence <> 1 OR NEW.last_verified_checkpoint_sequence IS NOT NULL
OR EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current WHERE task_id = NEW.task_id AND attempt = NEW.attempt
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_attempt_holds hold
    WHERE hold.task_id = NEW.task_id AND hold.attempt = NEW.attempt AND hold.hold_sequence = 1
      AND NEW.deadline_micros IS hold.deadline_micros AND NEW.recorded_at = hold.recorded_at
      AND NEW.status = CASE WHEN hold.active_generation IS NULL THEN 'held' ELSE 'pending' END
)
BEGIN
    SELECT RAISE(ABORT, 'workflow current hold requires the first recorded hold');
END;

CREATE TRIGGER workflow_attempt_hold_current_update_guard BEFORE UPDATE ON workflow_attempt_hold_current
WHEN NEW.task_id <> OLD.task_id OR NEW.attempt <> OLD.attempt OR NEW.recorded_at < OLD.recorded_at
OR NOT (
    (OLD.status = 'resumed' AND NEW.hold_sequence = OLD.hold_sequence + 1
     AND NEW.last_verified_checkpoint_sequence IS OLD.last_verified_checkpoint_sequence
     AND EXISTS (
         SELECT 1 FROM workflow_attempt_holds hold
         WHERE hold.task_id = NEW.task_id AND hold.attempt = NEW.attempt AND hold.hold_sequence = NEW.hold_sequence
           AND NEW.deadline_micros IS hold.deadline_micros AND NEW.recorded_at = hold.recorded_at
           AND NEW.status = CASE WHEN hold.active_generation IS NULL THEN 'held' ELSE 'pending' END
     ))
    OR (OLD.status = 'pending' AND NEW.status = 'held' AND NEW.hold_sequence = OLD.hold_sequence AND NEW.deadline_micros IS NULL
        AND EXISTS (
            SELECT 1 FROM workflow_attempt_hold_resolutions resolution
            WHERE resolution.task_id = NEW.task_id AND resolution.attempt = NEW.attempt AND resolution.hold_sequence = NEW.hold_sequence
              AND NEW.last_verified_checkpoint_sequence IS resolution.last_verified_checkpoint_sequence
              AND NEW.recorded_at = resolution.recorded_at
        ))
    OR (OLD.status = 'held' AND NEW.status = 'resumed' AND NEW.hold_sequence = OLD.hold_sequence AND NEW.deadline_micros IS NULL
        AND NEW.last_verified_checkpoint_sequence IS OLD.last_verified_checkpoint_sequence
        AND EXISTS (
            SELECT 1 FROM workflow_attempt_hold_resumes resume
            WHERE resume.task_id = NEW.task_id AND resume.attempt = NEW.attempt AND resume.hold_sequence = NEW.hold_sequence
              AND NEW.last_verified_checkpoint_sequence IS resume.last_verified_checkpoint_sequence
              AND NEW.recorded_at = resume.recorded_at
        ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow current hold can only apply its exact new immutable fact');
END;

CREATE TRIGGER workflow_attempt_holds_project AFTER INSERT ON workflow_attempt_holds
BEGIN
    INSERT INTO workflow_attempt_hold_current
        (task_id, attempt, hold_sequence, status, deadline_micros, last_verified_checkpoint_sequence, recorded_at)
    SELECT NEW.task_id, NEW.attempt, NEW.hold_sequence,
        CASE WHEN NEW.active_generation IS NULL THEN 'held' ELSE 'pending' END,
        NEW.deadline_micros, NULL, NEW.recorded_at
    WHERE NEW.hold_sequence = 1;
    UPDATE workflow_attempt_hold_current
    SET hold_sequence = NEW.hold_sequence, status = CASE WHEN NEW.active_generation IS NULL THEN 'held' ELSE 'pending' END,
        deadline_micros = NEW.deadline_micros, recorded_at = NEW.recorded_at
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND hold_sequence = NEW.hold_sequence - 1 AND status = 'resumed';
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM workflow_attempt_hold_current
        WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND hold_sequence = NEW.hold_sequence
          AND status = CASE WHEN NEW.active_generation IS NULL THEN 'held' ELSE 'pending' END
          AND deadline_micros IS NEW.deadline_micros AND recorded_at = NEW.recorded_at
    ) THEN RAISE(ABORT, 'workflow hold did not apply its exact projection') END;
END;

CREATE TRIGGER workflow_attempt_hold_checkpoints_resolve AFTER INSERT ON workflow_attempt_hold_checkpoints
BEGIN
    INSERT INTO workflow_attempt_hold_resolutions
        (task_id, attempt, hold_sequence, role, fenced_generation, kind, checkpoint_event,
         last_verified_checkpoint_sequence, event_id, deadline_micros, recorded_at)
    SELECT NEW.task_id, NEW.attempt, NEW.hold_sequence, NEW.role, NEW.lease_generation, 'acknowledged', NEW.event_id,
           CASE WHEN NEW.kind = 'patch' THEN NEW.hold_sequence ELSE last_verified_checkpoint_sequence END,
           NEW.event_id, deadline_micros, NEW.recorded_at
    FROM workflow_attempt_hold_current
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND hold_sequence = NEW.hold_sequence AND status = 'pending';
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow checkpoint did not resolve exact hold') END;
END;

CREATE TRIGGER workflow_attempt_hold_resolutions_project AFTER INSERT ON workflow_attempt_hold_resolutions
BEGIN
    UPDATE workflow_attempt_hold_current
    SET status = 'held', deadline_micros = NULL, last_verified_checkpoint_sequence = NEW.last_verified_checkpoint_sequence,
        recorded_at = NEW.recorded_at
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND hold_sequence = NEW.hold_sequence AND status = 'pending';
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow hold resolution did not apply exact projection') END;
END;

CREATE TRIGGER workflow_attempt_hold_resumes_project AFTER INSERT ON workflow_attempt_hold_resumes
BEGIN
    UPDATE workflow_attempt_hold_current SET status = 'resumed', recorded_at = NEW.recorded_at
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND hold_sequence = NEW.hold_sequence AND status = 'held';
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow resume did not apply exact projection') END;
END;

DROP TRIGGER workflow_role_lease_claims_guard;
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
    SELECT 1 FROM workflow_role_lease_claims lease
    WHERE lease.task_id = NEW.task_id AND lease.attempt = NEW.attempt AND lease.role = NEW.role
      AND lease.generation = NEW.generation - 1 AND lease.expires_at > NEW.recorded_at
      AND NOT EXISTS (
          SELECT 1 FROM workflow_attempt_hold_resolutions fence
          WHERE fence.task_id = lease.task_id AND fence.attempt = lease.attempt AND fence.role = lease.role
            AND fence.fenced_generation = lease.generation
      )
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
CREATE TRIGGER workflow_transition_receipts_hold_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_hold_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold conflicts with the current generation or operation key');
END;

CREATE TRIGGER workflow_role_lease_claims_hold_guard BEFORE INSERT ON workflow_role_lease_claims
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current current
    WHERE current.task_id = NEW.task_id AND current.attempt = NEW.attempt
      AND (current.status <> 'resumed' OR NEW.recorded_at < current.recorded_at)
)
OR EXISTS (
    SELECT 1 FROM workflow_hold_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.holder AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold conflicts with the current generation or operation key');
END;

CREATE TRIGGER workflow_attempt_receipts_hold_guard BEFORE INSERT ON workflow_attempt_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current current
    JOIN workflow_attempt_holds hold ON hold.task_id = current.task_id AND hold.attempt = current.attempt
        AND hold.hold_sequence = current.hold_sequence
    WHERE current.task_id = NEW.task_id AND current.attempt = NEW.attempt
      AND (current.status <> 'resumed' OR NEW.generation <= hold.observed_generation OR NEW.recorded_at < current.recorded_at)
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_hold_resolutions fence WHERE fence.task_id = NEW.task_id
      AND fence.attempt = NEW.attempt AND fence.role = NEW.role AND fence.fenced_generation = NEW.generation
)
OR EXISTS (
    SELECT 1 FROM workflow_hold_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold conflicts with the current generation or operation key');
END;

CREATE TRIGGER workflow_attempt_artifacts_hold_guard BEFORE INSERT ON workflow_attempt_artifacts
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current current
    JOIN workflow_attempt_holds hold ON hold.task_id = current.task_id AND hold.attempt = current.attempt
        AND hold.hold_sequence = current.hold_sequence
    WHERE current.task_id = NEW.task_id AND current.attempt = NEW.attempt
      AND (current.status <> 'resumed' OR NOT EXISTS (
          SELECT 1 FROM workflow_role_lease_claims lease
          WHERE lease.task_id = hold.task_id AND lease.attempt = hold.attempt AND lease.role = hold.role
            AND lease.generation > hold.observed_generation
      ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold requires a new builder lease before staging an artifact');
END;

CREATE TRIGGER workflow_attempt_builder_evidence_hold_guard BEFORE INSERT ON workflow_attempt_builder_evidence
WHEN EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current current
    JOIN workflow_attempt_holds hold ON hold.task_id = current.task_id AND hold.attempt = current.attempt
        AND hold.hold_sequence = current.hold_sequence
    WHERE current.task_id = NEW.task_id AND current.attempt = NEW.attempt
      AND (current.status <> 'resumed' OR NEW.generation <= hold.observed_generation OR NEW.recorded_at < current.recorded_at)
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_hold_resolutions fence
    WHERE fence.task_id = NEW.task_id AND fence.attempt = NEW.attempt AND fence.fenced_generation = NEW.generation
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold fences builder evidence from the prior generation');
END;

CREATE TRIGGER task_workflow_pins_hold_state_guard BEFORE UPDATE OF state ON task_workflow_pins
WHEN NEW.state <> OLD.state AND EXISTS (
    SELECT 1 FROM workflow_attempt_hold_current current WHERE current.task_id = OLD.task_id AND current.status <> 'resumed'
)
BEGIN
    SELECT RAISE(ABORT, 'workflow hold blocks pin advance');
END;

CREATE TRIGGER workflow_hold_authority_no_update BEFORE UPDATE ON workflow_hold_authority
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_hold_authority_no_delete BEFORE DELETE ON workflow_hold_authority
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_attempt_holds_no_update BEFORE UPDATE ON workflow_attempt_holds
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_attempt_holds_no_delete BEFORE DELETE ON workflow_attempt_holds
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_attempt_hold_checkpoints_no_update BEFORE UPDATE ON workflow_attempt_hold_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_attempt_hold_checkpoints_no_delete BEFORE DELETE ON workflow_attempt_hold_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_attempt_hold_resolutions_no_update BEFORE UPDATE ON workflow_attempt_hold_resolutions
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_attempt_hold_resolutions_no_delete BEFORE DELETE ON workflow_attempt_hold_resolutions
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_attempt_hold_resumes_no_update BEFORE UPDATE ON workflow_attempt_hold_resumes
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_attempt_hold_resumes_no_delete BEFORE DELETE ON workflow_attempt_hold_resumes
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;

CREATE TRIGGER workflow_attempt_hold_current_no_delete BEFORE DELETE ON workflow_attempt_hold_current
BEGIN
    SELECT RAISE(ABORT, 'workflow hold history is immutable');
END;
