-- Staged lifecycle events may revisit a transition after an expired lease.
-- This ledger leaves the older preview attempt and receipt contracts intact.
CREATE TABLE workflow_staged_builder_leases (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    digest TEXT NOT NULL REFERENCES workflow_lifecycle_staged_admissions(digest),
    work_revision INTEGER NOT NULL,
    holder TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_enrollment_grants(grant_id),
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > recorded_at AND expires_at - recorded_at <= 300000000),
    PRIMARY KEY (task_id, generation)
);

CREATE TABLE workflow_staged_role_events (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    sequence INTEGER NOT NULL CHECK (sequence >= 3),
    digest TEXT NOT NULL REFERENCES workflow_lifecycle_staged_admissions(digest),
    work_revision INTEGER NOT NULL,
    transition TEXT NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    lease_generation INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (task_id, sequence),
    UNIQUE (task_id, actor, request_id),
    FOREIGN KEY (task_id, lease_generation) REFERENCES workflow_staged_builder_leases(task_id, generation)
);

CREATE TRIGGER workflow_staged_builder_lease_guard BEFORE INSERT ON workflow_staged_builder_leases
WHEN NEW.generation <> COALESCE((SELECT MAX(generation) FROM workflow_staged_builder_leases
    WHERE task_id = NEW.task_id), 0) + 1
OR EXISTS (SELECT 1 FROM workflow_staged_builder_leases
    WHERE task_id = NEW.task_id AND expires_at > NEW.recorded_at)
OR EXISTS (SELECT 1 FROM workflow_staged_builder_leases WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id
    JOIN task_work_state work ON work.task_id = node.id
    JOIN workflow_transition_receipts enrollment ON enrollment.task_id = pin.task_id
        AND enrollment.digest = pin.digest AND enrollment.work_revision = work.effective_revision
        AND enrollment.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
    JOIN workflow_enrollment_grants binding ON binding.grant_id = enrollment.authority_grant
        AND binding.task_id = pin.task_id AND binding.digest = pin.digest
        AND binding.work_revision = work.effective_revision
    JOIN grants grant ON grant.id = binding.grant_id AND grant.recipient = enrollment.actor
        AND grant.issuer = pin.enrollment_issuer AND grant.tree = 'task' AND grant.branch = node.path
        AND grant.actions = 4 AND grant.delegable = 0 AND grant.revoked_at IS NULL
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#ready'
      AND NEW.digest = '2641eb047a84c7e355cdfa139c635492cc62755b61d6d8f48c6484f2c5897c63'
      AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
      AND work.effective_revision = NEW.work_revision
      AND grant.id = NEW.grant_id AND grant.recipient = NEW.holder
      AND (grant.expires_at IS NULL OR (NEW.expires_at - 1) / 1000000 < grant.expires_at)
)
BEGIN
    SELECT RAISE(ABORT, 'staged builder lease requires current ready enrollment');
END;

CREATE TRIGGER workflow_staged_role_event_guard BEFORE INSERT ON workflow_staged_role_events
WHEN NEW.sequence <> COALESCE((SELECT MAX(sequence) FROM workflow_staged_role_events
    WHERE task_id = NEW.task_id), 2) + 1
OR EXISTS (SELECT 1 FROM workflow_staged_role_events WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_staged_role_events
    WHERE task_id = NEW.task_id AND (recorded_at > NEW.recorded_at
        OR (actor = NEW.actor AND request_id = NEW.request_id)))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.request_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN task_work_state work ON work.task_id = pin.task_id
    JOIN workflow_staged_builder_leases lease ON lease.task_id = pin.task_id
        AND lease.digest = pin.digest AND lease.work_revision = work.effective_revision
        AND lease.generation = (SELECT MAX(generation) FROM workflow_staged_builder_leases
            WHERE task_id = pin.task_id)
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest
      AND pin.state = NEW.from_state AND work.effective_revision = NEW.work_revision
      AND work.pending_revision IS NULL AND lease.generation = NEW.lease_generation
      AND (
          (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#claim-build-transition'
           AND NEW.from_state = 'https://tixology.dev/workflows/reviewed-build#ready'
           AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#claimed'
           AND lease.holder = NEW.actor AND lease.event_id = NEW.event_id
           AND lease.recorded_at = NEW.recorded_at)
          OR
          (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#start-build-transition'
           AND NEW.from_state = 'https://tixology.dev/workflows/reviewed-build#claimed'
           AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#in-progress'
           AND lease.holder = NEW.actor AND lease.recorded_at <= NEW.recorded_at
           AND NEW.recorded_at < lease.expires_at)
          OR
          (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#expire-builder-claim-transition'
           AND NEW.from_state = 'https://tixology.dev/workflows/reviewed-build#claimed'
           AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#ready'
           AND NEW.actor = 'system:staged-builder-expiry' AND lease.expires_at <= NEW.recorded_at)
      )
)
BEGIN
    SELECT RAISE(ABORT, 'staged builder event conflicts with the current pin or lease');
END;

CREATE TRIGGER workflow_staged_claim_legacy_key_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (SELECT 1 FROM workflow_staged_role_events
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.idempotency_key)
BEGIN
    SELECT RAISE(ABORT, 'staged workflow request key already exists');
END;

CREATE TRIGGER workflow_staged_claim_pin_guard BEFORE UPDATE OF state ON task_workflow_pins
WHEN OLD.digest = '2641eb047a84c7e355cdfa139c635492cc62755b61d6d8f48c6484f2c5897c63'
AND NEW.state <> OLD.state
AND (OLD.state IN ('https://tixology.dev/workflows/reviewed-build#ready',
                   'https://tixology.dev/workflows/reviewed-build#claimed')
     OR EXISTS (SELECT 1 FROM workflow_staged_role_events WHERE task_id = OLD.task_id))
AND NOT EXISTS (
    SELECT 1 FROM workflow_staged_role_events event
    WHERE event.task_id = OLD.task_id AND event.digest = OLD.digest
      AND event.from_state = OLD.state AND event.to_state = NEW.state
      AND event.sequence = (SELECT MAX(sequence) FROM workflow_staged_role_events
          WHERE task_id = OLD.task_id)
)
BEGIN
    SELECT RAISE(ABORT, 'staged claim pin requires a matching ledger event');
END;

CREATE TRIGGER workflow_staged_role_event_projection AFTER INSERT ON workflow_staged_role_events
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'staged builder event did not move its pin') END;
END;

CREATE TRIGGER workflow_staged_builder_lease_no_update BEFORE UPDATE ON workflow_staged_builder_leases
BEGIN SELECT RAISE(ABORT, 'staged builder leases are immutable'); END;
CREATE TRIGGER workflow_staged_builder_lease_no_delete BEFORE DELETE ON workflow_staged_builder_leases
BEGIN SELECT RAISE(ABORT, 'staged builder leases are immutable'); END;
CREATE TRIGGER workflow_staged_role_event_no_update BEFORE UPDATE ON workflow_staged_role_events
BEGIN SELECT RAISE(ABORT, 'staged builder events are immutable'); END;
CREATE TRIGGER workflow_staged_role_event_no_delete BEFORE DELETE ON workflow_staged_role_events
BEGIN SELECT RAISE(ABORT, 'staged builder events are immutable'); END;
