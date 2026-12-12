-- Coalesce stage queue wakeups within the mutation transaction. The immutable
-- workflow handoff journal remains the replay source.
CREATE TABLE workflow_dispatch_dirty (
    task_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TRIGGER workflow_dispatch_notification AFTER INSERT ON workflow_handoff_notifications
BEGIN
    INSERT INTO workflow_dispatch_dirty (task_id) VALUES (NEW.task_id)
    ON CONFLICT DO NOTHING;
END;

CREATE INDEX workflow_dispatch_live_holder
ON workflow_working_role_leases (holder, role, task_id, generation);

-- Bind the selector request to the exact adapter payload chosen atomically.
-- The existing role ledger remains the source for replayed lease receipts.
CREATE TABLE workflow_dispatch_claims (
    actor TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    role TEXT NOT NULL,
    stage TEXT NOT NULL CHECK (stage IN ('build', 'review', 'integration')),
    adapter_body TEXT CHECK (adapter_body IS NULL OR json_valid(adapter_body)),
    resumed_receipt TEXT CHECK (resumed_receipt IS NULL OR json_valid(resumed_receipt)),
    CHECK ((adapter_body IS NULL) <> (resumed_receipt IS NULL)),
    PRIMARY KEY (actor, operation_key)
) WITHOUT ROWID;

CREATE TRIGGER workflow_dispatch_schedule_insert AFTER INSERT ON workflow_phase_schedule_policy
BEGIN
    INSERT INTO workflow_dispatch_dirty (task_id)
    SELECT task_id FROM workflow_phase_members WHERE phase_id = NEW.phase_id
    ON CONFLICT DO NOTHING;
END;

CREATE TRIGGER workflow_dispatch_schedule_update AFTER UPDATE ON workflow_phase_schedule_policy
BEGIN
    INSERT INTO workflow_dispatch_dirty (task_id)
    SELECT task_id FROM workflow_phase_members WHERE phase_id = NEW.phase_id
    ON CONFLICT DO NOTHING;
END;

CREATE TABLE workflow_dispatch_repairs (
    actor TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    event_id TEXT NOT NULL UNIQUE,
    lease_event_id TEXT NOT NULL REFERENCES workflow_working_role_leases(event_id),
    reason TEXT NOT NULL CHECK (reason IN (
        'worker_exited', 'artifact_delivery_failed', 'stale_workflow_step', 'expiry_limit', 'expired'
    )),
    recorded_at INTEGER NOT NULL,
    UNIQUE (lease_event_id, reason),
    PRIMARY KEY (actor, operation_key)
) WITHOUT ROWID;

CREATE INDEX workflow_dispatch_repairs_task
ON workflow_dispatch_repairs (task_id, recorded_at DESC, event_id DESC);

-- A polling worker advertises short-lived demand for its exact staged claim.
CREATE TABLE workflow_dispatch_waiters (
    actor TEXT NOT NULL,
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id) ON DELETE CASCADE,
    stage TEXT NOT NULL CHECK (stage IN ('build', 'review', 'integration')),
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id) ON DELETE CASCADE,
    grant_id TEXT NOT NULL,
    expected_sequence INTEGER NOT NULL,
    queued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (actor, stage)
) STRICT, WITHOUT ROWID;

CREATE INDEX workflow_dispatch_waiters_task ON workflow_dispatch_waiters(task_id, expires_at);
