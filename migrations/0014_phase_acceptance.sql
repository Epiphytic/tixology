-- Acceptance clocks are Unix microseconds. NULL accepted_by denotes the
-- migration. Track standalone acceptance so later phase registration can
-- scope work that was eligible only outside a phase.
ALTER TABLE nodes ADD COLUMN accepted_at INTEGER;
ALTER TABLE nodes ADD COLUMN accepted_by TEXT;
ALTER TABLE nodes ADD COLUMN accepted_implicitly INTEGER NOT NULL DEFAULT 0
    CHECK (accepted_implicitly IN (0, 1));

-- SQLite evaluates the clock once for this statement. Closed tasks and other
-- trees do not receive an acceptance record.
UPDATE nodes SET accepted_at = CAST(unixepoch('subsec') * 1000000 AS INTEGER)
WHERE task_open = 1 AND substr(path, 1, 6) = '/task/';

CREATE TABLE workflow_phases (
    id TEXT NOT NULL PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    accepted_at INTEGER,
    accepted_by TEXT,
    revision TEXT,
    merge_commit TEXT,
    stage TEXT CHECK (stage IN ('building', 'review_approved', 'suspended', 'verified_integration')),
    CHECK ((stage IS 'verified_integration') = (merge_commit IS NOT NULL))
);

-- Ordinary approval is not enough: a task-root holder explicitly marks a
-- scoped grant for workflow administration. The live grant still controls
-- its scope, expiry and revocation.
CREATE TABLE workflow_phase_authority (
    grant_id TEXT NOT NULL PRIMARY KEY REFERENCES grants(id) ON DELETE CASCADE,
    designated_by TEXT NOT NULL,
    designated_at INTEGER NOT NULL
);

CREATE TABLE workflow_phase_members (
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id),
    task_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (phase_id, task_id)
);
CREATE INDEX workflow_task_phases ON workflow_phase_members(task_id, phase_id);

CREATE TABLE workflow_phase_prerequisites (
    consumer_id TEXT NOT NULL REFERENCES workflow_phases(id),
    producer_id TEXT NOT NULL REFERENCES workflow_phases(id),
    override_revision TEXT,
    PRIMARY KEY (consumer_id, producer_id)
);
CREATE INDEX workflow_phase_producer ON workflow_phase_prerequisites(producer_id, consumer_id);

CREATE TABLE workflow_phase_audit (
    event_id TEXT NOT NULL,
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id),
    actor TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    PRIMARY KEY (phase_id, event_id, action)
);

CREATE VIEW workflow_blocked_phase_edges AS
SELECT edge.consumer_id, edge.producer_id
FROM workflow_phase_prerequisites edge
JOIN workflow_phases producer ON producer.id = edge.producer_id
WHERE producer.stage IS NOT 'verified_integration'
  AND (producer.stage IS NOT 'review_approved' OR edge.override_revision IS NULL
       OR edge.override_revision IS NOT producer.revision);

-- Handoffs, imports and ordinary node creation all inherit existing phases.
CREATE TRIGGER workflow_scope_new_task AFTER INSERT ON nodes
WHEN substr(new.path, 1, 6) = '/task/'
BEGIN
    INSERT INTO workflow_phase_members (phase_id, task_id)
    SELECT id, new.id FROM workflow_phases WHERE substr(new.path, 1, length(path)) = path;
END;
