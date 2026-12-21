CREATE TABLE human_condition_gates (
    task_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision > 0),
    policy TEXT,
    state TEXT NOT NULL CHECK (state IN ('waiting', 'released', 'withdrawn')),
    CHECK ((state = 'withdrawn') = (policy IS NULL))
) STRICT;

-- No node foreign key: deletion or policy changes cannot unspend a receipt.
CREATE TABLE human_condition_events (
    task_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('waiting', 'released', 'withdrawn')),
    actor TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    operation TEXT,
    proof_digest TEXT,
    replay_key TEXT UNIQUE,
    PRIMARY KEY (task_id, revision, kind),
    UNIQUE (task_id, actor, operation)
) STRICT;

CREATE TRIGGER human_condition_release AFTER INSERT ON human_condition_events
WHEN NEW.kind = 'released'
BEGIN
    UPDATE human_condition_gates SET state = 'released'
    WHERE task_id = NEW.task_id AND revision = NEW.revision AND state = 'waiting';
    SELECT RAISE(ABORT, 'human condition release fence changed') WHERE changes() <> 1;
END;

CREATE TRIGGER human_condition_ready_insert AFTER INSERT ON human_condition_gates
BEGIN
    INSERT OR IGNORE INTO task_queue_dirty(task_id) VALUES (NEW.task_id);
    INSERT OR IGNORE INTO workflow_dispatch_dirty(task_id) VALUES (NEW.task_id);
END;

CREATE TRIGGER human_condition_ready_update AFTER UPDATE ON human_condition_gates
BEGIN
    INSERT OR IGNORE INTO task_queue_dirty(task_id) VALUES (NEW.task_id);
    INSERT OR IGNORE INTO workflow_dispatch_dirty(task_id) VALUES (NEW.task_id);
END;

-- Fence ordinary task writes even if a writer was initialized before this
-- migration. Surrender, lease shortening and assignment-only changes remain
-- available. These guards do not erase the lease or its evidence.
CREATE TRIGGER human_condition_legacy_claim_guard BEFORE INSERT ON task_leases
WHEN EXISTS (
    SELECT 1 FROM human_condition_gates
    WHERE task_id = NEW.task_id AND state <> 'released'
)
BEGIN
    SELECT RAISE(ABORT, 'human condition gate blocks lease acquisition');
END;

CREATE TRIGGER human_condition_legacy_lease_update_guard BEFORE UPDATE ON task_leases
WHEN (
    NEW.expires_at > OLD.expires_at
    OR NEW.task_id IS NOT OLD.task_id
    OR NEW.owner IS NOT OLD.owner
    OR NEW.token IS NOT OLD.token
    OR NEW.claimed_at IS NOT OLD.claimed_at
    OR NEW.generation IS NOT OLD.generation
    OR NEW.claim_grant_id IS NOT OLD.claim_grant_id
    OR NEW.claim_lineage IS NOT OLD.claim_lineage
) AND EXISTS (
    SELECT 1 FROM human_condition_gates
    WHERE task_id IN (OLD.task_id, NEW.task_id) AND state <> 'released'
)
BEGIN
    SELECT RAISE(ABORT, 'human condition gate blocks lease renewal or replacement');
END;

CREATE TRIGGER human_condition_legacy_completion_insert_guard BEFORE INSERT ON task_state
WHEN NEW.completed_at IS NOT NULL AND EXISTS (
    SELECT 1 FROM human_condition_gates
    WHERE task_id = NEW.task_id AND state <> 'released'
)
BEGIN
    SELECT RAISE(ABORT, 'human condition gate blocks task completion');
END;

CREATE TRIGGER human_condition_legacy_completion_update_guard
BEFORE UPDATE OF task_id, completed_at ON task_state
WHEN NEW.completed_at IS NOT NULL
AND (NEW.completed_at IS NOT OLD.completed_at OR NEW.task_id IS NOT OLD.task_id)
AND EXISTS (
    SELECT 1 FROM human_condition_gates
    WHERE task_id = NEW.task_id AND state <> 'released'
)
BEGIN
    SELECT RAISE(ABORT, 'human condition gate blocks task completion');
END;
