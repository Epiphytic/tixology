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
