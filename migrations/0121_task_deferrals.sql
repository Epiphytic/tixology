CREATE TABLE task_deferral_events (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    actor TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    deferred_until INTEGER,
    reason TEXT NOT NULL CHECK (length(CAST(reason AS BLOB)) BETWEEN 1 AND 1024),
    recorded_at INTEGER NOT NULL,
    CHECK (deferred_until IS NULL OR deferred_until > recorded_at),
    PRIMARY KEY (task_id, sequence),
    UNIQUE (task_id, actor, operation_key)
) STRICT, WITHOUT ROWID;

CREATE TABLE task_deferrals (
    task_id TEXT PRIMARY KEY REFERENCES nodes(id),
    sequence INTEGER NOT NULL,
    deferred_until INTEGER NOT NULL,
    FOREIGN KEY (task_id, sequence) REFERENCES task_deferral_events(task_id, sequence)
) STRICT, WITHOUT ROWID;

CREATE INDEX task_deferrals_deadline ON task_deferrals(deferred_until, task_id);

DROP VIEW task_watch_state;
CREATE VIEW task_watch_state AS
WITH task_state_without_deferral AS (
    SELECT n.id, n.path, l.expires_at,
           CASE WHEN s.completed_at IS NOT NULL THEN 'completed'
                WHEN resolution.task_id IS NOT NULL AND resolution.outcome <> 'fixed' THEN 'resolved'
                WHEN l.task_id IS NOT NULL THEN 'claimed'
                WHEN r.state IN ('awaiting_review', 'reviewing', 'held', 'accepted') THEN r.state
                ELSE 'open' END AS ordinary_status
    FROM nodes n
    LEFT JOIN task_state s ON s.task_id = n.id
    LEFT JOIN task_leases l ON l.task_id = n.id
    LEFT JOIN task_detached_review r ON r.task_id = n.id
    LEFT JOIN task_resolution_current resolution ON resolution.task_id = n.id
    WHERE substr(n.path, 1, 6) = '/task/'
)
SELECT n.id, n.path, n.expires_at, n.ordinary_status, d.deferred_until,
       CASE WHEN d.task_id IS NOT NULL AND n.ordinary_status NOT IN ('completed', 'resolved')
            THEN 'deferred' ELSE n.ordinary_status END AS status
FROM task_state_without_deferral n LEFT JOIN task_deferrals d ON d.task_id = n.id;

CREATE TRIGGER task_deferral_watch_start BEFORE INSERT ON task_deferrals
BEGIN
    INSERT OR IGNORE INTO task_watch_dirty (task_id, previous_status)
    SELECT id, status FROM task_watch_state WHERE id = NEW.task_id;
    INSERT OR IGNORE INTO workflow_dispatch_dirty (task_id) VALUES (NEW.task_id);
END;

CREATE TRIGGER task_deferral_watch_end BEFORE DELETE ON task_deferrals
BEGIN
    INSERT OR IGNORE INTO task_watch_dirty (task_id, previous_status)
    SELECT id, status FROM task_watch_state WHERE id = OLD.task_id;
    INSERT OR IGNORE INTO task_queue_dirty (task_id) VALUES (OLD.task_id);
    INSERT OR IGNORE INTO workflow_dispatch_dirty (task_id) VALUES (OLD.task_id);
END;

CREATE TRIGGER task_deferral_close AFTER UPDATE OF task_open ON nodes
WHEN OLD.task_open = 1 AND NEW.task_open = 0
BEGIN
    DELETE FROM task_deferrals WHERE task_id = NEW.id;
END;
