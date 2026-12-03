-- Keep each task's status before the first change in the write transaction.
-- Hosts drain the queue within that transaction and publish after commit.
CREATE TABLE task_watch_dirty (
    task_id TEXT NOT NULL PRIMARY KEY REFERENCES nodes(id),
    previous_status TEXT,
    reclaimed INTEGER NOT NULL DEFAULT 0
);

CREATE VIEW task_watch_state AS
SELECT n.id, n.path, l.expires_at,
       CASE WHEN s.completed_at IS NOT NULL THEN 'completed'
            WHEN l.task_id IS NOT NULL THEN 'claimed'
            ELSE 'open' END AS status
FROM nodes n
LEFT JOIN task_state s ON s.task_id = n.id
LEFT JOIN task_leases l ON l.task_id = n.id
WHERE substr(n.path, 1, 6) = '/task/';

CREATE TRIGGER task_watch_create AFTER INSERT ON nodes
WHEN substr(new.path, 1, 6) = '/task/'
BEGIN
    INSERT INTO task_watch_dirty (task_id) VALUES (new.id)
    ON CONFLICT(task_id) DO NOTHING;
END;

CREATE TRIGGER task_watch_claim AFTER INSERT ON task_leases
BEGIN
    INSERT INTO task_watch_dirty (task_id, previous_status)
    SELECT id, CASE WHEN status = 'claimed' THEN 'open' ELSE status END
    FROM task_watch_state WHERE id = new.task_id
    ON CONFLICT(task_id) DO UPDATE SET reclaimed = 1
    WHERE previous_status = 'claimed';
END;

-- Claim can replace a lease that has expired before the reaper runs.
-- Heartbeat only changes the deadline, so it does not enter this trigger.
CREATE TRIGGER task_watch_reclaim AFTER UPDATE OF token ON task_leases
WHEN new.token != old.token
BEGIN
    INSERT INTO task_watch_dirty (task_id, previous_status, reclaimed)
    SELECT id, status, 1 FROM task_watch_state WHERE id = new.task_id
    ON CONFLICT(task_id) DO UPDATE SET reclaimed = 1
    WHERE previous_status = 'claimed';
END;

CREATE TRIGGER task_watch_release BEFORE DELETE ON task_leases
BEGIN
    INSERT INTO task_watch_dirty (task_id, previous_status)
    SELECT id, status FROM task_watch_state WHERE id = old.task_id
    ON CONFLICT(task_id) DO NOTHING;
END;

CREATE TRIGGER task_watch_complete_insert BEFORE INSERT ON task_state
WHEN new.completed_at IS NOT NULL
BEGIN
    INSERT INTO task_watch_dirty (task_id, previous_status)
    SELECT id, status FROM task_watch_state WHERE id = new.task_id
    ON CONFLICT(task_id) DO NOTHING;
END;

CREATE TRIGGER task_watch_complete_update BEFORE UPDATE OF completed_at ON task_state
WHEN (old.completed_at IS NULL) != (new.completed_at IS NULL)
BEGIN
    INSERT INTO task_watch_dirty (task_id, previous_status)
    SELECT id, status FROM task_watch_state WHERE id = old.task_id
    ON CONFLICT(task_id) DO NOTHING;
END;
