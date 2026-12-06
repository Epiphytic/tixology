CREATE TABLE task_action_runs (
    run_id TEXT PRIMARY KEY NOT NULL,
    task_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    binding TEXT,
    registered_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    reclaim_at INTEGER NOT NULL CHECK (reclaim_at >= expires_at),
    bytes INTEGER NOT NULL CHECK (bytes > 0)
) STRICT;
CREATE INDEX task_action_runs_task ON task_action_runs(task_id);
CREATE INDEX task_action_runs_reclaim ON task_action_runs(reclaim_at);

CREATE TABLE task_actions (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES task_action_runs(run_id),
    event_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    cursor TEXT UNIQUE NOT NULL,
    run_cursor TEXT UNIQUE NOT NULL,
    observed_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    version INTEGER NOT NULL,
    payload TEXT NOT NULL,
    bytes INTEGER NOT NULL CHECK (bytes > 0),
    UNIQUE (run_id, event_id)
) STRICT;
CREATE INDEX task_actions_task_page ON task_actions(task_id, sequence);
CREATE INDEX task_actions_run_page ON task_actions(run_id, sequence);
CREATE INDEX task_actions_expiry ON task_actions(expires_at);

-- The empty key is the project total. Nonempty keys are task IDs.
CREATE TABLE task_action_usage (
    scope TEXT PRIMARY KEY NOT NULL,
    bytes INTEGER NOT NULL CHECK (bytes >= 0)
) STRICT;

-- Keep the next reclamation deadline indexed even for runs with many rows.
CREATE TRIGGER task_action_count_insert AFTER INSERT ON task_actions BEGIN
    UPDATE task_action_runs SET reclaim_at = new.expires_at
    WHERE run_id = new.run_id AND reclaim_at < new.expires_at;
    INSERT INTO task_action_usage VALUES ('', new.bytes), (new.task_id, new.bytes)
    ON CONFLICT (scope) DO UPDATE SET bytes = bytes + excluded.bytes;
END;

CREATE TRIGGER task_action_count_delete AFTER DELETE ON task_actions BEGIN
    UPDATE task_action_usage SET bytes = bytes - old.bytes WHERE scope IN ('', old.task_id);
    DELETE FROM task_action_usage WHERE bytes = 0 AND scope IN ('', old.task_id);
END;

CREATE TRIGGER task_action_run_count_insert AFTER INSERT ON task_action_runs BEGIN
    INSERT INTO task_action_usage VALUES ('', new.bytes), (new.task_id, new.bytes)
    ON CONFLICT (scope) DO UPDATE SET bytes = bytes + excluded.bytes;
END;

CREATE TRIGGER task_action_run_count_delete AFTER DELETE ON task_action_runs BEGIN
    UPDATE task_action_usage SET bytes = bytes - old.bytes WHERE scope IN ('', old.task_id);
    DELETE FROM task_action_usage WHERE bytes = 0 AND scope IN ('', old.task_id);
END;

CREATE TRIGGER task_action_run_count_update AFTER UPDATE OF bytes ON task_action_runs BEGIN
    UPDATE task_action_usage SET bytes = bytes + new.bytes - old.bytes WHERE scope IN ('', old.task_id);
END;
