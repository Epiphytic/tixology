-- The rowid suffix supports a reverse seek for sparse turn reports.
CREATE INDEX IF NOT EXISTS task_turn_updates_turns ON task_turn_updates(task_id)
WHERE kind = 'turn_update';
