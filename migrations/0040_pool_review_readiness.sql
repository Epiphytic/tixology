ALTER TABLE task_turn_updates ADD COLUMN generation TEXT;
ALTER TABLE task_turn_updates ADD COLUMN artifact_head TEXT;
ALTER TABLE task_turn_updates ADD COLUMN revision INTEGER;
CREATE INDEX task_turn_updates_readiness ON task_turn_updates(task_id, generation, revision)
WHERE generation IS NOT NULL;
CREATE UNIQUE INDEX task_turn_updates_readiness_turn ON task_turn_updates(task_id, turn_id)
WHERE generation IS NOT NULL;
