ALTER TABLE task_detached_review ADD COLUMN state_since INTEGER CHECK (state_since IS NULL OR state_since >= 0);
