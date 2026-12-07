ALTER TABLE nodes ADD COLUMN priority INTEGER NOT NULL DEFAULT 100
    CHECK (typeof(priority) = 'integer' AND priority BETWEEN 0 AND 255);

DROP INDEX open_task_paths;
CREATE INDEX open_task_priorities ON nodes(priority, path)
    WHERE task_open = 1 AND substr(path, 1, 6) = '/task/';
