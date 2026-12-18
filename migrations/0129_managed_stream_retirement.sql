ALTER TABLE managed_task_streams ADD COLUMN archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0,1));

-- Compact generations fenced by retirement retain the signed final checkpoint.
CREATE TABLE managed_stream_retirements (
    task_id TEXT NOT NULL,
    publisher TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    checkpoint TEXT NOT NULL,
    PRIMARY KEY (task_id, publisher)
) STRICT, WITHOUT ROWID;
