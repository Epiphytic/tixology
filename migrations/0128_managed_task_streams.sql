-- A project database stores one active generation per enrolled task publisher.
CREATE TABLE managed_task_streams (
    task_id TEXT NOT NULL,
    publisher TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    head INTEGER NOT NULL CHECK (head >= 0),
    floor INTEGER NOT NULL CHECK (floor BETWEEN 0 AND head),
    checkpoint TEXT,
    checkpoint_digest TEXT,
    CHECK ((floor = 0 AND checkpoint IS NULL AND checkpoint_digest IS NULL)
        OR (floor > 0 AND checkpoint IS NOT NULL AND checkpoint_digest IS NOT NULL)),
    PRIMARY KEY (task_id, publisher)
) STRICT, WITHOUT ROWID;

-- After checkpointing, keep compact operation receipts for exact duplicate
-- and key-conflict checks until the producer rotates the fenced generation.
CREATE TABLE managed_task_stream_events (
    task_id TEXT NOT NULL,
    publisher TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    operation_key TEXT NOT NULL,
    digest TEXT NOT NULL CHECK (length(digest) = 64),
    event TEXT,
    PRIMARY KEY (task_id, publisher, sequence),
    UNIQUE (task_id, publisher, operation_key),
    FOREIGN KEY (task_id, publisher) REFERENCES managed_task_streams(task_id, publisher)
) STRICT, WITHOUT ROWID;

CREATE TABLE managed_stream_watch_dirty (
    task_id TEXT NOT NULL,
    publisher TEXT NOT NULL,
    generation INTEGER NOT NULL,
    PRIMARY KEY (task_id, publisher, generation)
) STRICT, WITHOUT ROWID;
