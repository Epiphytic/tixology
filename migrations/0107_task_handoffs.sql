-- Record signed progress in the same transaction as its role transition.
CREATE TABLE task_progress_handoffs (
    task_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL CHECK (sequence BETWEEN 1 AND 9007199254740991),
    generation TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    checkpoint_digest TEXT,
    record TEXT NOT NULL CHECK (json_valid(record) AND length(CAST(record AS BLOB)) <= 16384),
    PRIMARY KEY (task_id, sequence),
    UNIQUE (task_id, generation, operation_id)
) WITHOUT ROWID;
