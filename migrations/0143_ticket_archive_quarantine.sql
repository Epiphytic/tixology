-- Safety accounting outlives the worker and contains no object locators or payload.
CREATE TABLE ticket_archive_compaction_failures (
    task_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    node_version INTEGER NOT NULL CHECK (node_version > 0),
    key_version INTEGER NOT NULL CHECK (key_version BETWEEN 1 AND 4294967295),
    digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
    attempts INTEGER NOT NULL CHECK (attempts BETWEEN 1 AND 3),
    not_before INTEGER NOT NULL CHECK (not_before >= 0),
    quarantined INTEGER NOT NULL CHECK (quarantined IN (0,1)),
    reason TEXT NOT NULL CHECK (reason IN ('integrity','missing','storage','timeout'))
) STRICT, WITHOUT ROWID;

ALTER TABLE ticket_archive_compaction ADD COLUMN failure_streak INTEGER NOT NULL DEFAULT 0
    CHECK (failure_streak BETWEEN 0 AND 6);
ALTER TABLE ticket_archive_compaction ADD COLUMN breaker_until INTEGER NOT NULL DEFAULT 0
    CHECK (breaker_until >= 0);
