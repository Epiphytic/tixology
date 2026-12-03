CREATE TABLE history_entries (
    id TEXT NOT NULL PRIMARY KEY REFERENCES nodes(id),
    kind TEXT NOT NULL CHECK (kind IN ('adr', 'pr', 'approval')),
    commit_hash TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    supersedes TEXT REFERENCES history_entries(id),
    CHECK (id != supersedes)
);

-- Legacy record edges have a null timestamp and remain available in exports.
ALTER TABLE edges ADD COLUMN history_recorded_at INTEGER
    CHECK (history_recorded_at IS NULL OR kind = 'records');

CREATE INDEX history_timeline ON edges(to_id, history_recorded_at DESC, from_id DESC)
    WHERE kind = 'records' AND history_recorded_at IS NOT NULL;
