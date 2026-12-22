CREATE TABLE ticket_archive_access (
    task_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    policy_generation INTEGER NOT NULL CHECK (policy_generation > 0),
    covered_until INTEGER NOT NULL CHECK (covered_until > 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE ticket_archive_holds (
    task_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
