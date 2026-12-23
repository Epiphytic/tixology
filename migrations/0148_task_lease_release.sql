CREATE TABLE task_lease_releases (
    task_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    released_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, owner, operation_id)
) STRICT;
