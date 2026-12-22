CREATE TABLE ticket_archive_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    generation INTEGER NOT NULL CHECK (generation > 0),
    settings TEXT NOT NULL,
    configured_by TEXT NOT NULL,
    configured_grants TEXT NOT NULL CHECK (json_valid(configured_grants)),
    approved_by TEXT,
    approved_grants TEXT CHECK (approved_grants IS NULL OR json_valid(approved_grants)),
    approved_until INTEGER,
    paused INTEGER NOT NULL CHECK (paused IN (0, 1)),
    cursor TEXT NOT NULL DEFAULT '',
    next_run INTEGER NOT NULL DEFAULT 0,
    last_report TEXT,
    CHECK ((approved_by IS NULL) = (approved_until IS NULL)),
    CHECK ((approved_by IS NULL) = (approved_grants IS NULL)),
    CHECK (approved_by IS NULL OR configured_by <> approved_by)
) STRICT;

CREATE TABLE ticket_archive_policy_audit (
    event_id TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL,
    principal TEXT NOT NULL,
    operation TEXT NOT NULL,
    recorded_at INTEGER NOT NULL
) STRICT;

CREATE INDEX ticket_archive_completed_path ON nodes(path)
    WHERE task_open = 0 AND substr(path,1,6) = '/task/';
