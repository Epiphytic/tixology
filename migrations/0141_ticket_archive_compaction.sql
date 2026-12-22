-- Unattended payload eviction requires distinct, explicit approval.
CREATE TABLE ticket_archive_compaction (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL CHECK (revision > 0),
    preview_generation INTEGER NOT NULL CHECK (preview_generation > 0),
    settings TEXT NOT NULL CHECK (json_valid(settings)),
    configured_by TEXT NOT NULL,
    configured_grants TEXT NOT NULL CHECK (json_valid(configured_grants)),
    configured_until INTEGER,
    approved_by TEXT,
    approved_grants TEXT CHECK (approved_grants IS NULL OR json_valid(approved_grants)),
    approved_at INTEGER,
    approved_until INTEGER,
    paused INTEGER NOT NULL DEFAULT 1 CHECK (paused IN (0, 1)),
    cursor TEXT NOT NULL DEFAULT '',
    next_run INTEGER NOT NULL DEFAULT 0,
    batch_id INTEGER NOT NULL DEFAULT 0 CHECK (batch_id >= 0),
    batch_until INTEGER NOT NULL DEFAULT 0,
    pending TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(pending)),
    last_report TEXT CHECK (last_report IS NULL OR json_valid(last_report)),
    CHECK ((approved_by IS NULL) = (approved_until IS NULL)),
    CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
    CHECK ((approved_by IS NULL) = (approved_grants IS NULL)),
    CHECK (approved_by IS NULL OR configured_by <> approved_by)
) STRICT;

-- Reconfiguration and revocation cannot refund reservations.
CREATE TABLE ticket_archive_compaction_usage (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    utc_day INTEGER NOT NULL CHECK (utc_day >= 0),
    items INTEGER NOT NULL CHECK (items >= 0),
    bytes INTEGER NOT NULL CHECK (bytes >= 0)
) STRICT;
