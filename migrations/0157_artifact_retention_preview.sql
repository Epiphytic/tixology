-- References recorded before source-side tracking cannot be ruled out locally.
INSERT OR IGNORE INTO artifact_legacy_holds(artifact)
SELECT id FROM workspace_artifacts
UNION
SELECT id FROM workspace_uploads WHERE state='published';

CREATE TABLE artifact_retention_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    finished_days INTEGER NOT NULL CHECK (finished_days BETWEEN 1 AND 365),
    unused_months INTEGER NOT NULL CHECK (unused_months BETWEEN 1 AND 36)
) STRICT;

CREATE TABLE artifact_retention_overrides (
    artifact TEXT PRIMARY KEY,
    finished_days INTEGER CHECK (finished_days BETWEEN 1 AND 365),
    unused_months INTEGER CHECK (unused_months BETWEEN 1 AND 36),
    pinned INTEGER NOT NULL CHECK (pinned IN (0,1))
) STRICT;

CREATE TABLE artifact_retention_usage (
    artifact TEXT PRIMARY KEY,
    last_used_at INTEGER NOT NULL
) STRICT;
