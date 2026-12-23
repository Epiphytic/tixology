-- References recorded before source-side tracking cannot be ruled out locally.
-- Keep this proof requirement separate from source holds that extend reads.
CREATE TABLE artifact_retention_legacy_inventory (
    artifact TEXT PRIMARY KEY
) STRICT;
INSERT INTO artifact_retention_legacy_inventory(artifact)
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


CREATE INDEX artifact_retention_transcript_source ON workspace_artifacts(transcript_source)
WHERE transcript_source IS NOT NULL;
CREATE INDEX artifact_retention_media_source ON workspace_artifacts(
    CASE WHEN json_valid(media_options) THEN json_extract(media_options,'$.source_id') END
);
