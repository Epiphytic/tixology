CREATE TABLE workspace_collection_receipts (
    operation TEXT PRIMARY KEY, root TEXT NOT NULL, actor TEXT NOT NULL, family TEXT NOT NULL CHECK(json_valid(family)),
    destinations TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(destinations)),
    retirement_event TEXT UNIQUE, fingerprint TEXT, committed_at INTEGER, seal_released_at INTEGER
) STRICT;

CREATE INDEX workspace_collection_unreleased_root ON workspace_collection_receipts(root,operation)
WHERE committed_at IS NULL AND seal_released_at IS NULL;

CREATE TABLE workspace_collection_reference_fences (
    source_project TEXT NOT NULL, artifact TEXT NOT NULL,
    operation TEXT NOT NULL, expires_at INTEGER NOT NULL,
    PRIMARY KEY(source_project,artifact)
) STRICT;

CREATE TRIGGER workspace_collection_reference_epoch_insert
BEFORE INSERT ON artifact_retention_reference_epochs
WHEN EXISTS(SELECT 1 FROM workspace_collection_reference_fences f
    WHERE f.source_project=NEW.source_project AND f.artifact=NEW.artifact AND f.expires_at>unixepoch())
BEGIN SELECT RAISE(ABORT,'artifact reference inventory is locked'); END;
CREATE TRIGGER workspace_collection_reference_epoch_update
BEFORE UPDATE ON artifact_retention_reference_epochs
WHEN EXISTS(SELECT 1 FROM workspace_collection_reference_fences f
    WHERE f.source_project=NEW.source_project AND f.artifact=NEW.artifact AND f.expires_at>unixepoch())
BEGIN SELECT RAISE(ABORT,'artifact reference inventory is locked'); END;


CREATE TRIGGER workspace_transcription_collection_epoch_insert
AFTER INSERT ON workspace_transcription_jobs
BEGIN
    INSERT INTO artifact_retention_reference_epochs VALUES ('',NEW.source_id,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.source_id;
END;
CREATE TRIGGER workspace_transcription_collection_epoch_update
AFTER UPDATE OF state ON workspace_transcription_jobs
WHEN NEW.state IS NOT OLD.state
BEGIN
    INSERT INTO artifact_retention_reference_epochs VALUES ('',NEW.source_id,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.source_id;
END;
