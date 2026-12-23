-- This is source-side state only. Policy and attestation decide when it may be used.
CREATE TABLE workspace_retirements (
    operation TEXT PRIMARY KEY,
    root TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    retired_at INTEGER,
    completed_at INTEGER
) STRICT;
CREATE INDEX workspace_retirement_expiry ON workspace_retirements(expires_at) WHERE retired_at IS NULL;
CREATE INDEX workspace_retirement_incomplete ON workspace_retirements(retired_at,operation)
    WHERE retired_at IS NOT NULL AND completed_at IS NULL;

CREATE TABLE workspace_retirement_closed_leases (
    operation TEXT PRIMARY KEY
) STRICT;

CREATE TABLE workspace_retirement_members (
    artifact TEXT PRIMARY KEY,
    operation TEXT NOT NULL REFERENCES workspace_retirements(operation)
) STRICT;
CREATE INDEX workspace_retirement_family ON workspace_retirement_members(operation);

CREATE TABLE workspace_artifact_write_reservations (
    artifact TEXT PRIMARY KEY,
    source TEXT,
    owner TEXT NOT NULL,
    reserved_at INTEGER NOT NULL,
    origin TEXT NOT NULL,
    digest TEXT NOT NULL,
    object_key TEXT NOT NULL,
    key_version INTEGER NOT NULL
) STRICT;
CREATE INDEX workspace_artifact_write_source ON workspace_artifact_write_reservations(source);

CREATE TABLE workspace_retirement_objects (
    operation TEXT NOT NULL REFERENCES workspace_retirements(operation),
    namespace TEXT NOT NULL CHECK (namespace IN ('artifact','upload')),
    object_key TEXT NOT NULL,
    origin TEXT NOT NULL,
    record_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    key_version INTEGER NOT NULL,
    fenced_at INTEGER,
    PRIMARY KEY(operation, namespace, object_key)
) STRICT;

CREATE VIEW workspace_retirement_derivatives AS
SELECT id, coalesce(transcript_source, json_extract(media_options,'$.source_id')) AS source
FROM workspace_artifacts
UNION ALL
SELECT transcript_id, source_id FROM workspace_transcription_jobs
UNION ALL
SELECT artifact, source FROM workspace_artifact_write_reservations;

CREATE TRIGGER workspace_retirement_family_reserve
AFTER INSERT ON workspace_retirements
BEGIN
    INSERT INTO workspace_retirement_members(artifact,operation)
    WITH RECURSIVE family(id) AS (
        SELECT NEW.root
        UNION
        SELECT edge.id FROM workspace_retirement_derivatives edge JOIN family ON edge.source=family.id
    )
    SELECT id, NEW.operation FROM family;
END;

CREATE TRIGGER workspace_retirement_provisional_release
BEFORE DELETE ON workspace_retirements WHEN OLD.retired_at IS NULL
BEGIN
    INSERT INTO workspace_retirement_closed_leases(operation) VALUES (OLD.operation);
    DELETE FROM workspace_retirement_members WHERE operation=OLD.operation;
END;

CREATE TRIGGER workspace_retirement_capture_objects
AFTER UPDATE OF retired_at ON workspace_retirements
WHEN OLD.retired_at IS NULL AND NEW.retired_at IS NOT NULL
BEGIN
    INSERT INTO workspace_retirement_objects(operation,namespace,object_key,origin,record_id,digest,key_version)
    SELECT NEW.operation,'artifact',a.object_key,a.origin,'workspace-artifact/'||a.id,a.sha256,a.key_version
        FROM workspace_artifacts a JOIN workspace_retirement_members m ON m.artifact=a.id
        WHERE m.operation=NEW.operation AND a.object_key IS NOT NULL
    UNION
    SELECT NEW.operation,'artifact',w.object_key,w.origin,'workspace-artifact/'||w.artifact,w.digest,w.key_version
        FROM workspace_artifact_write_reservations w JOIN workspace_retirement_members m ON m.artifact=w.artifact
        WHERE m.operation=NEW.operation
    UNION
    SELECT NEW.operation,'upload',c.object_key,u.origin,
           'workspace-upload/'||u.id||'/'||u.generation||'/'||c.position,c.sha256,u.key_version
        FROM workspace_upload_chunks c JOIN workspace_uploads u USING(generation)
        JOIN workspace_retirement_members m ON m.artifact=u.id WHERE m.operation=NEW.operation;
END;

CREATE TRIGGER workspace_retirement_quota_release
AFTER UPDATE OF completed_at ON workspace_retirements
WHEN OLD.completed_at IS NULL AND NEW.completed_at IS NOT NULL
BEGIN
    DELETE FROM workspace_upload_chunks WHERE generation IN (
        SELECT generation FROM workspace_uploads JOIN workspace_retirement_members m
          ON m.artifact=workspace_uploads.id WHERE m.operation=NEW.operation
    );
    UPDATE workspace_uploads SET state='retired',size=0,cleanup_at=NULL
        WHERE id IN (SELECT artifact FROM workspace_retirement_members WHERE operation=NEW.operation);
    DELETE FROM workspace_artifacts
        WHERE id IN (SELECT artifact FROM workspace_retirement_members WHERE operation=NEW.operation);
    UPDATE workspace_transcription_jobs SET state='cancelled',lease_until=NULL
        WHERE source_id IN (SELECT artifact FROM workspace_retirement_members WHERE operation=NEW.operation);
    DELETE FROM workspace_transcription_consent
        WHERE source_id IN (SELECT artifact FROM workspace_retirement_members WHERE operation=NEW.operation);
    DELETE FROM workspace_artifact_write_reservations
        WHERE artifact IN (SELECT artifact FROM workspace_retirement_members WHERE operation=NEW.operation);
END;
