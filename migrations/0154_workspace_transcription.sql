CREATE TABLE workspace_transcription_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    engine_digest TEXT NOT NULL,
    max_seconds INTEGER NOT NULL CHECK (max_seconds > 0),
    max_bytes INTEGER NOT NULL CHECK (max_bytes > 0),
    lease_seconds INTEGER NOT NULL CHECK (lease_seconds > 0)
) STRICT;

CREATE TABLE workspace_transcription_consent (
    source_id TEXT PRIMARY KEY,
    source_digest TEXT NOT NULL,
    owner TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    allowed INTEGER NOT NULL CHECK (allowed IN (0, 1))
) STRICT;

CREATE TABLE workspace_transcription_jobs (
    id TEXT PRIMARY KEY,
    transcript_id TEXT NOT NULL UNIQUE,
    source_id TEXT NOT NULL,
    source_digest TEXT NOT NULL,
    requester TEXT NOT NULL,
    consent_revision INTEGER NOT NULL,
    config_digest TEXT NOT NULL,
    engine_digest TEXT NOT NULL,
    language TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'retry', 'failed', 'cancelled', 'published')),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    lease_until INTEGER,
    attempts INTEGER NOT NULL CHECK (attempts BETWEEN 0 AND 3),
    reserved_seconds INTEGER NOT NULL CHECK (reserved_seconds > 0),
    reserved_bytes INTEGER NOT NULL CHECK (reserved_bytes > 0),
    UNIQUE (source_id, source_digest, config_digest, consent_revision, language)
) STRICT;

ALTER TABLE workspace_artifacts ADD COLUMN transcript_job TEXT REFERENCES workspace_transcription_jobs(id);
ALTER TABLE workspace_artifacts ADD COLUMN transcript_generation INTEGER;
ALTER TABLE workspace_artifacts ADD COLUMN transcript_source TEXT;
ALTER TABLE workspace_artifacts ADD COLUMN transcript_source_digest TEXT;

-- A verified archive pointer and its fenced publication receipt enter the
-- catalog together, including on hosts that autocommit individual statements.
CREATE TRIGGER workspace_transcription_publication
AFTER INSERT ON workspace_artifacts WHEN NEW.transcript_job IS NOT NULL
BEGIN
    UPDATE workspace_transcription_jobs SET state = 'published', lease_until = NULL
    WHERE id = NEW.transcript_job AND transcript_id = NEW.id
      AND source_id = NEW.transcript_source AND source_digest = NEW.transcript_source_digest
      AND requester = NEW.owner AND generation = NEW.transcript_generation AND state = 'running';
    SELECT CASE WHEN changes() != 1 THEN RAISE(ABORT, 'missing transcription publication fence') END;
END;
