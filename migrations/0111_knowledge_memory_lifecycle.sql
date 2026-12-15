-- Keep the primary row as an ID tombstone after collection. The immutable
-- evidence references, author, event and review metadata remain on this row.
ALTER TABLE knowledge_memory ADD COLUMN lifecycle_sequence INTEGER NOT NULL DEFAULT 0;
ALTER TABLE knowledge_memory ADD COLUMN challenged INTEGER NOT NULL DEFAULT 0 CHECK (challenged IN (0, 1));
ALTER TABLE knowledge_memory ADD COLUMN binding_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE knowledge_memory ADD COLUMN ended_at INTEGER;
ALTER TABLE knowledge_memory ADD COLUMN pruned_at INTEGER;

DROP INDEX knowledge_memory_expiry;
CREATE INDEX knowledge_memory_expiry ON knowledge_memory (expires_at, id)
    WHERE expires_at IS NOT NULL AND ended_at IS NULL;
CREATE INDEX knowledge_memory_collection ON knowledge_memory (ended_at, id)
    WHERE ended_at IS NOT NULL AND pruned_at IS NULL;
CREATE INDEX knowledge_memory_dynamic ON knowledge_memory (id)
    WHERE expires_at IS NULL AND ended_at IS NULL AND lifetime ->> '$.kind' <> 'permanent';

CREATE TRIGGER knowledge_memory_keep_id
BEFORE DELETE ON knowledge_memory
BEGIN SELECT RAISE(ABORT, 'memory IDs remain reserved'); END;

CREATE TRIGGER knowledge_memory_evidence_immutable
BEFORE UPDATE OF id, author, event_id, created_at, confidence, evidence ON knowledge_memory
BEGIN SELECT RAISE(ABORT, 'memory evidence is immutable'); END;

CREATE TABLE knowledge_memory_lifecycle (
    id TEXT NOT NULL REFERENCES knowledge_memory(id),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    action TEXT NOT NULL CHECK (action IN ('confirm', 'challenge', 'replace', 'retire')),
    event_id TEXT NOT NULL UNIQUE,
    actor TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    evidence TEXT NOT NULL CHECK (json_type(evidence) IS 'array'),
    previous_lifetime TEXT NOT NULL,
    next_lifetime TEXT,
    replacement_id TEXT REFERENCES knowledge_memory(id),
    PRIMARY KEY (id, sequence)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER knowledge_memory_lifecycle_no_replace
BEFORE INSERT ON knowledge_memory_lifecycle
WHEN EXISTS (SELECT 1 FROM knowledge_memory_lifecycle
             WHERE (id = NEW.id AND sequence = NEW.sequence) OR event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'memory lifecycle evidence is immutable'); END;

CREATE TRIGGER knowledge_memory_lifecycle_no_update
BEFORE UPDATE ON knowledge_memory_lifecycle
BEGIN SELECT RAISE(ABORT, 'memory lifecycle evidence is immutable'); END;

CREATE TRIGGER knowledge_memory_lifecycle_no_delete
BEFORE DELETE ON knowledge_memory_lifecycle
BEGIN SELECT RAISE(ABORT, 'memory lifecycle evidence is immutable'); END;

CREATE TABLE knowledge_memory_retention (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    grace_seconds INTEGER NOT NULL CHECK (grace_seconds BETWEEN 0 AND 31536000),
    scan_after TEXT NOT NULL DEFAULT '',
    scan_until TEXT,
    next_scan INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;
INSERT INTO knowledge_memory_retention (singleton, grace_seconds) VALUES (1, 604800);

CREATE TABLE knowledge_memory_versions (
    track TEXT NOT NULL,
    version TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    activated_at INTEGER NOT NULL,
    retired_at INTEGER,
    PRIMARY KEY (track, version)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX knowledge_memory_current_version
    ON knowledge_memory_versions (track) WHERE retired_at IS NULL;

-- Ticket and phase lifetimes cannot revive if their subject opens again.
CREATE TABLE knowledge_memory_anchor_epochs (
    kind TEXT NOT NULL CHECK (kind IN ('ticket', 'phase')),
    anchor TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    PRIMARY KEY (kind, anchor)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER knowledge_memory_ticket_close AFTER UPDATE OF task_open ON nodes
WHEN OLD.task_open = 1 AND NEW.task_open <> 1 AND substr(OLD.path, 1, 6) = '/task/'
BEGIN
    INSERT INTO knowledge_memory_anchor_epochs VALUES ('ticket', OLD.id, 1)
    ON CONFLICT(kind, anchor) DO UPDATE SET epoch = epoch + 1;
END;

CREATE TRIGGER knowledge_memory_ticket_delete AFTER DELETE ON nodes
WHEN substr(OLD.path, 1, 6) = '/task/'
BEGIN
    INSERT INTO knowledge_memory_anchor_epochs VALUES ('ticket', OLD.id, 1)
    ON CONFLICT(kind, anchor) DO UPDATE SET epoch = epoch + 1;
END;

CREATE TRIGGER knowledge_memory_phase_finish AFTER UPDATE OF stage ON workflow_phases
WHEN OLD.stage IS NOT 'verified_integration' AND NEW.stage IS 'verified_integration'
BEGIN
    INSERT INTO knowledge_memory_anchor_epochs VALUES ('phase', OLD.id, 1)
    ON CONFLICT(kind, anchor) DO UPDATE SET epoch = epoch + 1;
END;

CREATE TRIGGER knowledge_memory_phase_delete AFTER DELETE ON workflow_phases
BEGIN
    INSERT INTO knowledge_memory_anchor_epochs VALUES ('phase', OLD.id, 1)
    ON CONFLICT(kind, anchor) DO UPDATE SET epoch = epoch + 1;
END;
