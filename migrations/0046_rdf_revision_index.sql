-- Each database stores one project. Revision IDs scope blank-node labels.
CREATE TABLE rdf_index_revisions (
    id TEXT PRIMARY KEY NOT NULL,
    stage_id TEXT UNIQUE,
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    version INTEGER,
    parts INTEGER NOT NULL DEFAULT 0 CHECK (parts>=0),
    transport_ready INTEGER NOT NULL DEFAULT 0 CHECK (transport_ready IN (0,1)),
    ready INTEGER NOT NULL DEFAULT 0 CHECK (ready IN (0,1)),
    retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0,1)),
    bytes INTEGER NOT NULL DEFAULT 0 CHECK (bytes>=0),
    assertions INTEGER NOT NULL DEFAULT 0 CHECK (assertions>=0),
    CHECK (ready<=transport_ready),
    CHECK (stage_id IS NULL OR (version IS NULL AND transport_ready=0 AND retired=0)),
    CHECK (retired=0 OR (stage_id IS NULL AND version IS NULL AND ready=0)),
    UNIQUE(destination, source, version)
) STRICT, WITHOUT ROWID;

CREATE INDEX rdf_index_retired ON rdf_index_revisions(id) WHERE retired=1;

CREATE TABLE rdf_part_content (
    digest TEXT PRIMARY KEY NOT NULL,
    turtle TEXT NOT NULL CHECK (length(CAST(turtle AS BLOB)) BETWEEN 1 AND 49152)
) STRICT, WITHOUT ROWID;

CREATE TABLE rdf_index_parts (
    revision TEXT NOT NULL REFERENCES rdf_index_revisions(id),
    part INTEGER NOT NULL CHECK (part >= 0),
    digest TEXT NOT NULL REFERENCES rdf_part_content(digest),
    PRIMARY KEY (revision, part)
) STRICT, WITHOUT ROWID;
CREATE INDEX rdf_index_parts_content ON rdf_index_parts(digest);

CREATE TRIGGER rdf_index_parts_collect AFTER DELETE ON rdf_index_parts
BEGIN
    DELETE FROM rdf_part_content WHERE digest = OLD.digest
        AND NOT EXISTS (SELECT 1 FROM rdf_index_parts WHERE digest = OLD.digest);
END;

CREATE TABLE rdf_assertions (
    revision TEXT NOT NULL REFERENCES rdf_index_revisions(id),
    subject TEXT NOT NULL,
    predicate TEXT NOT NULL,
    object TEXT NOT NULL,
    first_part INTEGER NOT NULL DEFAULT 0 CHECK (first_part>=0),
    PRIMARY KEY (revision, subject, predicate, object)
) STRICT, WITHOUT ROWID;
CREATE INDEX rdf_assertions_first_part ON rdf_assertions(revision,first_part);
CREATE INDEX rdf_assertions_reverse ON rdf_assertions(revision, object, predicate, subject);

CREATE TRIGGER rdf_index_publication_collect AFTER DELETE ON rdf_publications
BEGIN
    UPDATE rdf_index_revisions SET retired=1,ready=0,version=NULL
        WHERE destination=OLD.destination AND source=OLD.source AND version=OLD.version;
END;

CREATE TRIGGER rdf_index_stage_retire AFTER DELETE ON rdf_stages
BEGIN
    UPDATE rdf_index_revisions SET stage_id=NULL, retired=1 WHERE stage_id=OLD.id;
END;

CREATE TABLE rdf_publication_sequence (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    value INTEGER NOT NULL CHECK (value>=0)
) STRICT;
INSERT INTO rdf_publication_sequence VALUES(1,0);

CREATE TABLE rdf_source_head_history (
    sequence INTEGER PRIMARY KEY,
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    version INTEGER
) STRICT;
CREATE INDEX rdf_source_heads_by_binding ON rdf_source_head_history(destination,source,sequence DESC);

-- Scan the pre-migration heads by key. New heads enter the queue by trigger.
CREATE TABLE rdf_backfill_scan (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    finished INTEGER NOT NULL CHECK (finished IN (0,1))
) STRICT;
INSERT INTO rdf_backfill_scan VALUES(1,'','',0);

CREATE TABLE rdf_backfill_pending (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    version INTEGER NOT NULL,
    next_part INTEGER NOT NULL DEFAULT 0,
    byte_offset INTEGER NOT NULL DEFAULT 0,
    failure TEXT,
    UNIQUE(destination,source,version)
) STRICT;
CREATE INDEX rdf_backfill_ready ON rdf_backfill_pending(id) WHERE failure IS NULL;

-- At capacity, omit the optional history row. Always advance the sequence
-- and maintain the backfill queue. A gap can remain after space is available.
CREATE TRIGGER rdf_source_head_insert AFTER INSERT ON import_graphs
BEGIN
    UPDATE rdf_publication_sequence SET value=value+1;
    INSERT INTO rdf_source_head_history
        SELECT value,NEW.destination,NEW.source,NEW.version FROM rdf_publication_sequence
        WHERE (SELECT count(*) FROM rdf_source_head_history)<16384;
    INSERT OR IGNORE INTO rdf_backfill_pending(destination,source,version)
        VALUES(NEW.destination,NEW.source,NEW.version);
END;

CREATE TRIGGER rdf_source_head_update AFTER UPDATE OF version ON import_graphs
WHEN OLD.version<>NEW.version
BEGIN
    UPDATE rdf_publication_sequence SET value=value+1;
    INSERT INTO rdf_source_head_history
        SELECT value,NEW.destination,NEW.source,NEW.version FROM rdf_publication_sequence
        WHERE (SELECT count(*) FROM rdf_source_head_history)<16384;
    DELETE FROM rdf_backfill_pending
        WHERE destination=OLD.destination AND source=OLD.source AND version=OLD.version;
    UPDATE rdf_index_revisions SET retired=1,ready=0,version=NULL
        WHERE destination=OLD.destination AND source=OLD.source AND version=OLD.version
            AND (OLD.staged=0 OR transport_ready=0);
    INSERT OR IGNORE INTO rdf_backfill_pending(destination,source,version)
        VALUES(NEW.destination,NEW.source,NEW.version);
END;

CREATE TRIGGER rdf_source_head_delete AFTER DELETE ON import_graphs
BEGIN
    UPDATE rdf_publication_sequence SET value=value+1;
    INSERT INTO rdf_source_head_history
        SELECT value,OLD.destination,OLD.source,NULL FROM rdf_publication_sequence
        WHERE (SELECT count(*) FROM rdf_source_head_history)<16384;
    DELETE FROM rdf_backfill_pending
        WHERE destination=OLD.destination AND source=OLD.source AND version=OLD.version;
    UPDATE rdf_index_revisions SET retired=1,ready=0,version=NULL
        WHERE destination=OLD.destination AND source=OLD.source AND version=OLD.version
            AND (OLD.staged=0 OR transport_ready=0);
END;
