-- Existing sources and index writers require explicit adjacency qualification.
ALTER TABLE rdf_index_revisions ADD COLUMN adjacency_ready INTEGER NOT NULL DEFAULT 0
    CHECK (adjacency_ready IN (0,1));
ALTER TABLE rdf_index_revisions ADD COLUMN adjacency_blocked INTEGER NOT NULL DEFAULT 0
    CHECK (adjacency_blocked IN (0,1) AND adjacency_blocked+adjacency_ready<=1);

CREATE TABLE rdf_neighborhood_partitions (
    id INTEGER PRIMARY KEY,
    revision TEXT NOT NULL REFERENCES rdf_index_revisions(id),
    fingerprint TEXT NOT NULL,
    required_count INTEGER NOT NULL CHECK (required_count BETWEEN 0 AND 3),
    UNIQUE(revision, fingerprint)
) STRICT;

-- Node IDs stay stable when their paths move. Requirements refer to live
-- paths through nodes on each read; an absent node leaves the group hidden.
CREATE TABLE rdf_neighborhood_requirements (
    partition INTEGER NOT NULL REFERENCES rdf_neighborhood_partitions(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL,
    PRIMARY KEY (partition, node_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX rdf_neighborhood_requirements_by_node
    ON rdf_neighborhood_requirements(node_id,partition);

ALTER TABLE rdf_assertions ADD COLUMN neighborhood_partition INTEGER
    REFERENCES rdf_neighborhood_partitions(id);
CREATE INDEX rdf_assertions_neighborhood_forward
    ON rdf_assertions(revision,neighborhood_partition,subject,predicate,object)
    WHERE neighborhood_partition IS NOT NULL;
CREATE INDEX rdf_assertions_neighborhood_reverse
    ON rdf_assertions(revision,neighborhood_partition,object,predicate,subject)
    WHERE neighborhood_partition IS NOT NULL;
CREATE INDEX rdf_assertions_neighborhood_partition
    ON rdf_assertions(neighborhood_partition)
    WHERE neighborhood_partition IS NOT NULL;
CREATE INDEX rdf_assertions_neighborhood_pending
    ON rdf_assertions(revision,subject,predicate,object)
    WHERE neighborhood_partition IS NULL;

-- The metadata footprint can be bounded before an edge query touches payload
-- rows. Writes count unique indexed assertions within their own source.
CREATE TABLE rdf_neighborhood_degree (
    revision TEXT NOT NULL REFERENCES rdf_index_revisions(id),
    direction INTEGER NOT NULL CHECK (direction IN (0,1)),
    entity TEXT NOT NULL,
    partition INTEGER NOT NULL REFERENCES rdf_neighborhood_partitions(id),
    degree INTEGER NOT NULL CHECK (degree BETWEEN 1 AND 4096),
    PRIMARY KEY (revision,direction,entity,partition)
) STRICT, WITHOUT ROWID;
CREATE INDEX rdf_neighborhood_degree_by_partition ON rdf_neighborhood_degree(partition);

CREATE TRIGGER rdf_neighborhood_assign_after_insert
BEFORE INSERT ON rdf_assertions WHEN NEW.neighborhood_partition IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'assign RDF adjacency after assertion insertion');
END;

CREATE TRIGGER rdf_neighborhood_unqualified_insert
AFTER INSERT ON rdf_assertions WHEN NEW.neighborhood_partition IS NULL
BEGIN
    UPDATE rdf_index_revisions SET adjacency_ready=0
    WHERE id=NEW.revision AND adjacency_ready=1;
END;

CREATE TRIGGER rdf_neighborhood_assign_once
BEFORE UPDATE OF neighborhood_partition ON rdf_assertions
WHEN NEW.neighborhood_partition IS NOT OLD.neighborhood_partition
    AND (OLD.neighborhood_partition IS NOT NULL OR NOT EXISTS (
        SELECT 1 FROM rdf_neighborhood_partitions p
        WHERE p.id=NEW.neighborhood_partition AND p.revision=NEW.revision
    ))
BEGIN
    SELECT RAISE(ABORT, 'invalid RDF adjacency partition');
END;

CREATE TRIGGER rdf_neighborhood_count_assertion
AFTER UPDATE OF neighborhood_partition ON rdf_assertions
WHEN OLD.neighborhood_partition IS NULL AND NEW.neighborhood_partition IS NOT NULL
BEGIN
    INSERT INTO rdf_neighborhood_degree(revision,direction,entity,partition,degree)
    VALUES(NEW.revision,0,NEW.subject,NEW.neighborhood_partition,1)
    ON CONFLICT(revision,direction,entity,partition) DO UPDATE SET degree=degree+1;
    INSERT INTO rdf_neighborhood_degree(revision,direction,entity,partition,degree)
    SELECT NEW.revision,1,NEW.object,NEW.neighborhood_partition,1
    WHERE substr(NEW.object,1,1)='<' OR substr(NEW.object,1,2)='_:'
    ON CONFLICT(revision,direction,entity,partition) DO UPDATE SET degree=degree+1;
END;

CREATE TRIGGER rdf_neighborhood_remove_assertion
AFTER DELETE ON rdf_assertions WHEN OLD.neighborhood_partition IS NOT NULL
BEGIN
    DELETE FROM rdf_neighborhood_degree
    WHERE revision=OLD.revision AND direction=0 AND entity=OLD.subject
      AND partition=OLD.neighborhood_partition AND degree=1;
    DELETE FROM rdf_neighborhood_degree
    WHERE revision=OLD.revision AND direction=1 AND entity=OLD.object
      AND partition=OLD.neighborhood_partition AND degree=1;
    UPDATE rdf_neighborhood_degree SET degree=degree-1
    WHERE revision=OLD.revision AND direction=0 AND entity=OLD.subject
      AND partition=OLD.neighborhood_partition;
    UPDATE rdf_neighborhood_degree SET degree=degree-1
    WHERE revision=OLD.revision AND direction=1 AND entity=OLD.object
      AND partition=OLD.neighborhood_partition;
    -- At most one partition and its three requirements are collected
    -- per assertion deleted by the existing bounded retired-index sweep.
    DELETE FROM rdf_neighborhood_partitions WHERE id=OLD.neighborhood_partition
      AND NOT EXISTS (
          SELECT 1 FROM rdf_neighborhood_degree WHERE partition=OLD.neighborhood_partition
      );
END;

CREATE TABLE rdf_neighborhood_sessions (
    id TEXT NOT NULL PRIMARY KEY,
    actor TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    query_key TEXT NOT NULL,
    source_revisions TEXT NOT NULL CHECK (length(source_revisions)<=18000),
    initial_ranges TEXT NOT NULL CHECK (length(initial_ranges)<=24576),
    result_sha256 TEXT NOT NULL,
    coverage_complete INTEGER NOT NULL CHECK (coverage_complete IN (0,1)),
    expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX rdf_neighborhood_sessions_expiry ON rdf_neighborhood_sessions(expires_at,id);
CREATE INDEX rdf_neighborhood_sessions_actor ON rdf_neighborhood_sessions(actor,expires_at);

CREATE TABLE rdf_neighborhood_cursors (
    token TEXT NOT NULL PRIMARY KEY,
    session TEXT NOT NULL REFERENCES rdf_neighborhood_sessions(id) ON DELETE CASCADE,
    position INTEGER NOT NULL CHECK (position BETWEEN 1 AND 255),
    UNIQUE(session,position)
) STRICT, WITHOUT ROWID;

-- Archive fallback reuses the validation table's statement deduplication
-- and bounded slice cleanup. Hash keys keep temporary proof rows compact.
ALTER TABLE rdf_validation_named ADD COLUMN adjacency_forward TEXT;
ALTER TABLE rdf_validation_named ADD COLUMN adjacency_reverse TEXT;
CREATE INDEX rdf_validation_adjacency_forward
    ON rdf_validation_named(stage_id,adjacency_forward) WHERE adjacency_forward IS NOT NULL;
CREATE INDEX rdf_validation_adjacency_reverse
    ON rdf_validation_named(stage_id,adjacency_reverse) WHERE adjacency_reverse IS NOT NULL;
