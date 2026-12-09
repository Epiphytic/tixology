-- Existing archives predate signed publication audit fields.
ALTER TABLE rdf_publications ADD COLUMN actor TEXT;
ALTER TABLE rdf_publications ADD COLUMN event_id TEXT;
ALTER TABLE rdf_publications ADD COLUMN publication_sequence INTEGER;
ALTER TABLE rdf_publications ADD COLUMN payload_stage TEXT;
CREATE UNIQUE INDEX rdf_publication_payload_stage ON rdf_publications(payload_stage)
    WHERE payload_stage IS NOT NULL;

-- Unindexed payloads are assembled by the transfer before publication.
-- The publication row authorizes their use after the source head moves.
CREATE TABLE rdf_transfer_payload_parts (
    stage_id TEXT NOT NULL,
    part INTEGER NOT NULL CHECK (part >= 0),
    turtle TEXT NOT NULL,
    PRIMARY KEY (stage_id, part)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER rdf_publication_payload_collect AFTER DELETE ON rdf_publications
WHEN OLD.payload_stage IS NOT NULL
BEGIN
    DELETE FROM rdf_transfer_payload_parts WHERE stage_id=OLD.payload_stage;
END;

CREATE TABLE rdf_validation_generation (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generation INTEGER NOT NULL CHECK (generation >= 0)
) STRICT;
INSERT INTO rdf_validation_generation VALUES (1, 0);

CREATE TABLE rdf_stage_validation (
    stage_id TEXT PRIMARY KEY REFERENCES rdf_stages(id) ON DELETE CASCADE,
    progress TEXT NOT NULL
) STRICT, WITHOUT ROWID;

-- Intern exact named statements once per stage. Both sides compare the same
-- ordered keys, so comparison pages do not have to materialize RDF terms.
CREATE TABLE rdf_validation_named (
    key INTEGER PRIMARY KEY,
    stage_id TEXT NOT NULL REFERENCES rdf_stages(id) ON DELETE CASCADE,
    statement TEXT NOT NULL,
    slice INTEGER NOT NULL,
    sides INTEGER NOT NULL CHECK (sides BETWEEN 1 AND 3),
    UNIQUE (stage_id, statement)
) STRICT;
CREATE INDEX rdf_validation_named_slice ON rdf_validation_named(stage_id, slice);
CREATE INDEX rdf_validation_named_incoming ON rdf_validation_named(stage_id, key)
    WHERE (sides & 1) = 1;
CREATE INDEX rdf_validation_named_current ON rdf_validation_named(stage_id, key)
    WHERE (sides & 2) = 2;

CREATE TABLE rdf_validation_blank (
    stage_id TEXT NOT NULL REFERENCES rdf_stages(id) ON DELETE CASCADE,
    side INTEGER NOT NULL CHECK (side IN (0, 1)),
    node INTEGER NOT NULL,
    statement TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    slice INTEGER NOT NULL,
    PRIMARY KEY (stage_id, side, node, statement)
) STRICT, WITHOUT ROWID;
CREATE INDEX rdf_validation_blank_slice ON rdf_validation_blank(stage_id, slice);
CREATE INDEX rdf_validation_blank_incoming_slice ON rdf_validation_blank(stage_id, slice)
    WHERE side=0;
CREATE UNIQUE INDEX rdf_validation_blank_exact ON rdf_validation_blank(stage_id, side, statement);

-- The generation follows effective project changes in the same transaction.
-- Stage progress and immutable index maintenance leave it unchanged.
CREATE TRIGGER rdf_validation_grant_added AFTER INSERT ON grants
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
CREATE TRIGGER rdf_validation_grant_changed AFTER UPDATE ON grants
WHEN (old.id, old.parent_id, old.issuer, old.recipient, old.tree, old.branch,
      old.actions, old.expires_at, old.delegable, old.depth, old.revoked_at, old.deployment_depth)
  IS NOT (new.id, new.parent_id, new.issuer, new.recipient, new.tree, new.branch,
          new.actions, new.expires_at, new.delegable, new.depth, new.revoked_at, new.deployment_depth)
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
CREATE TRIGGER rdf_validation_grant_removed AFTER DELETE ON grants
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
CREATE TRIGGER rdf_validation_key_revoked AFTER INSERT ON revoked_keys
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER rdf_validation_pool_added AFTER INSERT ON pool_bindings
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
CREATE TRIGGER rdf_validation_pool_changed AFTER UPDATE OF removed_at ON pool_bindings
WHEN old.removed_at IS NOT new.removed_at
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER rdf_validation_projection_added AFTER INSERT ON deployment_projection
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
CREATE TRIGGER rdf_validation_projection_changed AFTER UPDATE ON deployment_projection
WHEN (old.version, old.ledger, old.revision) IS NOT (new.version, new.ledger, new.revision)
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER rdf_validation_node_added AFTER INSERT ON nodes
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
CREATE TRIGGER rdf_validation_node_moved AFTER UPDATE OF id,path ON nodes
WHEN (old.id, old.path) IS NOT (new.id, new.path)
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
CREATE TRIGGER rdf_validation_node_removed AFTER DELETE ON nodes
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;

CREATE TRIGGER rdf_validation_source_added AFTER INSERT ON import_graphs
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
CREATE TRIGGER rdf_validation_source_changed AFTER UPDATE ON import_graphs
WHEN (old.destination, old.source, old.version, old.document, old.staged, old.updated_at)
  IS NOT (new.destination, new.source, new.version, new.document, new.staged, new.updated_at)
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
CREATE TRIGGER rdf_validation_source_removed AFTER DELETE ON import_graphs
BEGIN
    UPDATE rdf_validation_generation SET generation = generation + 1 WHERE id = 1;
END;
