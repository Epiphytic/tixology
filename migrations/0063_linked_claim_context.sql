-- Apply after schema 62. Earlier hosts reject schema 63. Restore a schema 62
-- backup to roll back the host and database together.
CREATE TABLE rdf_linked_claim_context (
    task_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id)
) STRICT, WITHOUT ROWID;

-- A NULL document identifies an inline head that still supplies its own bytes.
-- A source version can repeat after deletion. The archive ID cannot repeat.
CREATE TABLE rdf_inline_claim_archive (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    version INTEGER NOT NULL,
    current INTEGER NOT NULL DEFAULT 1,
    document TEXT,
    CHECK (current = (document IS NULL))
) STRICT;

CREATE UNIQUE INDEX rdf_inline_claim_current
    ON rdf_inline_claim_archive(destination,source) WHERE current=1;

ALTER TABLE task_revision_context
    ADD COLUMN inline_archive_id INTEGER REFERENCES rdf_inline_claim_archive(id);

CREATE INDEX rdf_inline_claim_pins
    ON task_revision_context(inline_archive_id) WHERE inline_archive_id IS NOT NULL;

CREATE TRIGGER rdf_inline_claim_head_update
BEFORE UPDATE OF destination, source, version, document, staged ON import_graphs
WHEN OLD.staged=0 AND (OLD.destination<>NEW.destination OR OLD.source<>NEW.source
    OR OLD.version<>NEW.version OR OLD.document<>NEW.document OR OLD.staged<>NEW.staged)
BEGIN
    UPDATE rdf_inline_claim_archive SET current=0, document=OLD.document
    WHERE destination=OLD.destination AND source=OLD.source AND version=OLD.version
      AND current=1;
END;

CREATE TRIGGER rdf_inline_claim_head_delete BEFORE DELETE ON import_graphs
WHEN OLD.staged=0
BEGIN
    UPDATE rdf_inline_claim_archive SET current=0, document=OLD.document
    WHERE destination=OLD.destination AND source=OLD.source AND version=OLD.version
      AND current=1;
END;

-- Keep the archive while any revision context refers to it.
CREATE TRIGGER rdf_inline_claim_unpin AFTER DELETE ON task_revision_context
WHEN OLD.inline_archive_id IS NOT NULL
BEGIN
    DELETE FROM rdf_inline_claim_archive WHERE id=OLD.inline_archive_id
      AND NOT EXISTS (
          SELECT 1 FROM task_revision_context WHERE inline_archive_id=OLD.inline_archive_id
      );
END;

CREATE TABLE rdf_linked_claim_link_gaps (
    task_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    version INTEGER NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('index_unavailable','link_limit')),
    PRIMARY KEY (task_id,revision,destination,source),
    FOREIGN KEY (task_id,revision) REFERENCES task_work_revisions(task_id,revision)
) STRICT, WITHOUT ROWID;

CREATE INDEX rdf_linked_claim_reference_index ON rdf_assertions(revision,subject,object)
WHERE predicate='urn:tixology:relation:references'
  AND subject GLOB '<urn:tixology:node:*>' AND object GLOB '<urn:tixology:node:*>';
