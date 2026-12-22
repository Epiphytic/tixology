ALTER TABLE ticket_archive_documents ADD COLUMN projection_version INTEGER NOT NULL
    DEFAULT 1 CHECK (projection_version IN (1, 2));
ALTER TABLE ticket_archive_documents ADD COLUMN projection_digest TEXT CHECK (
    (projection_version = 1 AND projection_digest IS NULL)
    OR (projection_version = 2 AND projection_digest IS NOT NULL
        AND length(projection_digest) = 64 AND projection_digest NOT GLOB '*[^0-9a-f]*')
);

-- Keep the old storage primitive readable and restorable across upgrades.
DROP TRIGGER ticket_archive_swap_insert;
CREATE TRIGGER ticket_archive_swap_insert
INSTEAD OF INSERT ON ticket_archive_swap
BEGIN
    UPDATE nodes SET document = NEW.projection
    WHERE id = NEW.task_id AND version = NEW.node_version AND document = NEW.original
      AND task_open = 0 AND path LIKE '/task/%'
      AND EXISTS (SELECT 1 FROM task_state
                  WHERE task_id = NEW.task_id AND completed_at = NEW.completed_at)
      AND NOT EXISTS (SELECT 1 FROM task_work_revisions WHERE task_id = NEW.task_id);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'archive source changed') END;
    INSERT INTO ticket_archive_documents
        (task_id, node_version, completed_at, object_key, key_version, original_digest)
    VALUES (NEW.task_id, NEW.node_version, NEW.completed_at, NEW.object_key,
            NEW.key_version, NEW.original_digest);
END;

CREATE VIEW ticket_archive_description_swap AS
SELECT task_id, node_version, completed_at, object_key, key_version, original_digest,
       NULL AS original, NULL AS projection, projection_digest
FROM ticket_archive_documents WHERE 0;

CREATE TRIGGER ticket_archive_description_swap_insert
INSTEAD OF INSERT ON ticket_archive_description_swap
BEGIN
    UPDATE nodes SET document = NEW.projection
    WHERE id = NEW.task_id AND version = NEW.node_version AND document = NEW.original
      AND task_open = 0 AND path LIKE '/task/%'
      AND EXISTS (SELECT 1 FROM task_state
                  WHERE task_id = NEW.task_id AND completed_at = NEW.completed_at)
      AND NOT EXISTS (SELECT 1 FROM task_work_revisions WHERE task_id = NEW.task_id);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'archive source changed') END;
    INSERT INTO ticket_archive_documents
        (task_id, node_version, completed_at, object_key, key_version, original_digest,
         projection_version, projection_digest)
    VALUES (NEW.task_id, NEW.node_version, NEW.completed_at, NEW.object_key,
            NEW.key_version, NEW.original_digest, 2, NEW.projection_digest);
END;
