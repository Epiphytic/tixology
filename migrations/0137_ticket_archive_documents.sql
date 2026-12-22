-- Store compact references only. The exact original document lives off-database.
CREATE TABLE ticket_archive_documents (
    task_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    node_version INTEGER NOT NULL CHECK (node_version > 0),
    completed_at INTEGER NOT NULL CHECK (completed_at > 0),
    object_key TEXT NOT NULL CHECK (
        length(object_key) = 67 AND substr(object_key, 1, 3) = 'v1/'
        AND substr(object_key, 4) NOT GLOB '*[^0-9a-f]*'
    ),
    key_version INTEGER NOT NULL CHECK (key_version BETWEEN 1 AND 4294967295),
    original_digest TEXT NOT NULL CHECK (
        length(original_digest) = 64 AND original_digest NOT GLOB '*[^0-9a-f]*'
    )
) STRICT, WITHOUT ROWID;

-- A restore trigger holds this marker only for the duration of its statement.
CREATE TABLE ticket_archive_restoring (
    task_id TEXT PRIMARY KEY NOT NULL
) STRICT, WITHOUT ROWID;

-- An exact document must be restored before a legacy mutation or reopen.
CREATE TRIGGER ticket_archive_document_fence
BEFORE UPDATE OF document, version, path, task_open ON nodes
WHEN EXISTS (SELECT 1 FROM ticket_archive_documents WHERE task_id = OLD.id)
AND NOT EXISTS (SELECT 1 FROM ticket_archive_restoring WHERE task_id = OLD.id)
BEGIN
    SELECT RAISE(ABORT, 'restore archived ticket before editing');
END;

CREATE TRIGGER ticket_archive_preserve_pointer
BEFORE DELETE ON ticket_archive_documents
WHEN NOT EXISTS (SELECT 1 FROM ticket_archive_restoring WHERE task_id = OLD.task_id)
BEGIN
    SELECT RAISE(ABORT, 'restore archived ticket before removing its reference');
END;

CREATE TRIGGER ticket_archive_pointer_immutable
BEFORE UPDATE ON ticket_archive_documents
BEGIN
    SELECT RAISE(ABORT, 'archived ticket reference is immutable');
END;

CREATE TRIGGER ticket_archive_pointer_no_replace
BEFORE INSERT ON ticket_archive_documents
WHEN EXISTS (SELECT 1 FROM ticket_archive_documents WHERE task_id = NEW.task_id)
BEGIN
    SELECT RAISE(ABORT, 'archived ticket reference already exists');
END;

-- Original and projected bytes are parameters to a write-only operation.
CREATE VIEW ticket_archive_swap AS
SELECT task_id, node_version, completed_at, object_key, key_version, original_digest,
       NULL AS original, NULL AS projection
FROM ticket_archive_documents WHERE 0;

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
    VALUES (NEW.task_id, NEW.node_version, NEW.completed_at, NEW.object_key,
            NEW.key_version, NEW.original_digest);
END;

CREATE VIEW ticket_archive_restore AS
SELECT task_id, node_version, completed_at, object_key, key_version, original_digest,
       NULL AS original, NULL AS projection
FROM ticket_archive_documents WHERE 0;

CREATE TRIGGER ticket_archive_restore_insert
INSTEAD OF INSERT ON ticket_archive_restore
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM ticket_archive_documents WHERE task_id = NEW.task_id
        AND node_version = NEW.node_version AND completed_at = NEW.completed_at
        AND object_key = NEW.object_key AND key_version = NEW.key_version
        AND original_digest = NEW.original_digest
    ) THEN RAISE(ABORT, 'archive reference changed') END;
    INSERT INTO ticket_archive_restoring VALUES (NEW.task_id);
    UPDATE nodes SET document = NEW.original
    WHERE id = NEW.task_id AND version = NEW.node_version AND document = NEW.projection
      AND task_open = 0 AND path LIKE '/task/%'
      AND EXISTS (SELECT 1 FROM task_state
                  WHERE task_id = NEW.task_id AND completed_at = NEW.completed_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'archive source changed') END;
    DELETE FROM ticket_archive_documents WHERE task_id = NEW.task_id;
    UPDATE ticket_archive_policy SET generation = generation + 1, paused = 1,
        approved_by = NULL, approved_grants = NULL, approved_until = NULL;
    DELETE FROM ticket_archive_restoring WHERE task_id = NEW.task_id;
END;
