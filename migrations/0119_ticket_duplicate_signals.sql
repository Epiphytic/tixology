-- Project exact ticket metadata separately from ordinary full-text search.
CREATE TABLE ticket_duplicate_signals (
    ticket_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    kind INTEGER NOT NULL,
    value TEXT NOT NULL,
    path TEXT NOT NULL,
    task_open INTEGER NOT NULL,
    PRIMARY KEY (ticket_id, kind, value)
) WITHOUT ROWID;
CREATE INDEX ticket_duplicate_signal_paths
    ON ticket_duplicate_signals(kind, value, path, ticket_id);
CREATE INDEX ticket_duplicate_open_signal_paths
    ON ticket_duplicate_signals(kind, value, path, ticket_id) WHERE task_open = 1;

CREATE VIEW ticket_duplicate_signal_fields(kind, field, shape) AS VALUES
    (1, '$.external_ref', 'text'),
    (1, '$.externalReferences', 'reference'),
    (2, '$.error_signature', 'text'),
    (2, '$.error_signatures', 'array'),
    (3, '$.files', 'array'),
    (3, '$.affected.files', 'array'),
    (3, '$.affected.paths', 'array'),
    (4, '$.capabilities', 'array'),
    (4, '$.affected.capabilities', 'array');

CREATE VIEW ticket_duplicate_signal_source AS
SELECT id AS ticket_id, kind, value, path, task_open FROM (
    SELECT n.id, fields.kind, n.path, n.task_open,
           trim(CASE fields.shape
               WHEN 'reference' THEN CASE WHEN item.type = 'object' THEN
                   CASE WHEN item.value ->> '$.relation' IN ('trackedAs', 'references', 'cites')
                         AND json_type(item.value, '$.target') = 'text'
                        THEN item.value ->> '$.target' END
               END
               ELSE CASE WHEN item.type = 'text' THEN item.value END
           END) AS value
    FROM nodes n
    CROSS JOIN ticket_duplicate_signal_fields fields
    CROSS JOIN json_each(CASE fields.shape
        WHEN 'text' THEN json_array(n.document -> fields.field)
        ELSE CASE WHEN json_type(n.document, fields.field) = 'array' THEN n.document -> fields.field ELSE '[]' END
    END) item
    WHERE n.path >= '/task/' AND n.path < '/task0'
      AND json_type(n.document) = 'object'
      AND (json_type(n.document, '$.ticket_schema_version') IS NULL
          OR (json_type(n.document, '$.ticket_schema_version') = 'integer'
              AND n.document ->> '$.ticket_schema_version' = 1))
      AND item.key < 32
)
WHERE length(CAST(value AS BLOB)) BETWEEN 1 AND 1024 AND instr(value, char(0)) = 0;

INSERT OR IGNORE INTO ticket_duplicate_signals SELECT * FROM ticket_duplicate_signal_source;

CREATE TRIGGER ticket_duplicate_signal_insert AFTER INSERT ON nodes
WHEN NEW.path >= '/task/' AND NEW.path < '/task0'
BEGIN
    INSERT OR IGNORE INTO ticket_duplicate_signals
    SELECT * FROM ticket_duplicate_signal_source WHERE ticket_id = NEW.id;
END;

CREATE TRIGGER ticket_duplicate_signal_update AFTER UPDATE OF path, document ON nodes
WHEN OLD.path IS NOT NEW.path OR OLD.document IS NOT NEW.document
BEGIN
    DELETE FROM ticket_duplicate_signals WHERE ticket_id = OLD.id;
    INSERT OR IGNORE INTO ticket_duplicate_signals
    SELECT * FROM ticket_duplicate_signal_source WHERE ticket_id = NEW.id;
END;

CREATE TRIGGER ticket_duplicate_signal_status AFTER UPDATE OF task_open ON nodes
WHEN OLD.task_open IS NOT NEW.task_open
BEGIN
    UPDATE ticket_duplicate_signals SET task_open = NEW.task_open WHERE ticket_id = NEW.id;
END;
