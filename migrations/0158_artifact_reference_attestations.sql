-- Observe every close transition, including imported tasks with an old
-- source timestamp. Changes to archived documents leave this witness alone.
CREATE TABLE artifact_reference_ticket_completion (
    id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    finished_at INTEGER NOT NULL
) STRICT;

-- The time of a pre-upgrade close might be unknown or imported. Start its
-- retention window at migration instead of trusting an older timestamp.
INSERT INTO artifact_reference_ticket_completion
SELECT id,unixepoch() FROM nodes WHERE task_open=0 AND substr(path,1,6)='/task/';

CREATE TRIGGER artifact_reference_ticket_insert AFTER INSERT ON nodes
WHEN NEW.task_open=0 AND substr(NEW.path,1,6)='/task/'
BEGIN
    INSERT INTO artifact_reference_ticket_completion VALUES(NEW.id,unixepoch());
END;

CREATE TRIGGER artifact_reference_ticket_close AFTER UPDATE OF task_open,path ON nodes
WHEN NEW.task_open=0 AND substr(NEW.path,1,6)='/task/'
 AND (OLD.task_open IS NOT 0 OR substr(OLD.path,1,6)!='/task/')
BEGIN
    INSERT INTO artifact_reference_ticket_completion VALUES(NEW.id,unixepoch())
    ON CONFLICT(id) DO UPDATE SET finished_at=excluded.finished_at;
END;

CREATE TRIGGER artifact_reference_ticket_reopen AFTER UPDATE OF task_open,path ON nodes
WHEN NEW.task_open IS NOT 0 OR substr(NEW.path,1,6)!='/task/'
BEGIN
    DELETE FROM artifact_reference_ticket_completion WHERE id=NEW.id;
END;

CREATE INDEX artifact_reference_preparations_source ON artifact_link_preparations(source_project,artifact);
CREATE VIEW artifact_reference_pending_preparations AS
SELECT p.source_project,p.artifact FROM artifact_link_preparations p
WHERE NOT EXISTS (SELECT 1 FROM artifact_link_tombstones t WHERE t.key=p.key)
  AND NOT EXISTS (SELECT 1 FROM artifact_link_outbox o
      WHERE o.key=p.key AND o.source_project=p.source_project AND o.artifact=p.artifact);
