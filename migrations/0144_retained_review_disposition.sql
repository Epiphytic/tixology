-- A disposition is distinct from a completion of the retained artifact.
CREATE TABLE task_retained_review_dispositions (
    event_id TEXT PRIMARY KEY REFERENCES task_resolution_events(event_id),
    task_id TEXT NOT NULL REFERENCES nodes(id),
    handoff_operation_id TEXT NOT NULL,
    replacement_id TEXT,
    replacement_revision INTEGER,
    replacement_generation TEXT,
    replacement_completed_at INTEGER,
    replacement_commit TEXT,
    replacement_tree TEXT,
    CHECK (
        (replacement_id IS NOT NULL AND replacement_revision IS NOT NULL
          AND replacement_generation IS NOT NULL AND replacement_completed_at IS NOT NULL
          AND replacement_commit IS NULL AND replacement_tree IS NULL)
        OR
        (replacement_id IS NULL AND replacement_revision IS NULL
          AND replacement_generation IS NULL AND replacement_completed_at IS NULL
          AND replacement_commit IS NOT NULL AND replacement_tree IS NOT NULL)
    ),
    FOREIGN KEY (replacement_id,replacement_revision)
        REFERENCES task_revision_completions(task_id,revision)
) STRICT;

CREATE VIEW task_retained_review_satisfied AS
SELECT disposition.task_id
FROM task_retained_review_dispositions disposition
JOIN task_resolution_current resolution
  ON resolution.task_id = disposition.task_id AND resolution.event_id = disposition.event_id
JOIN task_work_state work ON work.task_id = disposition.replacement_id
JOIN task_state status ON status.task_id = work.task_id
JOIN task_revision_completions completion ON completion.task_id = work.task_id
    AND completion.revision = work.effective_revision
JOIN nodes replacement ON replacement.id = work.task_id
WHERE work.effective_revision = disposition.replacement_revision
  AND work.pending_revision IS NULL AND replacement.task_open = 0
  AND status.completed_at = disposition.replacement_completed_at
  AND completion.completed_at = disposition.replacement_completed_at
  AND completion.generation = disposition.replacement_generation
  AND NOT EXISTS (SELECT 1 FROM task_resolution_current alternate
                  WHERE alternate.task_id = replacement.id AND alternate.outcome <> 'fixed');

CREATE INDEX task_retained_review_replacement ON task_retained_review_dispositions(replacement_id,task_id);

-- Queue entries must be revalidated when an effective replacement changes.
CREATE TRIGGER task_retained_review_replacement_revision
AFTER UPDATE OF effective_revision,pending_revision ON task_work_state
WHEN OLD.effective_revision <> NEW.effective_revision
     OR OLD.pending_revision IS NOT NEW.pending_revision
BEGIN
    INSERT OR IGNORE INTO task_queue_dirty(task_id)
    SELECT edges.from_id FROM task_retained_review_dispositions d
    JOIN edges ON edges.to_id=d.task_id AND edges.kind='depends_on'
    WHERE d.replacement_id=NEW.task_id;
END;

CREATE TRIGGER task_retained_review_replacement_completion
AFTER UPDATE OF completed_at ON task_state
WHEN OLD.completed_at IS NOT NEW.completed_at
BEGIN
    INSERT OR IGNORE INTO task_queue_dirty(task_id)
    SELECT edges.from_id FROM task_retained_review_dispositions d
    JOIN edges ON edges.to_id=d.task_id AND edges.kind='depends_on'
    WHERE d.replacement_id=NEW.task_id;
END;

CREATE TRIGGER task_retained_review_resolution_change
AFTER INSERT ON task_resolution_events
WHEN NEW.outcome IN ('reopened','superseded','duplicate','obsolete','rejected')
BEGIN
    INSERT OR IGNORE INTO task_queue_dirty(task_id)
    SELECT edges.from_id FROM task_retained_review_dispositions d
    JOIN edges ON edges.to_id=d.task_id AND edges.kind='depends_on'
    WHERE d.replacement_id=NEW.task_id OR d.task_id=NEW.task_id;
END;
