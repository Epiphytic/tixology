CREATE TABLE task_resolution_events (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    event_id TEXT NOT NULL UNIQUE,
    actor TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('fixed','duplicate','obsolete','rejected','superseded','reopened')),
    target_id TEXT REFERENCES nodes(id),
    reason TEXT NOT NULL,
    evidence TEXT NOT NULL CHECK (json_valid(evidence) AND json_type(evidence) = 'array'),
    node_version INTEGER NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, sequence),
    CHECK (target_id IS NULL OR target_id <> task_id),
    CHECK (outcome = 'reopened' OR (outcome IN ('duplicate','superseded')) = (target_id IS NOT NULL))
);
CREATE INDEX task_resolution_target ON task_resolution_events(target_id, task_id, sequence);

CREATE VIEW task_resolution_current AS
SELECT event.* FROM task_resolution_events event
WHERE outcome <> 'reopened' AND NOT EXISTS (
    SELECT 1 FROM task_resolution_events later
    WHERE later.task_id = event.task_id AND later.sequence > event.sequence
);

CREATE TRIGGER task_resolution_no_update BEFORE UPDATE ON task_resolution_events
BEGIN SELECT RAISE(ABORT, 'task resolution history is immutable'); END;
CREATE TRIGGER task_resolution_no_delete BEFORE DELETE ON task_resolution_events
BEGIN SELECT RAISE(ABORT, 'task resolution history is immutable'); END;

CREATE TRIGGER task_resolution_no_reopen BEFORE UPDATE OF task_open ON nodes
WHEN OLD.task_open = 0 AND NEW.task_open = 1 AND EXISTS (
    SELECT 1 FROM task_resolution_current WHERE task_id = NEW.id
)
BEGIN SELECT RAISE(ABORT, 'task resolution requires an explicit reopen'); END;

CREATE TRIGGER task_resolution_no_completion_insert BEFORE INSERT ON task_state
WHEN NEW.completed_at IS NOT NULL AND EXISTS (
    SELECT 1 FROM task_resolution_current WHERE task_id = NEW.task_id AND outcome <> 'fixed'
)
BEGIN SELECT RAISE(ABORT, 'an unsuccessful resolution cannot satisfy a dependency'); END;

CREATE TRIGGER task_resolution_no_completion_update BEFORE UPDATE OF completed_at ON task_state
WHEN NEW.completed_at IS NOT NULL AND EXISTS (
    SELECT 1 FROM task_resolution_current WHERE task_id = NEW.task_id AND outcome <> 'fixed'
)
BEGIN SELECT RAISE(ABORT, 'an unsuccessful resolution cannot satisfy a dependency'); END;

DROP VIEW task_watch_state;
CREATE VIEW task_watch_state AS
SELECT n.id, n.path, l.expires_at,
       CASE WHEN s.completed_at IS NOT NULL THEN 'completed'
            WHEN resolution.task_id IS NOT NULL AND resolution.outcome <> 'fixed' THEN 'resolved'
            WHEN l.task_id IS NOT NULL THEN 'claimed'
            WHEN r.state IN ('awaiting_review', 'reviewing', 'held', 'accepted') THEN r.state
            ELSE 'open' END AS status
FROM nodes n
LEFT JOIN task_state s ON s.task_id = n.id
LEFT JOIN task_leases l ON l.task_id = n.id
LEFT JOIN task_detached_review r ON r.task_id = n.id
LEFT JOIN task_resolution_current resolution ON resolution.task_id = n.id
WHERE substr(n.path, 1, 6) = '/task/';

CREATE TRIGGER task_resolution_watch BEFORE INSERT ON task_resolution_events
BEGIN
    INSERT INTO task_watch_dirty (task_id, previous_status)
    SELECT id, status FROM task_watch_state WHERE id = NEW.task_id
    ON CONFLICT(task_id) DO NOTHING;
END;

CREATE TRIGGER task_resolution_phase_gate BEFORE UPDATE OF stage ON workflow_phases
WHEN OLD.stage IS NOT 'verified_integration' AND NEW.stage = 'verified_integration' AND EXISTS (
    SELECT 1 FROM workflow_phase_members member
    JOIN nodes task ON task.id = member.task_id
    JOIN task_resolution_current resolution ON resolution.task_id = task.id
    WHERE member.phase_id = NEW.id AND task.accepted_at IS NOT NULL AND resolution.outcome <> 'fixed'
)
BEGIN SELECT RAISE(ABORT, 'an unsuccessful resolution cannot satisfy a phase gate'); END;
