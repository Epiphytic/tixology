CREATE TABLE workflow_schedule_scaling_decisions (
    sequence INTEGER PRIMARY KEY,
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id),
    recorded_at INTEGER NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    build_limit INTEGER NOT NULL CHECK (build_limit BETWEEN 0 AND 64),
    observation TEXT NOT NULL CHECK (json_valid(observation)),
    decision TEXT NOT NULL CHECK (json_valid(decision))
) STRICT;

CREATE INDEX workflow_schedule_scaling_decisions_phase
ON workflow_schedule_scaling_decisions(phase_id, sequence DESC);

CREATE TABLE workflow_schedule_scaling_events (
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id),
    task_id TEXT NOT NULL REFERENCES nodes(id),
    kind TEXT NOT NULL CHECK (kind IN ('diff','test','log','resolved','overlap',
                                       'invalidated','repair','review_retry','test_retry')),
    digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
    other_task TEXT REFERENCES nodes(id),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (phase_id, task_id, kind, digest),
    CHECK (other_task IS NULL OR other_task != task_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX workflow_schedule_scaling_events_recent
ON workflow_schedule_scaling_events(phase_id, recorded_at DESC);

CREATE VIEW workflow_schedule_scaling_limits AS
SELECT policy.phase_id,
       MIN(policy.build_limit, COALESCE(decision.build_limit, 1)) AS build_limit
FROM workflow_phase_schedule_policy policy
LEFT JOIN workflow_schedule_scaling_decisions decision ON decision.sequence = (
    SELECT sequence FROM workflow_schedule_scaling_decisions
    WHERE phase_id = policy.phase_id ORDER BY sequence DESC LIMIT 1
)
WHERE decision.sequence IS NOT NULL OR EXISTS (
    SELECT 1 FROM workflow_phase_members member JOIN nodes node ON node.id = member.task_id
    WHERE member.phase_id = policy.phase_id AND json_type(node.document, '$.scaling_scope') IS NOT NULL
);

CREATE TRIGGER workflow_schedule_scaling_role_capacity
BEFORE INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#builder' AND EXISTS (
    SELECT 1 FROM workflow_phase_members member
    JOIN workflow_schedule_scaling_limits limits USING (phase_id)
    WHERE member.task_id = NEW.task_id AND limits.build_limit <= (
        SELECT COUNT(*) FROM workflow_schedule_phase_leases lease
        WHERE lease.phase_id = member.phase_id AND lease.stage = 'build'
          AND lease.expires_at > NEW.recorded_at
    )
)
BEGIN SELECT RAISE(ABORT, 'workflow phase adaptive build capacity is occupied'); END;

CREATE TRIGGER workflow_schedule_scaling_ordinary_insert
BEFORE INSERT ON task_leases
WHEN EXISTS (
    SELECT 1 FROM workflow_phase_members member
    JOIN workflow_schedule_scaling_limits limits USING (phase_id)
    WHERE member.task_id = NEW.task_id AND limits.build_limit <= (
        SELECT COUNT(*) FROM workflow_schedule_phase_leases lease
        WHERE lease.phase_id = member.phase_id AND lease.stage = 'build'
          AND lease.task_id != NEW.task_id AND lease.expires_at > NEW.claimed_at
    )
)
BEGIN SELECT RAISE(ABORT, 'workflow phase adaptive build capacity is occupied'); END;

CREATE TRIGGER workflow_schedule_scaling_ordinary_update
BEFORE UPDATE OF claimed_at ON task_leases
WHEN EXISTS (
    SELECT 1 FROM workflow_phase_members member
    JOIN workflow_schedule_scaling_limits limits USING (phase_id)
    WHERE member.task_id = NEW.task_id AND limits.build_limit <= (
        SELECT COUNT(*) FROM workflow_schedule_phase_leases lease
        WHERE lease.phase_id = member.phase_id AND lease.stage = 'build'
          AND lease.task_id != NEW.task_id AND lease.expires_at > NEW.claimed_at
    )
)
BEGIN SELECT RAISE(ABORT, 'workflow phase adaptive build capacity is occupied'); END;
