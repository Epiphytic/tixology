CREATE TABLE workflow_phase_schedule_policy (
    phase_id TEXT PRIMARY KEY REFERENCES workflow_phases(id),
    parallelism INTEGER NOT NULL CHECK (parallelism BETWEEN 1 AND 64),
    build_limit INTEGER NOT NULL CHECK (build_limit BETWEEN 1 AND parallelism),
    review_limit INTEGER NOT NULL CHECK (review_limit BETWEEN 1 AND parallelism),
    integration_limit INTEGER NOT NULL CHECK (integration_limit BETWEEN 1 AND parallelism),
    aging_seconds INTEGER NOT NULL CHECK (aging_seconds BETWEEN 1 AND 3600),
    expiry_retry_limit INTEGER NOT NULL CHECK (expiry_retry_limit BETWEEN 1 AND 16)
) STRICT, WITHOUT ROWID;

CREATE TABLE workflow_schedule_started (
    phase_id TEXT PRIMARY KEY REFERENCES workflow_phases(id),
    started_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE workflow_schedule_listeners (
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id),
    actor TEXT NOT NULL,
    stage TEXT NOT NULL CHECK (stage IN ('build', 'review', 'integration')),
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (phase_id, actor, stage)
) STRICT, WITHOUT ROWID;

-- Retirements and renewals come from the same ledger used for signed claims.
CREATE VIEW workflow_schedule_phase_leases AS
SELECT member.phase_id, lease.task_id, lease.holder AS actor,
       CASE lease.role
            WHEN 'https://tixology.dev/workflows/reviewed-build#builder' THEN 'build'
            WHEN 'https://tixology.dev/workflows/reviewed-build#integrator' THEN 'integration'
            ELSE 'review'
       END AS stage, lease.active_until AS expires_at
FROM workflow_working_lease_fences lease
JOIN workflow_phase_members member ON member.task_id = lease.task_id
JOIN nodes task ON task.id = lease.task_id AND task.task_open = 1
WHERE lease.generation = (
    SELECT max(prior.generation) FROM workflow_working_role_leases prior
    WHERE prior.task_id = lease.task_id AND prior.role = lease.role
)
UNION ALL
SELECT member.phase_id, lease.task_id, lease.owner, 'build', lease.expires_at * 1000000
FROM task_leases lease
JOIN workflow_phase_members member ON member.task_id = lease.task_id
JOIN nodes task ON task.id = lease.task_id AND task.task_open = 1;

INSERT INTO workflow_schedule_started
SELECT member.phase_id, MIN(history.started_at)
FROM workflow_phase_members member JOIN (
    SELECT task_id, MIN(recorded_at) AS started_at
    FROM workflow_working_role_leases GROUP BY task_id
    UNION ALL
    SELECT task_id, claimed_at FROM task_leases
) history USING (task_id)
GROUP BY member.phase_id;

CREATE TRIGGER workflow_schedule_staged_started
AFTER INSERT ON workflow_working_role_leases
BEGIN
    INSERT OR IGNORE INTO workflow_schedule_started
    SELECT phase_id, NEW.recorded_at FROM workflow_phase_members WHERE task_id = NEW.task_id;
END;

CREATE TRIGGER workflow_schedule_ordinary_started
AFTER INSERT ON task_leases
BEGIN
    INSERT OR IGNORE INTO workflow_schedule_started
    SELECT phase_id, NEW.claimed_at FROM workflow_phase_members WHERE task_id = NEW.task_id;
END;

CREATE TRIGGER workflow_schedule_role_capacity
BEFORE INSERT ON workflow_working_role_leases
WHEN EXISTS (
    SELECT 1 FROM workflow_phase_members member
    JOIN workflow_phase_schedule_policy policy USING (phase_id)
    JOIN workflow_schedule_phase_leases lease USING (phase_id)
    WHERE member.task_id = NEW.task_id AND lease.expires_at > NEW.recorded_at
    GROUP BY policy.phase_id
    HAVING COUNT(*) >= policy.parallelism
       OR SUM(lease.stage = CASE NEW.role
              WHEN 'https://tixology.dev/workflows/reviewed-build#builder' THEN 'build'
              WHEN 'https://tixology.dev/workflows/reviewed-build#integrator' THEN 'integration'
              ELSE 'review' END) >= CASE NEW.role
              WHEN 'https://tixology.dev/workflows/reviewed-build#builder' THEN policy.build_limit
              WHEN 'https://tixology.dev/workflows/reviewed-build#integrator' THEN policy.integration_limit
              ELSE policy.review_limit END
)
BEGIN SELECT RAISE(ABORT, 'workflow phase schedule capacity is occupied'); END;
