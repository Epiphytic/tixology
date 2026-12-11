-- Admit only the already-qualified working profile. Profile availability is a
-- storage invariant, separate from the signed staged admission for each project.
CREATE TABLE workflow_working_profiles (
    digest TEXT NOT NULL PRIMARY KEY CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
    approval_gate INTEGER NOT NULL CHECK (approval_gate IN (0, 1))
);

INSERT INTO workflow_working_profiles (digest, approval_gate)
VALUES ('e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91', 0);

-- Both hosts run this migration in a write transaction. Keep the lease name so
-- the dependent foreign keys keep their meaning. An explicit row and column
-- copy avoids SQLite's bulk transfer path and restores every deferred reference.
PRAGMA defer_foreign_keys = ON;

CREATE TABLE working_profile_migration_leases AS
SELECT rowid AS rid, * FROM workflow_working_role_leases;

DROP TABLE workflow_working_role_leases;

CREATE TABLE workflow_working_role_leases (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    role TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 1),
    digest TEXT NOT NULL REFERENCES workflow_lifecycle_staged_admissions(digest),
    work_revision INTEGER NOT NULL,
    holder TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > recorded_at AND expires_at - recorded_at <= 300000000),
    PRIMARY KEY (task_id, role, generation),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (digest) REFERENCES workflow_working_profiles(digest)
);

INSERT INTO workflow_working_role_leases (
    rowid, task_id, role, generation, digest, work_revision, holder,
    grant_id, event_id, recorded_at, expires_at
)
SELECT rid, task_id, role, generation, digest, work_revision, holder,
       grant_id, event_id, recorded_at, expires_at
FROM working_profile_migration_leases
ORDER BY rid;

-- Assert complete identity before discarding the migration copy. Using rowid
-- as well as content catches a restore that keeps every foreign key intact but
-- changes the retained rows.
CREATE TABLE working_profile_migration_guard (ok INTEGER NOT NULL CHECK (ok = 1));

INSERT INTO working_profile_migration_guard (ok)
SELECT (
    (SELECT COUNT(*) FROM workflow_working_role_leases) =
    (SELECT COUNT(*) FROM working_profile_migration_leases)
) AND NOT EXISTS (
    SELECT rowid, task_id, role, generation, digest, work_revision, holder,
           grant_id, event_id, recorded_at, expires_at
    FROM workflow_working_role_leases
    EXCEPT
    SELECT rid, task_id, role, generation, digest, work_revision, holder,
           grant_id, event_id, recorded_at, expires_at
    FROM working_profile_migration_leases
) AND NOT EXISTS (
    SELECT rid, task_id, role, generation, digest, work_revision, holder,
           grant_id, event_id, recorded_at, expires_at
    FROM working_profile_migration_leases
    EXCEPT
    SELECT rowid, task_id, role, generation, digest, work_revision, holder,
           grant_id, event_id, recorded_at, expires_at
    FROM workflow_working_role_leases
);

DROP TABLE working_profile_migration_guard;
DROP TABLE working_profile_migration_leases;

-- Restore the schema-74 triggers in their original creation order, after the
-- copy, so restore cannot dispatch witnesses or revalidate historical leases.

CREATE TRIGGER workflow_working_lease_no_update BEFORE UPDATE ON workflow_working_role_leases
BEGIN SELECT RAISE(ABORT, 'working workflow lease records are immutable'); END;

CREATE TRIGGER workflow_working_lease_no_delete BEFORE DELETE ON workflow_working_role_leases
BEGIN SELECT RAISE(ABORT, 'working workflow lease records are immutable'); END;

CREATE TRIGGER workflow_working_lease_guard BEFORE INSERT ON workflow_working_role_leases
WHEN EXISTS (SELECT 1 FROM workflow_working_role_leases WHERE event_id = NEW.event_id)
OR NEW.generation <> COALESCE((SELECT MAX(generation) FROM workflow_working_role_leases
    WHERE task_id = NEW.task_id AND role = NEW.role), 0) + 1
OR EXISTS (SELECT 1 FROM workflow_working_lease_fences
    WHERE task_id = NEW.task_id AND role = NEW.role AND active_until > NEW.recorded_at)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id
    JOIN task_work_state work ON work.task_id = node.id
    JOIN workflow_working_role_transitions edge
      ON edge.from_state = pin.state AND edge.role = NEW.role AND edge.lease_rule = 'claim'
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.recipient = NEW.holder
      AND grant.revoked_at IS NULL AND grant.tree = 'task'
      AND substr(node.path, 1, length(grant.branch)) = grant.branch
      AND (grant.expires_at IS NULL OR (NEW.expires_at - 1) / 1000000 < grant.expires_at)
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest AND node.task_open = 1
      AND node.accepted_by IS NOT NULL AND work.pending_revision IS NULL
      AND work.effective_revision = NEW.work_revision
      AND (CASE WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#builder' THEN
          grant.actions = 4 AND grant.branch = node.path AND grant.delegable = 0
          AND grant.issuer = pin.enrollment_issuer AND EXISTS (
            SELECT 1 FROM workflow_working_current_enrollments enrollment
            JOIN workflow_enrollment_grants binding ON binding.grant_id = enrollment.grant_id
              AND binding.task_id = pin.task_id AND binding.digest = pin.digest
              AND binding.work_revision = work.effective_revision
            WHERE enrollment.task_id = pin.task_id AND enrollment.digest = pin.digest
              AND enrollment.work_revision = work.effective_revision
              AND enrollment.actor = NEW.holder AND enrollment.grant_id = NEW.grant_id
              AND enrollment.recorded_at <= NEW.recorded_at
          )
        WHEN NEW.role IN ('https://tixology.dev/workflows/reviewed-build#ontology-reviewer',
                          'https://tixology.dev/workflows/reviewed-build#technical-reviewer') THEN
          (grant.actions & 32) = 32
          AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases built
              WHERE built.task_id = NEW.task_id AND built.holder = NEW.holder
                AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder')
          AND EXISTS (
            SELECT 1 FROM workflow_working_role_events submitted
            JOIN workflow_working_artifacts artifact ON artifact.task_id = submitted.task_id
              AND artifact.event_id = submitted.artifact_event_id AND artifact.actor <> NEW.holder
            WHERE submitted.task_id = NEW.task_id AND submitted.work_revision = NEW.work_revision
              AND submitted.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
              AND submitted.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
                WHERE task_id = NEW.task_id AND transition = submitted.transition)
              AND (NEW.role = 'https://tixology.dev/workflows/reviewed-build#ontology-reviewer' OR EXISTS (
                SELECT 1 FROM workflow_working_role_events approval
                WHERE approval.task_id = NEW.task_id AND approval.work_revision = NEW.work_revision
                  AND approval.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
                  AND approval.artifact_event_id = artifact.event_id AND approval.actor <> NEW.holder
                  AND approval.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
                    WHERE task_id = NEW.task_id AND transition = approval.transition
                      AND artifact_event_id = artifact.event_id)
              ))
          )
        ELSE (grant.actions & 32) = 32 END)
)
BEGIN SELECT RAISE(ABORT, 'working role lease conflicts with the current pin or grant'); END;

CREATE TRIGGER workflow_working_integration_claim_witness_create
AFTER INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
BEGIN
    INSERT INTO workflow_working_integration_claim_witnesses (event_id) VALUES (NEW.event_id);
END;

CREATE TRIGGER workflow_working_integration_lease_guard
BEFORE INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_integration_candidates candidate
    WHERE candidate.task_id = NEW.task_id AND candidate.digest = NEW.digest
      AND candidate.work_revision = NEW.work_revision AND candidate.grant_id = NEW.grant_id
      AND candidate.holder = NEW.holder AND candidate.authorized_at <= NEW.recorded_at
      AND (candidate.maintainer_expires_at IS NULL
           OR NEW.recorded_at / 1000000 < candidate.maintainer_expires_at)
      AND (candidate.state = 'https://tixology.dev/workflows/reviewed-build#ready-to-push'
           OR (candidate.state = 'https://tixology.dev/workflows/reviewed-build#integrating' AND EXISTS (
               SELECT 1 FROM workflow_working_integrator_predecessors prior
               WHERE prior.task_id = NEW.task_id AND prior.digest = NEW.digest
                 AND prior.work_revision = NEW.work_revision AND prior.generation = NEW.generation - 1
                 AND prior.artifact_event_id = candidate.artifact_event_id
                 AND prior.effective_expires_at <= NEW.recorded_at
                 AND prior.holder <> NEW.holder AND prior.grant_id <> NEW.grant_id
           )))
)
BEGIN SELECT RAISE(ABORT, 'working integration lease requires current independent authorization'); END;

CREATE TRIGGER workflow_working_recovered_integrator_lease_guard
BEFORE INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
AND EXISTS (
    SELECT 1 FROM workflow_working_integrator_recovery_exclusions excluded
    JOIN workflow_working_live_integration_authorizations approval
        ON approval.event_id = excluded.authorization_event_id
    WHERE excluded.task_id = NEW.task_id AND excluded.work_revision = NEW.work_revision
      AND (excluded.actor = NEW.holder OR excluded.grant_id = NEW.grant_id)
)
BEGIN SELECT RAISE(ABORT, 'working recovery requires a new independent integrator'); END;

-- A later reviewed migration may change the registry. Normal writes may not.
CREATE TRIGGER workflow_working_profile_no_insert
BEFORE INSERT ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_no_update
BEFORE UPDATE ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_no_delete
BEFORE DELETE ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;
