CREATE TABLE workflow_task_coverage_authority (
    grant_id TEXT PRIMARY KEY REFERENCES grants(id),
    task_id TEXT NOT NULL REFERENCES nodes(id),
    path TEXT NOT NULL,
    designated_by TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL
);

CREATE TABLE workflow_task_coverage_decisions (
    event_id TEXT PRIMARY KEY,
    covered_task_id TEXT NOT NULL REFERENCES nodes(id),
    covering_task_id TEXT NOT NULL REFERENCES nodes(id),
    covered_revision INTEGER NOT NULL,
    covering_revision INTEGER NOT NULL,
    requirements TEXT NOT NULL CHECK (json_valid(requirements)),
    decision TEXT NOT NULL CHECK (decision IN ('approve', 'reject', 'reopen')),
    previous_event_id TEXT REFERENCES workflow_task_coverage_decisions(event_id),
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_task_coverage_authority(grant_id),
    lineage TEXT NOT NULL CHECK (CASE WHEN json_valid(lineage) THEN
        json_type(lineage) = 'array' AND json_extract(lineage, '$[0].id') IS grant_id
        AND json_extract(lineage, '$[0].recipient') IS actor
    ELSE 0 END),
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    UNIQUE (covered_task_id, idempotency_key),
    UNIQUE (previous_event_id),
    CHECK (covered_task_id <> covering_task_id)
);

CREATE UNIQUE INDEX workflow_task_coverage_first_decision
ON workflow_task_coverage_decisions (covered_task_id) WHERE previous_event_id IS NULL;

CREATE INDEX workflow_task_coverage_decisions_covered
ON workflow_task_coverage_decisions (covered_task_id);

CREATE INDEX workflow_task_coverage_decisions_covering
ON workflow_task_coverage_decisions (covering_task_id);

CREATE TABLE workflow_task_coverage_settlements (
    covered_task_id TEXT PRIMARY KEY REFERENCES nodes(id),
    decision_event_id TEXT NOT NULL UNIQUE REFERENCES workflow_task_coverage_decisions(event_id),
    covering_closeout_event_id TEXT NOT NULL,
    completed_at INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL
);

CREATE VIEW workflow_task_coverage_scope AS
SELECT node.id AS task_id, node.path, node.task_open, pin.digest, pin.state,
       work.effective_revision AS revision, work.pending_revision, revision.author,
       CASE WHEN json_type(revision.content, '$.document.coverage_requirements') = 'array'
            THEN json_extract(revision.content, '$.document.coverage_requirements')
       END AS requirements,
       target.owning_phase_id AS phase_id, target.actor AS acceptance_actor,
       target.initial_enrollment_issuer
FROM task_workflow_pins pin
JOIN workflow_phase_child_integration_ownership ownership
    ON ownership.task_id = pin.task_id AND ownership.digest = pin.digest
JOIN workflow_task_integration_targets target
    ON target.task_id = pin.task_id AND target.digest = pin.digest
JOIN nodes node ON node.id = pin.task_id
JOIN task_work_state work ON work.task_id = pin.task_id
JOIN task_work_revisions revision
    ON revision.task_id = work.task_id AND revision.revision = work.effective_revision
WHERE pin.digest = 'cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984';

CREATE VIEW workflow_task_coverage_latest AS
SELECT decision.* FROM workflow_task_coverage_decisions decision
WHERE NOT EXISTS (
    SELECT 1 FROM workflow_task_coverage_decisions next WHERE next.previous_event_id = decision.event_id
);

CREATE VIEW workflow_task_coverage_current_approval AS
SELECT decision.*, covered.pending_revision AS covered_pending_revision,
       covering.pending_revision AS covering_pending_revision FROM workflow_task_coverage_latest decision
JOIN workflow_task_coverage_scope covered
    ON covered.task_id = decision.covered_task_id AND covered.revision = decision.covered_revision
    AND covered.task_open = 1
    AND covered.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
    AND covered.requirements = decision.requirements
JOIN workflow_task_coverage_scope covering
    ON covering.task_id = decision.covering_task_id AND covering.revision = decision.covering_revision
    AND covering.phase_id = covered.phase_id AND covering.digest = covered.digest
WHERE decision.decision = 'approve';

CREATE VIEW workflow_task_coverage_graph AS
SELECT decision.* FROM workflow_task_coverage_current_approval decision
JOIN nodes covering ON covering.id = decision.covering_task_id AND covering.task_open = 1;

CREATE VIEW workflow_task_coverage_active AS
SELECT * FROM workflow_task_coverage_graph
WHERE covered_pending_revision IS NULL AND covering_pending_revision IS NULL;

CREATE VIEW workflow_task_coverage_participants AS
SELECT task_id, work_revision, actor, authority_lineage FROM (
    SELECT task_id, work_revision, actor, authority_lineage FROM workflow_transition_receipts
    UNION ALL
    SELECT task_id, work_revision, actor, authority_lineage FROM workflow_attempt_effective_enrollments
    UNION ALL
    SELECT task_id, work_revision, actor, authority_lineage FROM workflow_attempt_dispatch_receipts
    UNION ALL
    SELECT task_id, work_revision, actor, authority_lineage FROM workflow_attempt_review_receipts
)
UNION ALL
SELECT task_id, work_revision, actor, authority_lineage FROM (
    SELECT task_id, work_revision, actor, authority_lineage FROM workflow_attempt_integration_authorizations
    UNION ALL
    SELECT task_id, work_revision, actor, authority_lineage FROM workflow_attempt_integration_claims
    UNION ALL
    SELECT task_id, work_revision, actor, authority_lineage FROM workflow_attempt_single_parent_integration_receipts
    UNION ALL
    SELECT task_id, work_revision, actor, authority_lineage FROM workflow_attempt_closeout_receipts
);

CREATE VIEW workflow_task_coverage_settleable AS
SELECT decision.* FROM workflow_task_coverage_current_approval decision
WHERE decision.covered_pending_revision IS NULL AND decision.covering_pending_revision IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phase_child_integration_blockers blocked WHERE blocked.task_id = decision.covered_task_id
  )
  AND NOT EXISTS (
      SELECT 1 FROM workflow_task_coverage_participants participant
      WHERE participant.task_id = decision.covering_task_id AND participant.work_revision = decision.covering_revision
        AND (
            participant.actor = decision.actor
            OR EXISTS (
                SELECT 1 FROM json_each(decision.lineage) entry
                WHERE json_extract(entry.value, '$.parent_id') IS NOT NULL
                  AND (json_extract(entry.value, '$.recipient') = participant.actor
                    OR (json_extract(entry.value, '$.issuer') = participant.actor
                      AND NOT (json_extract(entry.value, '$.parent_id') IS json_extract(decision.lineage, '$[#-1].id')
                           AND json_extract(decision.lineage, '$[#-1].recipient') IS participant.actor)))
            )
            OR EXISTS (
                SELECT 1 FROM json_each(participant.authority_lineage) entry
                WHERE json_extract(entry.value, '$.parent_id') IS NOT NULL
                  AND (json_extract(entry.value, '$.recipient') = decision.actor
                    OR (json_extract(entry.value, '$.issuer') = decision.actor
                      AND NOT (json_extract(entry.value, '$.parent_id') IS json_extract(participant.authority_lineage, '$[#-1].id')
                           AND json_extract(participant.authority_lineage, '$[#-1].recipient') IS decision.actor)))
            )
        )
  );

CREATE TRIGGER workflow_task_coverage_decisions_guard
BEFORE INSERT ON workflow_task_coverage_decisions
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM workflow_task_coverage_scope covered
        JOIN workflow_task_coverage_scope covering
          ON covering.task_id = NEW.covering_task_id AND covering.revision = NEW.covering_revision
         AND covering.phase_id = covered.phase_id AND covering.digest = covered.digest
         AND covering.task_open = 1 AND covering.pending_revision IS NULL
        JOIN workflow_task_coverage_authority designation
          ON designation.grant_id = NEW.grant_id AND designation.task_id = covered.task_id
         AND designation.path = covered.path
        JOIN grants grant ON grant.id = designation.grant_id AND grant.recipient = NEW.actor
         AND grant.tree = 'task' AND grant.branch = covered.path AND grant.actions IN (32, 33)
         AND grant.delegable = 0 AND grant.parent_id IS NOT NULL AND grant.revoked_at IS NULL
         AND (grant.expires_at IS NULL OR grant.expires_at > NEW.recorded_at / 1000000)
        WHERE covered.task_id = NEW.covered_task_id AND covered.revision = NEW.covered_revision
          AND covered.task_open = 1 AND covered.pending_revision IS NULL
          AND covered.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
          AND covered.requirements = NEW.requirements
          AND json_type(NEW.requirements) = 'array' AND json_array_length(NEW.requirements) BETWEEN 1 AND 64
    ) THEN RAISE(ABORT, 'task coverage requires the exact current tasks and authority') END;

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM workflow_task_coverage_decisions prior
        WHERE prior.event_id = NEW.event_id
           OR (prior.covered_task_id = NEW.covered_task_id AND prior.idempotency_key = NEW.idempotency_key)
    ) OR NOT (
        NEW.previous_event_id IS NULL AND NEW.decision IN ('approve', 'reject')
        AND NOT EXISTS (SELECT 1 FROM workflow_task_coverage_latest WHERE covered_task_id = NEW.covered_task_id)
        OR EXISTS (
            SELECT 1 FROM workflow_task_coverage_latest prior
            WHERE prior.covered_task_id = NEW.covered_task_id AND prior.event_id = NEW.previous_event_id
              AND (prior.decision = 'reopen' AND NEW.decision IN ('approve', 'reject')
                   OR prior.decision IN ('approve', 'reject') AND NEW.decision = 'reopen')
        )
    ) THEN RAISE(ABORT, 'task coverage decision predecessor is stale') END;

    SELECT CASE WHEN NEW.decision = 'approve' AND EXISTS (
        SELECT 1 FROM workflow_role_lease_claims lease
        WHERE lease.task_id = NEW.covered_task_id
          AND lease.role = 'https://tixology.dev/workflows/reviewed-build#builder'
          AND lease.work_revision = NEW.covered_revision AND lease.expires_at > NEW.recorded_at
          AND NOT EXISTS (
              SELECT 1 FROM workflow_role_lease_claims newer
              WHERE newer.task_id = lease.task_id AND newer.role = lease.role
                AND (newer.attempt > lease.attempt OR newer.attempt = lease.attempt AND newer.generation > lease.generation)
          )
    ) THEN RAISE(ABORT, 'task coverage cannot supersede an active builder lease') END;

    SELECT CASE WHEN NEW.decision = 'approve' AND (
        EXISTS (SELECT 1 FROM workflow_phase_child_integration_blockers WHERE task_id = NEW.covered_task_id)
        OR EXISTS (
            SELECT 1 FROM workflow_task_coverage_graph
            WHERE covering_task_id = NEW.covered_task_id OR covered_task_id = NEW.covering_task_id
        )
    ) THEN RAISE(ABORT, 'task coverage requires eligible work and a directly verified covering task') END;

    SELECT CASE WHEN NEW.decision = 'approve' AND EXISTS (
        WITH RECURSIVE reachable(task_id) AS (
            SELECT NEW.covering_task_id
            UNION
            SELECT edge.to_id FROM edges edge JOIN reachable prior ON prior.task_id = edge.from_id
            WHERE edge.kind = 'depends_on'
            UNION
            SELECT coverage.covering_task_id FROM workflow_task_coverage_graph coverage
            JOIN reachable prior ON prior.task_id = coverage.covered_task_id
        )
        SELECT 1 FROM reachable WHERE task_id = NEW.covered_task_id
    ) THEN RAISE(ABORT, 'task coverage creates a cycle') END;
END;

CREATE TRIGGER workflow_task_coverage_dependency_guard
BEFORE INSERT ON edges
WHEN NEW.kind = 'depends_on' AND EXISTS (SELECT 1 FROM workflow_task_coverage_graph)
BEGIN
    SELECT CASE WHEN EXISTS (
        WITH RECURSIVE reachable(task_id, coverage_used) AS (
            SELECT NEW.to_id, 0
            UNION
            SELECT edge.to_id, prior.coverage_used FROM edges edge JOIN reachable prior ON prior.task_id = edge.from_id
            WHERE edge.kind = 'depends_on'
            UNION
            SELECT coverage.covering_task_id, 1 FROM workflow_task_coverage_graph coverage
            JOIN reachable prior ON prior.task_id = coverage.covered_task_id
        )
        SELECT 1 FROM reachable WHERE task_id = NEW.from_id AND coverage_used = 1
    ) THEN RAISE(ABORT, 'dependency creates a task coverage cycle') END;
END;

CREATE TRIGGER workflow_builder_claim_task_coverage_guard
BEFORE INSERT ON workflow_role_lease_claims
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#builder'
 AND EXISTS (SELECT 1 FROM workflow_task_coverage_active WHERE covered_task_id = NEW.task_id)
BEGIN
    SELECT RAISE(ABORT, 'approved task coverage blocks the builder claim');
END;

CREATE TRIGGER workflow_task_coverage_decisions_no_update BEFORE UPDATE ON workflow_task_coverage_decisions
BEGIN
    SELECT RAISE(ABORT, 'task coverage decisions are immutable');
END;

CREATE TRIGGER workflow_task_coverage_decisions_no_delete BEFORE DELETE ON workflow_task_coverage_decisions
BEGIN
    SELECT RAISE(ABORT, 'task coverage decisions are immutable');
END;

CREATE TRIGGER workflow_task_coverage_authority_guard BEFORE INSERT ON workflow_task_coverage_authority
WHEN EXISTS (
    SELECT 1 FROM workflow_task_coverage_authority
    WHERE grant_id = NEW.grant_id OR event_id = NEW.event_id
)
BEGIN
    SELECT RAISE(ABORT, 'task coverage authority is immutable');
END;

CREATE TRIGGER workflow_task_coverage_authority_no_update BEFORE UPDATE ON workflow_task_coverage_authority
BEGIN
    SELECT RAISE(ABORT, 'task coverage authority is immutable');
END;

CREATE TRIGGER workflow_task_coverage_authority_no_delete BEFORE DELETE ON workflow_task_coverage_authority
BEGIN
    SELECT RAISE(ABORT, 'task coverage authority is immutable');
END;

CREATE TRIGGER workflow_task_coverage_settlements_guard
BEFORE INSERT ON workflow_task_coverage_settlements
WHEN EXISTS (
    SELECT 1 FROM workflow_task_coverage_settlements WHERE covered_task_id = NEW.covered_task_id
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_task_coverage_settleable decision
    JOIN workflow_closeout_completion_witness proof ON proof.task_id = decision.covering_task_id
        AND proof.work_revision = decision.covering_revision AND proof.event_id = NEW.covering_closeout_event_id
        AND proof.recorded_at = NEW.recorded_at AND proof.completed_at = NEW.completed_at
    JOIN workflow_attempt_closeout_receipts receipt ON receipt.task_id = proof.task_id AND receipt.event_id = proof.event_id
    JOIN nodes covering ON covering.id = proof.task_id AND covering.task_open = 0
    JOIN task_state completion ON completion.task_id = proof.task_id AND completion.completed_at = proof.completed_at
    WHERE decision.covered_task_id = NEW.covered_task_id AND decision.event_id = NEW.decision_event_id
)
BEGIN
    SELECT RAISE(ABORT, 'task coverage settlement requires verified covering closeout');
END;

CREATE TRIGGER workflow_task_coverage_settlements_no_update BEFORE UPDATE ON workflow_task_coverage_settlements
BEGIN
    SELECT RAISE(ABORT, 'task coverage settlements are immutable');
END;

CREATE TRIGGER workflow_task_coverage_settlements_no_delete BEFORE DELETE ON workflow_task_coverage_settlements
BEGIN
    SELECT RAISE(ABORT, 'task coverage settlements are immutable');
END;

-- The coverage settlement only authorizes task state, and leaves the direct
-- closeout proof and the covered task's pinned workflow state intact.
CREATE VIEW workflow_authorized_task_completion AS
SELECT task_id, completed_at FROM workflow_closeout_completion_witness
UNION ALL
SELECT settlement.covered_task_id, settlement.completed_at
FROM workflow_task_coverage_settlements settlement
JOIN workflow_task_coverage_decisions decision ON decision.event_id = settlement.decision_event_id
JOIN task_workflow_pins pin ON pin.task_id = settlement.covered_task_id
JOIN task_work_state work ON work.task_id = settlement.covered_task_id
    AND work.effective_revision = decision.covered_revision AND work.pending_revision IS NULL;

DROP TRIGGER task_state_workflow_closeout_insert_guard;
CREATE TRIGGER task_state_workflow_closeout_insert_guard BEFORE INSERT ON task_state
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_workflow_closeout
    WHERE pin.task_id = NEW.task_id
)
AND (
    EXISTS (SELECT 1 FROM task_state WHERE task_id = NEW.task_id AND completed_at IS NOT NULL)
    OR (NEW.completed_at IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM workflow_authorized_task_completion witness JOIN nodes node ON node.id = witness.task_id
        WHERE witness.task_id = NEW.task_id AND witness.completed_at IS NEW.completed_at AND node.task_open = 1
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls ordinary completion');
END;

DROP TRIGGER task_state_workflow_closeout_update_guard;
CREATE TRIGGER task_state_workflow_closeout_update_guard BEFORE UPDATE OF task_id, completed_at ON task_state
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_workflow_closeout
    WHERE pin.task_id IN (OLD.task_id, NEW.task_id)
)
AND (
    OLD.task_id IS NOT NEW.task_id
    OR (OLD.completed_at IS NOT NEW.completed_at AND (
        OLD.completed_at IS NOT NULL OR NOT EXISTS (
            SELECT 1 FROM workflow_authorized_task_completion witness JOIN nodes node ON node.id = witness.task_id
            WHERE witness.task_id = NEW.task_id AND witness.completed_at IS NEW.completed_at AND node.task_open = 1
        )
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls ordinary completion');
END;

DROP TRIGGER nodes_workflow_closeout_open_guard;
CREATE TRIGGER nodes_workflow_closeout_open_guard BEFORE UPDATE OF task_open ON nodes
WHEN NEW.task_open IS NOT OLD.task_open AND EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package
      ON package.digest = pin.digest AND package.supports_workflow_closeout
    WHERE pin.task_id = OLD.id
)
AND (
    OLD.task_open <> 1 OR NEW.task_open <> 0 OR NOT EXISTS (
        SELECT 1 FROM workflow_authorized_task_completion witness
        JOIN task_state completion ON completion.task_id = witness.task_id AND completion.completed_at = witness.completed_at
        WHERE witness.task_id = OLD.id
    )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow closeout controls task openness');
END;

CREATE TRIGGER workflow_task_coverage_covering_closed
AFTER UPDATE OF task_open ON nodes
WHEN OLD.task_open = 1 AND NEW.task_open = 0
BEGIN
    INSERT INTO workflow_task_coverage_settlements
        (covered_task_id, decision_event_id, covering_closeout_event_id, completed_at, recorded_at)
    SELECT decision.covered_task_id, decision.event_id, proof.event_id, proof.completed_at, proof.recorded_at
    FROM workflow_task_coverage_settleable decision
    JOIN workflow_closeout_completion_witness proof
        ON proof.task_id = decision.covering_task_id AND proof.work_revision = decision.covering_revision
    JOIN workflow_attempt_closeout_receipts receipt ON receipt.task_id = proof.task_id AND receipt.event_id = proof.event_id
    WHERE decision.covering_task_id = NEW.id;

    -- A covering closeout can release an approval that cannot settle.
    -- Successful settlements already removed their covered task from this view.
    INSERT INTO workflow_builder_wake_versions (grant_id, version)
    SELECT DISTINCT enrollment.grant_id, 1
    FROM workflow_task_coverage_current_approval decision
    JOIN workflow_attempt_effective_enrollments enrollment
        ON enrollment.task_id = decision.covered_task_id AND enrollment.work_revision = decision.covered_revision
    WHERE decision.covering_task_id = NEW.id
      AND decision.covered_pending_revision IS NULL AND decision.covering_pending_revision IS NULL
      AND enrollment.attempt = (SELECT MAX(attempt) FROM workflow_attempts WHERE task_id = decision.covered_task_id)
    ON CONFLICT (grant_id) DO UPDATE SET version = version + 1;
END;

CREATE TRIGGER workflow_task_coverage_settlements_apply
AFTER INSERT ON workflow_task_coverage_settlements
BEGIN
    INSERT INTO task_state (task_id, completed_at) VALUES (NEW.covered_task_id, NEW.completed_at)
    ON CONFLICT (task_id) DO UPDATE SET completed_at = excluded.completed_at
    WHERE task_state.completed_at IS NULL;
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'task coverage did not complete the exact task') END;

    UPDATE nodes SET task_open = 0 WHERE id = NEW.covered_task_id AND task_open = 1;
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'task coverage did not close the exact task') END;

    UPDATE import_tasks SET local_time = NEW.recorded_at, native_completed = 1 WHERE task_id = NEW.covered_task_id;
END;

CREATE TRIGGER workflow_task_coverage_decisions_wake AFTER INSERT ON workflow_task_coverage_decisions
WHEN NEW.decision = 'approve' OR
    (NEW.decision = 'reopen' AND EXISTS (
        SELECT 1 FROM workflow_task_coverage_decisions prior
        WHERE prior.event_id = NEW.previous_event_id AND prior.decision = 'approve'
    ))
BEGIN
    INSERT INTO workflow_builder_wake_versions (grant_id, version)
    SELECT enrollment.grant_id, 1
    FROM workflow_attempt_effective_enrollments enrollment
    WHERE enrollment.task_id = NEW.covered_task_id AND enrollment.work_revision = NEW.covered_revision
      AND enrollment.attempt = (SELECT MAX(attempt) FROM workflow_attempts WHERE task_id = NEW.covered_task_id)
    ON CONFLICT (grant_id) DO UPDATE SET version = version + 1;
END;

-- Changing either bound revision invalidates the old approval. A pending
-- revision can suspend or restore the same approval until it is resolved.
CREATE TRIGGER workflow_task_coverage_work_revision_wake
AFTER UPDATE OF effective_revision, pending_revision ON task_work_state
WHEN OLD.effective_revision IS NOT NEW.effective_revision OR OLD.pending_revision IS NOT NEW.pending_revision
BEGIN
    INSERT INTO workflow_builder_wake_versions (grant_id, version)
    SELECT DISTINCT enrollment.grant_id, 1
    FROM (
        SELECT covered_task_id, covered_revision FROM workflow_task_coverage_latest
        WHERE covered_task_id = NEW.task_id AND decision = 'approve'
          AND covered_revision IN (OLD.effective_revision, NEW.effective_revision)
        UNION
        SELECT covered_task_id, covered_revision FROM workflow_task_coverage_latest
        WHERE covering_task_id = NEW.task_id AND decision = 'approve'
          AND covering_revision IN (OLD.effective_revision, NEW.effective_revision)
    ) decision
    JOIN workflow_attempt_effective_enrollments enrollment
        ON enrollment.task_id = decision.covered_task_id AND enrollment.work_revision = decision.covered_revision
    JOIN nodes covered ON covered.id = decision.covered_task_id AND covered.task_open = 1
    WHERE enrollment.attempt = (SELECT MAX(attempt) FROM workflow_attempts WHERE task_id = decision.covered_task_id)
    ON CONFLICT (grant_id) DO UPDATE SET version = version + 1;
END;
