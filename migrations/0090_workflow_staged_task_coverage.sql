-- Share the legacy decision ledger with the phased profile. A staged sibling
-- must have both frozen owner records. The live phase hierarchy is mutable.
ALTER TABLE workflow_task_coverage_decisions ADD COLUMN workflow_digest TEXT
    CHECK (workflow_digest IS NULL OR (length(workflow_digest) = 64 AND workflow_digest NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE workflow_task_coverage_decisions ADD COLUMN owning_phase_id TEXT
    CHECK ((workflow_digest IS NULL) = (owning_phase_id IS NULL));

DROP VIEW workflow_task_coverage_scope;
CREATE VIEW workflow_task_coverage_scope AS
SELECT node.id AS task_id, node.path, node.task_open, pin.digest, pin.state,
       work.effective_revision AS revision, work.pending_revision, revision.author,
       CASE WHEN json_type(revision.content, '$.document.coverage_requirements') = 'array'
            THEN json_extract(revision.content, '$.document.coverage_requirements')
       END AS requirements,
       target.owning_phase_id AS phase_id, target.actor AS acceptance_actor,
       target.initial_enrollment_issuer, 0 AS staged,
       pin.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready' AS coverage_ready
FROM task_workflow_pins pin
JOIN workflow_phase_child_integration_ownership ownership
    ON ownership.task_id = pin.task_id AND ownership.digest = pin.digest
JOIN workflow_task_integration_targets target
    ON target.task_id = pin.task_id AND target.digest = pin.digest
JOIN nodes node ON node.id = pin.task_id
JOIN task_work_state work ON work.task_id = pin.task_id
JOIN task_work_revisions revision
    ON revision.task_id = work.task_id AND revision.revision = work.effective_revision
WHERE pin.digest = 'cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984'
UNION ALL
SELECT node.id, node.path, node.task_open, pin.digest, pin.state,
       work.effective_revision, work.pending_revision, revision.author,
       CASE WHEN json_type(revision.content, '$.document.coverage_requirements') = 'array'
            THEN json_extract(revision.content, '$.document.coverage_requirements') END,
       phase.phase_id, node.accepted_by, pin.enrollment_issuer, 1,
       pin.state = 'https://tixology.dev/workflows/reviewed-build#ready'
       AND NOT EXISTS (
           SELECT 1 FROM workflow_working_role_events event
           WHERE event.task_id = node.id AND event.work_revision = work.effective_revision
             AND event.transition = 'https://tixology.dev/workflows/reviewed-build#start-build-transition'
       )
FROM workflow_phased_coordinator_owners phase
JOIN workflow_staged_phase_coverage_owners owner USING (task_id, phase_id)
JOIN task_workflow_pins pin ON pin.task_id = owner.task_id
JOIN nodes node ON node.id = pin.task_id
JOIN task_work_state work ON work.task_id = pin.task_id
JOIN task_work_revisions revision
    ON revision.task_id = work.task_id AND revision.revision = work.effective_revision
WHERE pin.digest = 'ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d'
  AND node.accepted_at IS NOT NULL;

DROP VIEW workflow_task_coverage_current_approval;
CREATE VIEW workflow_task_coverage_current_approval AS
SELECT decision.*, covered.pending_revision AS covered_pending_revision,
       covering.pending_revision AS covering_pending_revision FROM workflow_task_coverage_latest decision
JOIN workflow_task_coverage_scope covered
    ON covered.task_id = decision.covered_task_id AND covered.revision = decision.covered_revision
    AND covered.task_open = 1
    AND covered.coverage_ready = 1
    AND covered.requirements = decision.requirements
JOIN workflow_task_coverage_scope covering
    ON covering.task_id = decision.covering_task_id AND covering.revision = decision.covering_revision
    AND covering.phase_id = covered.phase_id AND covering.digest = covered.digest
WHERE decision.decision = 'approve'
  AND ((covered.staged = 0 AND decision.workflow_digest IS NULL)
       OR (covered.staged = 1 AND decision.workflow_digest = covered.digest
           AND decision.owning_phase_id = covered.phase_id));

DROP TRIGGER workflow_task_coverage_decisions_guard;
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
          AND covered.coverage_ready = 1
          AND ((covered.staged = 0 AND NEW.workflow_digest IS NULL)
               OR (covered.staged = 1 AND NEW.workflow_digest = covered.digest
                   AND NEW.owning_phase_id = covered.phase_id))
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

-- A renewal extends the same generation. A retired lease cannot block a
-- decision, and the claim guard still rejects a new generation after approval.
CREATE VIEW workflow_task_coverage_staged_live_builders AS
SELECT task_id, work_revision, active_until FROM workflow_working_lease_fences
WHERE role = 'https://tixology.dev/workflows/reviewed-build#builder';

CREATE TRIGGER workflow_task_coverage_staged_decision_guard
BEFORE INSERT ON workflow_task_coverage_decisions
WHEN NEW.decision = 'approve' AND EXISTS (
    SELECT 1 FROM workflow_task_coverage_scope covered
    JOIN workflow_task_coverage_staged_live_builders lease
      ON lease.task_id = covered.task_id AND lease.work_revision = covered.revision
    WHERE covered.task_id = NEW.covered_task_id AND covered.staged = 1
      AND lease.active_until > NEW.recorded_at
)
BEGIN SELECT RAISE(ABORT, 'task coverage cannot supersede an active builder lease'); END;

CREATE TRIGGER workflow_task_coverage_staged_builder_guard
BEFORE INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#builder'
 AND EXISTS (SELECT 1 FROM workflow_task_coverage_active WHERE covered_task_id = NEW.task_id)
BEGIN SELECT RAISE(ABORT, 'approved task coverage blocks the builder claim'); END;

CREATE TRIGGER workflow_task_coverage_staged_claim_event_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#claim-build-transition'
 AND EXISTS (SELECT 1 FROM workflow_task_coverage_active WHERE covered_task_id = NEW.task_id)
BEGIN SELECT RAISE(ABORT, 'approved task coverage blocks the builder claim'); END;

-- Persisted workflow lineage takes precedence. The lease ledger records its
-- grant ID and holder, so derive the same ordered ancestry as claim_lineage.
CREATE VIEW workflow_task_coverage_staged_participants AS
SELECT participant.task_id, participant.actor,
       COALESCE(participant.authority_lineage, (
           WITH RECURSIVE ancestry(id, parent_id, issuer, recipient, depth) AS (
               SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id), grant.issuer, grant.recipient, 1
               FROM grants grant LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
               WHERE grant.id = participant.grant_id
               UNION ALL
               SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id), grant.issuer, grant.recipient, ancestry.depth + 1
               FROM ancestry JOIN grants grant ON grant.id = ancestry.parent_id
               LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
               WHERE ancestry.depth < 32
           )
           SELECT json_group_array(json_object('id', id, 'parent_id', parent_id, 'issuer', issuer, 'recipient', recipient))
           FROM (SELECT id, parent_id, issuer, recipient FROM ancestry ORDER BY depth)
       )) AS authority_lineage
FROM workflow_staged_phase_coverage_participants participant
UNION ALL
SELECT scope.task_id, scope.author, '[]' FROM workflow_task_coverage_scope scope WHERE scope.staged = 1;

-- Keep the preexisting legacy terminal chain. The staged branch requires the
-- same terminal child proof as phase coverage and matching completion facts.
CREATE VIEW workflow_task_coverage_verified_settlements AS
SELECT decision.covered_task_id, decision.covering_task_id, decision.event_id AS decision_event_id,
       proof.event_id AS closeout_event_id, proof.recorded_at, proof.completed_at, 0 AS staged
FROM workflow_task_coverage_settleable decision
JOIN workflow_closeout_completion_witness proof ON proof.task_id = decision.covering_task_id
    AND proof.work_revision = decision.covering_revision
JOIN workflow_attempt_closeout_receipts receipt ON receipt.task_id = proof.task_id AND receipt.event_id = proof.event_id
JOIN nodes covering ON covering.id = proof.task_id AND covering.task_open = 0
JOIN task_state completion ON completion.task_id = proof.task_id AND completion.completed_at = proof.completed_at
UNION ALL
SELECT decision.covered_task_id, decision.covering_task_id, decision.event_id,
       proof.event_id, proof.recorded_at, proof.completed_at, 1
FROM workflow_task_coverage_current_approval decision
JOIN workflow_task_coverage_scope covered ON covered.task_id = decision.covered_task_id AND covered.staged = 1
JOIN workflow_staged_phase_coverage_terminal_children terminal ON terminal.task_id = decision.covering_task_id
    AND terminal.work_revision = decision.covering_revision AND terminal.phase_id = covered.phase_id
    AND terminal.digest = covered.digest
JOIN workflow_working_closeout_completion proof ON proof.task_id = terminal.task_id
    AND proof.event_id = terminal.closeout_event
WHERE decision.covered_pending_revision IS NULL AND decision.covering_pending_revision IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phase_members member
      JOIN workflow_blocked_phase_edges edge ON edge.consumer_id = member.phase_id
      WHERE member.task_id = decision.covered_task_id
  )
  AND NOT EXISTS (
      SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
      WHERE edge.from_id = decision.covered_task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
  )
  AND NOT EXISTS (
      SELECT 1 FROM workflow_task_coverage_staged_participants participant
      WHERE participant.task_id IN (decision.covering_task_id, decision.covered_task_id)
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

DROP TRIGGER workflow_task_coverage_settlements_guard;
CREATE TRIGGER workflow_task_coverage_settlements_guard
BEFORE INSERT ON workflow_task_coverage_settlements
WHEN EXISTS (
    SELECT 1 FROM workflow_task_coverage_settlements WHERE covered_task_id = NEW.covered_task_id
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_task_coverage_verified_settlements candidate
     WHERE candidate.covered_task_id = NEW.covered_task_id
       AND candidate.decision_event_id = NEW.decision_event_id
       AND candidate.closeout_event_id = NEW.covering_closeout_event_id
       AND candidate.recorded_at = NEW.recorded_at AND candidate.completed_at = NEW.completed_at
)
BEGIN
    SELECT RAISE(ABORT, 'task coverage settlement requires verified covering closeout');
END;

-- The signed working closeout has written completion before closing the node.
-- Select only exact, still-independent decisions so a stale sibling cannot
-- abort the covering task's own closeout.
CREATE TRIGGER workflow_task_coverage_staged_covering_closed
AFTER UPDATE OF task_open ON nodes
WHEN OLD.task_open = 1 AND NEW.task_open = 0
 AND EXISTS (SELECT 1 FROM workflow_phased_coordinator_owners WHERE task_id = NEW.id)
BEGIN
    INSERT INTO workflow_task_coverage_settlements
        (covered_task_id, decision_event_id, covering_closeout_event_id, completed_at, recorded_at)
    SELECT covered_task_id, decision_event_id, closeout_event_id, completed_at, recorded_at
    FROM workflow_task_coverage_verified_settlements
    WHERE covering_task_id = NEW.id AND staged = 1;
END;
