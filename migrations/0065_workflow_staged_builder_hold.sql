-- Keep builder hold evidence with the signed working-role ledger.
CREATE TABLE workflow_working_builder_hold_proofs (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    event_id TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL CHECK (action IN ('request', 'ack', 'expire', 'force', 'resume')),
    lease_event_id TEXT NOT NULL REFERENCES workflow_working_role_leases(event_id),
    hold_event_id TEXT REFERENCES workflow_working_role_events(event_id),
    reason TEXT CHECK (length(CAST(reason AS BLOB)) BETWEEN 1 AND 4096 AND trim(reason) <> ''),
    checkpoint TEXT CHECK (json_valid(checkpoint) AND json_type(checkpoint) = 'object'),
    checkpoint_event_id TEXT REFERENCES workflow_working_builder_hold_proofs(event_id),
    PRIMARY KEY (task_id, event_id),
    CHECK ((action = 'request') = (hold_event_id IS NULL)),
    CHECK ((action = 'request') = (reason IS NOT NULL)),
    CHECK (action = 'ack' OR checkpoint IS NULL)
);

CREATE TRIGGER workflow_working_builder_hold_proof_no_replace
BEFORE INSERT ON workflow_working_builder_hold_proofs
WHEN EXISTS (SELECT 1 FROM workflow_working_builder_hold_proofs WHERE event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'working builder hold proof is append-only'); END;

CREATE TRIGGER workflow_working_builder_hold_proof_no_update
BEFORE UPDATE ON workflow_working_builder_hold_proofs
BEGIN SELECT RAISE(ABORT, 'working builder hold proof is append-only'); END;

CREATE TRIGGER workflow_working_builder_hold_proof_no_delete
BEFORE DELETE ON workflow_working_builder_hold_proofs
BEGIN SELECT RAISE(ABORT, 'working builder hold proof is append-only'); END;

DROP VIEW workflow_working_role_transitions;
CREATE VIEW workflow_working_role_transitions AS
WITH edges(transition, from_state, to_state, role, lease_rule, artifact_rule) AS (
    VALUES
      ('request-builder-hold', 'in-progress', 'hold-requested', NULL, 'builder-hold', 'none'),
      ('acknowledge-builder-hold', 'hold-requested', 'on-hold', 'builder', 'held', 'none'),
      ('builder-hold-expire', 'hold-requested', 'builder-hold-unconfirmed', NULL, 'builder-hold', 'none'),
      ('builder-hold-force', 'hold-requested', 'builder-hold-unconfirmed', NULL, 'builder-hold', 'none'),
      ('resume-builder-hold', 'on-hold', 'ready', NULL, 'builder-hold', 'none'),
      ('builder-hold-resume-unconfirmed', 'builder-hold-unconfirmed', 'ready', NULL, 'builder-hold', 'none'),
      ('enroll-rework', 'rework-enrollment', 'ready', NULL, 'enrollment', 'none'),
      ('claim-build', 'ready', 'claimed', 'builder', 'claim', 'none'),
      ('start-build', 'claimed', 'in-progress', 'builder', 'held', 'none'),
      ('expire-builder-claim', 'claimed', 'ready', 'builder', 'expired', 'none'),
      ('submit', 'in-progress', 'committed', 'builder', 'held', 'new'),
      ('dispatch-artifact', 'committed', 'ontology-ready', NULL, 'authority', 'latest'),
      ('claim-ontology-review', 'ontology-ready', 'ontology-in-review', 'ontology-reviewer', 'claim', 'latest'),
      ('claim-technical-review', 'technical-review-ready', 'technical-in-review', 'technical-reviewer', 'claim', 'latest'),
      ('claim-integration', 'ready-to-push', 'integrating', 'integrator', 'claim', 'latest'),
      ('approve-ontology', 'ontology-in-review', 'technical-review-ready', 'ontology-reviewer', 'held', 'approve'),
      ('request-ontology-changes', 'ontology-in-review', 'rework-enrollment', 'ontology-reviewer', 'held', 'request-changes'),
      ('approve-technical', 'technical-in-review', 'ready-to-push', 'technical-reviewer', 'held', 'approve'),
      ('approve-technical-with-gate', 'technical-in-review', 'approval-request-ready', 'technical-reviewer', 'held', 'approve'),
      ('request-technical-changes', 'technical-in-review', 'rework-enrollment', 'technical-reviewer', 'held', 'request-changes'),
      ('in-progress-expire-working-role', 'in-progress', 'builder-hold-unconfirmed', 'builder', 'working-expired', 'none'),
      ('ontology-in-review-expire-working-role', 'ontology-in-review', 'ontology-in-review-hold-unconfirmed',
       'ontology-reviewer', 'working-expired', 'none'),
      ('technical-in-review-expire-working-role', 'technical-in-review', 'technical-in-review-hold-unconfirmed',
       'technical-reviewer', 'working-expired', 'none'),
      ('ontology-in-review-hold-resume-unconfirmed', 'ontology-in-review-hold-unconfirmed',
       'ontology-ready', NULL, 'authority', 'latest'),
      ('integrating-expire-working-role', 'integrating', 'integrating-hold-unconfirmed', 'integrator', 'working-expired', 'none')
), namespace(iri) AS (VALUES ('https://tixology.dev/workflows/reviewed-build#'))
SELECT iri || transition || '-transition' AS transition,
       iri || from_state AS from_state, iri || to_state AS to_state,
       iri || role AS role, lease_rule, artifact_rule
FROM edges CROSS JOIN namespace;

DROP VIEW workflow_working_lease_fences;
-- Project role retirement from accepted signed work. Preserve the originally
-- recorded lease expiry and its append-only renewals for exact receipt replay.
CREATE VIEW workflow_working_lease_fences AS
WITH finished AS (
    SELECT task_id, lease_role AS role, lease_generation AS generation,
           MIN(recorded_at) AS retired_at
    FROM workflow_working_role_events
    WHERE transition IN (
        'https://tixology.dev/workflows/reviewed-build#submit-transition',
        'https://tixology.dev/workflows/reviewed-build#acknowledge-builder-hold-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-technical-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition',
        'https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition',
        'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition'
    )
    GROUP BY task_id, lease_role, lease_generation
), retirements AS (
    SELECT * FROM finished
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_builder_hold_proofs proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
    WHERE proof.action = 'force'
), first_retirement AS (
    SELECT task_id, role, generation, MIN(retired_at) AS retired_at
    FROM retirements GROUP BY task_id, role, generation
)
SELECT lease.*, first_retirement.retired_at,
       MIN(lease.effective_expires_at, COALESCE(first_retirement.retired_at, lease.effective_expires_at)) AS active_until
FROM workflow_working_effective_leases lease
LEFT JOIN first_retirement USING (task_id, role, generation);

DROP TRIGGER workflow_working_event_guard;
CREATE TRIGGER workflow_working_event_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.sequence <> COALESCE((SELECT MAX(sequence) FROM workflow_working_role_events
    WHERE task_id = NEW.task_id), 2) + 1
OR EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND (recorded_at > NEW.recorded_at
        OR (actor = NEW.actor AND idempotency_key = NEW.request_id)))
OR EXISTS (SELECT 1 FROM workflow_working_role_events
    WHERE task_id = NEW.task_id AND recorded_at > NEW.recorded_at)
OR EXISTS (SELECT 1 FROM workflow_working_role_renewals
    WHERE task_id = NEW.task_id AND recorded_at > NEW.recorded_at)
OR (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#claim-build-transition' AND EXISTS (
    SELECT 1 FROM workflow_working_builder_hold_proofs proof
    JOIN workflow_working_role_events resume USING (task_id, event_id)
    WHERE resume.task_id = NEW.task_id AND resume.work_revision = NEW.work_revision
      AND resume.request_id = NEW.request_id AND proof.action = 'resume'
))
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1 AND node.accepted_by IS NOT NULL
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
    JOIN workflow_working_role_transitions edge ON edge.transition = NEW.transition
      AND edge.from_state = NEW.from_state AND edge.to_state = NEW.to_state AND edge.role IS NEW.lease_role
    JOIN grants grant ON grant.id = NEW.grant_id
    LEFT JOIN workflow_working_effective_leases lease ON lease.task_id = pin.task_id
      AND lease.role = NEW.lease_role AND lease.generation = NEW.lease_generation
    LEFT JOIN workflow_working_artifacts artifact ON artifact.task_id = pin.task_id
      AND artifact.event_id = NEW.artifact_event_id AND artifact.work_revision = NEW.work_revision
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest AND pin.state = NEW.from_state
      AND NEW.digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
      AND work.effective_revision = NEW.work_revision
      AND (edge.lease_rule IN ('authority', 'builder-hold') OR NEW.authority_lineage IS NULL)
      AND (CASE edge.lease_rule
        WHEN 'enrollment' THEN NEW.lease_generation IS NULL AND EXISTS (
            SELECT 1 FROM workflow_working_rework_enrollments proof
            JOIN workflow_working_rework_bindings binding USING (task_id, round, generation)
            WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id
              AND proof.digest = NEW.digest AND proof.work_revision = NEW.work_revision
              AND proof.grant_id = NEW.grant_id AND proof.builder = NEW.actor
              AND proof.recorded_at = NEW.recorded_at
              AND binding.generation = (SELECT MAX(generation) FROM workflow_working_rework_bindings
                  WHERE task_id = proof.task_id AND round = proof.round)
          )
        WHEN 'builder-hold' THEN NEW.lease_generation IS NULL
          AND json_extract(NEW.authority_lineage, '$[0].recipient') = NEW.actor
          AND json_extract(NEW.authority_lineage, '$[0].id') = NEW.grant_id
        WHEN 'authority' THEN NEW.lease_generation IS NULL AND (grant.actions & 32) = 32
          AND json_extract(NEW.authority_lineage, '$[0].recipient') = NEW.actor
          AND json_extract(NEW.authority_lineage, '$[0].id') = NEW.grant_id
          AND grant.tree = 'task' AND substr(node.path, 1, length(grant.branch)) = grant.branch
          AND NEW.actor <> artifact.actor
        ELSE lease.work_revision = NEW.work_revision AND lease.digest = NEW.digest
          AND lease.grant_id = NEW.grant_id AND lease.generation = (SELECT MAX(generation)
              FROM workflow_working_role_leases WHERE task_id = NEW.task_id AND role = lease.role)
          AND (CASE edge.lease_rule
            WHEN 'expired' THEN NEW.actor = 'system:staged-builder-expiry'
              AND lease.effective_expires_at <= NEW.recorded_at
            WHEN 'working-expired' THEN NEW.actor = 'system:staged-working-role-expiry'
              AND lease.effective_expires_at <= NEW.recorded_at AND EXISTS (
                SELECT 1 FROM workflow_working_unconfirmed_holds hold
                WHERE hold.task_id = NEW.task_id AND hold.event_id = NEW.event_id
                  AND hold.role = lease.role AND hold.generation = lease.generation
                  AND hold.lease_event_id = lease.event_id AND hold.work_revision = NEW.work_revision
                  AND hold.from_state = NEW.from_state AND hold.recorded_at = NEW.recorded_at
              )
            WHEN 'claim' THEN lease.holder = NEW.actor AND lease.event_id = NEW.event_id
              AND lease.recorded_at = NEW.recorded_at
            WHEN 'held' THEN lease.holder = NEW.actor AND lease.recorded_at <= NEW.recorded_at
              AND NEW.recorded_at < lease.effective_expires_at
            ELSE 0 END) END)
      AND (edge.lease_rule IN ('expired', 'working-expired')
        OR (grant.recipient = NEW.actor AND grant.revoked_at IS NULL
          AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)))
      AND (CASE edge.artifact_rule
        WHEN 'none' THEN NEW.artifact_event_id IS NULL
        WHEN 'new' THEN artifact.event_id = NEW.event_id AND artifact.recorded_at = NEW.recorded_at
          AND artifact.actor = NEW.actor
        WHEN 'latest' THEN artifact.event_id = (SELECT prior.event_id FROM workflow_working_role_events prior
            WHERE prior.task_id = NEW.task_id AND prior.transition =
                'https://tixology.dev/workflows/reviewed-build#submit-transition'
            ORDER BY prior.sequence DESC LIMIT 1)
        ELSE (edge.artifact_rule <> 'request-changes' OR (
          SELECT COUNT(*) FROM workflow_working_rework_rounds WHERE task_id = NEW.task_id
        ) < 7) AND EXISTS (
          SELECT 1 FROM workflow_working_reviews review
          WHERE review.task_id = NEW.task_id AND review.event_id = NEW.event_id
            AND review.role = NEW.lease_role AND review.actor = NEW.actor AND review.grant_id = NEW.grant_id
            AND review.work_revision = NEW.work_revision AND review.disposition = edge.artifact_rule
            AND review.artifact_event_id = NEW.artifact_event_id AND review.recorded_at = NEW.recorded_at
        ) END)
)
BEGIN SELECT RAISE(ABORT, 'working ledger event conflicts with the current pin, lease or evidence'); END;

CREATE TRIGGER workflow_working_builder_hold_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition IN (SELECT transition FROM workflow_working_role_transitions WHERE lease_rule = 'builder-hold')
  OR NEW.transition = 'https://tixology.dev/workflows/reviewed-build#acknowledge-builder-hold-transition'
BEGIN
    SELECT RAISE(ABORT, 'working builder hold requires exact persisted evidence')
    WHERE NOT EXISTS (
        SELECT 1 FROM workflow_working_builder_hold_proofs proof
        JOIN workflow_working_lease_fences lease ON lease.event_id = proof.lease_event_id
        JOIN workflow_working_role_events prior ON prior.task_id = NEW.task_id AND prior.sequence = NEW.sequence - 1
        JOIN grants grant ON grant.id = NEW.grant_id
        JOIN nodes node ON node.id = NEW.task_id
        WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id
          AND lease.task_id = NEW.task_id AND lease.digest = NEW.digest AND lease.work_revision = NEW.work_revision
          AND lease.role = 'https://tixology.dev/workflows/reviewed-build#builder'
          AND lease.generation = (SELECT MAX(generation) FROM workflow_working_role_leases
              WHERE task_id = NEW.task_id AND role = lease.role)
          AND (proof.action = 'request' OR proof.hold_event_id = prior.event_id)
          AND proof.checkpoint_event_id IS CASE
            WHEN proof.checkpoint IS NOT NULL THEN NEW.event_id
            ELSE (
                SELECT saved.event_id FROM workflow_working_builder_hold_proofs saved
                JOIN workflow_working_role_events accepted USING (task_id, event_id)
                WHERE saved.task_id = NEW.task_id AND saved.action = 'ack' AND saved.checkpoint IS NOT NULL
                  AND accepted.digest = NEW.digest AND accepted.work_revision = NEW.work_revision
                  AND accepted.sequence < NEW.sequence
                ORDER BY accepted.sequence DESC LIMIT 1
            )
          END
          AND (CASE proof.action
            WHEN 'request' THEN NEW.to_state LIKE '%#hold-requested'
              AND NEW.recorded_at < lease.active_until AND prior.lease_generation = lease.generation
            WHEN 'ack' THEN NEW.to_state LIKE '%#on-hold'
              AND lease.generation = NEW.lease_generation AND NEW.recorded_at < lease.active_until
            WHEN 'force' THEN NEW.to_state LIKE '%#builder-hold-unconfirmed'
              AND NEW.transition LIKE '%#builder-hold-force-transition' AND NEW.recorded_at < lease.active_until
            WHEN 'expire' THEN NEW.to_state LIKE '%#builder-hold-unconfirmed'
              AND NEW.transition LIKE '%#builder-hold-expire-transition' AND lease.active_until <= NEW.recorded_at
            WHEN 'resume' THEN NEW.to_state LIKE '%#ready' AND lease.active_until <= NEW.recorded_at
          END)
          AND (proof.action = 'ack' OR (
              NEW.actor <> lease.holder AND grant.tree = 'task' AND grant.branch = node.path
              AND grant.actions IN (32, 33) AND grant.delegable = 0 AND grant.parent_id IS NOT NULL
              AND EXISTS (SELECT 1 FROM workflow_hold_authority designation
                  WHERE designation.task_id = NEW.task_id AND designation.grant_id = NEW.grant_id
                    AND designation.recorded_at <= NEW.recorded_at)
          ))
          AND (proof.action = 'request' OR EXISTS (
              SELECT 1 FROM workflow_working_builder_hold_proofs source
              WHERE source.task_id = NEW.task_id AND source.event_id = prior.event_id
                AND source.lease_event_id = proof.lease_event_id
          ) OR EXISTS (
              SELECT 1 FROM workflow_working_unconfirmed_holds expiry
              WHERE proof.action = 'resume' AND expiry.task_id = NEW.task_id AND expiry.event_id = prior.event_id
                AND expiry.lease_event_id = proof.lease_event_id
          ))
    );
END;
