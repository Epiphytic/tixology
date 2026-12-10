-- Project role retirement from accepted signed work. Preserve the originally
-- recorded lease expiry and its append-only renewals for exact receipt replay.
CREATE VIEW workflow_working_lease_fences AS
WITH finished AS (
    SELECT task_id, lease_role AS role, lease_generation AS generation,
           MIN(recorded_at) AS retired_at
    FROM workflow_working_role_events
    WHERE transition IN (
        'https://tixology.dev/workflows/reviewed-build#submit-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-technical-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition',
        'https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition',
        'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition'
    )
    GROUP BY task_id, lease_role, lease_generation
)
SELECT lease.*, finished.retired_at,
       MIN(lease.effective_expires_at, COALESCE(finished.retired_at, lease.effective_expires_at)) AS active_until
FROM workflow_working_effective_leases lease
LEFT JOIN finished USING (task_id, role, generation);

-- The ordinal is derived from accepted review changes. A client cannot choose
-- the rejected round, artifact or rejecting role with a provisioning request.
CREATE VIEW workflow_working_rework_rounds AS
SELECT event.task_id,
       ROW_NUMBER() OVER (PARTITION BY event.task_id ORDER BY event.sequence) AS round,
       event.sequence, event.event_id, event.digest, event.work_revision,
       event.recorded_at, review.artifact_event_id, review.role, review.actor,
       review.grant_id, review.authority_lineage
FROM workflow_working_role_events event
JOIN workflow_working_reviews review ON review.task_id = event.task_id
    AND review.event_id = event.event_id AND review.disposition = 'request-changes'
WHERE event.transition IN (
    'https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition',
    'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition'
);

CREATE TABLE workflow_working_rework_bindings (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    round INTEGER NOT NULL CHECK (round BETWEEN 1 AND 7),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    rejection_event_id TEXT NOT NULL,
    artifact_event_id TEXT NOT NULL,
    origin_role TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_lifecycle_staged_admissions(digest),
    work_revision INTEGER NOT NULL,
    issuer TEXT NOT NULL,
    builder TEXT NOT NULL,
    grant_id TEXT NOT NULL UNIQUE REFERENCES workflow_enrollment_grants(grant_id),
    provision_key TEXT NOT NULL,
    provision_event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (task_id, round, generation),
    UNIQUE (issuer, provision_key),
    FOREIGN KEY (task_id, rejection_event_id) REFERENCES workflow_working_reviews(task_id, event_id),
    FOREIGN KEY (task_id, artifact_event_id) REFERENCES workflow_working_artifacts(task_id, event_id),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (issuer, provision_key) REFERENCES task_handoffs(principal, idempotency_key)
);

CREATE TRIGGER workflow_working_rework_binding_guard BEFORE INSERT ON workflow_working_rework_bindings
WHEN NEW.generation <> COALESCE((SELECT MAX(generation) FROM workflow_working_rework_bindings
    WHERE task_id = NEW.task_id AND round = NEW.round), 0) + 1
OR EXISTS (SELECT 1 FROM workflow_working_rework_bindings
    WHERE grant_id = NEW.grant_id OR provision_event_id = NEW.provision_event_id
       OR (issuer = NEW.issuer AND provision_key = NEW.provision_key))
OR EXISTS (SELECT 1 FROM workflow_working_rework_enrollments
    WHERE task_id = NEW.task_id AND round = NEW.round)
OR EXISTS (SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND authority_grant = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_working_role_leases
    WHERE task_id = NEW.task_id AND grant_id = NEW.grant_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1 AND node.accepted_by IS NOT NULL
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
    JOIN workflow_working_rework_rounds rejection ON rejection.task_id = pin.task_id
        AND rejection.round = NEW.round AND rejection.event_id = NEW.rejection_event_id
        AND rejection.artifact_event_id = NEW.artifact_event_id AND rejection.role = NEW.origin_role
        AND rejection.digest = pin.digest AND rejection.work_revision = work.effective_revision
        AND rejection.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
    JOIN workflow_enrollment_grants scope ON scope.grant_id = NEW.grant_id AND scope.task_id = pin.task_id
        AND scope.digest = pin.digest AND scope.work_revision = work.effective_revision
    JOIN grants grant ON grant.id = scope.grant_id AND grant.issuer = NEW.issuer AND grant.recipient = NEW.builder
        AND grant.tree = 'task' AND grant.branch = node.path AND grant.actions = 4 AND grant.delegable = 0
        AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
    JOIN task_handoffs provision ON provision.principal = NEW.issuer AND provision.idempotency_key = NEW.provision_key
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest AND pin.enrollment_issuer = NEW.issuer
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
      AND work.effective_revision = NEW.work_revision AND rejection.recorded_at <= NEW.recorded_at
      AND NEW.builder <> NEW.issuer AND NEW.builder <> node.accepted_by
      AND EXISTS (SELECT 1 FROM json_each(provision.response, '$.grants')
          WHERE json_extract(value, '$.id') = NEW.grant_id)
      AND NOT EXISTS (SELECT 1 FROM workflow_working_role_events
          WHERE task_id = NEW.task_id AND actor = NEW.builder AND lease_role IN (
              'https://tixology.dev/workflows/reviewed-build#ontology-reviewer',
              'https://tixology.dev/workflows/reviewed-build#technical-reviewer'))
)
BEGIN SELECT RAISE(ABORT, 'working rework binding requires the current rejected review and scoped replacement grant'); END;

CREATE TRIGGER workflow_working_rework_binding_no_update BEFORE UPDATE ON workflow_working_rework_bindings
BEGIN SELECT RAISE(ABORT, 'working rework bindings are immutable'); END;
CREATE TRIGGER workflow_working_rework_binding_no_delete BEFORE DELETE ON workflow_working_rework_bindings
BEGIN SELECT RAISE(ABORT, 'working rework bindings are immutable'); END;

CREATE TRIGGER workflow_working_rework_provision_no_insert BEFORE INSERT ON task_handoffs
WHEN EXISTS (SELECT 1 FROM workflow_working_rework_bindings
    WHERE issuer = NEW.principal AND provision_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'working rework provision receipts are immutable'); END;

CREATE TRIGGER workflow_working_rework_provision_no_update BEFORE UPDATE ON task_handoffs
WHEN EXISTS (SELECT 1 FROM workflow_working_rework_bindings
    WHERE issuer = OLD.principal AND provision_key = OLD.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'working rework provision receipts are immutable'); END;

CREATE TRIGGER workflow_working_rework_provision_no_delete BEFORE DELETE ON task_handoffs
WHEN EXISTS (SELECT 1 FROM workflow_working_rework_bindings
    WHERE issuer = OLD.principal AND provision_key = OLD.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'working rework provision receipts are immutable'); END;

CREATE TABLE workflow_working_rework_enrollments (
    task_id TEXT NOT NULL,
    round INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_lifecycle_staged_admissions(digest),
    work_revision INTEGER NOT NULL,
    builder TEXT NOT NULL,
    grant_id TEXT NOT NULL UNIQUE REFERENCES workflow_enrollment_grants(grant_id),
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (task_id, round),
    FOREIGN KEY (task_id, round, generation) REFERENCES workflow_working_rework_bindings(task_id, round, generation)
);

CREATE TRIGGER workflow_working_rework_enrollment_guard BEFORE INSERT ON workflow_working_rework_enrollments
WHEN EXISTS (SELECT 1 FROM workflow_working_rework_enrollments
    WHERE (task_id = NEW.task_id AND round = NEW.round) OR grant_id = NEW.grant_id OR event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_working_rework_bindings binding
    JOIN task_workflow_pins pin ON pin.task_id = binding.task_id AND pin.digest = binding.digest
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.effective_revision = binding.work_revision
        AND work.pending_revision IS NULL
    JOIN workflow_working_role_events rejection ON rejection.task_id = pin.task_id
        AND rejection.event_id = binding.rejection_event_id AND rejection.to_state = pin.state
    JOIN grants grant ON grant.id = binding.grant_id AND grant.revoked_at IS NULL
        AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
    WHERE binding.task_id = NEW.task_id AND binding.round = NEW.round AND binding.generation = NEW.generation
      AND binding.digest = NEW.digest AND binding.work_revision = NEW.work_revision
      AND binding.builder = NEW.builder AND binding.grant_id = NEW.grant_id AND binding.recorded_at <= NEW.recorded_at
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
      AND rejection.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
      AND binding.generation = (SELECT MAX(generation) FROM workflow_working_rework_bindings
          WHERE task_id = NEW.task_id AND round = NEW.round)
)
BEGIN SELECT RAISE(ABORT, 'working rework enrollment requires the latest scoped replacement binding'); END;

CREATE TRIGGER workflow_working_rework_enrollment_no_update BEFORE UPDATE ON workflow_working_rework_enrollments
BEGIN SELECT RAISE(ABORT, 'working rework enrollments are immutable'); END;
CREATE TRIGGER workflow_working_rework_enrollment_no_delete BEFORE DELETE ON workflow_working_rework_enrollments
BEGIN SELECT RAISE(ABORT, 'working rework enrollments are immutable'); END;

-- Only a projected signed enrollment can supersede the original receipt.
CREATE VIEW workflow_working_current_enrollments AS
WITH enrollments AS (
    SELECT task_id, digest, work_revision, actor, authority_grant AS grant_id,
           event_id, recorded_at, 2 AS sequence
    FROM workflow_transition_receipts
    WHERE transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
    UNION ALL
    SELECT proof.task_id, proof.digest, proof.work_revision, proof.builder AS actor, proof.grant_id,
           proof.event_id, proof.recorded_at, signed.sequence
    FROM workflow_working_rework_enrollments proof
    JOIN workflow_working_role_events signed ON signed.task_id = proof.task_id
        AND signed.event_id = proof.event_id
        AND signed.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-rework-transition'
), ranked AS (
    SELECT enrollments.*, ROW_NUMBER() OVER (
        PARTITION BY task_id, digest, work_revision ORDER BY sequence DESC, recorded_at DESC, event_id DESC
    ) AS precedence
    FROM enrollments
)
SELECT task_id, digest, work_revision, actor, grant_id, event_id, recorded_at
FROM ranked WHERE precedence = 1;

CREATE TRIGGER workflow_working_replacement_artifact_guard BEFORE INSERT ON workflow_working_artifacts
WHEN EXISTS (
    SELECT 1 FROM workflow_working_artifacts prior
    WHERE prior.task_id = NEW.task_id AND (prior.head = NEW.head OR prior.sha256 = NEW.sha256)
)
BEGIN SELECT RAISE(ABORT, 'working rework requires a fresh head and patch SHA-256'); END;

DROP VIEW workflow_working_role_transitions;
CREATE VIEW workflow_working_role_transitions AS
WITH edges(transition, from_state, to_state, role, lease_rule, artifact_rule) AS (
    VALUES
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
      ('integrating-expire-working-role', 'integrating', 'integrating-hold-unconfirmed', 'integrator', 'working-expired', 'none')
), namespace(iri) AS (VALUES ('https://tixology.dev/workflows/reviewed-build#'))
SELECT iri || transition || '-transition' AS transition,
       iri || from_state AS from_state, iri || to_state AS to_state,
       iri || role AS role, lease_rule, artifact_rule
FROM edges CROSS JOIN namespace;

DROP TRIGGER workflow_working_lease_guard;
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
      AND (edge.lease_rule = 'authority' OR NEW.authority_lineage IS NULL)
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
