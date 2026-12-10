-- The independently admitted 0.5 package has its own ledger. The 0.4 claim
-- lease, event receipts and pin guards continue to use their existing tables.
CREATE TABLE workflow_working_role_leases (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    role TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 1),
    digest TEXT NOT NULL REFERENCES workflow_lifecycle_staged_admissions(digest)
        CHECK (digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'),
    work_revision INTEGER NOT NULL,
    holder TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > recorded_at AND expires_at - recorded_at <= 300000000),
    PRIMARY KEY (task_id, role, generation),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision)
);

CREATE TABLE workflow_working_role_renewals (
    task_id TEXT NOT NULL,
    role TEXT NOT NULL,
    generation INTEGER NOT NULL,
    event_id TEXT NOT NULL PRIMARY KEY,
    actor TEXT NOT NULL,
    request_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > recorded_at AND expires_at - recorded_at <= 300000000),
    UNIQUE (task_id, actor, request_id),
    UNIQUE (task_id, role, generation, expires_at),
    FOREIGN KEY (task_id, role, generation)
        REFERENCES workflow_working_role_leases(task_id, role, generation)
);

CREATE TABLE workflow_working_artifacts (
    task_id TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    start_event_id TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    actor TEXT NOT NULL,
    base TEXT NOT NULL CHECK (length(base) IN (40, 64) AND base NOT GLOB '*[^0-9a-f]*'),
    head TEXT NOT NULL CHECK (length(head) = length(base) AND head NOT GLOB '*[^0-9a-f]*' AND head <> base),
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    bytes INTEGER NOT NULL CHECK (bytes BETWEEN 1 AND 32768),
    patch TEXT NOT NULL CHECK (length(CAST(patch AS BLOB)) = bytes),
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (task_id, event_id),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (task_id, start_event_id) REFERENCES workflow_working_role_events(task_id, event_id)
);

CREATE TABLE workflow_working_role_events (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    sequence INTEGER NOT NULL CHECK (sequence >= 3),
    digest TEXT NOT NULL REFERENCES workflow_lifecycle_staged_admissions(digest),
    work_revision INTEGER NOT NULL,
    transition TEXT NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    event_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    lease_role TEXT,
    lease_generation INTEGER,
    artifact_event_id TEXT,
    authority_lineage TEXT CHECK (authority_lineage IS NULL OR (json_valid(authority_lineage) AND json_type(authority_lineage) = 'array')),
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (task_id, sequence),
    UNIQUE (task_id, event_id),
    UNIQUE (task_id, actor, request_id),
    CHECK ((lease_role IS NULL) = (lease_generation IS NULL)),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (task_id, lease_role, lease_generation)
        REFERENCES workflow_working_role_leases(task_id, role, generation),
    FOREIGN KEY (task_id, artifact_event_id)
        REFERENCES workflow_working_artifacts(task_id, event_id)
);

CREATE TABLE workflow_working_reviews (
    task_id TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    artifact_event_id TEXT NOT NULL,
    ontology_event_id TEXT,
    work_revision INTEGER NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('https://tixology.dev/workflows/reviewed-build#ontology-reviewer',
                                       'https://tixology.dev/workflows/reviewed-build#technical-reviewer')),
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL CHECK (json_valid(authority_lineage) AND json_type(authority_lineage) = 'array'),
    disposition TEXT NOT NULL CHECK (disposition IN ('approve', 'request-changes')),
    base TEXT NOT NULL,
    head TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    findings TEXT NOT NULL CHECK (length(CAST(findings AS BLOB)) BETWEEN 1 AND 4096
                                 AND trim(findings) <> ''),
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (task_id, event_id),
    CHECK ((role = 'https://tixology.dev/workflows/reviewed-build#technical-reviewer')
           = (ontology_event_id IS NOT NULL)),
    FOREIGN KEY (task_id, artifact_event_id) REFERENCES workflow_working_artifacts(task_id, event_id),
    FOREIGN KEY (task_id, ontology_event_id) REFERENCES workflow_working_reviews(task_id, event_id),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision)
);

-- A deadline observation can establish an unconfirmed hold, never a saved
-- checkpoint. The persisted claim is its exact authority and expiry witness.
CREATE TABLE workflow_working_unconfirmed_holds (
    task_id TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    generation INTEGER NOT NULL,
    lease_event_id TEXT NOT NULL REFERENCES workflow_working_role_leases(event_id),
    work_revision INTEGER NOT NULL,
    from_state TEXT NOT NULL,
    trigger_actor TEXT NOT NULL CHECK (length(trigger_actor) > 0),
    trigger_event_id TEXT NOT NULL UNIQUE CHECK (length(trigger_event_id) > 0),
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (task_id, event_id),
    FOREIGN KEY (task_id, role, generation) REFERENCES workflow_working_role_leases(task_id, role, generation),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision)
);

CREATE VIEW workflow_working_effective_leases AS
SELECT lease.*,
    COALESCE((SELECT MAX(renewal.expires_at) FROM workflow_working_role_renewals renewal
        WHERE renewal.task_id = lease.task_id AND renewal.role = lease.role
            AND renewal.generation = lease.generation), lease.expires_at) AS effective_expires_at
FROM workflow_working_role_leases lease;

CREATE VIEW workflow_working_role_transitions AS
WITH edges(transition, from_state, to_state, role, lease_rule, artifact_rule) AS (
    VALUES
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

CREATE TRIGGER workflow_working_lease_guard BEFORE INSERT ON workflow_working_role_leases
WHEN EXISTS (SELECT 1 FROM workflow_working_role_leases WHERE event_id = NEW.event_id)
OR NEW.generation <> COALESCE((SELECT MAX(generation) FROM workflow_working_role_leases
    WHERE task_id = NEW.task_id AND role = NEW.role), 0) + 1
OR EXISTS (SELECT 1 FROM workflow_working_effective_leases
    WHERE task_id = NEW.task_id AND role = NEW.role AND effective_expires_at > NEW.recorded_at)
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
            SELECT 1 FROM workflow_transition_receipts enrollment
            JOIN workflow_enrollment_grants binding ON binding.grant_id = enrollment.authority_grant
              AND binding.task_id = pin.task_id AND binding.digest = pin.digest
              AND binding.work_revision = work.effective_revision
            WHERE enrollment.task_id = pin.task_id AND enrollment.digest = pin.digest
              AND enrollment.work_revision = work.effective_revision
              AND enrollment.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
              AND enrollment.actor = NEW.holder AND enrollment.authority_grant = NEW.grant_id
              AND enrollment.recorded_at <= NEW.recorded_at
          )
        WHEN NEW.role IN ('https://tixology.dev/workflows/reviewed-build#ontology-reviewer',
                          'https://tixology.dev/workflows/reviewed-build#technical-reviewer') THEN
          (grant.actions & 32) = 32 AND EXISTS (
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

CREATE VIEW workflow_working_request_keys AS
SELECT task_id, actor, request_id, event_id FROM workflow_working_role_events
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_role_renewals;

CREATE TRIGGER workflow_working_renewal_guard BEFORE INSERT ON workflow_working_role_renewals
WHEN EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.request_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_working_effective_leases lease
    JOIN task_workflow_pins pin ON pin.task_id = lease.task_id AND pin.digest = lease.digest
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1 AND node.accepted_by IS NOT NULL
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.effective_revision = lease.work_revision
      AND work.pending_revision IS NULL
    JOIN grants grant ON grant.id = lease.grant_id AND grant.recipient = lease.holder
      AND grant.revoked_at IS NULL
      AND (grant.expires_at IS NULL OR (NEW.expires_at - 1) / 1000000 < grant.expires_at)
    JOIN workflow_working_role_events latest ON latest.task_id = lease.task_id
      AND latest.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
          WHERE task_id = lease.task_id)
    WHERE lease.task_id = NEW.task_id AND lease.role = NEW.role AND lease.generation = NEW.generation
      AND lease.holder = NEW.actor AND latest.recorded_at <= NEW.recorded_at
      AND latest.lease_role = lease.role AND latest.lease_generation = lease.generation
      AND lease.recorded_at <= NEW.recorded_at AND NEW.recorded_at < lease.effective_expires_at
      AND NEW.expires_at > lease.effective_expires_at
      AND NOT EXISTS (SELECT 1 FROM workflow_working_role_renewals
          WHERE task_id = NEW.task_id AND role = NEW.role AND generation = NEW.generation
            AND recorded_at > NEW.recorded_at)
      AND pin.state IN ('https://tixology.dev/workflows/reviewed-build#in-progress',
                        'https://tixology.dev/workflows/reviewed-build#ontology-in-review',
                        'https://tixology.dev/workflows/reviewed-build#technical-in-review',
                        'https://tixology.dev/workflows/reviewed-build#integrating')
)
BEGIN SELECT RAISE(ABORT, 'working role renewal requires the current unexpired lease'); END;

CREATE TRIGGER workflow_working_artifact_guard BEFORE INSERT ON workflow_working_artifacts
WHEN EXISTS (SELECT 1 FROM workflow_working_artifacts WHERE event_id = NEW.event_id)
OR NEW.bytes + COALESCE((SELECT SUM(bytes) FROM workflow_working_artifacts WHERE task_id = NEW.task_id), 0) > 262144
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
    JOIN workflow_working_role_events start ON start.task_id = pin.task_id AND start.event_id = NEW.start_event_id
      AND start.transition = 'https://tixology.dev/workflows/reviewed-build#start-build-transition'
      AND start.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = pin.task_id)
    JOIN workflow_working_effective_leases lease ON lease.task_id = pin.task_id
      AND lease.role = start.lease_role AND lease.generation = start.lease_generation
    WHERE pin.task_id = NEW.task_id AND pin.state = start.to_state AND work.effective_revision = NEW.work_revision
      AND start.work_revision = NEW.work_revision AND start.actor = NEW.actor
      AND start.recorded_at <= NEW.recorded_at AND NEW.recorded_at < lease.effective_expires_at
)
BEGIN SELECT RAISE(ABORT, 'working artifact requires the current start and lease'); END;

CREATE TRIGGER workflow_working_review_guard BEFORE INSERT ON workflow_working_reviews
WHEN EXISTS (SELECT 1 FROM workflow_working_reviews WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
    JOIN workflow_working_role_transitions edge ON edge.from_state = pin.state
      AND edge.role = NEW.role AND edge.artifact_rule = NEW.disposition
    JOIN workflow_working_role_events claim ON claim.task_id = pin.task_id
      AND claim.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = pin.task_id)
      AND claim.to_state = pin.state AND claim.actor = NEW.actor AND claim.grant_id = NEW.grant_id
      AND claim.artifact_event_id = NEW.artifact_event_id AND claim.lease_role = NEW.role
    JOIN workflow_working_effective_leases lease ON lease.task_id = pin.task_id
      AND lease.role = claim.lease_role AND lease.generation = claim.lease_generation
    JOIN workflow_working_artifacts artifact ON artifact.task_id = pin.task_id
      AND artifact.event_id = NEW.artifact_event_id AND artifact.work_revision = NEW.work_revision
      AND artifact.actor <> NEW.actor AND artifact.base = NEW.base
      AND artifact.head = NEW.head AND artifact.sha256 = NEW.sha256
    WHERE pin.task_id = NEW.task_id AND work.effective_revision = NEW.work_revision
      AND claim.work_revision = NEW.work_revision AND claim.recorded_at <= NEW.recorded_at
      AND NEW.recorded_at < lease.effective_expires_at
      AND (NEW.ontology_event_id IS NULL OR EXISTS (
          SELECT 1 FROM workflow_working_reviews ontology
          JOIN workflow_working_role_events approved ON approved.task_id = ontology.task_id
            AND approved.event_id = ontology.event_id
            AND approved.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
          WHERE ontology.task_id = NEW.task_id AND ontology.event_id = NEW.ontology_event_id
            AND ontology.artifact_event_id = NEW.artifact_event_id
            AND ontology.work_revision = NEW.work_revision AND ontology.actor <> NEW.actor
            AND approved.sequence < claim.sequence
      ))
)
BEGIN SELECT RAISE(ABORT, 'working review requires the exact committed artifact, active lease and prior approval'); END;

CREATE TRIGGER workflow_working_unconfirmed_hold_guard BEFORE INSERT ON workflow_working_unconfirmed_holds
WHEN EXISTS (SELECT 1 FROM workflow_working_unconfirmed_holds WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
    JOIN workflow_working_role_transitions edge ON edge.from_state = pin.state
      AND edge.role = NEW.role AND edge.lease_rule = 'working-expired'
    JOIN workflow_working_role_events latest ON latest.task_id = pin.task_id AND latest.to_state = pin.state
      AND latest.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = pin.task_id)
    JOIN workflow_working_effective_leases lease ON lease.task_id = pin.task_id
      AND lease.role = latest.lease_role AND lease.generation = latest.lease_generation
    WHERE pin.task_id = NEW.task_id AND pin.state = NEW.from_state AND lease.role = NEW.role
      AND lease.generation = NEW.generation AND lease.event_id = NEW.lease_event_id
      AND work.effective_revision = NEW.work_revision AND lease.work_revision = NEW.work_revision
      AND latest.recorded_at <= NEW.recorded_at AND lease.effective_expires_at <= NEW.recorded_at
)
BEGIN SELECT RAISE(ABORT, 'unconfirmed working hold requires the exact expired lease'); END;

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
        ELSE EXISTS (
          SELECT 1 FROM workflow_working_reviews review
          WHERE review.task_id = NEW.task_id AND review.event_id = NEW.event_id
            AND review.role = NEW.lease_role AND review.actor = NEW.actor AND review.grant_id = NEW.grant_id
            AND review.work_revision = NEW.work_revision AND review.disposition = edge.artifact_rule
            AND review.artifact_event_id = NEW.artifact_event_id AND review.recorded_at = NEW.recorded_at
        ) END)
)
BEGIN SELECT RAISE(ABORT, 'working ledger event conflicts with the current pin, lease or evidence'); END;

CREATE TRIGGER workflow_working_legacy_key_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'working workflow request key already exists'); END;

CREATE TRIGGER workflow_working_pin_initial_guard BEFORE INSERT ON task_workflow_pins
WHEN NEW.digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
AND NEW.state <> 'https://tixology.dev/workflows/reviewed-build#design-scoped'
BEGIN SELECT RAISE(ABORT, 'working workflow pin requires its initial design scope'); END;

CREATE TRIGGER workflow_working_pin_guard BEFORE UPDATE OF state ON task_workflow_pins
WHEN OLD.digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
AND NEW.state <> OLD.state
AND NOT (
    (OLD.state = 'https://tixology.dev/workflows/reviewed-build#design-scoped'
     AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#enrollment')
    OR (OLD.state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
        AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#ready')
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_role_events event
    WHERE event.task_id = OLD.task_id AND event.digest = OLD.digest
      AND event.from_state = OLD.state AND event.to_state = NEW.state
      AND event.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = OLD.task_id)
)
BEGIN SELECT RAISE(ABORT, 'working workflow pin requires a matching ledger event'); END;

CREATE TRIGGER workflow_working_event_projection AFTER INSERT ON workflow_working_role_events
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'working ledger event did not move its pin') END;
END;

CREATE TRIGGER workflow_working_lease_no_update BEFORE UPDATE ON workflow_working_role_leases
BEGIN SELECT RAISE(ABORT, 'working workflow lease records are immutable'); END;

CREATE TRIGGER workflow_working_lease_no_delete BEFORE DELETE ON workflow_working_role_leases
BEGIN SELECT RAISE(ABORT, 'working workflow lease records are immutable'); END;

CREATE TRIGGER workflow_working_event_no_update BEFORE UPDATE ON workflow_working_role_events
BEGIN SELECT RAISE(ABORT, 'working workflow event records are immutable'); END;

CREATE TRIGGER workflow_working_event_no_delete BEFORE DELETE ON workflow_working_role_events
BEGIN SELECT RAISE(ABORT, 'working workflow event records are immutable'); END;

CREATE TRIGGER workflow_working_renewal_no_update BEFORE UPDATE ON workflow_working_role_renewals
BEGIN SELECT RAISE(ABORT, 'working workflow renewal records are immutable'); END;

CREATE TRIGGER workflow_working_renewal_no_delete BEFORE DELETE ON workflow_working_role_renewals
BEGIN SELECT RAISE(ABORT, 'working workflow renewal records are immutable'); END;

CREATE TRIGGER workflow_working_artifact_no_update BEFORE UPDATE ON workflow_working_artifacts
BEGIN SELECT RAISE(ABORT, 'working workflow artifact records are immutable'); END;

CREATE TRIGGER workflow_working_artifact_no_delete BEFORE DELETE ON workflow_working_artifacts
BEGIN SELECT RAISE(ABORT, 'working workflow artifact records are immutable'); END;

CREATE TRIGGER workflow_working_review_no_update BEFORE UPDATE ON workflow_working_reviews
BEGIN SELECT RAISE(ABORT, 'working workflow review records are immutable'); END;

CREATE TRIGGER workflow_working_review_no_delete BEFORE DELETE ON workflow_working_reviews
BEGIN SELECT RAISE(ABORT, 'working workflow review records are immutable'); END;

CREATE TRIGGER workflow_working_unconfirmed_hold_no_update BEFORE UPDATE ON workflow_working_unconfirmed_holds
BEGIN SELECT RAISE(ABORT, 'working workflow unconfirmed_hold records are immutable'); END;

CREATE TRIGGER workflow_working_unconfirmed_hold_no_delete BEFORE DELETE ON workflow_working_unconfirmed_holds
BEGIN SELECT RAISE(ABORT, 'working workflow unconfirmed_hold records are immutable'); END;
