DROP VIEW workflow_role_preview_packages;
CREATE VIEW workflow_role_preview_packages AS
SELECT digest, workflow_id, version,
       version IN ('2.0.0-role-lease-preview.2', '2.0.0-role-lease-preview.3',
                   '2.0.0-role-lease-preview.4', '2.0.0-role-lease-preview.5',
                   '2.0.0-role-lease-preview.6') AS supports_review,
       version IN ('2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                   '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6') AS supports_rework,
       version = '2.0.0-role-lease-preview.4' AS supports_integration,
       version = '2.0.0-role-lease-preview.5' AS supports_hold,
       version = '2.0.0-role-lease-preview.6' AS supports_task_authorization
FROM workflow_packages
WHERE workflow_id = 'https://tixology.dev/workflows/predetermined-tree'
  AND version IN ('2.0.0-role-lease-preview.1', '2.0.0-role-lease-preview.2',
                  '2.0.0-role-lease-preview.3', '2.0.0-role-lease-preview.4',
                  '2.0.0-role-lease-preview.5', '2.0.0-role-lease-preview.6');

CREATE TABLE workflow_task_authorization_authority (
    grant_id TEXT NOT NULL PRIMARY KEY REFERENCES grants(id),
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    designated_by TEXT NOT NULL,
    event_id TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0)
);

CREATE TABLE workflow_task_authorization_requests (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation > 0),
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL CHECK (typeof(work_revision) = 'integer' AND work_revision > 0),
    previous_request_event TEXT,
    previous_decision_event TEXT,
    actor TEXT NOT NULL,
    acceptance_actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, generation),
    UNIQUE (task_id, work_revision),
    UNIQUE (task_id, generation, digest, work_revision, event_id),
    UNIQUE (task_id, actor, idempotency_key),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_task_authorization_decisions (
    task_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    digest TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    request_event TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('approved', 'rejected')),
    reason TEXT CHECK (reason IS NULL OR length(CAST(reason AS BLOB)) <= 1024),
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_task_authorization_authority(grant_id),
    authority_lineage TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (task_id, generation),
    UNIQUE (task_id, actor, idempotency_key),
    FOREIGN KEY (task_id, generation, digest, work_revision, request_event)
        REFERENCES workflow_task_authorization_requests(task_id, generation, digest, work_revision, event_id),
    -- Use the Unicode White_Space set used by the Rust request validator.
    CHECK (outcome <> 'rejected' OR (reason IS NOT NULL AND
        length(CAST(trim(reason, char(9,10,11,12,13,32,133,160,5760,8192,8193,8194,8195,8196,
                                     8197,8198,8199,8200,8201,8202,8232,8233,8239,8287,12288)) AS BLOB)) > 0)),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE INDEX workflow_task_authorization_authority_event ON workflow_task_authorization_authority(event_id);
CREATE INDEX workflow_task_authorization_request_event ON workflow_task_authorization_requests(event_id);
CREATE INDEX workflow_task_authorization_decision_event ON workflow_task_authorization_decisions(event_id);

CREATE VIEW workflow_task_authorization_operation_keys AS
SELECT task_id, actor, idempotency_key FROM workflow_task_authorization_requests
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_task_authorization_decisions;

DROP VIEW workflow_attempt_operation_keys;
CREATE VIEW workflow_attempt_operation_keys AS
SELECT task_id, actor, idempotency_key FROM (
    SELECT task_id, actor, idempotency_key FROM workflow_transition_receipts
    UNION ALL
    SELECT task_id, holder, idempotency_key FROM workflow_role_lease_claims
    UNION ALL
    SELECT task_id, actor, idempotency_key FROM workflow_attempt_receipts
)
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_attempt_review_keys
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_rework_operation_keys
UNION ALL
SELECT task_id, actor, idempotency_key FROM workflow_integration_operation_keys
UNION ALL
SELECT task_id, actor, idempotency_key FROM (
    SELECT task_id, actor, idempotency_key FROM workflow_hold_operation_keys
    UNION ALL
    SELECT task_id, actor, idempotency_key FROM workflow_task_authorization_operation_keys
);

-- Keep each compound SELECT within Workerd's five-term limit. Acknowledgment
-- resolutions use the checkpoint event already present in this view.
DROP VIEW workflow_attempt_operation_events;
CREATE VIEW workflow_attempt_operation_events AS
SELECT event_id FROM (
    SELECT event_id FROM workflow_transition_receipts
    UNION ALL
    SELECT event_id FROM workflow_role_lease_claims
    UNION ALL
    SELECT event_id FROM workflow_attempt_receipts
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_attempt_review_claims
    UNION ALL
    SELECT event_id FROM workflow_attempt_review_receipts
    UNION ALL
    SELECT event_id FROM workflow_rework_enrollments
    UNION ALL
    SELECT workflow_event_id FROM task_handoffs WHERE workflow_event_id IS NOT NULL
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_task_integration_targets
    UNION ALL
    SELECT event_id FROM workflow_integration_authority
    UNION ALL
    SELECT event_id FROM workflow_attempt_integration_authorizations
    UNION ALL
    SELECT event_id FROM workflow_attempt_integration_claims
    UNION ALL
    SELECT event_id FROM workflow_attempt_integration_receipts
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_hold_authority
    UNION ALL
    SELECT event_id FROM workflow_attempt_holds
    UNION ALL
    SELECT event_id FROM workflow_attempt_hold_checkpoints
    UNION ALL
    SELECT event_id FROM workflow_attempt_hold_resolutions WHERE kind = 'expired_unconfirmed'
    UNION ALL
    SELECT event_id FROM workflow_attempt_hold_resumes
)
UNION ALL
SELECT event_id FROM (
    SELECT event_id FROM workflow_task_authorization_authority
    UNION ALL
    SELECT event_id FROM workflow_task_authorization_requests
    UNION ALL
    SELECT event_id FROM workflow_task_authorization_decisions
);

CREATE VIEW workflow_task_authorization_context AS
SELECT pin.task_id, pin.digest, pin.state, COALESCE(work.effective_revision, node.version) AS work_revision,
       node.path, pin.enrollment_issuer AS owner, node.accepted_by AS acceptance_actor, node.accepted_at
FROM task_workflow_pins pin
JOIN workflow_role_preview_packages package ON package.digest = pin.digest AND package.supports_task_authorization
JOIN nodes node ON node.id = pin.task_id
LEFT JOIN task_work_state work ON work.task_id = pin.task_id
WHERE pin.state = 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'
  AND node.task_open = 1 AND node.accepted_by IS NOT NULL AND node.accepted_at IS NOT NULL
  AND pin.enrollment_issuer IS NOT NULL AND work.pending_revision IS NULL
  AND NOT EXISTS (SELECT 1 FROM task_leases WHERE task_id = pin.task_id)
  AND NOT EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE task_id = pin.task_id)
  AND NOT EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = pin.task_id);

CREATE VIEW workflow_current_task_authorization AS
SELECT request.task_id, request.generation, request.digest, request.work_revision,
       request.actor AS owner, request.acceptance_actor, request.event_id AS request_event,
       request.grant_id AS owner_grant_id, request.authority_lineage AS owner_lineage,
       request.recorded_at AS requested_at, decision.event_id AS decision_event,
       decision.outcome, decision.reason, decision.actor AS decision_actor, decision.grant_id AS decision_grant_id,
       decision.authority_lineage AS decision_lineage, decision.recorded_at AS decided_at
FROM workflow_task_authorization_requests request
LEFT JOIN workflow_task_authorization_decisions decision
    ON decision.task_id = request.task_id AND decision.generation = request.generation
WHERE NOT EXISTS (
    SELECT 1 FROM workflow_task_authorization_requests newer
    WHERE newer.task_id = request.task_id AND newer.generation > request.generation
);

CREATE TRIGGER workflow_task_authorization_authority_guard BEFORE INSERT ON workflow_task_authorization_authority
WHEN EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_phase_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_review_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_task_authorization_context context
    JOIN grants leaf ON leaf.id = NEW.grant_id AND leaf.tree = 'task' AND leaf.branch = context.path
    WHERE context.task_id = NEW.task_id AND context.accepted_at <= NEW.recorded_at
      AND leaf.actions IN (32, 33) AND leaf.delegable = 0 AND leaf.revoked_at IS NULL
      AND (leaf.expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient)
)
BEGIN
    SELECT RAISE(ABORT, 'task authorization designation conflicts with an existing role or current leaf scope');
END;

CREATE TRIGGER workflow_phase_authority_task_authorization_guard
BEFORE INSERT ON workflow_phase_authority
WHEN EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'task authorization grant cannot also designate another workflow role');
END;

CREATE TRIGGER workflow_phase_authority_task_authorization_update_guard
BEFORE UPDATE OF grant_id ON workflow_phase_authority
WHEN EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'task authorization grant cannot also designate another workflow role');
END;

CREATE TRIGGER workflow_review_authority_task_authorization_guard
BEFORE INSERT ON workflow_review_authority
WHEN EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'task authorization grant cannot also designate another workflow role');
END;

CREATE TRIGGER workflow_review_authority_task_authorization_update_guard
BEFORE UPDATE OF grant_id ON workflow_review_authority
WHEN EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'task authorization grant cannot also designate another workflow role');
END;

CREATE TRIGGER workflow_integration_authority_task_authorization_guard
BEFORE INSERT ON workflow_integration_authority
WHEN EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'task authorization grant cannot also designate another workflow role');
END;

CREATE TRIGGER workflow_hold_authority_task_authorization_guard
BEFORE INSERT ON workflow_hold_authority
WHEN EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'task authorization grant cannot also designate another workflow role');
END;

CREATE TRIGGER workflow_task_authorization_requests_guard BEFORE INSERT ON workflow_task_authorization_requests
WHEN NOT EXISTS (
    SELECT 1 FROM workflow_task_authorization_context context
    JOIN grants leaf ON leaf.id = NEW.grant_id AND leaf.tree = 'task' AND leaf.branch = context.path
    LEFT JOIN workflow_task_authorization_requests previous ON previous.task_id = context.task_id
        AND previous.generation = (
            SELECT MAX(generation) FROM workflow_task_authorization_requests WHERE task_id = context.task_id
        )
    LEFT JOIN workflow_task_authorization_decisions decision ON decision.task_id = previous.task_id
        AND decision.generation = previous.generation
    WHERE context.task_id = NEW.task_id AND context.digest = NEW.digest AND context.work_revision = NEW.work_revision
      AND context.owner = NEW.actor AND context.acceptance_actor = NEW.acceptance_actor
      AND context.accepted_at <= NEW.recorded_at
      AND leaf.recipient = NEW.actor AND leaf.actions IN (2, 3) AND leaf.delegable = 0 AND leaf.revoked_at IS NULL
      AND (leaf.expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient)
      AND NEW.generation = COALESCE(previous.generation, 0) + 1
      AND NEW.previous_request_event IS previous.event_id
      AND NEW.previous_decision_event IS decision.event_id
      AND (previous.generation IS NULL OR (
          previous.work_revision < NEW.work_revision
          AND COALESCE(decision.recorded_at, previous.recorded_at) <= NEW.recorded_at
      ))
)
OR EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
BEGIN
    SELECT RAISE(ABORT, 'task authorization request requires the current owner, revision and previous offer');
END;

CREATE TRIGGER workflow_task_authorization_decisions_guard BEFORE INSERT ON workflow_task_authorization_decisions
WHEN NOT EXISTS (
    SELECT 1 FROM workflow_task_authorization_context context
    JOIN workflow_current_task_authorization request ON request.task_id = context.task_id
        AND request.digest = context.digest AND request.work_revision = context.work_revision
    JOIN workflow_task_authorization_authority designation ON designation.task_id = context.task_id
        AND designation.grant_id = NEW.grant_id
    JOIN grants leaf ON leaf.id = designation.grant_id AND leaf.tree = 'task' AND leaf.branch = context.path
    WHERE context.task_id = NEW.task_id AND context.digest = NEW.digest AND context.work_revision = NEW.work_revision
      AND request.generation = NEW.generation AND request.request_event = NEW.request_event AND request.decision_event IS NULL
      AND request.owner = context.owner AND request.acceptance_actor = context.acceptance_actor
      AND request.requested_at <= NEW.recorded_at AND designation.recorded_at <= NEW.recorded_at
      AND leaf.recipient = NEW.actor AND NEW.actor NOT IN (context.owner, context.acceptance_actor)
      AND leaf.actions IN (32, 33) AND leaf.delegable = 0 AND leaf.revoked_at IS NULL
      AND (leaf.expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = leaf.recipient)
)
OR EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
)
OR EXISTS (
    SELECT 1 FROM workflow_attempt_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
OR EXISTS (SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = NEW.event_id)
BEGIN
    SELECT RAISE(ABORT, 'task authorization decision requires the current waiting offer and independent approver');
END;

CREATE TRIGGER task_workflow_pins_task_authorization_initial_guard BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (
    SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_task_authorization
)
AND (NEW.state <> 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review' OR NEW.enrollment_issuer IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'task authorization preview requires its initial state and configured owner');
END;

-- The exact preview intake uses its receipt to advance. Every older adapter
-- still inserts its receipt after moving the pin.
DROP TRIGGER workflow_transition_receipts_guard;
CREATE TRIGGER workflow_transition_receipts_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND transition = NEW.transition
) OR EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
) OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest
      AND (pin.state = NEW.to_state OR (
          pin.state = 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'
          AND NEW.from_state = pin.state AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
          AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
          AND EXISTS (
              SELECT 1 FROM workflow_role_preview_packages package
              WHERE package.digest = pin.digest AND package.supports_task_authorization
          )
      ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow transition receipt conflicts with the current pin or a prior receipt');
END;

CREATE VIEW workflow_task_authorization_intake_context AS
SELECT context.*, approval.generation, approval.request_event, approval.decision_event,
       approval.decision_actor, approval.decided_at, task.assignee
FROM workflow_task_authorization_context context
JOIN workflow_current_task_authorization approval ON approval.task_id = context.task_id
    AND approval.digest = context.digest AND approval.work_revision = context.work_revision
    AND approval.owner = context.owner AND approval.acceptance_actor = context.acceptance_actor
    AND approval.outcome = 'approved'
LEFT JOIN task_state task ON task.task_id = context.task_id
WHERE NOT EXISTS (
    SELECT 1 FROM workflow_phase_members member JOIN workflow_blocked_phase_edges edge ON edge.consumer_id = member.phase_id
    WHERE member.task_id = context.task_id
)
AND NOT EXISTS (
    SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
    WHERE edge.from_id = context.task_id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
);

CREATE TRIGGER workflow_transition_receipts_task_authorization_intake_guard
BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN workflow_role_preview_packages package ON package.digest = pin.digest AND package.supports_task_authorization
    WHERE pin.task_id = NEW.task_id
      AND (pin.state = 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'
           OR NEW.from_state = 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'
           OR NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'
           OR NEW.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition')
)
AND NOT EXISTS (
    SELECT 1 FROM workflow_task_authorization_intake_context context
    JOIN grants grant ON grant.id = NEW.authority_grant AND grant.recipient = NEW.actor AND grant.tree = 'task'
        AND substr(context.path, 1, length(grant.branch)) = grant.branch AND (grant.actions & 32) <> 0
    WHERE context.task_id = NEW.task_id AND context.digest = NEW.digest AND context.work_revision = NEW.work_revision
      AND context.acceptance_actor = NEW.acceptance_actor AND NEW.builder IS context.assignee
      AND NEW.actor NOT IN (context.acceptance_actor, context.decision_actor)
      AND NEW.actor IS NOT context.assignee
      AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
      AND NEW.from_state = context.state AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
      AND typeof(NEW.recorded_at) = 'integer' AND NEW.recorded_at >= context.decided_at
      AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient)
      AND NOT EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = grant.id)
      AND (EXISTS (SELECT 1 FROM workflow_phase_authority WHERE grant_id = grant.id)
           OR (grant.branch = '/task/' AND grant.parent_id IS NULL AND COALESCE(grant.deployment_depth, grant.depth) = 1))
      AND CASE WHEN json_valid(NEW.authority_lineage) THEN
          json_type(NEW.authority_lineage) = 'array'
          AND json_extract(NEW.authority_lineage, '$[0].id') IS grant.id
          AND json_extract(NEW.authority_lineage, '$[0].recipient') IS NEW.actor
          ELSE 0 END
      AND CASE WHEN json_valid(NEW.evidence) THEN
          json_type(NEW.evidence, '$.task_authorization') = 'object'
          AND json_type(NEW.evidence, '$.task_authorization.generation') = 'integer'
          AND json_extract(NEW.evidence, '$.task_authorization.generation') = context.generation
          AND json_type(NEW.evidence, '$.task_authorization.request_event') = 'text'
          AND json_extract(NEW.evidence, '$.task_authorization.request_event') IS context.request_event
          AND json_type(NEW.evidence, '$.task_authorization.decision_event') = 'text'
          AND json_extract(NEW.evidence, '$.task_authorization.decision_event') IS context.decision_event
          ELSE 0 END
)
BEGIN
    SELECT RAISE(ABORT, 'phase intake requires current task authorization and independent phase approval');
END;

CREATE TRIGGER task_workflow_pins_task_authorization_state_guard BEFORE UPDATE OF state ON task_workflow_pins
WHEN NEW.state <> OLD.state
AND EXISTS (
    SELECT 1 FROM workflow_role_preview_packages WHERE digest = OLD.digest AND supports_task_authorization
)
AND (
    NEW.state = 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review'
    OR (OLD.state = 'https://tixology.dev/workflows/reviewed-build#phase-dependency-review' AND NOT EXISTS (
        SELECT 1 FROM workflow_task_authorization_intake_context context
        JOIN workflow_transition_receipts receipt ON receipt.task_id = context.task_id
            AND receipt.digest = context.digest AND receipt.work_revision = context.work_revision
        WHERE context.task_id = OLD.task_id AND context.digest = OLD.digest
          AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
          AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
          AND NEW.state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
          AND CASE WHEN json_valid(receipt.evidence) THEN
              json_extract(receipt.evidence, '$.task_authorization.generation') IS context.generation
              AND json_type(receipt.evidence, '$.task_authorization.request_event') = 'text'
              AND json_extract(receipt.evidence, '$.task_authorization.request_event') IS context.request_event
              AND json_type(receipt.evidence, '$.task_authorization.decision_event') = 'text'
              AND json_extract(receipt.evidence, '$.task_authorization.decision_event') IS context.decision_event
              ELSE 0 END
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'task authorization pin requires its exact phase intake receipt');
END;

CREATE TRIGGER workflow_transition_receipts_task_authorization_apply AFTER INSERT ON workflow_transition_receipts
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
AND EXISTS (
    SELECT 1 FROM workflow_role_preview_packages WHERE digest = NEW.digest AND supports_task_authorization
)
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
    SELECT CASE WHEN changes() <> 1 OR NOT EXISTS (
        SELECT 1 FROM task_workflow_pins
        WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.to_state
    ) THEN RAISE(ABORT, 'task authorization intake did not advance exact pin') END;
END;

CREATE TRIGGER workflow_transition_receipts_task_authorization_key_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_task_authorization_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'task authorization operation key was already used');
END;

CREATE TRIGGER workflow_role_lease_claims_task_authorization_key_guard BEFORE INSERT ON workflow_role_lease_claims
WHEN EXISTS (
    SELECT 1 FROM workflow_task_authorization_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.holder AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'task authorization operation key was already used');
END;

CREATE TRIGGER workflow_attempt_receipts_task_authorization_key_guard BEFORE INSERT ON workflow_attempt_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_task_authorization_operation_keys
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
)
BEGIN
    SELECT RAISE(ABORT, 'task authorization operation key was already used');
END;

CREATE TRIGGER workflow_task_authorization_authority_no_update BEFORE UPDATE ON workflow_task_authorization_authority
BEGIN
    SELECT RAISE(ABORT, 'task authorization history is immutable');
END;

CREATE TRIGGER workflow_task_authorization_authority_no_delete BEFORE DELETE ON workflow_task_authorization_authority
BEGIN
    SELECT RAISE(ABORT, 'task authorization history is immutable');
END;

CREATE TRIGGER workflow_task_authorization_requests_no_update BEFORE UPDATE ON workflow_task_authorization_requests
BEGIN
    SELECT RAISE(ABORT, 'task authorization history is immutable');
END;

CREATE TRIGGER workflow_task_authorization_requests_no_delete BEFORE DELETE ON workflow_task_authorization_requests
BEGIN
    SELECT RAISE(ABORT, 'task authorization history is immutable');
END;

CREATE TRIGGER workflow_task_authorization_decisions_no_update BEFORE UPDATE ON workflow_task_authorization_decisions
BEGIN
    SELECT RAISE(ABORT, 'task authorization history is immutable');
END;

CREATE TRIGGER workflow_task_authorization_decisions_no_delete BEFORE DELETE ON workflow_task_authorization_decisions
BEGIN
    SELECT RAISE(ABORT, 'task authorization history is immutable');
END;
