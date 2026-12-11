-- Sealed opt-in task approval profile and its signed evidence boundary.


-- Staged task approval evidence and immutable signed receipts.
CREATE TABLE workflow_working_task_approval_authority (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    grant_id TEXT NOT NULL UNIQUE REFERENCES grants(id),
    designated_by TEXT NOT NULL,
    designator_grant_id TEXT NOT NULL REFERENCES grants(id),
    designator_lineage TEXT NOT NULL CHECK (json_valid(designator_lineage) AND json_type(designator_lineage) = 'array'),
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0)
);

CREATE TABLE workflow_working_task_approval_requests (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    digest TEXT NOT NULL REFERENCES workflow_working_profiles(digest),
    work_revision INTEGER NOT NULL CHECK (work_revision > 0),
    round INTEGER NOT NULL CHECK (round >= 0),
    enrollment_event_id TEXT NOT NULL,
    artifact_event_id TEXT NOT NULL,
    technical_event_id TEXT NOT NULL,
    head TEXT NOT NULL CHECK (length(head) IN (40, 64) AND head NOT GLOB '*[^0-9a-f]*'),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL CHECK (json_valid(authority_lineage) AND json_type(authority_lineage) = 'array'),
    event_id TEXT NOT NULL UNIQUE REFERENCES workflow_handoff_notifications(event_id) DEFERRABLE INITIALLY DEFERRED,
    request_id TEXT NOT NULL,
    request_digest TEXT NOT NULL CHECK (length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    UNIQUE (task_id, event_id),
    UNIQUE (task_id, digest, work_revision, round),
    UNIQUE (task_id, actor, request_id),
    FOREIGN KEY (task_id, artifact_event_id) REFERENCES workflow_working_artifacts(task_id, event_id),
    FOREIGN KEY (task_id, technical_event_id) REFERENCES workflow_working_reviews(task_id, event_id),
    FOREIGN KEY (task_id, event_id) REFERENCES workflow_working_role_events(task_id, event_id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE workflow_working_task_approval_decisions (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    request_event_id TEXT NOT NULL UNIQUE,
    request_digest TEXT NOT NULL CHECK (length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    outcome TEXT NOT NULL CHECK (outcome IN ('approve', 'reject')),
    reason TEXT CHECK (reason IS NULL OR (length(CAST(reason AS BLOB)) BETWEEN 1 AND 1024 AND trim(reason) <> '')),
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL CHECK (json_valid(authority_lineage) AND json_type(authority_lineage) = 'array'),
    event_id TEXT NOT NULL UNIQUE REFERENCES workflow_handoff_notifications(event_id) DEFERRABLE INITIALLY DEFERRED,
    decision_id TEXT NOT NULL,
    decision_digest TEXT NOT NULL CHECK (length(decision_digest) = 64 AND decision_digest NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    UNIQUE (task_id, actor, decision_id),
    CHECK ((outcome = 'reject') = (reason IS NOT NULL)),
    FOREIGN KEY (task_id, request_event_id) REFERENCES workflow_working_task_approval_requests(task_id, event_id),
    FOREIGN KEY (task_id, event_id) REFERENCES workflow_working_role_events(task_id, event_id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TRIGGER workflow_working_task_approval_designator_guard BEFORE INSERT ON workflow_working_task_approval_authority
WHEN NOT EXISTS (
    SELECT 1 FROM consumed_events signed
    JOIN grants root ON root.id = NEW.designator_grant_id
    WHERE signed.id = NEW.event_id AND signed.valid_until >= NEW.recorded_at / 1000000
      AND root.recipient = NEW.designated_by AND root.branch = '/task/' AND root.tree = 'task'
      AND root.parent_id IS NULL AND root.depth = 1 AND (root.actions & 32) = 32
      AND root.revoked_at IS NULL AND (root.expires_at IS NULL OR NEW.recorded_at / 1000000 < root.expires_at)
      AND NOT EXISTS (SELECT 1 FROM projected_grant_parents WHERE grant_id = root.id)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = root.recipient)
      AND json_array_length(NEW.designator_lineage) = 1
      AND (SELECT COUNT(*) FROM json_each(NEW.designator_lineage, '$[0]')) = 4
      AND json_extract(NEW.designator_lineage, '$[0].id') = root.id
      AND json_extract(NEW.designator_lineage, '$[0].issuer') = root.issuer
      AND json_extract(NEW.designator_lineage, '$[0].recipient') = root.recipient
      AND json_type(NEW.designator_lineage, '$[0].parent_id') = 'null'
)
BEGIN SELECT RAISE(ABORT, 'task approval designation requires a signed workflow root'); END;

CREATE TRIGGER workflow_working_task_approval_authority_guard BEFORE INSERT ON workflow_working_task_approval_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_task_approval_authority
    WHERE grant_id = NEW.grant_id OR event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_phase_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN workflow_working_profiles profile ON profile.digest = pin.digest AND profile.approval_gate = 1
    JOIN workflow_lifecycle_staged_admissions admitted ON admitted.digest = pin.digest
    JOIN nodes node ON node.id = pin.task_id
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.branch = node.path
    WHERE pin.task_id = NEW.task_id AND grant.tree = 'task' AND grant.actions IN (32, 33)
      AND grant.parent_id IS NOT NULL AND grant.delegable = 0
      AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient)
)
BEGIN SELECT RAISE(ABORT, 'task approval requires an admitted task and exact approver designation'); END;

CREATE TRIGGER workflow_phase_working_task_approval_guard BEFORE INSERT ON workflow_phase_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_task_approval_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'task approver cannot designate phase authority'); END;

CREATE TRIGGER workflow_phase_working_task_approval_update_guard BEFORE UPDATE OF grant_id ON workflow_phase_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_task_approval_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'task approver cannot designate phase authority'); END;

CREATE TRIGGER workflow_legacy_task_working_task_approval_guard BEFORE INSERT ON workflow_task_authorization_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_task_approval_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'task approver cannot designate legacy task authorization'); END;

CREATE TRIGGER workflow_coverage_working_task_approval_guard BEFORE INSERT ON workflow_phase_coverage_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_task_approval_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'task approver cannot designate phase coverage'); END;

CREATE TRIGGER workflow_integration_working_task_approval_guard BEFORE INSERT ON workflow_working_integration_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_task_approval_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'task approver cannot designate working integration authority'); END;

CREATE TRIGGER workflow_hold_working_task_approval_guard BEFORE INSERT ON workflow_hold_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_task_approval_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'task approver cannot designate hold authority'); END;

-- Rebuild the work epoch from signed evidence and the current pin. A prior
-- artifact can never stand in for the enrollment that actually built this one.
CREATE VIEW workflow_working_task_approval_context AS
SELECT pin.task_id, pin.digest, pin.state, pin.enrollment_issuer, node.path, work.effective_revision AS work_revision,
    COALESCE(rework.round, 0) AS round, COALESCE(rework.event_id, enrolled.event_id) AS enrollment_event_id,
    artifact.event_id AS artifact_event_id, artifact.head,
    technical.event_id AS technical_event_id, technical.sequence AS technical_sequence,
    technical.recorded_at AS technical_at,
    enrolled.acceptance_actor, artifact.actor AS builder, start.grant_id AS builder_grant,
    CASE WHEN rework.event_id IS NULL THEN enrolled.authority_lineage END AS builder_lineage,
    ontology_review.actor AS ontology_actor, ontology_review.authority_lineage AS ontology_lineage,
    technical_review.actor AS technical_actor, technical_review.authority_lineage AS technical_lineage,
    dispatch.actor AS dispatcher, dispatch.authority_lineage AS dispatch_lineage
FROM task_workflow_pins pin
JOIN workflow_working_profiles profile ON profile.digest = pin.digest AND profile.approval_gate = 1
JOIN workflow_lifecycle_staged_admissions admitted ON admitted.digest = pin.digest
JOIN nodes node ON node.id = pin.task_id
JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
JOIN workflow_working_role_events technical ON technical.task_id = pin.task_id
    AND technical.digest = pin.digest AND technical.work_revision = work.effective_revision
    AND technical.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition'
    AND technical.to_state = 'https://tixology.dev/workflows/reviewed-build#approval-request-ready'
JOIN workflow_working_reviews technical_review ON technical_review.task_id = technical.task_id
    AND technical_review.event_id = technical.event_id AND technical_review.actor = technical.actor
    AND technical_review.grant_id = technical.grant_id AND technical_review.disposition = 'approve'
    AND technical_review.role = 'https://tixology.dev/workflows/reviewed-build#technical-reviewer'
JOIN workflow_working_artifacts artifact ON artifact.task_id = technical.task_id
    AND artifact.event_id = technical.artifact_event_id AND artifact.work_revision = work.effective_revision
    AND artifact.event_id = technical_review.artifact_event_id AND artifact.head = technical_review.head
JOIN workflow_working_reviews ontology_review ON ontology_review.task_id = technical.task_id
    AND ontology_review.event_id = technical_review.ontology_event_id
    AND ontology_review.artifact_event_id = artifact.event_id AND ontology_review.head = artifact.head
    AND ontology_review.disposition = 'approve'
    AND ontology_review.role = 'https://tixology.dev/workflows/reviewed-build#ontology-reviewer'
JOIN workflow_working_role_events ontology ON ontology.task_id = ontology_review.task_id
    AND ontology.event_id = ontology_review.event_id AND ontology.digest = pin.digest
    AND ontology.work_revision = work.effective_revision AND ontology.sequence < technical.sequence
    AND ontology.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
JOIN workflow_working_role_events start ON start.task_id = artifact.task_id AND start.event_id = artifact.start_event_id
    AND start.digest = pin.digest AND start.work_revision = work.effective_revision
    AND start.actor = artifact.actor AND start.sequence < ontology.sequence
    AND start.transition = 'https://tixology.dev/workflows/reviewed-build#start-build-transition'
JOIN workflow_transition_receipts enrolled ON enrolled.task_id = pin.task_id AND enrolled.digest = pin.digest
    AND enrolled.work_revision = work.effective_revision
    AND enrolled.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
LEFT JOIN workflow_working_rework_enrollments rework ON rework.task_id = pin.task_id
    AND rework.digest = pin.digest AND rework.work_revision = work.effective_revision
    AND rework.grant_id = start.grant_id AND rework.builder = artifact.actor
JOIN workflow_working_role_events dispatch ON dispatch.task_id = artifact.task_id
    AND dispatch.digest = pin.digest AND dispatch.artifact_event_id = artifact.event_id
    AND dispatch.work_revision = work.effective_revision AND dispatch.sequence < ontology.sequence
    AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
WHERE (rework.event_id IS NOT NULL OR (enrolled.authority_grant = start.grant_id AND enrolled.builder = artifact.actor))
AND (rework.event_id IS NULL OR start.sequence > (
    SELECT sequence FROM workflow_working_role_events WHERE task_id = rework.task_id AND event_id = rework.event_id
))
AND COALESCE(rework.round, 0) = COALESCE((
    SELECT MAX(round) FROM workflow_working_rework_enrollments
    WHERE task_id = pin.task_id AND digest = pin.digest AND work_revision = work.effective_revision
), 0);

CREATE TRIGGER workflow_working_task_approval_request_guard BEFORE INSERT ON workflow_working_task_approval_requests
WHEN NOT EXISTS (SELECT 1 FROM consumed_events signed
    WHERE signed.id = NEW.event_id AND signed.valid_until >= NEW.recorded_at / 1000000)
OR EXISTS (SELECT 1 FROM workflow_working_task_approval_requests prior
    WHERE prior.event_id = NEW.event_id OR (prior.task_id = NEW.task_id AND
      ((prior.digest = NEW.digest AND prior.work_revision = NEW.work_revision AND prior.round = NEW.round)
       OR (prior.actor = NEW.actor AND prior.request_id = NEW.request_id))))
OR EXISTS (SELECT 1 FROM workflow_working_role_events WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_handoff_notifications WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_working_task_approval_decisions WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_working_task_approval_context scope
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.recipient = NEW.actor
    JOIN workflow_phase_authority phase ON phase.grant_id = grant.id AND phase.designated_at <= NEW.recorded_at
    WHERE scope.task_id = NEW.task_id AND scope.digest = NEW.digest AND scope.work_revision = NEW.work_revision
      AND scope.round = NEW.round AND scope.enrollment_event_id = NEW.enrollment_event_id
      AND scope.artifact_event_id = NEW.artifact_event_id AND scope.technical_event_id = NEW.technical_event_id
      AND scope.head = NEW.head AND scope.technical_sequence = NEW.sequence - 1 AND scope.technical_at <= NEW.recorded_at
      AND scope.technical_sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
      AND scope.state = 'https://tixology.dev/workflows/reviewed-build#approval-request-ready'
      AND NEW.actor NOT IN (scope.builder, scope.ontology_actor, scope.technical_actor, scope.dispatcher)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_working_role_leases built WHERE built.task_id = NEW.task_id AND built.holder = NEW.actor
            AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder'
      )
      AND grant.tree = 'task' AND grant.actions IN (32, 33) AND grant.delegable = 0 AND grant.parent_id IS NOT NULL
      AND substr(scope.path, 1, length(grant.branch)) = grant.branch
      AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_working_task_approval_requests prior
          JOIN workflow_working_task_approval_decisions decision ON decision.request_event_id = prior.event_id
          WHERE prior.task_id = NEW.task_id AND prior.digest = NEW.digest AND decision.outcome = 'reject'
            AND (prior.work_revision > NEW.work_revision OR (prior.work_revision = NEW.work_revision
                AND (prior.round >= NEW.round OR prior.enrollment_event_id = NEW.enrollment_event_id
                     OR prior.artifact_event_id = NEW.artifact_event_id OR prior.technical_event_id = NEW.technical_event_id)))
      )
)
BEGIN SELECT RAISE(ABORT, 'task approval request requires the exact current work and requester'); END;

CREATE TRIGGER workflow_working_task_approval_request_approver_guard BEFORE INSERT ON workflow_working_task_approval_requests
WHEN NOT EXISTS (
    SELECT 1 FROM workflow_working_task_approval_context scope
    JOIN workflow_working_task_approval_authority designation ON designation.task_id = scope.task_id
    JOIN grants grant ON grant.id = designation.grant_id AND grant.branch = scope.path
    WHERE scope.task_id = NEW.task_id AND scope.technical_event_id = NEW.technical_event_id
      AND designation.recorded_at <= NEW.recorded_at AND grant.tree = 'task'
      AND grant.actions IN (32, 33) AND grant.parent_id IS NOT NULL AND grant.delegable = 0
      AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
      AND grant.recipient NOT IN (
          NEW.actor, scope.enrollment_issuer, scope.acceptance_actor, scope.builder, scope.ontology_actor,
          scope.technical_actor, scope.dispatcher
      )
      AND NOT EXISTS (
          SELECT 1 FROM workflow_working_role_leases built WHERE built.task_id = NEW.task_id AND built.holder = grant.recipient
            AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder'
      )
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient)
)
BEGIN SELECT RAISE(ABORT, 'task approval request requires a live approver'); END;

CREATE TRIGGER workflow_working_task_approval_decision_guard BEFORE INSERT ON workflow_working_task_approval_decisions
WHEN NOT EXISTS (SELECT 1 FROM consumed_events signed
    WHERE signed.id = NEW.event_id AND signed.valid_until >= NEW.recorded_at / 1000000)
OR EXISTS (SELECT 1 FROM workflow_working_task_approval_decisions prior
    WHERE prior.event_id = NEW.event_id OR prior.request_event_id = NEW.request_event_id
       OR (prior.task_id = NEW.task_id AND prior.actor = NEW.actor AND prior.decision_id = NEW.decision_id))
OR EXISTS (SELECT 1 FROM workflow_working_role_events WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_handoff_notifications WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_working_task_approval_requests WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_working_task_approval_requests request
    JOIN workflow_working_task_approval_context scope ON scope.task_id = request.task_id
      AND scope.digest = request.digest AND scope.work_revision = request.work_revision AND scope.round = request.round
      AND scope.enrollment_event_id = request.enrollment_event_id AND scope.artifact_event_id = request.artifact_event_id
      AND scope.technical_event_id = request.technical_event_id AND scope.head = request.head
    JOIN workflow_working_role_events opened ON opened.task_id = request.task_id AND opened.event_id = request.event_id
    JOIN workflow_working_task_approval_authority designation ON designation.task_id = request.task_id
      AND designation.grant_id = NEW.grant_id AND designation.recorded_at <= NEW.recorded_at
    JOIN grants grant ON grant.id = designation.grant_id AND grant.recipient = NEW.actor AND grant.branch = scope.path
    WHERE request.task_id = NEW.task_id AND request.event_id = NEW.request_event_id
      AND request.request_digest = NEW.request_digest AND request.sequence = NEW.sequence - 1
      AND request.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
      AND request.recorded_at <= NEW.recorded_at AND opened.to_state = scope.state
      AND scope.state = 'https://tixology.dev/workflows/reviewed-build#waiting-for-approval'
      AND NEW.actor NOT IN (request.actor, scope.enrollment_issuer, scope.acceptance_actor,
                            scope.builder, scope.ontology_actor, scope.technical_actor, scope.dispatcher)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_working_role_leases built WHERE built.task_id = NEW.task_id AND built.holder = NEW.actor
            AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder'
      )
      AND grant.tree = 'task' AND grant.actions IN (32, 33) AND grant.delegable = 0 AND grant.parent_id IS NOT NULL
      AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
      AND EXISTS (
          WITH RECURSIVE requester_chain(id, parent_id, issuer, recipient, depth) AS (
              SELECT g.id, COALESCE(g.parent_id, p.parent_id), g.issuer, g.recipient, 0
              FROM grants g LEFT JOIN projected_grant_parents p ON p.grant_id = g.id
              WHERE g.id = request.grant_id AND g.recipient = request.actor
                AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR NEW.recorded_at / 1000000 < g.expires_at)
                AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = g.recipient)
              UNION ALL
              SELECT g.id, COALESCE(g.parent_id, p.parent_id), g.issuer, g.recipient, child.depth + 1
              FROM requester_chain child JOIN grants g ON g.id = child.parent_id
              LEFT JOIN projected_grant_parents p ON p.grant_id = g.id
              WHERE child.depth < 31 AND g.revoked_at IS NULL
                AND (g.expires_at IS NULL OR NEW.recorded_at / 1000000 < g.expires_at)
                AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = g.recipient)
          )
          SELECT 1 FROM requester_chain root WHERE root.parent_id IS NULL
            AND (SELECT COUNT(*) FROM requester_chain) = json_array_length(request.authority_lineage)
            AND NOT EXISTS (
                SELECT 1 FROM requester_chain chain
                LEFT JOIN json_each(request.authority_lineage) prior ON prior.key = chain.depth
                WHERE json_extract(prior.value, '$.id') IS NOT chain.id
                   OR json_extract(prior.value, '$.parent_id') IS NOT chain.parent_id
                   OR json_extract(prior.value, '$.recipient') IS NOT chain.recipient
                   OR json_extract(prior.value, '$.issuer') IS NOT chain.issuer
            )
      )
)
BEGIN SELECT RAISE(ABORT, 'task approval decision requires the exact active request and approver'); END;

CREATE VIEW workflow_working_task_approval_effects AS
SELECT task_id, digest, work_revision, sequence, artifact_event_id, technical_event_id, actor, grant_id,
    authority_lineage, event_id, request_id, request_digest, recorded_at, NULL AS requester, NULL AS requester_lineage,
    'https://tixology.dev/workflows/reviewed-build#request-approval-transition' AS transition,
    'https://tixology.dev/workflows/reviewed-build#approval-request-ready' AS from_state,
    'https://tixology.dev/workflows/reviewed-build#waiting-for-approval' AS to_state
FROM workflow_working_task_approval_requests
UNION ALL
SELECT request.task_id, request.digest, request.work_revision, decision.sequence, request.artifact_event_id,
    request.technical_event_id, decision.actor, decision.grant_id, decision.authority_lineage, decision.event_id,
    decision.decision_id, decision.decision_digest, decision.recorded_at, request.actor, request.authority_lineage,
    'https://tixology.dev/workflows/reviewed-build#' || decision.outcome || '-task-transition',
    'https://tixology.dev/workflows/reviewed-build#waiting-for-approval',
    'https://tixology.dev/workflows/reviewed-build#' || CASE decision.outcome
        WHEN 'approve' THEN 'ready-to-push' ELSE 'rework-enrollment' END
FROM workflow_working_task_approval_decisions decision
JOIN workflow_working_task_approval_requests request ON request.task_id = decision.task_id
    AND request.event_id = decision.request_event_id;

-- Evidence must precede the exact role event. Deferred foreign keys ensure
-- the proof cannot commit without that event and its outgoing notification.
CREATE TRIGGER workflow_working_task_approval_event_guard BEFORE INSERT ON workflow_working_role_events
WHEN (NEW.transition IN (
        'https://tixology.dev/workflows/reviewed-build#request-approval-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-task-transition',
        'https://tixology.dev/workflows/reviewed-build#reject-task-transition')
      OR EXISTS (SELECT 1 FROM workflow_working_task_approval_effects WHERE event_id = NEW.event_id))
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_task_approval_effects proof
    JOIN workflow_working_task_approval_context scope ON scope.task_id = proof.task_id
      AND scope.technical_event_id = proof.technical_event_id AND scope.digest = proof.digest
    WHERE proof.event_id = NEW.event_id AND proof.task_id = NEW.task_id AND proof.digest = NEW.digest
      AND proof.work_revision = NEW.work_revision AND proof.sequence = NEW.sequence
      AND proof.artifact_event_id = NEW.artifact_event_id AND proof.actor = NEW.actor AND proof.grant_id = NEW.grant_id
      AND proof.authority_lineage = NEW.authority_lineage AND proof.request_id = NEW.request_id
      AND proof.request_digest = NEW.request_digest AND proof.recorded_at = NEW.recorded_at
      AND proof.transition = NEW.transition AND proof.from_state = NEW.from_state AND proof.to_state = NEW.to_state
      AND scope.state = NEW.from_state AND NEW.lease_role IS NULL AND NEW.lease_generation IS NULL
      AND EXISTS (
          WITH RECURSIVE chain(id, parent_id, issuer, recipient, revoked_at, expires_at, ordinal) AS (
              SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id), grant.issuer, grant.recipient,
                     grant.revoked_at, grant.expires_at, 0
              FROM grants grant LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
              WHERE grant.id = NEW.grant_id
              UNION ALL
              SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id), grant.issuer, grant.recipient,
                     grant.revoked_at, grant.expires_at, child.ordinal + 1
              FROM chain child JOIN grants grant ON grant.id = child.parent_id
              LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
              WHERE child.ordinal < 31
          ), builder_chain(id, parent_id, issuer, recipient, ordinal) AS (
              SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id), grant.issuer, grant.recipient, 0
              FROM grants grant LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
              WHERE grant.id = scope.builder_grant
              UNION ALL
              SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id), grant.issuer, grant.recipient, child.ordinal + 1
              FROM builder_chain child JOIN grants grant ON grant.id = child.parent_id
              LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
              WHERE child.ordinal < 31
          ), subjects(actor, lineage) AS (
              VALUES (scope.builder, scope.builder_lineage), (scope.ontology_actor, scope.ontology_lineage),
                     (scope.technical_actor, scope.technical_lineage), (scope.dispatcher, scope.dispatch_lineage),
                     (proof.requester, proof.requester_lineage),
                     (CASE WHEN proof.requester IS NOT NULL THEN scope.enrollment_issuer END, NULL),
                     (CASE WHEN proof.requester IS NOT NULL THEN scope.acceptance_actor END, NULL)
          )
          SELECT 1 FROM chain root WHERE root.parent_id IS NULL
          AND EXISTS (SELECT 1 FROM builder_chain WHERE parent_id IS NULL)
          AND (SELECT COUNT(*) FROM chain) = json_array_length(proof.authority_lineage)
          AND NOT EXISTS (
              SELECT 1 FROM chain
              LEFT JOIN json_each(proof.authority_lineage) entry ON entry.key = chain.ordinal
              WHERE chain.revoked_at IS NOT NULL OR chain.expires_at <= NEW.recorded_at / 1000000
                 OR chain.recipient IN (SELECT principal FROM revoked_keys)
                 OR entry.type IS NOT 'object' OR (SELECT COUNT(*) FROM json_each(entry.value)) <> 4
                 OR json_extract(entry.value, '$.id') IS NOT chain.id
                 OR json_extract(entry.value, '$.parent_id') IS NOT chain.parent_id
                 OR (chain.parent_id IS NULL AND json_type(entry.value, '$.parent_id') IS NOT 'null')
                 OR json_extract(entry.value, '$.issuer') IS NOT chain.issuer
                 OR json_extract(entry.value, '$.recipient') IS NOT chain.recipient
                 OR (chain.parent_id IS NOT NULL AND EXISTS (
                     SELECT 1 FROM subjects subject WHERE subject.actor = chain.recipient
                        OR (subject.actor = chain.issuer AND
                           (chain.parent_id <> root.id OR chain.issuer <> root.recipient))
                 ))
                 OR (chain.parent_id IS NOT NULL AND EXISTS (
                     SELECT 1 FROM subjects subject, json_each(subject.lineage) prior
                     WHERE json_type(prior.value, '$.parent_id') = 'text'
                        AND (json_extract(prior.value, '$.id') = chain.id
                             OR json_extract(prior.value, '$.recipient') = chain.recipient)
                 ))
                 OR EXISTS (
                     SELECT 1 FROM builder_chain builder
                     WHERE builder.parent_id IS NOT NULL AND
                       ((chain.parent_id IS NOT NULL AND (builder.id = chain.id OR builder.recipient = chain.recipient))
                        OR builder.recipient = NEW.actor
                        OR (builder.issuer = NEW.actor AND (builder.parent_id <> root.id OR NEW.actor <> root.recipient)))
                 )
                 OR EXISTS (
                     SELECT 1 FROM subjects subject, json_each(subject.lineage) prior
                     WHERE json_type(prior.value, '$.parent_id') = 'text'
                       AND (json_extract(prior.value, '$.recipient') = NEW.actor
                            OR (json_extract(prior.value, '$.issuer') = NEW.actor
                                AND (json_extract(prior.value, '$.parent_id') <> root.id OR NEW.actor <> root.recipient)))
                 )
          )
      )
)
BEGIN SELECT RAISE(ABORT, 'task approval ledger event requires exact independent signed evidence'); END;

CREATE TRIGGER workflow_working_task_approval_notification_guard BEFORE INSERT ON workflow_handoff_notifications
WHEN (NEW.transition IN (
        'https://tixology.dev/workflows/reviewed-build#request-approval-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-task-transition',
        'https://tixology.dev/workflows/reviewed-build#reject-task-transition')
      OR EXISTS (SELECT 1 FROM workflow_working_task_approval_effects WHERE event_id = NEW.event_id))
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_task_approval_effects proof
    JOIN workflow_working_role_events event ON event.task_id = proof.task_id AND event.event_id = proof.event_id
    JOIN task_workflow_pins pin ON pin.task_id = event.task_id AND pin.digest = event.digest AND pin.state = event.to_state
    WHERE proof.event_id = NEW.event_id AND proof.task_id = NEW.task_id AND proof.digest = NEW.workflow_digest
      AND proof.work_revision = NEW.work_revision AND proof.actor = NEW.actor AND proof.request_id = NEW.request_id
      AND proof.recorded_at = NEW.recorded_at AND proof.transition = NEW.transition
      AND proof.from_state = NEW.from_state AND proof.to_state = NEW.to_state
      AND NEW.attempt = 1 AND NEW.kind = 'transition' AND NEW.lease_role IS NULL
)
BEGIN SELECT RAISE(ABORT, 'task approval requires the exact notification and applied workflow pin'); END;

CREATE TRIGGER workflow_working_task_approval_authority_no_update
BEFORE UPDATE ON workflow_working_task_approval_authority
BEGIN SELECT RAISE(ABORT, 'task approval records are immutable'); END;

CREATE TRIGGER workflow_working_task_approval_authority_no_delete
BEFORE DELETE ON workflow_working_task_approval_authority
BEGIN SELECT RAISE(ABORT, 'task approval records are immutable'); END;

CREATE TRIGGER workflow_working_task_approval_requests_no_update
BEFORE UPDATE ON workflow_working_task_approval_requests
BEGIN SELECT RAISE(ABORT, 'task approval records are immutable'); END;

CREATE TRIGGER workflow_working_task_approval_requests_no_delete
BEFORE DELETE ON workflow_working_task_approval_requests
BEGIN SELECT RAISE(ABORT, 'task approval records are immutable'); END;

CREATE TRIGGER workflow_working_task_approval_decisions_no_update
BEFORE UPDATE ON workflow_working_task_approval_decisions
BEGIN SELECT RAISE(ABORT, 'task approval records are immutable'); END;

CREATE TRIGGER workflow_working_task_approval_decisions_no_delete
BEFORE DELETE ON workflow_working_task_approval_decisions
BEGIN SELECT RAISE(ABORT, 'task approval records are immutable'); END;

-- Bind provider authorization to the approved head of the current work.
CREATE VIEW workflow_working_task_approval_integration_basis AS
SELECT request.task_id, request.digest, request.work_revision, request.artifact_event_id,
       request.technical_event_id, request.head, request.actor AS requester, decision.actor AS approver,
       decision.sequence, decision.event_id, decision.decision_digest
FROM workflow_working_task_approval_requests request
JOIN workflow_working_task_approval_decisions decision ON decision.task_id = request.task_id
    AND decision.request_event_id = request.event_id AND decision.outcome = 'approve'
JOIN workflow_working_task_approval_context scope ON scope.task_id = request.task_id
    AND scope.digest = request.digest AND scope.work_revision = request.work_revision
    AND scope.round = request.round AND scope.enrollment_event_id = request.enrollment_event_id
    AND scope.artifact_event_id = request.artifact_event_id AND scope.technical_event_id = request.technical_event_id
    AND scope.head = request.head
JOIN workflow_working_role_events approved ON approved.task_id = request.task_id AND approved.event_id = decision.event_id
    AND approved.transition = 'https://tixology.dev/workflows/reviewed-build#approve-task-transition';

CREATE TABLE workflow_working_task_approval_claim_observations (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    event_id TEXT PRIMARY KEY,
    authorization_event_id TEXT NOT NULL REFERENCES workflow_working_integration_authorizations(event_id),
    actor TEXT NOT NULL,
    observed_at INTEGER NOT NULL,
    evidence TEXT NOT NULL CHECK (json_valid(evidence) AND json_type(evidence) = 'object'),
    recorded_at INTEGER NOT NULL,
    CHECK (observed_at <= recorded_at AND observed_at > recorded_at - 300000000),
    FOREIGN KEY (event_id) REFERENCES workflow_working_role_leases(event_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (task_id, event_id) REFERENCES workflow_working_role_events(task_id, event_id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TRIGGER workflow_working_task_approval_claim_observation_no_update
BEFORE UPDATE ON workflow_working_task_approval_claim_observations
BEGIN SELECT RAISE(ABORT, 'task approval provider observations are immutable'); END;

CREATE TRIGGER workflow_working_task_approval_claim_observation_no_delete
BEFORE DELETE ON workflow_working_task_approval_claim_observations
BEGIN SELECT RAISE(ABORT, 'task approval provider observations are immutable'); END;

CREATE TRIGGER workflow_working_task_approval_claim_guard BEFORE INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
AND EXISTS (SELECT 1 FROM workflow_working_profiles WHERE digest = NEW.digest AND approval_gate = 1)
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_task_approval_claim_observations observation
    JOIN workflow_working_live_integration_authorizations authorization
      ON authorization.task_id = observation.task_id AND authorization.event_id = observation.authorization_event_id
    JOIN workflow_working_task_approval_integration_basis task_approval
      ON task_approval.task_id = authorization.task_id AND task_approval.digest = NEW.digest
      AND task_approval.work_revision = NEW.work_revision
      AND task_approval.artifact_event_id = authorization.artifact_event_id
      AND task_approval.technical_event_id = authorization.technical_event_id
      AND task_approval.event_id = json_extract(authorization.receipt, '$.task_approval_event_id')
      AND task_approval.decision_digest = json_extract(authorization.receipt, '$.task_approval_digest')
    WHERE observation.event_id = NEW.event_id AND observation.task_id = NEW.task_id
      AND observation.actor = NEW.holder AND observation.recorded_at = NEW.recorded_at
      AND NEW.holder NOT IN (task_approval.requester, task_approval.approver)
      AND observation.observed_at >= authorization.recorded_at
      AND observation.observed_at >= COALESCE((
          SELECT MAX(resume.recorded_at) FROM workflow_working_role_events resume
          WHERE resume.task_id = NEW.task_id AND resume.digest = NEW.digest
            AND resume.work_revision = NEW.work_revision AND resume.artifact_event_id = authorization.artifact_event_id
            AND resume.transition IN (
                'https://tixology.dev/workflows/reviewed-build#integrating-hold-resume-confirmed-transition',
                'https://tixology.dev/workflows/reviewed-build#integrating-hold-resume-unconfirmed-transition'
            )
      ), authorization.recorded_at)
      AND EXISTS (SELECT 1 FROM consumed_events signed WHERE signed.id = NEW.event_id
          AND signed.valid_until >= NEW.recorded_at / 1000000)
      AND CASE json_extract(observation.evidence, '$.kind')
        WHEN 'open' THEN json_extract(observation.evidence, '$.pull_request.state') = 'open'
          AND json_extract(observation.evidence, '$.pull_request.draft') = 0
          AND json_extract(observation.evidence, '$.pull_request.merged') = 0
          AND json_extract(observation.evidence, '$.pull_request.head') = task_approval.head
          AND json_extract(observation.evidence, '$.pull_request.id') = json_extract(authorization.receipt, '$.pull_request.id')
          AND json_extract(observation.evidence, '$.pull_request.number') = json_extract(authorization.receipt, '$.pull_request.number')
          AND json_extract(observation.evidence, '$.pull_request.base') = json_extract(authorization.receipt, '$.pull_request.base')
          AND json_extract(observation.evidence, '$.pull_request.base_repository_id') = json_extract(authorization.receipt, '$.pull_request.base_repository_id')
          AND json_extract(observation.evidence, '$.pull_request.head_repository_id') = json_extract(authorization.receipt, '$.pull_request.head_repository_id')
          AND json_extract(observation.evidence, '$.pull_request.target_ref') = json_extract(authorization.receipt, '$.pull_request.target_ref')
        WHEN 'merged' THEN json_extract(observation.evidence, '$.draft') = 0
          AND json_extract(observation.evidence, '$.proof.head') = task_approval.head
          AND EXISTS (
            SELECT 1 FROM workflow_working_explicit_pinned_merges pinned
            WHERE pinned.authorization_event_id = authorization.event_id
              AND json(pinned.proof) = json_extract(observation.evidence, '$.proof')
          )
        ELSE 0 END
)
BEGIN SELECT RAISE(ABORT, 'working task approval requires a fresh matching provider observation'); END;


DROP TRIGGER workflow_working_profile_capability_no_insert;

DROP TRIGGER workflow_working_profile_intake_no_insert;

DROP TRIGGER workflow_working_profile_no_insert;

-- Fail atomically if the expected common profile model is absent.
CREATE TABLE working_task_approval_migration_assertion (
    qualified INTEGER NOT NULL CHECK (qualified = 1)
);
INSERT INTO working_task_approval_migration_assertion
SELECT (SELECT COUNT(*) FROM workflow_working_profiles WHERE approval_gate = 1) = 0
    AND (SELECT COUNT(*) FROM workflow_working_profiles WHERE approval_gate = 0) = 3
    AND (SELECT COUNT(*) FROM workflow_working_profile_intakes WHERE ordinal = 1) = 3;
DROP TABLE working_task_approval_migration_assertion;

DROP TRIGGER workflow_working_profile_capability_no_delete;

DROP TRIGGER workflow_working_profile_capability_no_update;

DROP TRIGGER workflow_working_profile_intake_no_delete;

DROP TRIGGER workflow_working_profile_intake_no_update;

DROP TRIGGER workflow_working_profile_no_delete;

DROP TRIGGER workflow_working_profile_no_update;

INSERT INTO workflow_working_profiles VALUES ('df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71', 1);

INSERT INTO workflow_working_profile_intakes VALUES ('df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71', 'https://tixology.dev/workflows/reviewed-build#design-scoped', 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition', 1);

INSERT INTO workflow_working_profile_capabilities VALUES ('df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71', 'explicit-integration-hold');

CREATE TRIGGER workflow_working_profile_no_update
BEFORE UPDATE ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_no_delete
BEFORE DELETE ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_update
BEFORE UPDATE ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_delete
BEFORE DELETE ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_update
BEFORE UPDATE ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_delete
BEFORE DELETE ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

CREATE TRIGGER workflow_working_profile_no_insert
BEFORE INSERT ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_insert
BEFORE INSERT ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_insert
BEFORE INSERT ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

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
      ('claim-integration', 'integrating', 'integrating', 'integrator', 'claim', 'latest'),
      ('invalidate-integration-head', 'integrating', 'rework-enrollment', NULL, 'invalidation', 'latest'),
      ('integrate', 'integrating', 'closeout-ready', 'integrator', 'held', 'latest'),
      ('closeout', 'closeout-ready', 'done', NULL, 'authority', 'latest'),
      ('approve-ontology', 'ontology-in-review', 'technical-review-ready', 'ontology-reviewer', 'held', 'approve'),
      ('request-ontology-changes', 'ontology-in-review', 'rework-enrollment', 'ontology-reviewer', 'held', 'request-changes'),
      ('approve-technical', 'technical-in-review', 'ready-to-push', 'technical-reviewer', 'held', 'approve'),
      ('approve-technical-with-gate', 'technical-in-review', 'approval-request-ready', 'technical-reviewer', 'held', 'approve'),
      ('request-approval', 'approval-request-ready', 'waiting-for-approval', NULL, 'authority', 'latest'),
      ('approve-task', 'waiting-for-approval', 'ready-to-push', NULL, 'authority', 'latest'),
      ('reject-task', 'waiting-for-approval', 'rework-enrollment', NULL, 'authority', 'latest'),
      ('request-technical-changes', 'technical-in-review', 'rework-enrollment', 'technical-reviewer', 'held', 'request-changes'),
      ('in-progress-expire-working-role', 'in-progress', 'builder-hold-unconfirmed', 'builder', 'working-expired', 'none'),
      ('ontology-in-review-expire-working-role', 'ontology-in-review', 'ontology-in-review-hold-unconfirmed',
       'ontology-reviewer', 'working-expired', 'none'),
      ('technical-in-review-expire-working-role', 'technical-in-review', 'technical-in-review-hold-unconfirmed',
       'technical-reviewer', 'working-expired', 'none'),
      ('ontology-in-review-hold-request', 'ontology-in-review', 'ontology-in-review-hold-requested',
       NULL, 'authority', 'latest'),
      ('ontology-in-review-hold-acknowledge', 'ontology-in-review-hold-requested',
       'ontology-in-review-hold-confirmed', 'ontology-reviewer', 'held', 'latest'),
      ('ontology-in-review-hold-expire', 'ontology-in-review-hold-requested',
       'ontology-in-review-hold-unconfirmed', NULL, 'authority', 'latest'),
      ('ontology-in-review-hold-force', 'ontology-in-review-hold-requested',
       'ontology-in-review-hold-unconfirmed', NULL, 'authority', 'latest'),
      ('ontology-in-review-hold-resume-confirmed', 'ontology-in-review-hold-confirmed',
       'ontology-ready', NULL, 'authority', 'latest'),
      ('technical-in-review-hold-request', 'technical-in-review', 'technical-in-review-hold-requested',
       NULL, 'authority', 'latest'),
      ('technical-in-review-hold-acknowledge', 'technical-in-review-hold-requested',
       'technical-in-review-hold-confirmed', 'technical-reviewer', 'held', 'latest'),
      ('technical-in-review-hold-expire', 'technical-in-review-hold-requested',
       'technical-in-review-hold-unconfirmed', NULL, 'authority', 'latest'),
      ('technical-in-review-hold-force', 'technical-in-review-hold-requested',
       'technical-in-review-hold-unconfirmed', NULL, 'authority', 'latest'),
      ('technical-in-review-hold-resume-confirmed', 'technical-in-review-hold-confirmed',
       'technical-review-ready', NULL, 'authority', 'latest'),
      ('ontology-in-review-hold-resume-unconfirmed', 'ontology-in-review-hold-unconfirmed',
       'ontology-ready', NULL, 'authority', 'latest'),
      ('technical-in-review-hold-resume-unconfirmed', 'technical-in-review-hold-unconfirmed',
       'technical-review-ready', NULL, 'authority', 'latest'),
      ('integrating-hold-resume-unconfirmed', 'integrating-hold-unconfirmed', 'ready-to-push', NULL, 'authority', 'latest'),
      ('integrating-expire-working-role', 'integrating', 'integrating-hold-unconfirmed', 'integrator', 'working-expired', 'none')
), namespace(iri) AS (VALUES ('https://tixology.dev/workflows/reviewed-build#'))
SELECT iri || transition || '-transition' AS transition,
       iri || from_state AS from_state, iri || to_state AS to_state,
       iri || role AS role, lease_rule, artifact_rule
FROM edges CROSS JOIN namespace
UNION ALL
SELECT transition, from_state, to_state, role, lease_rule, artifact_rule
FROM workflow_working_integration_hold_edges WHERE transition NOT LIKE '%integrating-hold-resume-unconfirmed-transition';

DROP TRIGGER workflow_working_technical_review_hold_claim_key_guard;

DROP TRIGGER workflow_working_technical_review_hold_guard;

DROP TRIGGER workflow_working_technical_resume_guard;

DROP TRIGGER workflow_working_review_hold_claim_key_guard;

DROP TRIGGER workflow_working_review_hold_guard;

DROP TRIGGER workflow_working_ontology_resume_guard;

DROP TRIGGER workflow_working_disabled_approval_guard;

CREATE TRIGGER workflow_working_disabled_approval_guard
BEFORE INSERT ON workflow_working_role_events
WHEN (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition'
        AND NOT EXISTS (SELECT 1 FROM workflow_working_profiles WHERE digest = NEW.digest AND approval_gate = 1))
    OR (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-transition'
        AND EXISTS (SELECT 1 FROM workflow_working_profiles WHERE digest = NEW.digest AND approval_gate = 1))
BEGIN SELECT RAISE(ABORT, 'working technical approval gate is disabled'); END;

CREATE TRIGGER workflow_working_ontology_resume_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-resume-unconfirmed-transition'
AND NOT EXISTS (SELECT 1 FROM workflow_working_review_hold_proofs proof
    WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id AND proof.action = 'resume')
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_ontology_expiries expiry
    JOIN workflow_hold_authority designation ON designation.task_id = expiry.task_id
        AND designation.grant_id = NEW.grant_id AND designation.recorded_at <= NEW.recorded_at
    JOIN nodes node ON node.id = expiry.task_id
    JOIN grants controller ON controller.id = designation.grant_id AND controller.branch = node.path
        AND controller.tree = 'task' AND controller.actions IN (32, 33)
        AND controller.delegable = 0 AND controller.parent_id IS NOT NULL
    WHERE expiry.task_id = NEW.task_id AND expiry.digest = NEW.digest
        AND expiry.work_revision = NEW.work_revision AND expiry.sequence = NEW.sequence - 1
        AND expiry.artifact_event_id = NEW.artifact_event_id AND expiry.holder <> NEW.actor
        AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
        AND expiry.lease_generation = (SELECT MAX(generation) FROM workflow_working_role_leases
            WHERE task_id = NEW.task_id AND role = expiry.resume_role)
)
BEGIN SELECT RAISE(ABORT, 'ontology resume requires the current unconfirmed expiry and a scoped controller'); END;

CREATE TRIGGER workflow_working_review_hold_guard BEFORE INSERT ON workflow_working_role_events
BEGIN
    SELECT RAISE(ABORT, 'working review hold proof requires its exact event')
    WHERE EXISTS (
        SELECT 1 FROM workflow_working_review_hold_proofs proof
        WHERE proof.event_id = NEW.event_id
          AND NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-' ||
              CASE proof.action
                WHEN 'ack' THEN 'acknowledge'
                WHEN 'resume' THEN CASE NEW.from_state
                    WHEN 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-confirmed'
                        THEN 'resume-confirmed'
                    ELSE 'resume-unconfirmed' END
                ELSE proof.action END || '-transition'
    );

    SELECT RAISE(ABORT, 'working review hold requires exact scoped evidence and lease')
    WHERE (
        NEW.transition IN (
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-request-transition',
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-acknowledge-transition',
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-expire-transition',
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-force-transition',
            'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-resume-confirmed-transition')
        OR (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-resume-unconfirmed-transition'
            AND EXISTS (SELECT 1 FROM workflow_working_review_hold_proofs WHERE event_id = NEW.event_id))
    ) AND NOT EXISTS (
        SELECT 1 FROM workflow_working_review_hold_proofs proof
        JOIN workflow_working_lease_fences lease ON lease.task_id = proof.task_id
            AND lease.event_id = proof.lease_event_id AND lease.role = proof.target_role
            AND lease.work_revision = NEW.work_revision AND lease.digest = NEW.digest
        JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
            AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-ontology-review-transition'
            AND claim.artifact_event_id = proof.artifact_event_id
        JOIN grants grant ON grant.id = NEW.grant_id AND grant.recipient = NEW.actor AND grant.revoked_at IS NULL
        JOIN nodes node ON node.id = proof.task_id
        LEFT JOIN workflow_working_review_hold_proofs opened ON opened.event_id = proof.hold_event_id
            AND opened.action = 'request' AND opened.task_id = proof.task_id
            AND opened.lease_event_id = proof.lease_event_id AND opened.artifact_event_id = proof.artifact_event_id
        LEFT JOIN workflow_working_role_events pending ON pending.task_id = opened.task_id
            AND pending.event_id = opened.event_id AND pending.work_revision = NEW.work_revision
        LEFT JOIN workflow_working_review_hold_proofs settled ON settled.event_id = proof.resolution_event_id
            AND settled.task_id = proof.task_id AND settled.hold_event_id = opened.event_id
            AND settled.lease_event_id = proof.lease_event_id AND settled.artifact_event_id = proof.artifact_event_id
        LEFT JOIN workflow_working_role_events resolved ON resolved.task_id = settled.task_id
            AND resolved.event_id = settled.event_id AND resolved.work_revision = NEW.work_revision
        WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id
          AND proof.artifact_event_id = NEW.artifact_event_id
          AND lease.generation = (SELECT MAX(generation) FROM workflow_working_role_leases
              WHERE task_id = proof.task_id AND role = proof.target_role)
          AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
          AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
          AND CASE proof.action
              WHEN 'request' THEN claim.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
              WHEN 'ack' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
                  AND NEW.actor = lease.holder AND NEW.grant_id = lease.grant_id
              WHEN 'force' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
              WHEN 'expire' THEN pending.sequence = NEW.sequence - 1 AND lease.effective_expires_at <= NEW.recorded_at
              WHEN 'resume' THEN resolved.sequence = NEW.sequence - 1 AND lease.active_until <= NEW.recorded_at
                  AND ((settled.action = 'ack' AND NEW.from_state =
                        'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-confirmed')
                       OR (settled.action IN ('expire', 'force') AND NEW.from_state =
                        'https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-unconfirmed'))
              ELSE 0 END
          AND CASE proof.action
              WHEN 'ack' THEN proof.checkpoint_event_id = NEW.event_id
              WHEN 'resume' THEN proof.checkpoint_event_id IS settled.checkpoint_event_id
              ELSE proof.checkpoint_event_id IS (
                  SELECT retained.event_id FROM workflow_working_review_hold_proofs retained
                  JOIN workflow_working_role_events recorded USING (task_id, event_id)
                  WHERE retained.task_id = NEW.task_id AND retained.action = 'ack'
                    AND retained.artifact_event_id = NEW.artifact_event_id
                    AND recorded.work_revision = NEW.work_revision AND recorded.digest = NEW.digest
                    AND recorded.sequence < NEW.sequence
                  ORDER BY recorded.sequence DESC LIMIT 1)
              END
          AND (proof.action = 'ack' OR (
              grant.branch = node.path AND grant.tree = 'task' AND grant.actions IN (32, 33)
              AND grant.delegable = 0 AND grant.parent_id IS NOT NULL AND NEW.actor <> lease.holder
              AND EXISTS (SELECT 1 FROM workflow_hold_authority designation
                  WHERE designation.task_id = NEW.task_id AND designation.grant_id = grant.id
                    AND designation.recorded_at <= NEW.recorded_at)))
    );
END;

CREATE TRIGGER workflow_working_review_hold_claim_key_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition IN (
    'https://tixology.dev/workflows/reviewed-build#claim-ontology-review-transition',
    'https://tixology.dev/workflows/reviewed-build#claim-technical-review-transition')
AND EXISTS (
    SELECT 1 FROM workflow_working_review_hold_proofs proof
    JOIN workflow_working_role_events resume USING (task_id, event_id)
    WHERE resume.task_id = NEW.task_id AND resume.work_revision = NEW.work_revision
      AND resume.request_id = NEW.request_id AND proof.action = 'resume'
)
BEGIN SELECT RAISE(ABORT, 'working review claim cannot reuse a hold-resume request key'); END;

CREATE TRIGGER workflow_working_technical_resume_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-resume-unconfirmed-transition'
AND NOT EXISTS (SELECT 1 FROM workflow_working_technical_review_hold_proofs proof
    WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id AND proof.action = 'resume')
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_technical_expiries expiry
    JOIN workflow_hold_authority designation ON designation.task_id = expiry.task_id
        AND designation.grant_id = NEW.grant_id AND designation.recorded_at <= NEW.recorded_at
    JOIN nodes node ON node.id = expiry.task_id
    JOIN task_work_state work ON work.task_id = expiry.task_id
        AND work.effective_revision = NEW.work_revision AND work.pending_revision IS NULL
    JOIN grants controller ON controller.id = designation.grant_id AND controller.branch = node.path
        AND controller.tree = 'task' AND controller.actions IN (32, 33)
        AND controller.delegable = 0 AND controller.parent_id IS NOT NULL
        AND controller.recipient = NEW.actor AND controller.revoked_at IS NULL
        AND (controller.expires_at IS NULL OR NEW.recorded_at / 1000000 < controller.expires_at)
    WHERE expiry.task_id = NEW.task_id AND expiry.digest = NEW.digest
        AND expiry.work_revision = NEW.work_revision AND expiry.sequence = NEW.sequence - 1
        AND expiry.artifact_event_id = NEW.artifact_event_id
        AND expiry.effective_expires_at <= NEW.recorded_at
        AND NEW.actor NOT IN (expiry.holder, expiry.ontology_actor, expiry.artifact_actor)
        AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
        AND expiry.lease_generation = (SELECT MAX(generation) FROM workflow_working_role_leases
            WHERE task_id = NEW.task_id AND role = expiry.resume_role)
        AND expiry.ontology_sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
            WHERE task_id = NEW.task_id AND artifact_event_id = NEW.artifact_event_id
              AND transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition')
)
BEGIN
    SELECT RAISE(ABORT, 'technical resume requires the current unconfirmed expiry, ontology approval and scoped controller');
END;

CREATE TRIGGER workflow_working_technical_review_hold_guard BEFORE INSERT ON workflow_working_role_events
BEGIN
    SELECT RAISE(ABORT, 'working review hold proof requires its exact event')
    WHERE EXISTS (
        SELECT 1 FROM workflow_working_technical_review_hold_proofs proof
        WHERE proof.event_id = NEW.event_id
          AND NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-' ||
              CASE proof.action
                WHEN 'ack' THEN 'acknowledge'
                WHEN 'resume' THEN CASE NEW.from_state
                    WHEN 'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-confirmed'
                        THEN 'resume-confirmed'
                    ELSE 'resume-unconfirmed' END
                ELSE proof.action END || '-transition'
    );

    SELECT RAISE(ABORT, 'working review hold requires exact scoped evidence and lease')
    WHERE (
        NEW.transition IN (
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-request-transition',
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-acknowledge-transition',
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-expire-transition',
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-force-transition',
            'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-resume-confirmed-transition')
        OR (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-resume-unconfirmed-transition'
            AND EXISTS (SELECT 1 FROM workflow_working_technical_review_hold_proofs WHERE event_id = NEW.event_id))
    ) AND NOT EXISTS (
        SELECT 1 FROM workflow_working_technical_review_hold_proofs proof
        JOIN workflow_working_lease_fences lease ON lease.task_id = proof.task_id
            AND lease.event_id = proof.lease_event_id AND lease.role = proof.target_role
            AND lease.work_revision = NEW.work_revision AND lease.digest = NEW.digest
        JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
            AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-technical-review-transition'
            AND claim.artifact_event_id = proof.artifact_event_id
        JOIN workflow_working_artifacts artifact ON artifact.task_id = proof.task_id
            AND artifact.event_id = proof.artifact_event_id AND artifact.work_revision = NEW.work_revision
        JOIN workflow_working_role_events approved ON approved.task_id = proof.task_id
            AND approved.event_id = proof.ontology_event_id AND approved.artifact_event_id = proof.artifact_event_id
            AND approved.digest = NEW.digest AND approved.work_revision = NEW.work_revision
            AND approved.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
        JOIN workflow_working_reviews ontology ON ontology.task_id = approved.task_id
            AND ontology.event_id = approved.event_id AND ontology.artifact_event_id = proof.artifact_event_id
            AND ontology.work_revision = NEW.work_revision AND ontology.disposition = 'approve'
        JOIN task_work_state work ON work.task_id = proof.task_id
            AND work.effective_revision = NEW.work_revision AND work.pending_revision IS NULL
        JOIN grants grant ON grant.id = NEW.grant_id AND grant.recipient = NEW.actor AND grant.revoked_at IS NULL
        JOIN nodes node ON node.id = proof.task_id
        LEFT JOIN workflow_working_technical_review_hold_proofs opened ON opened.event_id = proof.hold_event_id
            AND opened.action = 'request' AND opened.task_id = proof.task_id
            AND opened.ontology_event_id = proof.ontology_event_id AND opened.lease_event_id = proof.lease_event_id AND opened.artifact_event_id = proof.artifact_event_id
        LEFT JOIN workflow_working_role_events pending ON pending.task_id = opened.task_id
            AND pending.event_id = opened.event_id AND pending.work_revision = NEW.work_revision
        LEFT JOIN workflow_working_technical_review_hold_proofs settled ON settled.event_id = proof.resolution_event_id
            AND settled.task_id = proof.task_id AND settled.hold_event_id = opened.event_id
            AND settled.ontology_event_id = proof.ontology_event_id AND settled.lease_event_id = proof.lease_event_id AND settled.artifact_event_id = proof.artifact_event_id
        LEFT JOIN workflow_working_role_events resolved ON resolved.task_id = settled.task_id
            AND resolved.event_id = settled.event_id AND resolved.work_revision = NEW.work_revision
        WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id
          AND proof.artifact_event_id = NEW.artifact_event_id
          AND approved.sequence < claim.sequence
          AND approved.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
              WHERE task_id = proof.task_id AND artifact_event_id = proof.artifact_event_id
                AND transition = approved.transition)
          AND lease.generation = (SELECT MAX(generation) FROM workflow_working_role_leases
              WHERE task_id = proof.task_id AND role = proof.target_role)
          AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
          AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
          AND CASE proof.action
              WHEN 'request' THEN claim.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
              WHEN 'ack' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
                  AND NEW.actor = lease.holder AND NEW.grant_id = lease.grant_id
              WHEN 'force' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
              WHEN 'expire' THEN pending.sequence = NEW.sequence - 1 AND lease.effective_expires_at <= NEW.recorded_at
              WHEN 'resume' THEN resolved.sequence = NEW.sequence - 1 AND lease.active_until <= NEW.recorded_at
                  AND ((settled.action = 'ack' AND NEW.from_state =
                        'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-confirmed')
                       OR (settled.action IN ('expire', 'force') AND NEW.from_state =
                        'https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-unconfirmed'))
              ELSE 0 END
          AND CASE proof.action
              WHEN 'ack' THEN proof.checkpoint_event_id = NEW.event_id
              WHEN 'resume' THEN proof.checkpoint_event_id IS settled.checkpoint_event_id
              ELSE proof.checkpoint_event_id IS (
                  SELECT retained.event_id FROM workflow_working_technical_review_hold_proofs retained
                  JOIN workflow_working_role_events recorded USING (task_id, event_id)
                  WHERE retained.task_id = NEW.task_id AND retained.action = 'ack'
                    AND retained.ontology_event_id = proof.ontology_event_id
                    AND retained.artifact_event_id = NEW.artifact_event_id
                    AND recorded.work_revision = NEW.work_revision AND recorded.digest = NEW.digest
                    AND recorded.sequence < NEW.sequence
                  ORDER BY recorded.sequence DESC LIMIT 1)
              END
          AND (proof.action = 'ack' OR (
              grant.branch = node.path AND grant.tree = 'task' AND grant.actions IN (32, 33)
              AND grant.delegable = 0 AND grant.parent_id IS NOT NULL
              AND NEW.actor NOT IN (lease.holder, approved.actor, artifact.actor)
              AND EXISTS (SELECT 1 FROM workflow_hold_authority designation
                  WHERE designation.task_id = NEW.task_id AND designation.grant_id = grant.id
                    AND designation.recorded_at <= NEW.recorded_at)))
    );
END;

CREATE TRIGGER workflow_working_technical_review_hold_claim_key_guard BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition IN (
    'https://tixology.dev/workflows/reviewed-build#claim-ontology-review-transition',
    'https://tixology.dev/workflows/reviewed-build#claim-technical-review-transition')
AND EXISTS (
    SELECT 1 FROM workflow_working_technical_review_hold_proofs proof
    JOIN workflow_working_role_events resume USING (task_id, event_id)
    WHERE resume.task_id = NEW.task_id AND resume.work_revision = NEW.work_revision
      AND resume.request_id = NEW.request_id AND proof.action = 'resume'
)
BEGIN SELECT RAISE(ABORT, 'working review claim cannot reuse a hold-resume request key'); END;

DROP VIEW workflow_working_rework_rounds;

CREATE VIEW workflow_working_rework_rounds AS
WITH causes AS (
SELECT event.task_id, event.sequence, event.event_id, event.digest, event.work_revision,
       event.recorded_at, review.artifact_event_id, review.role, review.actor,
       review.grant_id, review.authority_lineage
FROM workflow_working_role_events event
JOIN workflow_working_reviews review ON review.task_id = event.task_id
    AND review.event_id = event.event_id AND review.disposition = 'request-changes'
WHERE event.transition IN (
    'https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition',
    'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition'
)
UNION ALL
SELECT event.task_id, event.sequence, event.event_id, event.digest, event.work_revision,
       event.recorded_at, event.artifact_event_id, 'https://tixology.dev/workflows/reviewed-build#maintainer', event.actor,
       event.grant_id, event.authority_lineage
FROM workflow_working_role_events event
JOIN workflow_working_integration_invalidations proof USING (task_id, event_id)
WHERE event.transition = 'https://tixology.dev/workflows/reviewed-build#invalidate-integration-head-transition'
UNION ALL
SELECT event.task_id, event.sequence, event.event_id, event.digest, event.work_revision,
       event.recorded_at, event.artifact_event_id, 'https://tixology.dev/workflows/reviewed-build#maintainer', event.actor,
       event.grant_id, event.authority_lineage
FROM workflow_working_role_events event
JOIN workflow_working_integration_hold_proofs proof USING (task_id, event_id)
WHERE proof.action = 'invalidate'
UNION ALL
SELECT event.task_id, event.sequence, event.event_id, event.digest, event.work_revision,
       event.recorded_at, event.artifact_event_id, 'https://tixology.dev/workflows/reviewed-build#approver', event.actor,
       event.grant_id, event.authority_lineage
FROM workflow_working_role_events event
JOIN workflow_working_task_approval_decisions decision USING (task_id, event_id)
WHERE decision.outcome = 'reject'
)
SELECT task_id, ROW_NUMBER() OVER (PARTITION BY task_id ORDER BY sequence) AS round,
       sequence, event_id, digest, work_revision, recorded_at, artifact_event_id,
       role, actor, grant_id, authority_lineage
FROM causes;

DROP TRIGGER workflow_working_integration_approval_history_guard;

DROP TRIGGER workflow_working_integration_authorization_guard;

CREATE TRIGGER workflow_working_integration_authorization_guard
BEFORE INSERT ON workflow_working_integration_authorizations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_authorizations prior
    WHERE prior.task_id = NEW.task_id AND (prior.artifact_event_id = NEW.artifact_event_id
        OR NOT EXISTS (SELECT 1 FROM workflow_working_superseded_integrations invalidation
                       WHERE invalidation.authorization_event_id = prior.event_id))
)
OR EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts WHERE task_id = NEW.task_id AND
    (event_id = NEW.event_id OR (actor = NEW.actor AND idempotency_key = NEW.request_id)))
OR NOT EXISTS (
    SELECT 1
    FROM task_workflow_pins pin
    JOIN workflow_working_profiles profile ON profile.digest = pin.digest
    JOIN workflow_working_profile_intakes contract ON contract.digest = profile.digest AND contract.ordinal = 1
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1
    JOIN task_work_state work ON work.task_id = pin.task_id
        AND work.effective_revision = NEW.work_revision AND work.pending_revision IS NULL
    JOIN workflow_working_artifacts artifact ON artifact.task_id = pin.task_id
        AND artifact.event_id = NEW.artifact_event_id AND artifact.work_revision = NEW.work_revision
    JOIN workflow_transition_receipts intake ON intake.task_id = pin.task_id
        AND intake.digest = pin.digest AND intake.work_revision = NEW.work_revision
        AND intake.from_state = contract.initial_state AND intake.transition = contract.intake_transition
    JOIN workflow_working_role_events dispatch ON dispatch.task_id = pin.task_id
        AND dispatch.artifact_event_id = artifact.event_id
        AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
    JOIN workflow_working_role_events decision ON decision.task_id = pin.task_id
        AND decision.event_id = NEW.technical_event_id
        AND (
            (profile.approval_gate = 0 AND decision.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-transition'
             AND decision.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id))
            OR (profile.approval_gate = 1 AND decision.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition'
                AND EXISTS (SELECT 1 FROM workflow_working_task_approval_integration_basis approved
      WHERE approved.task_id = NEW.task_id AND approved.digest = profile.digest
        AND approved.work_revision = NEW.work_revision AND approved.artifact_event_id = NEW.artifact_event_id
        AND approved.technical_event_id = NEW.technical_event_id
        AND approved.event_id = json_extract(NEW.receipt, '$.task_approval_event_id')
        AND approved.decision_digest = json_extract(NEW.receipt, '$.task_approval_digest')
        AND approved.head = json_extract(NEW.receipt, '$.pull_request.head')
        AND NEW.actor NOT IN (approved.requester, approved.approver)
        AND approved.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)))
        )
        AND decision.artifact_event_id = artifact.event_id AND decision.recorded_at <= NEW.recorded_at
    JOIN workflow_working_reviews technical ON technical.task_id = pin.task_id
        AND technical.event_id = decision.event_id AND technical.ontology_event_id = NEW.ontology_event_id
    JOIN workflow_working_reviews ontology ON ontology.task_id = pin.task_id
        AND ontology.event_id = technical.ontology_event_id AND ontology.artifact_event_id = artifact.event_id
    JOIN workflow_working_integration_authority designation ON designation.task_id = pin.task_id
        AND designation.grant_id = NEW.grant_id AND designation.kind = 'maintainer'
        AND designation.recorded_at <= NEW.recorded_at
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.recipient = NEW.actor
        AND grant.tree = 'task' AND grant.branch = node.path AND grant.actions IN (32,33)
        AND grant.delegable = 0 AND grant.parent_id IS NOT NULL AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
    WHERE pin.task_id = NEW.task_id
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#ready-to-push'
      AND NEW.actor NOT IN (artifact.actor, ontology.actor, technical.actor, pin.enrollment_issuer,
                            node.accepted_by, intake.actor, dispatch.actor)
      AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases built
          WHERE built.task_id = NEW.task_id AND built.holder = NEW.actor
            AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder')
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
      AND json_extract(NEW.authority_lineage, '$[0].id') = NEW.grant_id
      AND json_extract(NEW.authority_lineage, '$[0].recipient') = NEW.actor
      AND json_extract(NEW.receipt, '$.approval_digest') = NEW.approval_digest
      AND json_extract(NEW.receipt, '$.artifact_event_id') = NEW.artifact_event_id
      AND json_extract(NEW.receipt, '$.ontology_event_id') = NEW.ontology_event_id
      AND json_extract(NEW.receipt, '$.technical_event_id') = NEW.technical_event_id
      AND json_extract(NEW.receipt, '$.work_revision') = NEW.work_revision
      AND json_extract(NEW.receipt, '$.event_id') = NEW.event_id
      AND json_extract(NEW.receipt, '$.actor') = NEW.actor
      AND json_extract(NEW.receipt, '$.grant_id') = NEW.grant_id
      AND json_extract(NEW.receipt, '$.integration_target.provider') = 'github'
      AND json_extract(NEW.receipt, '$.integration_target.host') = 'github.com'
      AND json_extract(NEW.receipt, '$.artifact_sha256') = artifact.sha256
      AND json_extract(NEW.receipt, '$.pull_request.base') = artifact.base
      AND json_extract(NEW.receipt, '$.pull_request.head') = artifact.head
      AND json_extract(NEW.receipt, '$.pull_request.state') = 'open'
      AND json_extract(NEW.receipt, '$.integration_target.repository_id') = json_extract(NEW.receipt, '$.pull_request.base_repository_id')
      AND json_extract(NEW.receipt, '$.integration_target.repository_id') = json_extract(NEW.receipt, '$.pull_request.head_repository_id')
      AND json_extract(NEW.receipt, '$.integration_target.ref') = json_extract(NEW.receipt, '$.pull_request.target_ref')
)
BEGIN SELECT RAISE(ABORT, 'working integration authorization requires the current reviewed artifact and exact authority'); END;

CREATE TRIGGER workflow_working_integration_approval_history_guard
BEFORE INSERT ON workflow_working_integration_authorizations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_role_leases
    WHERE task_id = NEW.task_id AND holder = NEW.actor
      AND role = 'https://tixology.dev/workflows/reviewed-build#integrator'
)
BEGIN SELECT RAISE(ABORT, 'working integration approval requires independence from prior integrators'); END;

DROP VIEW workflow_working_live_integration_authorizations;

CREATE VIEW workflow_working_live_integration_authorizations AS
SELECT authorization.*, artifact.actor AS builder, ontology.actor AS ontology_actor, technical.actor AS technical_actor
FROM workflow_working_integration_authorizations authorization
JOIN workflow_working_artifacts artifact ON artifact.task_id = authorization.task_id
    AND artifact.event_id = authorization.artifact_event_id
JOIN workflow_working_reviews ontology ON ontology.task_id = authorization.task_id
    AND ontology.event_id = authorization.ontology_event_id
JOIN workflow_working_reviews technical ON technical.task_id = authorization.task_id
    AND technical.event_id = authorization.technical_event_id
JOIN grants maintainer ON maintainer.id = authorization.grant_id AND maintainer.revoked_at IS NULL
WHERE NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = maintainer.recipient)
  AND NOT EXISTS (SELECT 1 FROM workflow_working_superseded_integrations invalidation
                  WHERE invalidation.authorization_event_id = authorization.event_id)
  AND (
      NOT EXISTS (SELECT 1 FROM task_workflow_pins pin JOIN workflow_working_profiles profile ON profile.digest = pin.digest
                  WHERE pin.task_id = authorization.task_id AND profile.approval_gate = 1)
      OR EXISTS (
          SELECT 1 FROM workflow_working_task_approval_requests request
          JOIN workflow_working_task_approval_decisions decision ON decision.task_id = request.task_id
              AND decision.request_event_id = request.event_id AND decision.outcome = 'approve'
          JOIN task_workflow_pins pin ON pin.task_id = request.task_id AND pin.digest = request.digest
          WHERE request.task_id = authorization.task_id AND request.work_revision = authorization.work_revision
            AND request.artifact_event_id = authorization.artifact_event_id
            AND request.technical_event_id = authorization.technical_event_id
            AND decision.event_id = json_extract(authorization.receipt, '$.task_approval_event_id')
            AND decision.decision_digest = json_extract(authorization.receipt, '$.task_approval_digest')
            AND request.head = json_extract(authorization.receipt, '$.pull_request.head')
            AND authorization.actor NOT IN (request.actor, decision.actor)
      )
  );
