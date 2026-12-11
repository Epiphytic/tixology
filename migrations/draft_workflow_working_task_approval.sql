-- Staged task approval evidence. This migration registers no workflow profile.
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
AND COALESCE(rework.round, 0) = COALESCE((
    SELECT MAX(round) FROM workflow_working_rework_enrollments
    WHERE task_id = pin.task_id AND digest = pin.digest AND work_revision = work.effective_revision
), 0);

CREATE TRIGGER workflow_working_task_approval_request_guard BEFORE INSERT ON workflow_working_task_approval_requests
WHEN EXISTS (SELECT 1 FROM workflow_working_task_approval_requests prior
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
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient)
)
BEGIN SELECT RAISE(ABORT, 'task approval request requires a live approver'); END;

CREATE TRIGGER workflow_working_task_approval_decision_guard BEFORE INSERT ON workflow_working_task_approval_decisions
WHEN EXISTS (SELECT 1 FROM workflow_working_task_approval_decisions prior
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
      AND observation.observed_at >= authorization.recorded_at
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
