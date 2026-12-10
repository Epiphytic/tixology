CREATE TABLE workflow_working_integration_authority (
    grant_id TEXT PRIMARY KEY REFERENCES grants(id),
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    kind TEXT NOT NULL CHECK (kind IN ('maintainer', 'integrator')),
    designated_by TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0)
);

CREATE TRIGGER workflow_working_integration_authority_guard
BEFORE INSERT ON workflow_working_integration_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id OR event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_review_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_phase_authority WHERE grant_id = NEW.grant_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1 AND node.accepted_by IS NOT NULL
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.tree = 'task' AND grant.branch = node.path
        AND grant.actions IN (32,33) AND grant.delegable = 0 AND grant.parent_id IS NOT NULL
        AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
    WHERE pin.task_id = NEW.task_id
      AND pin.digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#ready-to-push'
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient)
)
BEGIN SELECT RAISE(ABORT, 'working integration designation requires a fresh task-scoped approval grant'); END;

CREATE TRIGGER workflow_working_integration_authority_no_update
BEFORE UPDATE ON workflow_working_integration_authority
BEGIN SELECT RAISE(ABORT, 'working integration designation is immutable'); END;

CREATE TRIGGER workflow_working_integration_authority_no_delete
BEFORE DELETE ON workflow_working_integration_authority
BEGIN SELECT RAISE(ABORT, 'working integration designation is immutable'); END;

CREATE TRIGGER workflow_review_authority_working_integration_guard
BEFORE INSERT ON workflow_review_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'working integration designation cannot also designate a reviewer'); END;

CREATE TRIGGER workflow_hold_authority_working_integration_guard
BEFORE INSERT ON workflow_hold_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'working integration designation cannot also designate a hold controller'); END;

CREATE TRIGGER workflow_task_authorization_working_integration_guard
BEFORE INSERT ON workflow_task_authorization_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'working integration designation cannot also designate a task approver'); END;

CREATE TRIGGER workflow_legacy_authority_working_integration_guard
BEFORE INSERT ON workflow_integration_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'working integration designation cannot also designate a legacy integration role'); END;

CREATE TRIGGER workflow_phase_authority_working_integration_guard
BEFORE INSERT ON workflow_phase_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'working integration designation cannot also designate phase authority'); END;

CREATE TRIGGER workflow_phase_authority_working_integration_update_guard
BEFORE UPDATE OF grant_id ON workflow_phase_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'working integration designation cannot also designate phase authority'); END;

CREATE TRIGGER workflow_phase_coverage_working_integration_guard
BEFORE INSERT ON workflow_phase_coverage_authority
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'working integration designation cannot also designate phase coverage'); END;

CREATE TABLE workflow_working_integration_authorizations (
    task_id TEXT PRIMARY KEY REFERENCES task_workflow_pins(task_id),
    work_revision INTEGER NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    artifact_event_id TEXT NOT NULL,
    ontology_event_id TEXT NOT NULL,
    technical_event_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_working_integration_authority(grant_id),
    authority_lineage TEXT NOT NULL CHECK (json_valid(authority_lineage) AND json_type(authority_lineage) = 'array'),
    request_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    approval_digest TEXT NOT NULL CHECK (length(approval_digest) = 64 AND approval_digest NOT GLOB '*[^0-9a-f]*'),
    receipt TEXT NOT NULL CHECK (json_valid(receipt) AND json_type(receipt) = 'object'),
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    UNIQUE (task_id, event_id, approval_digest),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (task_id, artifact_event_id) REFERENCES workflow_working_artifacts(task_id, event_id),
    FOREIGN KEY (task_id, ontology_event_id) REFERENCES workflow_working_reviews(task_id, event_id),
    FOREIGN KEY (task_id, technical_event_id) REFERENCES workflow_working_reviews(task_id, event_id)
);

CREATE TABLE workflow_working_integration_proofs (
    task_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    authorization_event_id TEXT NOT NULL,
    approval_digest TEXT NOT NULL,
    lease_event_id TEXT NOT NULL REFERENCES workflow_working_role_leases(event_id),
    proof TEXT NOT NULL CHECK (json_valid(proof) AND json_type(proof) = 'object'),
    FOREIGN KEY (task_id, authorization_event_id, approval_digest)
        REFERENCES workflow_working_integration_authorizations(task_id, event_id, approval_digest),
    FOREIGN KEY (task_id, event_id)
        REFERENCES workflow_working_role_events(task_id, event_id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TRIGGER workflow_working_integration_authorization_no_update
BEFORE UPDATE ON workflow_working_integration_authorizations
BEGIN SELECT RAISE(ABORT, 'working integration authorization is immutable'); END;

CREATE TRIGGER workflow_working_integration_authorization_no_delete
BEFORE DELETE ON workflow_working_integration_authorizations
BEGIN SELECT RAISE(ABORT, 'working integration authorization is immutable'); END;

CREATE TRIGGER workflow_working_integration_proof_no_replace
BEFORE INSERT ON workflow_working_integration_proofs
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_proofs WHERE task_id = NEW.task_id OR event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'working integration proof is immutable'); END;

CREATE TRIGGER workflow_working_integration_proof_event_order_guard
BEFORE INSERT ON workflow_working_integration_proofs
WHEN EXISTS (SELECT 1 FROM workflow_working_role_events WHERE event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'working integration proof must precede its reconciliation event'); END;

CREATE TRIGGER workflow_working_integration_proof_transition_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
AND EXISTS (SELECT 1 FROM workflow_working_integration_proofs WHERE event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'working integration proof requires a reconciliation event'); END;

CREATE TRIGGER workflow_working_integration_proof_no_update
BEFORE UPDATE ON workflow_working_integration_proofs
BEGIN SELECT RAISE(ABORT, 'working integration proof is immutable'); END;

CREATE TRIGGER workflow_working_integration_proof_no_delete
BEFORE DELETE ON workflow_working_integration_proofs
BEGIN SELECT RAISE(ABORT, 'working integration proof is immutable'); END;

DROP VIEW workflow_working_request_keys;
CREATE VIEW workflow_working_request_keys AS
SELECT task_id, actor, request_id, event_id FROM workflow_working_role_events
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_role_renewals
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_integration_authorizations;

CREATE TRIGGER workflow_working_integration_authorization_guard
BEFORE INSERT ON workflow_working_integration_authorizations
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authorizations WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts WHERE task_id = NEW.task_id AND
    (event_id = NEW.event_id OR (actor = NEW.actor AND idempotency_key = NEW.request_id)))
OR NOT EXISTS (
    SELECT 1
    FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1
    JOIN task_work_state work ON work.task_id = pin.task_id
        AND work.effective_revision = NEW.work_revision AND work.pending_revision IS NULL
    JOIN workflow_working_artifacts artifact ON artifact.task_id = pin.task_id
        AND artifact.event_id = NEW.artifact_event_id AND artifact.work_revision = NEW.work_revision
    JOIN workflow_transition_receipts intake ON intake.task_id = pin.task_id
        AND intake.digest = pin.digest AND intake.work_revision = NEW.work_revision
        AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
    JOIN workflow_working_role_events dispatch ON dispatch.task_id = pin.task_id
        AND dispatch.artifact_event_id = artifact.event_id
        AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
    JOIN workflow_working_role_events decision ON decision.task_id = pin.task_id
        AND decision.event_id = NEW.technical_event_id
        AND decision.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-transition'
        AND decision.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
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
      AND pin.digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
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
WHERE NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = maintainer.recipient);

CREATE VIEW workflow_working_integration_candidates AS
SELECT authorization.task_id, authorization.work_revision, authorization.artifact_event_id,
       pin.digest, pin.state, integrator.id AS grant_id, integrator.recipient AS holder,
       MAX(authorization.recorded_at, designation.recorded_at) AS authorized_at,
       maintainer.expires_at AS maintainer_expires_at
FROM workflow_working_live_integration_authorizations authorization
JOIN nodes node ON node.id = authorization.task_id AND node.task_open = 1
JOIN task_workflow_pins pin ON pin.task_id = node.id
JOIN task_work_state work ON work.task_id = node.id
    AND work.pending_revision IS NULL AND work.effective_revision = authorization.work_revision
JOIN workflow_transition_receipts intake ON intake.task_id = pin.task_id
    AND intake.digest = pin.digest AND intake.work_revision = authorization.work_revision
    AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
JOIN workflow_working_role_events dispatch ON dispatch.task_id = pin.task_id
    AND dispatch.artifact_event_id = authorization.artifact_event_id
    AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
JOIN grants maintainer ON maintainer.id = authorization.grant_id
JOIN workflow_working_integration_authority designation ON designation.task_id = authorization.task_id
    AND designation.kind = 'integrator'
JOIN grants integrator ON integrator.id = designation.grant_id
    AND integrator.tree = 'task' AND integrator.branch = node.path
    AND integrator.actions IN (32,33) AND integrator.revoked_at IS NULL
    AND integrator.delegable = 0 AND integrator.parent_id IS NOT NULL
WHERE pin.digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
  AND integrator.recipient NOT IN (
      authorization.actor, authorization.builder, authorization.ontology_actor, authorization.technical_actor,
      node.accepted_by, pin.enrollment_issuer, intake.actor, dispatch.actor)
  AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases built
      WHERE built.task_id = authorization.task_id AND built.holder = integrator.recipient
        AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder')
  AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = integrator.recipient);

CREATE TRIGGER workflow_working_integration_lease_guard
BEFORE INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
AND NOT EXISTS (
    SELECT 1 FROM workflow_working_integration_candidates candidate
    WHERE candidate.task_id = NEW.task_id AND candidate.digest = NEW.digest
      AND candidate.work_revision = NEW.work_revision AND candidate.grant_id = NEW.grant_id
      AND candidate.holder = NEW.holder AND candidate.authorized_at <= NEW.recorded_at
      AND candidate.state = 'https://tixology.dev/workflows/reviewed-build#ready-to-push'
      AND (candidate.maintainer_expires_at IS NULL
           OR NEW.recorded_at / 1000000 < candidate.maintainer_expires_at)
)
BEGIN SELECT RAISE(ABORT, 'working integration lease requires current independent authorization'); END;

-- Require the claim event at transaction commit on both hosts. Existing
-- integrator lease records keep their original schema and receipts.
CREATE TABLE workflow_working_integration_claim_witnesses (
    event_id TEXT PRIMARY KEY REFERENCES workflow_working_role_leases(event_id),
    FOREIGN KEY (event_id) REFERENCES workflow_working_role_events(event_id)
        DEFERRABLE INITIALLY DEFERRED
);

CREATE TRIGGER workflow_working_integration_claim_witness_create
AFTER INSERT ON workflow_working_role_leases
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
BEGIN
    INSERT INTO workflow_working_integration_claim_witnesses (event_id) VALUES (NEW.event_id);
END;

CREATE TRIGGER workflow_working_integration_claim_witness_guard
BEFORE INSERT ON workflow_working_integration_claim_witnesses
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_claim_witnesses WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_working_role_events WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_working_role_leases WHERE event_id = NEW.event_id
      AND role = 'https://tixology.dev/workflows/reviewed-build#integrator'
)
BEGIN SELECT RAISE(ABORT, 'working integration claim witness requires its exact lease before the claim event'); END;

CREATE TRIGGER workflow_working_integration_claim_witness_no_update
BEFORE UPDATE ON workflow_working_integration_claim_witnesses
BEGIN SELECT RAISE(ABORT, 'working integration claim witness is immutable'); END;

CREATE TRIGGER workflow_working_integration_claim_witness_no_delete
BEFORE DELETE ON workflow_working_integration_claim_witnesses
BEGIN SELECT RAISE(ABORT, 'working integration claim witness is immutable'); END;

CREATE TRIGGER workflow_working_integration_claim_witness_transition_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
AND EXISTS (SELECT 1 FROM workflow_working_integration_claim_witnesses WHERE event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'working integration claim witness requires an integrator claim event'); END;

CREATE TRIGGER workflow_working_integration_event_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition IN (
    'https://tixology.dev/workflows/reviewed-build#claim-integration-transition',
    'https://tixology.dev/workflows/reviewed-build#integrate-transition'
)
BEGIN
    SELECT RAISE(ABORT, 'working integration event requires current independent authorization')
    WHERE NOT EXISTS (
        SELECT 1 FROM workflow_working_integration_candidates candidate
        WHERE candidate.task_id = NEW.task_id AND candidate.digest = NEW.digest
          AND candidate.work_revision = NEW.work_revision AND candidate.artifact_event_id = NEW.artifact_event_id
          AND candidate.grant_id = NEW.grant_id AND candidate.holder = NEW.actor
          AND candidate.authorized_at <= NEW.recorded_at
          AND (candidate.maintainer_expires_at IS NULL
               OR NEW.recorded_at / 1000000 < candidate.maintainer_expires_at)
    );
    SELECT RAISE(ABORT, 'working reconciliation requires the exact approved target, live lease and merge proof')
    WHERE NEW.transition = 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
      AND NOT EXISTS (
        SELECT 1 FROM workflow_working_integration_proofs result
        JOIN workflow_working_integration_authorizations authorization
            ON authorization.task_id = result.task_id AND authorization.event_id = result.authorization_event_id
            AND authorization.approval_digest = result.approval_digest
        JOIN workflow_working_lease_fences lease ON lease.event_id = result.lease_event_id
            AND lease.task_id = result.task_id AND lease.generation = NEW.lease_generation
            AND lease.role = NEW.lease_role AND lease.holder = NEW.actor AND lease.grant_id = NEW.grant_id
            AND lease.work_revision = NEW.work_revision AND NEW.recorded_at < lease.active_until
        JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
            AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
            AND claim.artifact_event_id = NEW.artifact_event_id AND claim.sequence = NEW.sequence - 1
        WHERE result.task_id = NEW.task_id AND result.event_id = NEW.event_id
          AND json_extract(result.proof, '$.pull_request_id') = json_extract(authorization.receipt, '$.pull_request.id')
          AND json_extract(result.proof, '$.pull_request_number') = json_extract(authorization.receipt, '$.pull_request.number')
          AND json_extract(result.proof, '$.base_repository_id') = json_extract(authorization.receipt, '$.integration_target.repository_id')
          AND json_extract(result.proof, '$.head_repository_id') = json_extract(authorization.receipt, '$.integration_target.repository_id')
          AND json_extract(result.proof, '$.target_ref') = json_extract(authorization.receipt, '$.integration_target.ref')
          AND json_extract(result.proof, '$.head') = json_extract(authorization.receipt, '$.pull_request.head')
          AND json_extract(result.proof, '$.first_parent') = json_extract(authorization.receipt, '$.pull_request.base')
          AND json_extract(result.proof, '$.merge_parent_count') = 1
          AND json_type(result.proof, '$.second_parent') IS NULL
          AND json_type(result.proof, '$.target_contains_merge') = 'true'
          AND json_extract(result.proof, '$.verification') = 'githubSingleParentReviewedTreeAttestation'
          AND json_extract(result.proof, '$.merge_tree') = json_extract(result.proof, '$.reviewed_head_tree')
          AND length(json_extract(result.proof, '$.merge_tree')) = 40
          AND json_extract(result.proof, '$.merge_tree') NOT GLOB '*[^0-9a-f]*'
          AND length(json_extract(result.proof, '$.target_tip')) = 40
          AND json_extract(result.proof, '$.target_tip') NOT GLOB '*[^0-9a-f]*'
          AND length(json_extract(result.proof, '$.merge_commit')) = 40
          AND json_extract(result.proof, '$.merge_commit') NOT GLOB '*[^0-9a-f]*'
          AND json_extract(result.proof, '$.merge_commit') NOT IN (
              json_extract(result.proof, '$.head'), json_extract(result.proof, '$.first_parent'))
          AND json_type(result.proof, '$.reported_merged_at') = 'integer'
          AND json_extract(result.proof, '$.reported_merged_at') * 1000000 > authorization.recorded_at
          AND json_extract(result.proof, '$.reported_merged_at') * 1000000 <= NEW.recorded_at
      );
END;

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
      ('integrate', 'integrating', 'closeout-ready', 'integrator', 'held', 'latest'),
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
        'https://tixology.dev/workflows/reviewed-build#integrate-transition',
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
