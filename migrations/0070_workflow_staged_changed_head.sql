-- The evidence and its signed transition and notification commit together.
CREATE TABLE workflow_working_integration_invalidations (
    task_id TEXT NOT NULL,
    event_id TEXT PRIMARY KEY,
    authorization_event_id TEXT NOT NULL UNIQUE,
    approval_digest TEXT NOT NULL,
    lease_event_id TEXT NOT NULL UNIQUE REFERENCES workflow_working_role_leases(event_id),
    lease_generation INTEGER NOT NULL,
    expected_sequence INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    observation TEXT NOT NULL CHECK (json_valid(observation) AND json_type(observation) = 'object'),
    evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 64 AND evidence_digest NOT GLOB '*[^0-9a-f]*'),
    FOREIGN KEY (task_id, authorization_event_id, approval_digest)
        REFERENCES workflow_working_integration_authorizations(task_id, event_id, approval_digest),
    FOREIGN KEY (task_id, event_id) REFERENCES workflow_working_role_events(task_id, event_id)
        DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (event_id) REFERENCES workflow_handoff_notifications(event_id)
        DEFERRABLE INITIALLY DEFERRED
);

CREATE TRIGGER workflow_working_integration_invalidation_no_update
BEFORE UPDATE ON workflow_working_integration_invalidations
BEGIN SELECT RAISE(ABORT, 'working integration invalidation is immutable'); END;

CREATE TRIGGER workflow_working_integration_invalidation_no_delete
BEFORE DELETE ON workflow_working_integration_invalidations
BEGIN SELECT RAISE(ABORT, 'working integration invalidation is immutable'); END;

CREATE TRIGGER workflow_working_integration_invalidation_guard
BEFORE INSERT ON workflow_working_integration_invalidations
WHEN EXISTS (SELECT 1 FROM workflow_working_role_events WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_working_integration_proofs WHERE task_id = NEW.task_id)
OR (SELECT COUNT(*) FROM workflow_working_rework_rounds WHERE task_id = NEW.task_id) >= 7
OR NOT EXISTS (
    SELECT 1
    FROM workflow_working_integration_authorizations approval
    JOIN task_workflow_pins pin ON pin.task_id = approval.task_id
    JOIN workflow_working_lease_fences lease ON lease.task_id = pin.task_id AND lease.event_id = NEW.lease_event_id
        AND lease.work_revision = approval.work_revision AND lease.digest = pin.digest
        AND lease.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
        AND lease.generation = NEW.lease_generation
    JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
        AND claim.artifact_event_id = approval.artifact_event_id
        AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
    JOIN grants maintainer ON maintainer.id = approval.grant_id
    WHERE approval.task_id = NEW.task_id AND approval.event_id = NEW.authorization_event_id
      AND approval.approval_digest = NEW.approval_digest AND approval.recorded_at <= NEW.recorded_at
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#integrating'
      AND claim.sequence = NEW.expected_sequence - 1
      AND claim.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
      AND lease.recorded_at <= NEW.recorded_at AND NEW.recorded_at < lease.active_until
      AND maintainer.recipient = approval.actor AND maintainer.revoked_at IS NULL
      AND (maintainer.expires_at IS NULL OR NEW.recorded_at / 1000000 < maintainer.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = approval.actor)
      AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases prior
          WHERE prior.task_id = NEW.task_id AND prior.role = lease.role AND prior.holder = approval.actor)
      AND json_extract(NEW.observation, '$.id') = json_extract(approval.receipt, '$.pull_request.id')
      AND json_extract(NEW.observation, '$.number') = json_extract(approval.receipt, '$.pull_request.number')
      AND json_extract(NEW.observation, '$.base_repository_id') = json_extract(approval.receipt, '$.pull_request.base_repository_id')
      AND json_extract(NEW.observation, '$.head_repository_id') = json_extract(approval.receipt, '$.pull_request.head_repository_id')
      AND json_extract(NEW.observation, '$.target_ref') = json_extract(approval.receipt, '$.pull_request.target_ref')
      AND json_extract(NEW.observation, '$.base') = json_extract(approval.receipt, '$.pull_request.base')
      AND json_extract(NEW.observation, '$.state') = 'open'
      AND json_type(NEW.observation, '$.merged') = 'false'
      AND json_type(NEW.observation, '$.draft') = 'false'
      AND length(json_extract(NEW.observation, '$.head')) = 40
      AND json_extract(NEW.observation, '$.head') NOT GLOB '*[^0-9a-f]*'
      AND json_extract(NEW.observation, '$.head') NOT IN (
          json_extract(approval.receipt, '$.pull_request.head'), '0000000000000000000000000000000000000000')
)
BEGIN SELECT RAISE(ABORT, 'working integration invalidation requires the exact open changed head and active approval lease'); END;

CREATE TRIGGER workflow_working_invalidation_transition_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#invalidate-integration-head-transition'
AND EXISTS (SELECT 1 FROM workflow_working_integration_invalidations WHERE event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'working integration invalidation requires its signed transition'); END;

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
)
SELECT task_id, ROW_NUMBER() OVER (PARTITION BY task_id ORDER BY sequence) AS round,
       sequence, event_id, digest, work_revision, recorded_at, artifact_event_id,
       role, actor, grant_id, authority_lineage
FROM causes;

-- Preserve pending and enrolled replacements and their foreign key target.
CREATE TABLE staged_rework_binding_migration_copy AS
SELECT * FROM workflow_working_rework_bindings;
PRAGMA defer_foreign_keys = ON;
DROP TABLE workflow_working_rework_bindings;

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
    FOREIGN KEY (task_id, rejection_event_id) REFERENCES workflow_working_role_events(task_id, event_id),
    FOREIGN KEY (task_id, artifact_event_id) REFERENCES workflow_working_artifacts(task_id, event_id),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (issuer, provision_key) REFERENCES task_handoffs(principal, idempotency_key)
);

-- Existing bindings keep their original column names and receipt bytes.
-- The signed event and its origin role distinguish the two causes.
INSERT INTO workflow_working_rework_bindings
SELECT * FROM staged_rework_binding_migration_copy;
DROP TABLE staged_rework_binding_migration_copy;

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
      AND (rejection.role <> 'https://tixology.dev/workflows/reviewed-build#maintainer' OR (
            NEW.builder <> rejection.actor
            AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases integrator
                WHERE integrator.task_id = NEW.task_id AND integrator.holder = NEW.builder
                  AND integrator.role = 'https://tixology.dev/workflows/reviewed-build#integrator')
      ))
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
  AND NOT EXISTS (SELECT 1 FROM workflow_working_integration_invalidations invalidation
                  WHERE invalidation.authorization_event_id = authorization.event_id);

DROP TRIGGER workflow_working_integration_authorization_guard;
CREATE TRIGGER workflow_working_integration_authorization_guard
BEFORE INSERT ON workflow_working_integration_authorizations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_authorizations prior
    WHERE prior.task_id = NEW.task_id AND (prior.artifact_event_id = NEW.artifact_event_id
        OR NOT EXISTS (SELECT 1 FROM workflow_working_integration_invalidations invalidation
                       WHERE invalidation.authorization_event_id = prior.event_id))
)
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
      ('invalidate-integration-head', 'integrating', 'rework-enrollment', NULL, 'invalidation', 'latest'),
      ('integrate', 'integrating', 'closeout-ready', 'integrator', 'held', 'latest'),
      ('closeout', 'closeout-ready', 'done', NULL, 'authority', 'latest'),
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
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_integration_invalidations proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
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
      AND (edge.lease_rule IN ('authority', 'builder-hold', 'invalidation') OR NEW.authority_lineage IS NULL)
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
        WHEN 'invalidation' THEN NEW.lease_generation IS NULL AND EXISTS (
            SELECT 1 FROM workflow_working_integration_invalidations proof
            JOIN workflow_working_integration_authorizations approval
              ON approval.event_id = proof.authorization_event_id AND approval.task_id = proof.task_id
            WHERE proof.task_id = NEW.task_id AND proof.event_id = NEW.event_id
              AND proof.expected_sequence = NEW.sequence AND proof.recorded_at = NEW.recorded_at
              AND approval.artifact_event_id = NEW.artifact_event_id AND approval.work_revision = NEW.work_revision
              AND approval.actor = NEW.actor AND approval.grant_id = NEW.grant_id
              AND approval.authority_lineage = NEW.authority_lineage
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
