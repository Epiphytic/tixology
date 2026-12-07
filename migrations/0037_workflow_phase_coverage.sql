-- A phase epoch is independent of its revision value. Updating progress on the
-- same revision still archives earlier coverage.
CREATE TABLE workflow_phase_epochs (
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id),
    epoch INTEGER NOT NULL CHECK (typeof(epoch) = 'integer' AND epoch BETWEEN 1 AND 9007199254740991),
    revision TEXT,
    stage TEXT,
    merge_commit TEXT,
    PRIMARY KEY (phase_id, epoch)
);

INSERT INTO workflow_phase_epochs (phase_id, epoch, revision, stage, merge_commit)
SELECT id, 1, revision, stage, merge_commit FROM workflow_phases;

CREATE TRIGGER workflow_phase_epochs_append_guard BEFORE INSERT ON workflow_phase_epochs
WHEN NEW.epoch IS NOT COALESCE((
    SELECT MAX(epoch) FROM workflow_phase_epochs WHERE phase_id = NEW.phase_id
), 0) + 1
OR NOT EXISTS (
    SELECT 1 FROM workflow_phases phase WHERE phase.id = NEW.phase_id
      AND phase.revision IS NEW.revision AND phase.stage IS NEW.stage AND phase.merge_commit IS NEW.merge_commit
)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase epoch requires the exact next phase progress snapshot');
END;

CREATE TRIGGER workflow_phase_epochs_no_update BEFORE UPDATE ON workflow_phase_epochs
BEGIN
    SELECT RAISE(ABORT, 'workflow phase epochs are immutable');
END;

CREATE TRIGGER workflow_phase_epochs_no_delete BEFORE DELETE ON workflow_phase_epochs
BEGIN
    SELECT RAISE(ABORT, 'workflow phase epochs are immutable');
END;

CREATE TRIGGER workflow_phases_coverage_epoch_replace_guard BEFORE INSERT ON workflow_phases
WHEN EXISTS (SELECT 1 FROM workflow_phase_epochs WHERE phase_id = NEW.id)
OR EXISTS (SELECT 1 FROM workflow_phases WHERE path = NEW.path)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase identity cannot replace an existing epoch history');
END;

CREATE TRIGGER workflow_phases_coverage_epoch_identity_guard BEFORE UPDATE OF id ON workflow_phases
WHEN OLD.id IS NOT NEW.id
BEGIN
    SELECT RAISE(ABORT, 'workflow phase identity cannot change its epoch history');
END;

CREATE TRIGGER workflow_phases_coverage_epoch_seed AFTER INSERT ON workflow_phases
BEGIN
    INSERT INTO workflow_phase_epochs (phase_id, epoch, revision, stage, merge_commit)
    VALUES (NEW.id, 1, NEW.revision, NEW.stage, NEW.merge_commit);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow phase did not record an initial epoch') END;
END;

CREATE TRIGGER workflow_phases_coverage_epoch_advance
AFTER UPDATE OF revision, stage, merge_commit ON workflow_phases
BEGIN
    INSERT INTO workflow_phase_epochs (phase_id, epoch, revision, stage, merge_commit)
    VALUES (NEW.id, (SELECT MAX(epoch) + 1 FROM workflow_phase_epochs WHERE phase_id = NEW.id),
            NEW.revision, NEW.stage, NEW.merge_commit);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow phase progress did not record its next epoch') END;
END;

CREATE VIEW workflow_current_phase_coverage_scope AS
SELECT phase.id AS phase_id, phase.path, phase.accepted_at, phase.accepted_by,
       progress.revision AS phase_revision, progress.epoch, progress.stage, progress.merge_commit
FROM workflow_phases phase
JOIN workflow_phase_epochs progress ON progress.phase_id = phase.id
    AND progress.epoch = (SELECT MAX(epoch) FROM workflow_phase_epochs WHERE phase_id = phase.id)
    AND progress.revision IS phase.revision AND progress.stage IS phase.stage AND progress.merge_commit IS phase.merge_commit;

CREATE VIEW workflow_phase_coverage_phase_participants AS
SELECT id AS phase_id, accepted_by AS actor FROM workflow_phases WHERE accepted_by IS NOT NULL
UNION
SELECT phase_id, actor FROM workflow_phase_audit;

CREATE TABLE workflow_phase_coverage_authority (
    grant_id TEXT NOT NULL PRIMARY KEY REFERENCES grants(id),
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id),
    phase_path TEXT NOT NULL,
    designated_by TEXT NOT NULL,
    event_id TEXT NOT NULL,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    UNIQUE (phase_id, event_id)
);

CREATE VIEW workflow_phase_coverage_designated_grants AS
SELECT designation.grant_id, designation.phase_id, designation.phase_path AS path, grant.recipient AS actor,
       designation.designated_by, designation.recorded_at, grant.expires_at AS grant_expires_at
FROM workflow_phase_coverage_authority designation
JOIN workflow_phases phase ON phase.id = designation.phase_id AND phase.path = designation.phase_path
JOIN grants grant ON grant.id = designation.grant_id AND grant.tree = 'task' AND grant.branch = designation.phase_path
    AND grant.actions IN (32, 33) AND grant.delegable = 0 AND grant.parent_id IS NOT NULL AND grant.revoked_at IS NULL
WHERE NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient);

-- Read the immutable terminal chain. Unlike current integration or closeout
-- eligibility, this proof does not depend on former role liveness or prerequisite readiness.
CREATE VIEW workflow_phase_coverage_terminal_chain AS
SELECT target.owning_phase_id AS phase_id, node.id AS task_id, node.path, attempt.attempt, attempt.digest,
       attempt.work_revision, result.event_id AS integration_event, closeout.event_id AS closeout_event,
       result.repository_id, result.target_ref, result.merge_commit, closeout.recorded_at AS closeout_recorded_at,
       snapshot.acceptance_actor, snapshot.enrollment_issuer,
       enrollment.actor AS enrollee, enrollment.authority_lineage AS enrollment_lineage,
       intake.actor AS intake_actor, intake.authority_lineage AS intake_lineage,
       snapshot.actor AS builder, snapshot.authority_lineage AS builder_lineage, start.authority_lineage AS build_start_lineage,
       dispatch.actor AS dispatcher, dispatch.authority_lineage AS dispatch_lineage,
       ontology.actor AS ontology_actor, ontology.authority_lineage AS ontology_lineage,
       technical.actor AS technical_actor, technical.authority_lineage AS technical_lineage,
       authorization.actor AS maintainer, authorization.authority_lineage AS maintainer_lineage,
       claim.actor AS claimant, claim.authority_lineage AS claim_lineage,
       result.actor AS integrator, result.authority_lineage AS integration_lineage,
       closeout.actor AS closer, closeout.authority_lineage AS closeout_lineage
FROM workflow_closeout_completion_witness completion
JOIN workflow_attempt_closeout_receipts closeout ON closeout.task_id = completion.task_id
    AND closeout.attempt = completion.attempt AND closeout.event_id = completion.event_id
JOIN workflow_role_preview_packages package ON package.digest = completion.digest
    AND package.version = '2.0.0-role-lease-preview.11'
JOIN nodes node ON node.id = completion.task_id AND node.task_open = 0
JOIN task_state task_completion ON task_completion.task_id = node.id
    AND task_completion.completed_at = completion.completed_at
JOIN workflow_task_integration_targets target ON target.task_id = completion.task_id AND target.digest = completion.digest
    AND target.repository_id = closeout.repository_id AND target.target_ref = closeout.target_ref
JOIN workflow_phase_child_integration_ownership owner ON owner.task_id = target.task_id AND owner.digest = target.digest
JOIN workflow_attempts attempt ON attempt.task_id = closeout.task_id AND attempt.attempt = closeout.attempt
    AND attempt.digest = closeout.digest AND attempt.work_revision = closeout.work_revision
JOIN workflow_attempt_effective_enrollments enrollment ON enrollment.task_id = attempt.task_id
    AND enrollment.attempt = attempt.attempt AND enrollment.digest = attempt.digest
    AND enrollment.work_revision = attempt.work_revision AND enrollment.enrollment_event = attempt.enrollment_event
    AND enrollment.enrollment_issuer = target.initial_enrollment_issuer AND enrollment.acceptance_actor = target.actor
JOIN workflow_transition_receipts intake ON intake.task_id = attempt.task_id AND intake.digest = attempt.digest
    AND intake.event_id = enrollment.intake_event AND intake.work_revision = attempt.work_revision
    AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
    AND intake.acceptance_actor = enrollment.acceptance_actor
JOIN workflow_attempt_single_parent_integration_receipts result ON result.task_id = closeout.task_id
    AND result.attempt = closeout.attempt AND result.event_id = closeout.integration_event
    AND result.digest = closeout.digest AND result.work_revision = closeout.work_revision
    AND result.repository_id = closeout.repository_id AND result.target_ref = closeout.target_ref
    AND result.merge_commit = closeout.merge_commit AND result.to_state = closeout.from_state
    AND result.transition = 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
JOIN workflow_attempt_pin_applications integrated ON integrated.task_id = result.task_id
    AND integrated.attempt = result.attempt AND integrated.event_id = result.event_id
    AND integrated.transition = result.transition AND integrated.recorded_at = result.recorded_at
JOIN workflow_attempt_integration_claims claim ON claim.task_id = result.task_id AND claim.attempt = result.attempt
    AND claim.role = result.role AND claim.generation = result.generation AND claim.digest = result.digest
    AND claim.work_revision = result.work_revision AND claim.state = result.from_state
    AND claim.authorization_event = result.authorization_event AND claim.actor = result.actor
    AND claim.grant_id = result.grant_id AND claim.authority_lineage = result.authority_lineage
JOIN workflow_attempt_integration_authorizations authorization ON authorization.task_id = result.task_id
    AND authorization.attempt = result.attempt AND authorization.event_id = result.authorization_event
    AND authorization.digest = result.digest AND authorization.work_revision = result.work_revision
    AND authorization.repository_id = result.repository_id AND authorization.target_ref = result.target_ref
    AND authorization.base_repository_id = result.base_repository_id AND authorization.head_repository_id = result.head_repository_id
    AND authorization.base = result.first_parent AND authorization.head = result.pull_head
    AND authorization.pull_request_id = result.pull_request_id AND authorization.pull_request_number = result.pull_request_number
JOIN workflow_attempt_artifacts artifact ON artifact.task_id = attempt.task_id AND artifact.attempt = attempt.attempt
    AND artifact.event_id = authorization.artifact_event AND artifact.base = authorization.base
    AND artifact.head = authorization.head AND artifact.sha256 = authorization.sha256
JOIN workflow_attempt_receipts build ON build.task_id = attempt.task_id AND build.attempt = attempt.attempt
    AND build.digest = attempt.digest AND build.work_revision = attempt.work_revision
    AND build.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
    AND build.artifact_event = artifact.event_id AND build.event_id = artifact.event_id
JOIN workflow_attempt_pin_applications built ON built.task_id = build.task_id AND built.attempt = build.attempt
    AND built.event_id = build.event_id AND built.transition = build.transition AND built.recorded_at = build.recorded_at
JOIN workflow_attempt_builder_evidence snapshot ON snapshot.task_id = attempt.task_id AND snapshot.attempt = attempt.attempt
    AND snapshot.digest = attempt.digest AND snapshot.work_revision = attempt.work_revision
    AND snapshot.enrollment_event = enrollment.enrollment_event AND snapshot.intake_event = intake.event_id
    AND snapshot.actor = enrollment.actor AND snapshot.grant_id = enrollment.grant_id
    AND snapshot.actor = build.actor AND snapshot.grant_id = build.grant_id AND snapshot.generation = build.generation
    AND snapshot.event_id = build.event_id AND snapshot.recorded_at = build.recorded_at
    AND snapshot.enrollment_issuer = enrollment.enrollment_issuer AND snapshot.acceptance_actor = enrollment.acceptance_actor
JOIN workflow_attempt_build_starts start ON start.task_id = attempt.task_id AND start.attempt = attempt.attempt
    AND start.generation = build.generation AND start.digest = attempt.digest AND start.work_revision = attempt.work_revision
    AND start.enrollment_event = enrollment.enrollment_event AND start.actor = build.actor AND start.grant_id = build.grant_id
JOIN workflow_attempt_dispatch_receipts dispatch ON dispatch.task_id = attempt.task_id AND dispatch.attempt = attempt.attempt
    AND dispatch.digest = attempt.digest AND dispatch.work_revision = attempt.work_revision
    AND dispatch.enrollment_event = enrollment.enrollment_event AND dispatch.generation = build.generation
    AND dispatch.artifact_event = artifact.event_id AND dispatch.build_start_event = start.event_id
    AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
    AND dispatch.base = artifact.base AND dispatch.head = artifact.head AND dispatch.sha256 = artifact.sha256
JOIN workflow_attempt_pin_applications dispatched ON dispatched.task_id = dispatch.task_id AND dispatched.attempt = dispatch.attempt
    AND dispatched.event_id = dispatch.event_id AND dispatched.transition = dispatch.transition AND dispatched.recorded_at = dispatch.recorded_at
JOIN workflow_attempt_review_receipts ontology ON ontology.task_id = attempt.task_id AND ontology.attempt = attempt.attempt
    AND ontology.event_id = authorization.ontology_event AND ontology.digest = attempt.digest AND ontology.work_revision = attempt.work_revision
    AND ontology.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
    AND ontology.enrollment_event = enrollment.enrollment_event AND ontology.artifact_event = artifact.event_id
    AND ontology.base = artifact.base AND ontology.head = artifact.head AND ontology.sha256 = artifact.sha256
JOIN workflow_attempt_pin_applications ontology_applied ON ontology_applied.task_id = ontology.task_id
    AND ontology_applied.attempt = ontology.attempt AND ontology_applied.event_id = ontology.event_id
    AND ontology_applied.transition = ontology.transition AND ontology_applied.recorded_at = ontology.recorded_at
JOIN workflow_attempt_review_receipts technical ON technical.task_id = attempt.task_id AND technical.attempt = attempt.attempt
    AND technical.event_id = authorization.technical_event AND technical.digest = attempt.digest AND technical.work_revision = attempt.work_revision
    AND technical.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-transition'
    AND technical.enrollment_event = enrollment.enrollment_event AND technical.artifact_event = artifact.event_id
    AND technical.base = artifact.base AND technical.head = artifact.head AND technical.sha256 = artifact.sha256
    AND technical.ontology_event = ontology.event_id
JOIN workflow_attempt_pin_applications technical_applied ON technical_applied.task_id = technical.task_id
    AND technical_applied.attempt = technical.attempt AND technical_applied.event_id = technical.event_id
    AND technical_applied.transition = technical.transition AND technical_applied.recorded_at = technical.recorded_at
WHERE NOT EXISTS (SELECT 1 FROM workflow_attempts newer WHERE newer.task_id = attempt.task_id AND newer.attempt > attempt.attempt);

CREATE VIEW workflow_phase_coverage_terminal_children AS
SELECT phase_id, task_id, path, attempt, digest, work_revision, integration_event, closeout_event,
       repository_id, target_ref, merge_commit, closeout_recorded_at
FROM workflow_phase_coverage_terminal_chain;

CREATE VIEW workflow_phase_coverage_child_participants AS
WITH roles(role) AS (
    VALUES ('accepter'), ('issuer'), ('enrollee'), ('intake'), ('builder'), ('build_start'),
           ('dispatcher'), ('ontology'), ('technical'),
           ('maintainer'), ('claimant'), ('integrator'), ('closer')
),
participants AS (
    SELECT chain.phase_id, chain.task_id, chain.attempt,
           CASE roles.role
               WHEN 'accepter' THEN chain.acceptance_actor WHEN 'issuer' THEN chain.enrollment_issuer
               WHEN 'enrollee' THEN chain.enrollee WHEN 'intake' THEN chain.intake_actor
               WHEN 'builder' THEN chain.builder WHEN 'build_start' THEN chain.builder
               WHEN 'dispatcher' THEN chain.dispatcher WHEN 'ontology' THEN chain.ontology_actor
               WHEN 'technical' THEN chain.technical_actor WHEN 'maintainer' THEN chain.maintainer
               WHEN 'claimant' THEN chain.claimant WHEN 'integrator' THEN chain.integrator
               WHEN 'closer' THEN chain.closer
           END AS actor,
           CASE roles.role
               WHEN 'enrollee' THEN chain.enrollment_lineage WHEN 'intake' THEN chain.intake_lineage
               WHEN 'builder' THEN chain.builder_lineage WHEN 'build_start' THEN chain.build_start_lineage
               WHEN 'dispatcher' THEN chain.dispatch_lineage WHEN 'ontology' THEN chain.ontology_lineage
               WHEN 'technical' THEN chain.technical_lineage WHEN 'maintainer' THEN chain.maintainer_lineage
               WHEN 'claimant' THEN chain.claim_lineage WHEN 'integrator' THEN chain.integration_lineage
               WHEN 'closer' THEN chain.closeout_lineage
           END AS lineage
    FROM workflow_phase_coverage_terminal_chain chain CROSS JOIN roles
    UNION ALL
    SELECT chain.phase_id, chain.task_id, chain.attempt, prior.actor, prior.authority_lineage
    FROM workflow_phase_coverage_terminal_chain chain
    JOIN workflow_changed_head_prior_participants prior ON prior.task_id = chain.task_id
        AND prior.invalidated_attempt < chain.attempt
)
SELECT phase_id, task_id, attempt, actor,
       CASE WHEN json_valid(lineage) THEN
           CASE WHEN json_array_length(lineage) > 0 THEN lineage END
       END AS authority_lineage
FROM participants;

CREATE TABLE workflow_phase_coverage_receipts (
    phase_id TEXT NOT NULL,
    phase_path TEXT NOT NULL,
    phase_accepted_by TEXT NOT NULL,
    phase_revision TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_phase_coverage_authority(grant_id),
    authority_lineage TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL CHECK (length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
    evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 64 AND evidence_digest NOT GLOB '*[^0-9a-f]*'),
    child_set_digest TEXT NOT NULL CHECK (length(child_set_digest) = 64 AND child_set_digest NOT GLOB '*[^0-9a-f]*'),
    children_json TEXT NOT NULL CHECK (length(CAST(children_json AS BLOB)) <= 32768),
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    PRIMARY KEY (phase_id, event_id),
    UNIQUE (phase_id, actor, idempotency_key),
    UNIQUE (phase_id, epoch, children_json),
    FOREIGN KEY (phase_id, epoch) REFERENCES workflow_phase_epochs(phase_id, epoch),
    CHECK (CASE WHEN json_valid(authority_lineage) THEN
        json_type(authority_lineage) = 'array'
        AND json_extract(authority_lineage, '$[0].id') IS grant_id
        AND json_extract(authority_lineage, '$[0].recipient') IS actor
    ELSE 0 END)
);

CREATE TABLE workflow_phase_coverage_children (
    phase_id TEXT NOT NULL,
    receipt_event TEXT NOT NULL,
    position INTEGER NOT NULL CHECK (typeof(position) = 'integer' AND position BETWEEN 0 AND 31),
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    digest TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    integration_event TEXT NOT NULL,
    closeout_event TEXT NOT NULL,
    repository_id TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    merge_commit TEXT NOT NULL,
    PRIMARY KEY (phase_id, receipt_event, position),
    UNIQUE (phase_id, receipt_event, task_id),
    FOREIGN KEY (phase_id, receipt_event) REFERENCES workflow_phase_coverage_receipts(phase_id, event_id),
    FOREIGN KEY (task_id, digest) REFERENCES workflow_task_integration_targets(task_id, digest),
    FOREIGN KEY (task_id, attempt) REFERENCES workflow_attempt_closeout_receipts(task_id, attempt),
    FOREIGN KEY (task_id, attempt, integration_event)
        REFERENCES workflow_attempt_single_parent_integration_receipts(task_id, attempt, event_id)
);

CREATE TRIGGER workflow_phase_coverage_authority_guard BEFORE INSERT ON workflow_phase_coverage_authority
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id
    OR (phase_id = NEW.phase_id AND event_id = NEW.event_id))
OR EXISTS (SELECT 1 FROM workflow_phase_coverage_receipts WHERE phase_id = NEW.phase_id AND event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_phase_audit WHERE phase_id = NEW.phase_id AND event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_phase_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_review_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_integration_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_hold_authority WHERE grant_id = NEW.grant_id)
OR EXISTS (SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = NEW.grant_id)
OR NOT EXISTS (
    SELECT 1 FROM workflow_phases phase JOIN grants grant ON grant.id = NEW.grant_id
    WHERE phase.id = NEW.phase_id AND phase.path = NEW.phase_path
      AND grant.tree = 'task' AND grant.branch = phase.path AND grant.actions IN (32, 33)
      AND grant.delegable = 0 AND grant.parent_id IS NOT NULL AND grant.revoked_at IS NULL
      AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = grant.recipient)
)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage designation requires an exact independent live phase leaf');
END;

CREATE TRIGGER workflow_phase_coverage_authority_no_update BEFORE UPDATE ON workflow_phase_coverage_authority
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage designation is immutable');
END;

CREATE TRIGGER workflow_phase_coverage_authority_no_delete BEFORE DELETE ON workflow_phase_coverage_authority
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage designation is immutable');
END;

CREATE TRIGGER workflow_phase_coverage_receipts_guard BEFORE INSERT ON workflow_phase_coverage_receipts
BEGIN
    SELECT CASE WHEN NOT json_valid(NEW.children_json) THEN RAISE(ABORT, 'workflow phase coverage needs a canonical child manifest') END;
    SELECT CASE WHEN json_type(NEW.children_json) <> 'array' OR json_array_length(NEW.children_json) NOT BETWEEN 1 AND 32
        OR length(CAST(NEW.children_json AS BLOB)) > 32768
        THEN RAISE(ABORT, 'workflow phase coverage requires 1 to 32 declared children') END;
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM json_each(NEW.children_json) child
        WHERE CASE WHEN child.type = 'object' THEN
            json_type(child.value, '$.attempt') IS NOT 'integer'
            OR json_type(child.value, '$.work_revision') IS NOT 'integer'
            OR json_type(child.value, '$.task_id') IS NOT 'text'
            OR json_type(child.value, '$.integration_event') IS NOT 'text'
            OR json_type(child.value, '$.closeout_event') IS NOT 'text'
        ELSE 1 END
    ) THEN RAISE(ABORT, 'workflow phase coverage requires exact typed child evidence') END;

    -- Reconstruct the deterministic representation, including order, field
    -- names, and integer encoding. The same child set cannot be stored twice
    -- at an epoch by supplying a different digest or JSON representation.
    SELECT CASE WHEN NEW.children_json IS NOT (
        SELECT json_group_array(json(canonical)) FROM (
            SELECT json_object(
                'attempt', json_extract(child.value, '$.attempt'),
                'closeout_event', json_extract(child.value, '$.closeout_event'),
                'integration_event', json_extract(child.value, '$.integration_event'),
                'task_id', json_extract(child.value, '$.task_id'),
                'work_revision', json_extract(child.value, '$.work_revision')
            ) AS canonical
            FROM json_each(NEW.children_json) child
            ORDER BY json_extract(child.value, '$.task_id') COLLATE BINARY
        )
    ) OR (
        SELECT COUNT(DISTINCT json_extract(value, '$.task_id')) FROM json_each(NEW.children_json)
    ) <> json_array_length(NEW.children_json)
    THEN RAISE(ABORT, 'workflow phase coverage requires canonical sorted unique child evidence') END;

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM workflow_phase_coverage_receipts
        WHERE phase_id = NEW.phase_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
    ) THEN RAISE(ABORT, 'workflow phase coverage idempotency key already recorded') END;

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM workflow_phase_coverage_receipts WHERE phase_id = NEW.phase_id AND event_id = NEW.event_id
    ) OR EXISTS (
        SELECT 1 FROM workflow_phase_coverage_authority WHERE phase_id = NEW.phase_id AND event_id = NEW.event_id
    ) OR EXISTS (
        SELECT 1 FROM workflow_phase_audit WHERE phase_id = NEW.phase_id AND event_id = NEW.event_id
    ) THEN RAISE(ABORT, 'workflow phase coverage event already recorded') END;

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM workflow_phase_coverage_receipts
        WHERE phase_id = NEW.phase_id AND epoch = NEW.epoch AND children_json = NEW.children_json
    ) THEN RAISE(ABORT, 'workflow phase coverage child set already recorded at this epoch') END;

    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM workflow_current_phase_coverage_scope scope
        JOIN workflow_phase_coverage_designated_grants leaf ON leaf.phase_id = scope.phase_id AND leaf.path = scope.path
        WHERE scope.phase_id = NEW.phase_id AND scope.path = NEW.phase_path
          AND scope.accepted_at IS NOT NULL AND scope.accepted_at <= NEW.recorded_at AND scope.accepted_by = NEW.phase_accepted_by
          AND scope.phase_revision = NEW.phase_revision AND scope.epoch = NEW.epoch AND scope.stage = 'review_approved'
          AND leaf.grant_id = NEW.grant_id AND leaf.actor = NEW.actor AND leaf.recorded_at <= NEW.recorded_at
          AND (leaf.grant_expires_at IS NULL OR NEW.recorded_at / 1000000 < leaf.grant_expires_at)
    ) OR EXISTS (
        SELECT 1 FROM workflow_phase_coverage_phase_participants WHERE phase_id = NEW.phase_id AND actor = NEW.actor
    ) THEN RAISE(ABORT, 'workflow phase coverage requires the current review epoch and independent phase authority') END;

    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM json_each(NEW.children_json) child
        WHERE NOT EXISTS (
            SELECT 1 FROM workflow_phase_coverage_terminal_chain proof
            WHERE proof.phase_id = NEW.phase_id AND proof.task_id = json_extract(child.value, '$.task_id')
              AND proof.attempt = json_extract(child.value, '$.attempt')
              AND proof.work_revision = json_extract(child.value, '$.work_revision')
              AND proof.integration_event = json_extract(child.value, '$.integration_event')
              AND proof.closeout_event = json_extract(child.value, '$.closeout_event')
              AND proof.closeout_recorded_at <= NEW.recorded_at
              AND NEW.actor NOT IN (proof.acceptance_actor, proof.enrollment_issuer, proof.intake_actor, proof.builder,
                                    proof.dispatcher, proof.ontology_actor, proof.technical_actor, proof.maintainer,
                                    proof.claimant, proof.integrator, proof.closer)
              AND NOT EXISTS (
                  SELECT 1 FROM workflow_changed_head_prior_participants prior
                  WHERE prior.task_id = proof.task_id AND prior.invalidated_attempt < proof.attempt AND prior.actor = NEW.actor
              )
        )
    ) THEN RAISE(ABORT, 'workflow phase coverage requires exact independently closed owned children') END;
END;

CREATE TRIGGER workflow_phase_coverage_children_guard BEFORE INSERT ON workflow_phase_coverage_children
WHEN EXISTS (
    SELECT 1 FROM workflow_phase_coverage_children WHERE phase_id = NEW.phase_id AND receipt_event = NEW.receipt_event
      AND (position = NEW.position OR task_id = NEW.task_id)
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_phase_coverage_receipts header
    JOIN json_each(header.children_json) child ON child.key = NEW.position
    JOIN workflow_phase_coverage_terminal_children proof ON proof.phase_id = header.phase_id
        AND proof.task_id = json_extract(child.value, '$.task_id')
        AND proof.attempt = json_extract(child.value, '$.attempt')
        AND proof.work_revision = json_extract(child.value, '$.work_revision')
        AND proof.integration_event = json_extract(child.value, '$.integration_event')
        AND proof.closeout_event = json_extract(child.value, '$.closeout_event')
    WHERE header.phase_id = NEW.phase_id AND header.event_id = NEW.receipt_event
      AND proof.task_id = NEW.task_id AND proof.attempt = NEW.attempt
      AND proof.digest = NEW.digest AND proof.work_revision = NEW.work_revision
      AND proof.integration_event = NEW.integration_event AND proof.closeout_event = NEW.closeout_event
      AND proof.repository_id = NEW.repository_id AND proof.target_ref = NEW.target_ref AND proof.merge_commit = NEW.merge_commit
)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage child requires its exact immutable header and terminal proof');
END;

CREATE TRIGGER workflow_phase_coverage_receipts_apply AFTER INSERT ON workflow_phase_coverage_receipts
BEGIN
    INSERT INTO workflow_phase_coverage_children
        (phase_id, receipt_event, position, task_id, attempt, digest, work_revision, integration_event, closeout_event,
         repository_id, target_ref, merge_commit)
    SELECT NEW.phase_id, NEW.event_id, child.key, proof.task_id, proof.attempt, proof.digest, proof.work_revision,
           proof.integration_event, proof.closeout_event, proof.repository_id, proof.target_ref, proof.merge_commit
    FROM json_each(NEW.children_json) child
    JOIN workflow_phase_coverage_terminal_children proof ON proof.phase_id = NEW.phase_id
        AND proof.task_id = json_extract(child.value, '$.task_id')
        AND proof.attempt = json_extract(child.value, '$.attempt')
        AND proof.work_revision = json_extract(child.value, '$.work_revision')
        AND proof.integration_event = json_extract(child.value, '$.integration_event')
        AND proof.closeout_event = json_extract(child.value, '$.closeout_event');
    SELECT CASE WHEN changes() <> json_array_length(NEW.children_json)
        THEN RAISE(ABORT, 'workflow phase coverage did not record every normalized child') END;
END;

CREATE TRIGGER workflow_phase_coverage_receipts_no_update BEFORE UPDATE ON workflow_phase_coverage_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage receipt is immutable');
END;

CREATE TRIGGER workflow_phase_coverage_receipts_no_delete BEFORE DELETE ON workflow_phase_coverage_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage receipt is immutable');
END;

CREATE TRIGGER workflow_phase_coverage_children_no_update BEFORE UPDATE ON workflow_phase_coverage_children
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage child is immutable');
END;

CREATE TRIGGER workflow_phase_coverage_children_no_delete BEFORE DELETE ON workflow_phase_coverage_children
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage child is immutable');
END;

CREATE TRIGGER workflow_phase_audit_phase_coverage_guard BEFORE INSERT ON workflow_phase_audit
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE phase_id = NEW.phase_id AND event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_phase_coverage_receipts WHERE phase_id = NEW.phase_id AND event_id = NEW.event_id)
OR (
    EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE phase_id = NEW.phase_id)
    AND EXISTS (
        SELECT 1 FROM workflow_phase_audit WHERE phase_id = NEW.phase_id AND event_id = NEW.event_id AND action = NEW.action
    )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage reserves the event and preserves recorded phase audit evidence');
END;

-- Earlier phase actor evidence becomes a coverage independence input from
-- the first immutable designation. Ordinary fresh phase audit appends remain available.
CREATE TRIGGER workflow_phase_audit_phase_coverage_no_update BEFORE UPDATE ON workflow_phase_audit
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE phase_id IN (OLD.phase_id, NEW.phase_id))
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage audit evidence is immutable');
END;

CREATE TRIGGER workflow_phase_audit_phase_coverage_no_delete BEFORE DELETE ON workflow_phase_audit
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE phase_id = OLD.phase_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage audit evidence is immutable');
END;

CREATE TRIGGER workflow_phase_authority_phase_coverage_guard
BEFORE INSERT ON workflow_phase_authority
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage leaf cannot designate another workflow authority');
END;

CREATE TRIGGER workflow_phase_authority_phase_coverage_update_guard
BEFORE UPDATE OF grant_id ON workflow_phase_authority
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage leaf cannot designate another workflow authority');
END;

CREATE TRIGGER workflow_review_authority_phase_coverage_guard
BEFORE INSERT ON workflow_review_authority
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage leaf cannot designate another workflow authority');
END;

CREATE TRIGGER workflow_review_authority_phase_coverage_update_guard
BEFORE UPDATE OF grant_id ON workflow_review_authority
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage leaf cannot designate another workflow authority');
END;

CREATE TRIGGER workflow_integration_authority_phase_coverage_guard
BEFORE INSERT ON workflow_integration_authority
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage leaf cannot designate another workflow authority');
END;

CREATE TRIGGER workflow_hold_authority_phase_coverage_guard
BEFORE INSERT ON workflow_hold_authority
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage leaf cannot designate another workflow authority');
END;

CREATE TRIGGER workflow_task_authorization_authority_phase_coverage_guard
BEFORE INSERT ON workflow_task_authorization_authority
WHEN EXISTS (SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow phase coverage leaf cannot designate another workflow authority');
END;
