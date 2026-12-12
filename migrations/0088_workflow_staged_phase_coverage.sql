-- Only an accepted owning phase frozen at pin time can attest a staged
-- child. Preserve the already recorded phase of phased-coordinator pins.
CREATE TABLE workflow_staged_phase_coverage_owners (
    task_id TEXT NOT NULL PRIMARY KEY REFERENCES task_workflow_pins(task_id),
    phase_id TEXT NOT NULL REFERENCES workflow_phases(id)
) STRICT, WITHOUT ROWID;

INSERT INTO workflow_staged_phase_coverage_owners
SELECT task_id, phase_id FROM workflow_phased_coordinator_owners;

CREATE TRIGGER workflow_staged_phase_coverage_owner_guard
BEFORE INSERT ON workflow_staged_phase_coverage_owners
WHEN NOT EXISTS (
    SELECT 1 FROM workflow_phased_current_owners owner
    JOIN task_workflow_pins pin ON pin.task_id = owner.task_id
    JOIN workflow_working_profiles profile ON profile.digest = pin.digest
    WHERE owner.task_id = NEW.task_id AND owner.phase_id = NEW.phase_id
      AND owner.accepted_by IS NOT NULL
) OR EXISTS (
    SELECT 1 FROM workflow_working_role_events event WHERE event.task_id = NEW.task_id
) OR EXISTS (
    SELECT 1 FROM workflow_transition_receipts event WHERE event.task_id = NEW.task_id
)
BEGIN SELECT RAISE(ABORT, 'staged phase coverage requires the accepted owner at pin time'); END;

CREATE TRIGGER workflow_staged_phase_coverage_pin AFTER INSERT ON task_workflow_pins
WHEN EXISTS (SELECT 1 FROM workflow_working_profiles WHERE digest = NEW.digest)
  AND NOT EXISTS (SELECT 1 FROM workflow_working_role_events WHERE task_id = NEW.task_id)
  AND NOT EXISTS (SELECT 1 FROM workflow_transition_receipts WHERE task_id = NEW.task_id)
BEGIN
    INSERT INTO workflow_staged_phase_coverage_owners
    SELECT task_id, phase_id FROM workflow_phased_current_owners
    WHERE task_id = NEW.task_id AND accepted_by IS NOT NULL;
END;

CREATE TRIGGER workflow_staged_phase_coverage_owner_no_update
BEFORE UPDATE ON workflow_staged_phase_coverage_owners
BEGIN SELECT RAISE(ABORT, 'staged phase coverage ownership is immutable'); END;

CREATE TRIGGER workflow_staged_phase_coverage_owner_no_delete
BEFORE DELETE ON workflow_staged_phase_coverage_owners
BEGIN SELECT RAISE(ABORT, 'staged phase coverage ownership is immutable'); END;

-- The staged endpoints use attempt 1 on the working ledger, including
-- rework. The immutable event identities and work revision distinguish rounds.
CREATE VIEW workflow_staged_phase_coverage_terminal_children AS
SELECT owner.phase_id, node.id AS task_id, node.path, 1 AS attempt, finished.digest, finished.work_revision,
       integrated.event_id AS integration_event, finished.event_id AS closeout_event,
       json_extract(closeout.integration_target, '$.repository_id') AS repository_id,
       json_extract(closeout.integration_target, '$.ref') AS target_ref,
       closeout.merge_commit, finished.recorded_at AS closeout_recorded_at
FROM workflow_staged_phase_coverage_owners owner
JOIN workflow_working_closeout_completion witness ON witness.task_id = owner.task_id
JOIN workflow_working_closeouts closeout ON closeout.task_id = witness.task_id AND closeout.event_id = witness.event_id
JOIN workflow_working_role_events finished ON finished.task_id = closeout.task_id AND finished.event_id = closeout.event_id
JOIN nodes node ON node.id = finished.task_id AND node.task_open = 0
JOIN task_state completion ON completion.task_id = node.id AND completion.completed_at = witness.completed_at
JOIN workflow_working_integration_proofs proof ON proof.task_id = finished.task_id
    AND proof.event_id = closeout.integration_event_id AND proof.approval_digest = closeout.approval_digest
    AND proof.lease_event_id = closeout.lease_event_id
    AND json_extract(proof.proof, '$.merge_commit') = closeout.merge_commit
    AND json_extract(proof.proof, '$.head') = closeout.reviewed_head
JOIN workflow_working_role_events integrated ON integrated.task_id = proof.task_id AND integrated.event_id = proof.event_id
    AND integrated.digest = finished.digest AND integrated.work_revision = finished.work_revision
    AND integrated.transition = 'https://tixology.dev/workflows/reviewed-build#integrate-transition'
JOIN workflow_working_role_leases lease ON lease.task_id = integrated.task_id AND lease.event_id = proof.lease_event_id
    AND lease.holder = integrated.actor AND lease.role = integrated.lease_role
    AND lease.generation = integrated.lease_generation AND lease.generation = closeout.lease_generation
JOIN workflow_working_integration_authorizations authorized ON authorized.task_id = integrated.task_id
    AND authorized.event_id = proof.authorization_event_id AND authorized.approval_digest = proof.approval_digest
    AND authorized.work_revision = integrated.work_revision AND authorized.artifact_event_id = integrated.artifact_event_id
    AND json(json_extract(authorized.receipt, '$.integration_target')) = json(closeout.integration_target)
JOIN workflow_working_artifacts artifact ON artifact.task_id = authorized.task_id
    AND artifact.event_id = authorized.artifact_event_id AND artifact.work_revision = authorized.work_revision
    AND artifact.head = closeout.reviewed_head
JOIN workflow_working_reviews ontology ON ontology.task_id = artifact.task_id AND ontology.event_id = authorized.ontology_event_id
    AND ontology.artifact_event_id = artifact.event_id AND ontology.work_revision = artifact.work_revision
    AND ontology.role = 'https://tixology.dev/workflows/reviewed-build#ontology-reviewer'
    AND ontology.disposition = 'approve' AND ontology.head = artifact.head AND ontology.sha256 = artifact.sha256
JOIN workflow_working_reviews technical ON technical.task_id = artifact.task_id AND technical.event_id = authorized.technical_event_id
    AND technical.artifact_event_id = artifact.event_id AND technical.work_revision = artifact.work_revision
    AND technical.role = 'https://tixology.dev/workflows/reviewed-build#technical-reviewer'
    AND technical.disposition = 'approve' AND technical.head = artifact.head AND technical.sha256 = artifact.sha256
    AND technical.ontology_event_id = ontology.event_id;

-- Earlier rounds, retried claims and hold controllers also participated
-- in the child's signed workflow and cannot independently attest its result.
CREATE VIEW workflow_staged_phase_coverage_participants AS
SELECT task_id, actor, authority_lineage, grant_id FROM (
    SELECT task_id, actor, authority_lineage, authority_grant AS grant_id FROM workflow_transition_receipts
    UNION ALL
    SELECT task_id, actor, authority_lineage, grant_id FROM workflow_working_role_events
    UNION ALL
    SELECT task_id, holder, NULL, grant_id FROM workflow_working_role_leases
    UNION ALL
    SELECT task_id, actor, authority_lineage, grant_id FROM workflow_working_integration_authorizations
    UNION ALL
    SELECT task_id, actor, authority_lineage, grant_id FROM workflow_working_task_approval_decisions
)
UNION ALL
SELECT task_id, actor, authority_lineage, grant_id FROM (
    SELECT task_id, actor, authority_lineage, grant_id FROM workflow_working_integration_hold_observations
    UNION ALL
    SELECT task_id, actor, authority_lineage, grant_id FROM workflow_working_integrator_observations
    UNION ALL
    SELECT task_id, enrollment_issuer, NULL, NULL FROM task_workflow_pins WHERE enrollment_issuer IS NOT NULL
    UNION ALL
    SELECT id, accepted_by, NULL, NULL FROM nodes WHERE accepted_by IS NOT NULL
    UNION ALL
    SELECT task_id, trigger_actor, NULL, NULL FROM workflow_working_unconfirmed_holds
)
UNION ALL
SELECT approval.result_task_id, participant.value,
       CASE WHEN participant.key = 1 THEN approval.authority_lineage END,
       CASE WHEN participant.key = 1 THEN approval.grant_id END
FROM workflow_staged_follow_up_approvals approval
JOIN json_each(json_array(approval.proposer, approval.reviewer, approval.enrollment_issuer)) participant
UNION ALL
SELECT selection.task_id, participant.value,
       CASE WHEN participant.key = 0 THEN selection.workflow_lineage END,
       CASE WHEN participant.key = 0 THEN selection.workflow_grant_id END
FROM workflow_staged_suggestion_selections selection
JOIN json_each(json_array(selection.reviewer, selection.enrollment_issuer)) participant;

CREATE TABLE workflow_phase_coverage_staged_children (
    phase_id TEXT NOT NULL,
    receipt_event TEXT NOT NULL,
    position INTEGER NOT NULL CHECK (position BETWEEN 0 AND 31),
    task_id TEXT NOT NULL REFERENCES workflow_staged_phase_coverage_owners(task_id),
    attempt INTEGER NOT NULL CHECK (attempt = 1),
    digest TEXT NOT NULL REFERENCES workflow_working_profiles(digest),
    work_revision INTEGER NOT NULL,
    integration_event TEXT NOT NULL REFERENCES workflow_working_integration_proofs(event_id),
    closeout_event TEXT NOT NULL REFERENCES workflow_working_closeouts(event_id),
    repository_id TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    merge_commit TEXT NOT NULL,
    PRIMARY KEY (phase_id, receipt_event, position),
    UNIQUE (phase_id, receipt_event, task_id),
    FOREIGN KEY (phase_id, receipt_event) REFERENCES workflow_phase_coverage_receipts(phase_id, event_id),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision)
) STRICT, WITHOUT ROWID;

CREATE VIEW workflow_phase_coverage_all_children AS
SELECT phase_id, receipt_event, position, task_id, attempt, digest, work_revision,
       integration_event, closeout_event, repository_id, target_ref, merge_commit
FROM workflow_phase_coverage_children
UNION ALL
SELECT phase_id, receipt_event, position, task_id, attempt, digest, work_revision,
       integration_event, closeout_event, repository_id, target_ref, merge_commit
FROM workflow_phase_coverage_staged_children;

CREATE TRIGGER workflow_phase_coverage_staged_children_no_update
BEFORE UPDATE ON workflow_phase_coverage_staged_children
BEGIN SELECT RAISE(ABORT, 'workflow phase coverage child is immutable'); END;

CREATE TRIGGER workflow_phase_coverage_staged_children_no_delete
BEFORE DELETE ON workflow_phase_coverage_staged_children
BEGIN SELECT RAISE(ABORT, 'workflow phase coverage child is immutable'); END;

CREATE TRIGGER workflow_phase_coverage_staged_children_guard BEFORE INSERT ON workflow_phase_coverage_staged_children
WHEN EXISTS (
    SELECT 1 FROM workflow_phase_coverage_all_children WHERE phase_id = NEW.phase_id AND receipt_event = NEW.receipt_event
      AND (position = NEW.position OR task_id = NEW.task_id)
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_phase_coverage_receipts header
    JOIN json_each(header.children_json) child ON child.key = NEW.position
    JOIN workflow_staged_phase_coverage_terminal_children proof ON proof.phase_id = header.phase_id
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

DROP TRIGGER workflow_phase_coverage_receipts_guard;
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
        ) AND NOT EXISTS (
            SELECT 1 FROM workflow_staged_phase_coverage_terminal_children proof
            WHERE proof.phase_id = NEW.phase_id AND proof.task_id = json_extract(child.value, '$.task_id')
              AND proof.attempt = json_extract(child.value, '$.attempt')
              AND proof.work_revision = json_extract(child.value, '$.work_revision')
              AND proof.integration_event = json_extract(child.value, '$.integration_event')
              AND proof.closeout_event = json_extract(child.value, '$.closeout_event')
              AND proof.closeout_recorded_at <= NEW.recorded_at
              AND NOT EXISTS (
                  SELECT 1 FROM workflow_staged_phase_coverage_participants prior
                  WHERE prior.task_id = proof.task_id AND prior.actor = NEW.actor
              )
        )
    ) THEN RAISE(ABORT, 'workflow phase coverage requires exact independently closed owned children') END;
END;

DROP TRIGGER workflow_phase_coverage_receipts_apply;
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
    INSERT INTO workflow_phase_coverage_staged_children
        (phase_id, receipt_event, position, task_id, attempt, digest, work_revision, integration_event, closeout_event,
         repository_id, target_ref, merge_commit)
    SELECT NEW.phase_id, NEW.event_id, child.key, proof.task_id, proof.attempt, proof.digest, proof.work_revision,
           proof.integration_event, proof.closeout_event, proof.repository_id, proof.target_ref, proof.merge_commit
    FROM json_each(NEW.children_json) child
    JOIN workflow_staged_phase_coverage_terminal_children proof ON proof.phase_id = NEW.phase_id
        AND proof.task_id = json_extract(child.value, '$.task_id')
        AND proof.attempt = json_extract(child.value, '$.attempt')
        AND proof.work_revision = json_extract(child.value, '$.work_revision')
        AND proof.integration_event = json_extract(child.value, '$.integration_event')
        AND proof.closeout_event = json_extract(child.value, '$.closeout_event');
    SELECT CASE WHEN (
        SELECT COUNT(*) FROM workflow_phase_coverage_all_children
        WHERE phase_id = NEW.phase_id AND receipt_event = NEW.event_id
    ) <> json_array_length(NEW.children_json)
        THEN RAISE(ABORT, 'workflow phase coverage did not record every normalized child') END;
END;
