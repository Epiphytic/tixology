-- Explicit technical review holds for the existing disabled profile.
CREATE TABLE workflow_working_technical_review_hold_proofs (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    event_id TEXT NOT NULL UNIQUE,
    target_role TEXT NOT NULL CHECK (target_role = 'https://tixology.dev/workflows/reviewed-build#technical-reviewer'),
    lease_event_id TEXT NOT NULL REFERENCES workflow_working_role_leases(event_id),
    artifact_event_id TEXT NOT NULL,
    ontology_event_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('request', 'ack', 'expire', 'force', 'resume')),
    hold_event_id TEXT REFERENCES workflow_working_technical_review_hold_proofs(event_id),
    resolution_event_id TEXT REFERENCES workflow_working_technical_review_hold_proofs(event_id),
    reason TEXT,
    checkpoint TEXT,
    checkpoint_event_id TEXT REFERENCES workflow_working_technical_review_hold_proofs(event_id),
    FOREIGN KEY (task_id, artifact_event_id) REFERENCES workflow_working_artifacts(task_id, event_id),
    FOREIGN KEY (task_id, ontology_event_id) REFERENCES workflow_working_reviews(task_id, event_id),
    CHECK ((hold_event_id IS NULL) = (action = 'request')),
    CHECK ((resolution_event_id IS NOT NULL) = (action = 'resume')),
    CHECK ((reason IS NOT NULL) = (action IN ('request', 'force'))),
    CHECK (reason IS NULL OR (length(CAST(reason AS BLOB)) BETWEEN 1 AND 1024 AND trim(reason) <> '')),
    CHECK ((checkpoint IS NOT NULL) = (action = 'ack')),
    CHECK (action <> 'ack' OR checkpoint_event_id IS event_id),
    CHECK (checkpoint IS NULL OR (json_valid(checkpoint) AND json_type(checkpoint) = 'object'
        AND json_type(checkpoint, '$.notes') IS 'text' AND json_type(checkpoint, '$.sha256') IS 'text'
        AND length(CAST(json_extract(checkpoint, '$.notes') AS BLOB)) BETWEEN 1 AND 1024
        AND trim(json_extract(checkpoint, '$.notes')) <> ''
        AND length(json_extract(checkpoint, '$.sha256')) = 64
        AND json_extract(checkpoint, '$.sha256') NOT GLOB '*[^0-9a-f]*'))
);

CREATE TRIGGER workflow_working_technical_review_hold_proof_order_guard BEFORE INSERT ON workflow_working_technical_review_hold_proofs
WHEN EXISTS (SELECT 1 FROM workflow_working_technical_review_hold_proofs WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_working_review_hold_proofs WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_working_role_events WHERE event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'working review hold proof must precede its event'); END;

CREATE TRIGGER workflow_working_technical_review_hold_proof_no_update BEFORE UPDATE ON workflow_working_technical_review_hold_proofs
BEGIN SELECT RAISE(ABORT, 'working review hold proof is immutable'); END;

CREATE TRIGGER workflow_working_technical_review_hold_proof_no_delete BEFORE DELETE ON workflow_working_technical_review_hold_proofs
BEGIN SELECT RAISE(ABORT, 'working review hold proof is immutable'); END;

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
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_review_hold_proofs proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
    WHERE proof.action IN ('ack', 'force')
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_technical_review_hold_proofs proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
    WHERE proof.action IN ('ack', 'force')
), first_retirement AS (
    SELECT task_id, role, generation, MIN(retired_at) AS retired_at
    FROM retirements GROUP BY task_id, role, generation
)
SELECT lease.*, first_retirement.retired_at,
       MIN(lease.effective_expires_at, COALESCE(first_retirement.retired_at, lease.effective_expires_at)) AS active_until
FROM workflow_working_effective_leases lease
LEFT JOIN first_retirement USING (task_id, role, generation);

DROP TRIGGER workflow_working_technical_resume_guard;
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

-- Ordinary authority/lease and latest-artifact rules remain enforced by the
-- ledger trigger. Bind each explicit edge to its role, current lease and
-- exact request or resolution here.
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
