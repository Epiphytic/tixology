-- Explicit integration holds have a separate ledger from automatic expiry.
-- No working profile is enrolled by this migration.

CREATE TABLE workflow_working_profile_capabilities (
    digest TEXT NOT NULL REFERENCES workflow_working_profiles(digest),
    capability TEXT NOT NULL CHECK (capability = 'explicit-integration-hold'),
    PRIMARY KEY (digest, capability)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER workflow_working_profile_capability_no_insert
BEFORE INSERT ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_update
BEFORE UPDATE ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_delete
BEFORE DELETE ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

CREATE TABLE workflow_working_integration_hold_observations (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    event_id TEXT NOT NULL UNIQUE,
    resolution_event_id TEXT NOT NULL REFERENCES workflow_working_integration_hold_proofs(event_id),
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL CHECK (json_valid(authority_lineage) AND json_type(authority_lineage) = 'array'),
    request_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    observed_at INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('open', 'merged', 'changed')),
    evidence TEXT NOT NULL CHECK (json_valid(evidence) AND json_type(evidence) = 'object'),
    receipt TEXT NOT NULL CHECK (json_valid(receipt) AND json_type(receipt) = 'object'),
    UNIQUE (task_id, actor, request_id),
    CHECK (observed_at <= recorded_at AND observed_at > recorded_at - 300000000)
);

CREATE TABLE workflow_working_integration_hold_proofs (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    event_id TEXT NOT NULL UNIQUE,
    digest TEXT NOT NULL REFERENCES workflow_working_profiles(digest),
    work_revision INTEGER NOT NULL,
    authorization_event_id TEXT NOT NULL,
    approval_digest TEXT NOT NULL,
    lease_event_id TEXT NOT NULL REFERENCES workflow_working_role_leases(event_id),
    action TEXT NOT NULL CHECK (action IN ('request', 'ack', 'force', 'expire', 'resume', 'invalidate')),
    hold_event_id TEXT REFERENCES workflow_working_integration_hold_proofs(event_id),
    resolution_event_id TEXT REFERENCES workflow_working_integration_hold_proofs(event_id),
    observation_event_id TEXT UNIQUE REFERENCES workflow_working_integration_hold_observations(event_id),
    reason TEXT,
    checkpoint TEXT,
    checkpoint_event_id TEXT REFERENCES workflow_working_integration_hold_proofs(event_id),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (task_id, authorization_event_id, approval_digest)
        REFERENCES workflow_working_integration_authorizations(task_id, event_id, approval_digest),
    FOREIGN KEY (task_id, event_id) REFERENCES workflow_working_role_events(task_id, event_id)
        DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (event_id) REFERENCES workflow_handoff_notifications(event_id)
        DEFERRABLE INITIALLY DEFERRED,
    CHECK ((hold_event_id IS NULL) = (action = 'request')),
    CHECK ((resolution_event_id IS NOT NULL) = (action IN ('resume', 'invalidate'))),
    CHECK ((observation_event_id IS NOT NULL) = (action IN ('resume', 'invalidate'))),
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

CREATE INDEX workflow_working_integration_hold_observed_resolution
ON workflow_working_integration_hold_observations(resolution_event_id, recorded_at);

CREATE INDEX workflow_working_integration_hold_proof_authorization
ON workflow_working_integration_hold_proofs(authorization_event_id, action);

CREATE TRIGGER workflow_working_integration_hold_proof_no_update
BEFORE UPDATE ON workflow_working_integration_hold_proofs
BEGIN SELECT RAISE(ABORT, 'explicit integration hold proof is immutable'); END;

CREATE TRIGGER workflow_working_integration_hold_proof_no_delete
BEFORE DELETE ON workflow_working_integration_hold_proofs
BEGIN SELECT RAISE(ABORT, 'explicit integration hold proof is immutable'); END;

CREATE TRIGGER workflow_working_integration_hold_observation_no_update
BEFORE UPDATE ON workflow_working_integration_hold_observations
BEGIN SELECT RAISE(ABORT, 'explicit integration hold observation is immutable'); END;

CREATE TRIGGER workflow_working_integration_hold_observation_no_delete
BEFORE DELETE ON workflow_working_integration_hold_observations
BEGIN SELECT RAISE(ABORT, 'explicit integration hold observation is immutable'); END;

CREATE TRIGGER workflow_working_integration_hold_proof_scope
BEFORE INSERT ON workflow_working_integration_hold_proofs
WHEN EXISTS (SELECT 1 FROM workflow_working_role_events WHERE event_id = NEW.event_id)
OR EXISTS (SELECT 1 FROM workflow_working_integration_hold_proofs WHERE event_id = NEW.event_id)
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN workflow_working_profile_capabilities capability ON capability.digest = pin.digest
        AND capability.capability = 'explicit-integration-hold'
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
    JOIN workflow_working_lease_fences lease ON lease.task_id = pin.task_id AND lease.digest = pin.digest
        AND lease.work_revision = work.effective_revision
    JOIN workflow_working_role_events claim ON claim.task_id = pin.task_id AND claim.event_id = lease.event_id
    JOIN workflow_working_integration_authorizations approval ON approval.task_id = pin.task_id
        AND approval.work_revision = work.effective_revision AND approval.artifact_event_id = claim.artifact_event_id
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest AND work.effective_revision = NEW.work_revision
        AND approval.event_id = NEW.authorization_event_id AND approval.approval_digest = NEW.approval_digest
        AND lease.event_id = NEW.lease_event_id AND lease.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
        AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
        AND lease.generation = (SELECT MAX(generation) FROM workflow_working_role_leases
                                WHERE task_id = NEW.task_id AND role = lease.role)
)
BEGIN SELECT RAISE(ABORT, 'explicit hold proof requires exact qualified integration scope'); END;

CREATE VIEW workflow_working_integration_hold_edges AS
WITH edges(action, name, source, destination, lease_role, lease_rule) AS (
    VALUES
        ('request', 'integrating-hold-request', 'integrating', 'integrating-hold-requested', NULL, 'authority'),
        ('ack', 'integrating-hold-acknowledge', 'integrating-hold-requested', 'integrating-hold-confirmed', 'integrator', 'held'),
        ('force', 'integrating-hold-force', 'integrating-hold-requested', 'integrating-hold-unconfirmed', NULL, 'authority'),
        ('expire', 'integrating-hold-expire', 'integrating-hold-requested', 'integrating-hold-unconfirmed', NULL, 'authority'),
        ('resume', 'integrating-hold-resume-confirmed', 'integrating-hold-confirmed', 'ready-to-push', NULL, 'authority'),
        ('resume', 'integrating-hold-resume-unconfirmed', 'integrating-hold-unconfirmed', 'ready-to-push', NULL, 'authority'),
        ('invalidate', 'invalidate-confirmed-integration-hold-head', 'integrating-hold-confirmed', 'rework-enrollment', NULL, 'authority'),
        ('invalidate', 'invalidate-unconfirmed-integration-hold-head', 'integrating-hold-unconfirmed', 'rework-enrollment', NULL, 'authority')
), namespace(iri) AS (VALUES ('https://tixology.dev/workflows/reviewed-build#'))
SELECT action, iri || name || '-transition' AS transition, iri || source AS from_state,
       iri || destination AS to_state, iri || lease_role AS role, lease_rule, 'latest' AS artifact_rule
FROM edges CROSS JOIN namespace;

-- Read the immutable resolution and its request. The last event and pin are
-- checked when accepting observations or consuming a stored observation.
CREATE VIEW workflow_working_integration_hold_resolutions AS
SELECT settled.*, resolved.sequence, resolved.recorded_at, resolved.to_state,
       approval.artifact_event_id, approval.ontology_event_id, approval.technical_event_id,
       lease.generation, lease.holder, lease.grant_id AS lease_grant_id
FROM workflow_working_integration_hold_proofs settled
JOIN workflow_working_role_events resolved USING (task_id, event_id)
JOIN workflow_working_integration_authorizations approval ON approval.event_id = settled.authorization_event_id
JOIN workflow_working_role_leases lease ON lease.event_id = settled.lease_event_id
WHERE settled.action IN ('ack', 'force', 'expire');

CREATE TRIGGER workflow_working_integration_hold_observation_guard
BEFORE INSERT ON workflow_working_integration_hold_observations
WHEN EXISTS (SELECT 1 FROM workflow_working_request_keys WHERE event_id = NEW.event_id
             OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts WHERE task_id = NEW.task_id
             AND actor = NEW.actor AND idempotency_key = NEW.request_id)
OR EXISTS (SELECT 1 FROM workflow_working_integration_hold_observations
             WHERE resolution_event_id = NEW.resolution_event_id AND observed_at > NEW.recorded_at - 300000000)
OR NOT EXISTS (
    SELECT 1 FROM workflow_working_integration_hold_resolutions held
    JOIN task_workflow_pins pin ON pin.task_id = held.task_id AND pin.digest = held.digest AND pin.state = held.to_state
    JOIN workflow_working_profile_capabilities capability ON capability.digest = pin.digest
        AND capability.capability = 'explicit-integration-hold'
    JOIN task_work_state work ON work.task_id = held.task_id AND work.effective_revision = held.work_revision
        AND work.pending_revision IS NULL
    JOIN nodes node ON node.id = held.task_id AND node.task_open = 1
    JOIN workflow_working_integration_authorizations approval ON approval.event_id = held.authorization_event_id
    JOIN workflow_working_integration_authority assigned ON assigned.task_id = held.task_id
        AND assigned.grant_id = NEW.grant_id AND assigned.kind = 'maintainer'
        AND assigned.recorded_at <= NEW.recorded_at
    JOIN grants observer ON observer.id = assigned.grant_id AND observer.recipient = NEW.actor
        AND observer.branch = node.path AND observer.tree = 'task' AND observer.actions IN (32, 33)
        AND observer.revoked_at IS NULL
        AND (observer.expires_at IS NULL OR NEW.recorded_at / 1000000 < observer.expires_at)
    JOIN workflow_working_reviews ontology ON ontology.task_id = held.task_id AND ontology.event_id = held.ontology_event_id
    JOIN workflow_working_reviews technical ON technical.task_id = held.task_id AND technical.event_id = held.technical_event_id
    JOIN workflow_working_artifacts artifact ON artifact.task_id = held.task_id AND artifact.event_id = held.artifact_event_id
    WHERE held.task_id = NEW.task_id AND held.event_id = NEW.resolution_event_id
        AND held.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
        AND NEW.observed_at >= held.recorded_at
        AND json_extract(NEW.authority_lineage, '$[0].id') = NEW.grant_id
        AND json_extract(NEW.authority_lineage, '$[0].recipient') = NEW.actor
        AND NEW.actor NOT IN (held.holder, artifact.actor, ontology.actor, technical.actor)
        AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases prior WHERE prior.task_id = held.task_id
                        AND prior.holder = NEW.actor AND prior.role IN (
                            'https://tixology.dev/workflows/reviewed-build#builder',
                            'https://tixology.dev/workflows/reviewed-build#integrator'))
        AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
        AND (NEW.kind = 'changed' OR EXISTS (
            SELECT 1 FROM workflow_working_live_integration_authorizations live
            JOIN grants maintainer ON maintainer.id = live.grant_id
            WHERE live.event_id = approval.event_id
            AND (maintainer.expires_at IS NULL OR NEW.recorded_at / 1000000 < maintainer.expires_at)
        ))
        AND CASE NEW.kind WHEN 'merged' THEN
            json_extract(NEW.evidence, '$.kind') = 'merged'
            AND json_type(NEW.evidence, '$.draft') = 'false'
            AND json_extract(NEW.evidence, '$.proof.head') = json_extract(approval.receipt, '$.pull_request.head')
            AND json_extract(NEW.evidence, '$.proof.first_parent') = json_extract(approval.receipt, '$.pull_request.base')
            AND json_extract(NEW.evidence, '$.proof.pull_request_id') = json_extract(approval.receipt, '$.pull_request.id')
            AND json_extract(NEW.evidence, '$.proof.pull_request_number') = json_extract(approval.receipt, '$.pull_request.number')
            AND json_extract(NEW.evidence, '$.proof.base_repository_id') = json_extract(approval.receipt, '$.pull_request.base_repository_id')
            AND json_extract(NEW.evidence, '$.proof.head_repository_id') = json_extract(approval.receipt, '$.pull_request.head_repository_id')
            AND json_extract(NEW.evidence, '$.proof.target_ref') = json_extract(approval.receipt, '$.pull_request.target_ref')
            AND json_extract(NEW.evidence, '$.proof.merge_parent_count') = 1
            AND json_type(NEW.evidence, '$.proof.second_parent') IS NULL
            AND json_type(NEW.evidence, '$.proof.target_contains_merge') = 'true'
            AND json_extract(NEW.evidence, '$.proof.verification') = 'githubSingleParentReviewedTreeAttestation'
            AND json_extract(NEW.evidence, '$.proof.merge_tree') = json_extract(NEW.evidence, '$.proof.reviewed_head_tree')
            AND json_type(NEW.evidence, '$.proof.reported_merged_at') = 'integer'
            AND json_extract(NEW.evidence, '$.proof.reported_merged_at') * 1000000 <= NEW.observed_at
            AND json_extract(NEW.evidence, '$.proof.reported_merged_at') * 1000000 > approval.recorded_at
        ELSE
            json_extract(NEW.evidence, '$.kind') = 'open'
            AND json_extract(NEW.evidence, '$.pull_request.state') = 'open'
            AND json_type(NEW.evidence, '$.pull_request.merged') = 'false'
            AND json_type(NEW.evidence, '$.pull_request.draft') = 'false'
            AND json_extract(NEW.evidence, '$.pull_request.id') = json_extract(approval.receipt, '$.pull_request.id')
            AND json_extract(NEW.evidence, '$.pull_request.number') = json_extract(approval.receipt, '$.pull_request.number')
            AND json_extract(NEW.evidence, '$.pull_request.base_repository_id') = json_extract(approval.receipt, '$.pull_request.base_repository_id')
            AND json_extract(NEW.evidence, '$.pull_request.head_repository_id') = json_extract(approval.receipt, '$.pull_request.head_repository_id')
            AND json_extract(NEW.evidence, '$.pull_request.target_ref') = json_extract(approval.receipt, '$.pull_request.target_ref')
            AND json_extract(NEW.evidence, '$.pull_request.base') = json_extract(approval.receipt, '$.pull_request.base')
            AND length(json_extract(NEW.evidence, '$.pull_request.head')) = 40
            AND json_extract(NEW.evidence, '$.pull_request.head') NOT GLOB '*[^0-9a-f]*'
            AND json_extract(NEW.evidence, '$.pull_request.head') <> '0000000000000000000000000000000000000000'
            AND (json_extract(NEW.evidence, '$.pull_request.head') =
                 json_extract(approval.receipt, '$.pull_request.head')) = (NEW.kind = 'open')
        END
)
BEGIN SELECT RAISE(ABORT, 'explicit integration observation requires exact held scope and provider evidence'); END;

CREATE VIEW workflow_working_explicit_pinned_merges AS
SELECT held.task_id, held.authorization_event_id, json_extract(observed.evidence, '$.proof') AS proof
FROM workflow_working_integration_hold_observations observed
JOIN workflow_working_integration_hold_resolutions held ON held.event_id = observed.resolution_event_id
WHERE observed.kind = 'merged';

-- Both observation ledgers can pin a merge for the same authorization.
CREATE VIEW workflow_working_pinned_integration_merges AS
SELECT task_id, authorization_event_id, proof FROM workflow_working_explicit_pinned_merges
UNION ALL
SELECT task_id, authorization_event_id, json_extract(evidence, '$.proof')
FROM workflow_working_integrator_observations WHERE json_extract(evidence, '$.kind') = 'merged';

CREATE TRIGGER workflow_working_explicit_pinned_merge_observation_guard
BEFORE INSERT ON workflow_working_integration_hold_observations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_hold_resolutions held
    JOIN workflow_working_pinned_integration_merges pinned ON pinned.task_id = held.task_id
        AND pinned.authorization_event_id = held.authorization_event_id
    WHERE held.task_id = NEW.task_id AND held.event_id = NEW.resolution_event_id
        AND (NEW.kind <> 'merged' OR pinned.proof IS NOT json_extract(NEW.evidence, '$.proof'))
)
BEGIN SELECT RAISE(ABORT, 'explicit integration observation conflicts with pinned merge'); END;

CREATE TRIGGER workflow_working_explicit_pinned_merge_proof_guard
BEFORE INSERT ON workflow_working_integration_proofs
WHEN EXISTS (SELECT 1 FROM workflow_working_explicit_pinned_merges
             WHERE authorization_event_id = NEW.authorization_event_id AND proof IS NOT json(NEW.proof))
BEGIN SELECT RAISE(ABORT, 'explicit integration reconciliation requires the pinned merge proof'); END;

CREATE TRIGGER workflow_working_explicit_pinned_merge_invalidation_guard
BEFORE INSERT ON workflow_working_integration_invalidations
WHEN EXISTS (SELECT 1 FROM workflow_working_explicit_pinned_merges
             WHERE authorization_event_id = NEW.authorization_event_id)
BEGIN SELECT RAISE(ABORT, 'explicit hold cannot invalidate an observed merge'); END;

CREATE TRIGGER workflow_working_explicit_held_pinned_merge_invalidation_guard
BEFORE INSERT ON workflow_working_integration_hold_proofs
WHEN NEW.action = 'invalidate' AND EXISTS (
    SELECT 1 FROM workflow_working_pinned_integration_merges
    WHERE task_id = NEW.task_id AND authorization_event_id = NEW.authorization_event_id
)
BEGIN SELECT RAISE(ABORT, 'explicit hold cannot invalidate an observed merge'); END;

CREATE TRIGGER workflow_working_integration_hold_event_guard
BEFORE INSERT ON workflow_working_role_events
BEGIN
    SELECT RAISE(ABORT, 'explicit integration hold requires the exact proof and event')
    WHERE (EXISTS (SELECT 1 FROM workflow_working_integration_hold_edges edge
                   WHERE edge.transition = NEW.transition AND edge.transition NOT LIKE '%resume-unconfirmed-transition')
           OR EXISTS (SELECT 1 FROM workflow_working_integration_hold_proofs WHERE event_id = NEW.event_id))
      AND NOT EXISTS (
        SELECT 1 FROM workflow_working_integration_hold_proofs proof
        JOIN task_workflow_pins pin ON pin.task_id = proof.task_id AND pin.digest = proof.digest
            AND pin.state = NEW.from_state
        JOIN workflow_working_profile_capabilities capability ON capability.digest = pin.digest
            AND capability.capability = 'explicit-integration-hold'
        JOIN workflow_working_integration_hold_edges edge ON edge.action = proof.action
             AND edge.transition = NEW.transition AND edge.from_state = NEW.from_state AND edge.to_state = NEW.to_state
             AND edge.role IS NEW.lease_role
        JOIN workflow_working_integration_authorizations approval ON approval.event_id = proof.authorization_event_id
        JOIN workflow_working_lease_fences lease ON lease.event_id = proof.lease_event_id
        JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
        JOIN nodes node ON node.id = proof.task_id
        JOIN grants actor ON actor.id = NEW.grant_id AND actor.recipient = NEW.actor AND actor.revoked_at IS NULL
             AND (actor.expires_at IS NULL OR NEW.recorded_at / 1000000 < actor.expires_at)
        JOIN workflow_working_artifacts artifact ON artifact.task_id = proof.task_id AND artifact.event_id = approval.artifact_event_id
        JOIN workflow_working_reviews ontology ON ontology.task_id = proof.task_id AND ontology.event_id = approval.ontology_event_id
        JOIN workflow_working_reviews technical ON technical.task_id = proof.task_id AND technical.event_id = approval.technical_event_id
        LEFT JOIN workflow_working_integration_hold_proofs opened ON opened.event_id = proof.hold_event_id
             AND opened.task_id = proof.task_id AND opened.action = 'request'
             AND opened.authorization_event_id = proof.authorization_event_id AND opened.lease_event_id = proof.lease_event_id
        LEFT JOIN workflow_working_role_events pending ON pending.task_id = proof.task_id AND pending.event_id = opened.event_id
        LEFT JOIN workflow_working_integration_hold_resolutions held ON held.event_id = proof.resolution_event_id
             AND held.task_id = proof.task_id AND held.hold_event_id = opened.event_id
        LEFT JOIN workflow_working_integration_hold_observations observation ON observation.event_id = proof.observation_event_id
             AND observation.resolution_event_id = held.event_id AND observation.task_id = proof.task_id
        WHERE proof.event_id = NEW.event_id AND proof.task_id = NEW.task_id
            AND proof.digest = NEW.digest AND proof.work_revision = NEW.work_revision
            AND NEW.artifact_event_id = approval.artifact_event_id
            AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
            AND (proof.action = 'ack' OR (
                actor.branch = node.path AND actor.tree = 'task' AND actor.actions IN (32, 33)
                AND actor.delegable = 0 AND actor.parent_id IS NOT NULL
                AND NEW.actor NOT IN (lease.holder, artifact.actor, ontology.actor, technical.actor)
                AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases previous
                                WHERE previous.task_id = proof.task_id AND previous.role = lease.role
                                    AND previous.holder = NEW.actor)))
            AND (proof.action NOT IN ('request', 'resume') OR EXISTS (
                SELECT 1 FROM workflow_working_live_integration_authorizations live
                JOIN grants maintainer ON maintainer.id = live.grant_id
                WHERE live.event_id = approval.event_id
                    AND (maintainer.expires_at IS NULL OR NEW.recorded_at / 1000000 < maintainer.expires_at)))
            AND (proof.action IN ('ack', 'invalidate') OR (
                NEW.actor <> approval.actor AND EXISTS (
                    SELECT 1 FROM workflow_hold_authority designated WHERE designated.task_id = proof.task_id
                        AND designated.grant_id = NEW.grant_id AND designated.recorded_at <= NEW.recorded_at)))
            AND CASE proof.action
                WHEN 'request' THEN claim.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
                WHEN 'ack' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
                    AND NEW.lease_generation = lease.generation AND NEW.actor = lease.holder AND NEW.grant_id = lease.grant_id
                WHEN 'force' THEN pending.sequence = NEW.sequence - 1 AND lease.active_until > NEW.recorded_at
                WHEN 'expire' THEN pending.sequence = NEW.sequence - 1 AND lease.effective_expires_at <= NEW.recorded_at
                ELSE held.sequence = NEW.sequence - 1 AND held.to_state = NEW.from_state
                    AND lease.active_until <= NEW.recorded_at AND observation.recorded_at <= NEW.recorded_at
                    AND observation.observed_at > NEW.recorded_at - 300000000
                    AND EXISTS (
                        SELECT 1 FROM grants observer WHERE observer.id = observation.grant_id
                           AND observer.recipient = observation.actor AND observer.revoked_at IS NULL
                           AND (observer.expires_at IS NULL OR NEW.recorded_at / 1000000 < observer.expires_at)
                           AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = observer.recipient))
                    AND CASE proof.action WHEN 'resume' THEN observation.kind IN ('open', 'merged')
                           AND observation.actor <> NEW.actor
                       ELSE observation.kind = 'changed' AND observation.actor = NEW.actor AND observation.grant_id = NEW.grant_id
                           AND (SELECT COUNT(*) FROM workflow_working_rework_rounds WHERE task_id = NEW.task_id) < 7
                           AND NOT EXISTS (SELECT 1 FROM workflow_working_pinned_integration_merges pinned
                                           WHERE pinned.task_id = proof.task_id
                                               AND pinned.authorization_event_id = proof.authorization_event_id)
                       END
                END
            AND proof.checkpoint_event_id IS (CASE proof.action
                WHEN 'ack' THEN NEW.event_id
                WHEN 'resume' THEN held.checkpoint_event_id
                WHEN 'invalidate' THEN held.checkpoint_event_id
                ELSE (SELECT prior.event_id FROM workflow_working_integration_hold_proofs prior
                      JOIN workflow_working_role_events receipt USING (task_id, event_id)
                      WHERE prior.task_id = proof.task_id AND prior.authorization_event_id = proof.authorization_event_id
                            AND prior.digest = proof.digest AND prior.work_revision = proof.work_revision AND prior.action = 'ack'
                            AND receipt.sequence < NEW.sequence ORDER BY receipt.sequence DESC LIMIT 1)
                END)
      );
END;

CREATE VIEW workflow_working_superseded_integrations AS
SELECT authorization_event_id FROM workflow_working_integration_invalidations
UNION ALL
SELECT proof.authorization_event_id FROM workflow_working_integration_hold_proofs proof
JOIN workflow_working_role_events event USING (task_id, event_id) WHERE proof.action = 'invalidate';

CREATE TRIGGER workflow_working_explicit_hold_claim_key_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
AND EXISTS (
    SELECT 1 FROM workflow_working_integration_hold_proofs proof
    JOIN workflow_working_role_events resume USING (task_id, event_id)
    WHERE proof.task_id = NEW.task_id AND proof.work_revision = NEW.work_revision
        AND resume.request_id = NEW.request_id AND proof.action = 'resume'
)
BEGIN SELECT RAISE(ABORT, 'integration claim cannot reuse an explicit hold resume key'); END;


-- Extend the existing projections without rewriting any historic evidence.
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
FROM edges CROSS JOIN namespace
UNION ALL
SELECT transition, from_state, to_state, role, lease_rule, artifact_rule
FROM workflow_working_integration_hold_edges WHERE transition NOT LIKE '%integrating-hold-resume-unconfirmed-transition';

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
), all_retirements AS (
    SELECT * FROM retirements
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_integration_hold_proofs proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
    WHERE proof.action IN ('ack', 'force', 'expire')
), first_retirement AS (
    SELECT task_id, role, generation, MIN(retired_at) AS retired_at
    FROM all_retirements GROUP BY task_id, role, generation
)
SELECT lease.*, first_retirement.retired_at,
       MIN(lease.effective_expires_at, COALESCE(first_retirement.retired_at, lease.effective_expires_at)) AS active_until
FROM workflow_working_effective_leases lease
LEFT JOIN first_retirement USING (task_id, role, generation);

DROP VIEW workflow_working_request_keys;
CREATE VIEW workflow_working_request_keys AS
SELECT task_id, actor, request_id, event_id FROM workflow_working_role_events
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_role_renewals
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_integration_authorizations
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_integrator_observations
UNION ALL
SELECT task_id, actor, request_id, event_id FROM workflow_working_integration_hold_observations;

-- Restore the later guards in SQL B's order so the established role-event
-- checks retain their relative order when the legacy resume guard is replaced.
DROP TRIGGER workflow_working_technical_review_hold_claim_key_guard;
DROP TRIGGER workflow_working_technical_review_hold_guard;
DROP TRIGGER workflow_working_technical_resume_guard;
DROP TRIGGER workflow_working_review_hold_claim_key_guard;
DROP TRIGGER workflow_working_review_hold_guard;
DROP TRIGGER workflow_working_ontology_resume_guard;
DROP TRIGGER workflow_working_disabled_approval_guard;
DROP TRIGGER workflow_working_recovered_integrator_terminal_guard;
DROP TRIGGER workflow_working_recovered_integrator_claim_guard;
DROP TRIGGER workflow_working_integrator_resume_event_guard;
CREATE TRIGGER workflow_working_integrator_resume_event_guard
BEFORE INSERT ON workflow_working_role_events
BEGIN
    SELECT RAISE(ABORT, 'working integrator resume evidence requires its exact transition')
    WHERE NEW.transition <> 'https://tixology.dev/workflows/reviewed-build#integrating-hold-resume-unconfirmed-transition'
      AND EXISTS (SELECT 1 FROM workflow_working_integrator_resumes WHERE event_id = NEW.event_id);

    SELECT RAISE(ABORT, 'working integrator resume requires current observation and independent controller')
    WHERE NEW.transition = 'https://tixology.dev/workflows/reviewed-build#integrating-hold-resume-unconfirmed-transition'
      AND NOT EXISTS (SELECT 1 FROM workflow_working_integration_hold_proofs
                      WHERE event_id = NEW.event_id AND action = 'resume')
      AND NOT EXISTS (
          SELECT 1 FROM workflow_working_integrator_resumes resume
          JOIN workflow_working_integrator_observations observed ON observed.event_id = resume.observation_event_id
          JOIN workflow_working_integrator_recovery_holds hold ON hold.task_id = resume.task_id
              AND hold.hold_event_id = observed.hold_event_id
          JOIN workflow_working_live_integration_authorizations approval
              ON approval.event_id = observed.authorization_event_id
          JOIN grants maintainer ON maintainer.id = approval.grant_id
          JOIN workflow_hold_authority designation ON designation.task_id = resume.task_id
              AND designation.grant_id = NEW.grant_id AND designation.recorded_at <= NEW.recorded_at
          JOIN grants controller ON controller.id = designation.grant_id AND controller.recipient = NEW.actor
          JOIN nodes node ON node.id = resume.task_id AND node.path = controller.branch
          WHERE resume.task_id = NEW.task_id AND resume.event_id = NEW.event_id
            AND hold.digest = NEW.digest AND hold.work_revision = NEW.work_revision
            AND observed.expected_sequence = NEW.sequence AND hold.artifact_event_id = NEW.artifact_event_id
            AND observed.recorded_at <= NEW.recorded_at AND observed.observed_at > NEW.recorded_at - 300000000
            AND (maintainer.expires_at IS NULL OR NEW.recorded_at / 1000000 < maintainer.expires_at)
            AND controller.tree = 'task' AND controller.actions IN (32, 33) AND controller.delegable = 0
            AND controller.parent_id IS NOT NULL AND controller.revoked_at IS NULL
            AND (controller.expires_at IS NULL OR NEW.recorded_at / 1000000 < controller.expires_at)
            AND NEW.actor <> observed.actor AND NEW.grant_id <> observed.grant_id
            AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
            AND NOT EXISTS (
                SELECT 1 FROM workflow_working_role_leases prior
                WHERE prior.task_id = NEW.task_id AND prior.holder = NEW.actor
                  AND prior.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
            )
      );
END;

CREATE TRIGGER workflow_working_recovered_integrator_claim_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
AND EXISTS (
    SELECT 1 FROM workflow_working_integrator_recovery_exclusions excluded
    WHERE excluded.task_id = NEW.task_id AND excluded.work_revision = NEW.work_revision
      AND excluded.artifact_event_id = NEW.artifact_event_id
      AND (excluded.actor = NEW.actor OR excluded.grant_id = NEW.grant_id)
)
BEGIN SELECT RAISE(ABORT, 'working recovery requires a new independent claim'); END;

CREATE TRIGGER workflow_working_recovered_integrator_terminal_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#closeout-transition'
AND EXISTS (
    SELECT 1 FROM workflow_working_integrator_recovery_exclusions excluded
    WHERE excluded.task_id = NEW.task_id AND excluded.artifact_event_id = NEW.artifact_event_id
      AND (excluded.actor = NEW.actor OR excluded.grant_id = NEW.grant_id)
)
BEGIN SELECT RAISE(ABORT, 'working recovery closeout requires a new independent signer'); END;

CREATE TRIGGER workflow_working_disabled_approval_guard
BEFORE INSERT ON workflow_working_role_events
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition'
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

DROP VIEW workflow_working_integrator_recovery_exclusions;
CREATE VIEW workflow_working_integrator_recovery_exclusions AS
SELECT observed.task_id, observed.authorization_event_id, observed.approval_digest,
       approval.artifact_event_id, approval.work_revision, actor.actor, actor.grant_id
FROM workflow_working_integrator_resumes resume
JOIN workflow_working_integrator_observations observed ON observed.event_id = resume.observation_event_id
JOIN workflow_working_integration_authorizations approval ON approval.event_id = observed.authorization_event_id
JOIN workflow_working_role_events actor ON actor.task_id = resume.task_id AND actor.event_id = resume.event_id
UNION ALL
SELECT observed.task_id, observed.authorization_event_id, observed.approval_digest,
       approval.artifact_event_id, approval.work_revision, lease.holder, lease.grant_id
FROM workflow_working_integrator_resumes resume
JOIN workflow_working_integrator_observations observed ON observed.event_id = resume.observation_event_id
JOIN workflow_working_integration_authorizations approval ON approval.event_id = observed.authorization_event_id
JOIN workflow_working_role_events claim ON claim.task_id = resume.task_id
    AND claim.artifact_event_id = approval.artifact_event_id
    AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
JOIN workflow_working_role_leases lease ON lease.task_id = claim.task_id AND lease.event_id = claim.event_id
UNION ALL
SELECT resume.task_id, resume.authorization_event_id, resume.approval_digest,
       approval.artifact_event_id, resume.work_revision, controller.actor, controller.grant_id
FROM workflow_working_integration_hold_proofs resume
JOIN workflow_working_role_events controller USING (task_id, event_id)
JOIN workflow_working_integration_authorizations approval ON approval.event_id = resume.authorization_event_id
WHERE resume.action = 'resume'
UNION ALL
SELECT resume.task_id, resume.authorization_event_id, resume.approval_digest,
       approval.artifact_event_id, resume.work_revision, lease.holder, lease.grant_id
FROM workflow_working_integration_hold_proofs resume
JOIN workflow_working_role_events controller USING (task_id, event_id)
JOIN workflow_working_integration_authorizations approval ON approval.event_id = resume.authorization_event_id
JOIN workflow_working_role_events claim ON claim.task_id = resume.task_id
    AND claim.artifact_event_id = approval.artifact_event_id
    AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
JOIN workflow_working_role_leases lease ON lease.task_id = claim.task_id AND lease.event_id = claim.event_id
WHERE resume.action = 'resume';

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
)
SELECT task_id, ROW_NUMBER() OVER (PARTITION BY task_id ORDER BY sequence) AS round,
       sequence, event_id, digest, work_revision, recorded_at, artifact_event_id,
       role, actor, grant_id, authority_lineage
FROM causes;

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
                  WHERE invalidation.authorization_event_id = authorization.event_id);

-- Keep the approval-history check in its SQL B position relative to authorization.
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
    JOIN workflow_working_profiles profile ON profile.digest = pin.digest AND profile.approval_gate = 0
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
