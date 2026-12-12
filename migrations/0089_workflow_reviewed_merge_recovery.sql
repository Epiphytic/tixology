-- Register the exact reviewed merge recovery profile. Its digest must also be
-- enabled by the preview build and staged through a signed admission.
DROP TRIGGER workflow_working_profile_no_insert;
DROP TRIGGER workflow_working_profile_intake_no_insert;
DROP TRIGGER workflow_working_profile_capability_no_insert;

INSERT INTO workflow_working_profiles (digest, approval_gate) VALUES
    ('5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca', 0);
INSERT INTO workflow_working_profile_intakes (digest, initial_state, intake_transition, ordinal) VALUES
    ('5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca',
     'https://tixology.dev/workflows/reviewed-build#design-scoped',
     'https://tixology.dev/workflows/reviewed-build#accept-phase-transition', 1);
INSERT INTO workflow_working_profile_capabilities (digest, capability) VALUES
    ('5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca', 'explicit-integration-hold');

CREATE TRIGGER workflow_working_profile_no_insert
BEFORE INSERT ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_insert
BEFORE INSERT ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_insert
BEFORE INSERT ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;

CREATE VIEW workflow_working_reviewed_merge_profiles AS
SELECT digest FROM workflow_working_profiles WHERE digest = '5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca';

-- Keep legacy proofs on their original branch. Replayed proofs are valid only
-- on the exact merge-recovery package and carry the authorized reviewed base.
DROP TRIGGER workflow_working_integration_event_guard;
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
          AND json_type(result.proof, '$.target_contains_merge') = 'true'
          AND (
              (NOT EXISTS (SELECT 1 FROM workflow_working_reviewed_merge_profiles WHERE digest = json_extract(authorization.receipt, '$.workflow_digest'))
                  AND json_type(result.proof, '$.replay') IS NULL
                  AND json_extract(result.proof, '$.first_parent') = json_extract(authorization.receipt, '$.pull_request.base')
                  AND json_extract(result.proof, '$.merge_parent_count') = 1
                  AND json_type(result.proof, '$.second_parent') IS NULL
                  AND json_extract(result.proof, '$.verification') = 'githubSingleParentReviewedTreeAttestation'
                  AND json_extract(result.proof, '$.merge_tree') = json_extract(result.proof, '$.reviewed_head_tree')
              )
              OR (EXISTS (SELECT 1 FROM workflow_working_reviewed_merge_profiles WHERE digest = json_extract(authorization.receipt, '$.workflow_digest'))
                  AND json_extract(result.proof, '$.replay.reviewed_base') = json_extract(authorization.receipt, '$.pull_request.base')
                  AND json_extract(result.proof, '$.verification') = 'githubReviewedReplayAttestation'
                  AND json_extract(result.proof, '$.head') <> json_extract(result.proof, '$.first_parent')
                  AND json_extract(result.proof, '$.head') <> json_extract(result.proof, '$.replay.reviewed_base')
                  AND json_extract(result.proof, '$.merge_commit') NOT IN (json_extract(result.proof, '$.replay.reviewed_base'), json_extract(result.proof, '$.first_parent'), json_extract(result.proof, '$.head'))
                  AND '0000000000000000000000000000000000000000' NOT IN (json_extract(result.proof, '$.first_parent'), json_extract(result.proof, '$.merge_commit'), json_extract(result.proof, '$.merge_tree'), json_extract(result.proof, '$.reviewed_head_tree'), json_extract(result.proof, '$.target_tip'))
                  AND length(json_extract(result.proof, '$.first_parent')) = 40 AND json_extract(result.proof, '$.first_parent') NOT GLOB '*[^0-9a-f]*'
                  AND length(json_extract(result.proof, '$.merge_commit')) = 40 AND json_extract(result.proof, '$.merge_commit') NOT GLOB '*[^0-9a-f]*'
                  AND length(json_extract(result.proof, '$.merge_tree')) = 40 AND json_extract(result.proof, '$.merge_tree') NOT GLOB '*[^0-9a-f]*'
                  AND length(json_extract(result.proof, '$.reviewed_head_tree')) = 40 AND json_extract(result.proof, '$.reviewed_head_tree') NOT GLOB '*[^0-9a-f]*'
                  AND length(json_extract(result.proof, '$.target_tip')) = 40 AND json_extract(result.proof, '$.target_tip') NOT GLOB '*[^0-9a-f]*'
                  AND CASE json_extract(result.proof, '$.replay.method')
                    WHEN 'two_parent' THEN json_extract(result.proof, '$.merge_parent_count') = 2
                      AND json_extract(result.proof, '$.second_parent') = json_extract(result.proof, '$.head')
                    WHEN 'squash' THEN json_extract(result.proof, '$.merge_parent_count') = 1
                      AND json_type(result.proof, '$.second_parent') IS NULL
                      AND json_extract(result.proof, '$.first_parent') = json_extract(authorization.receipt, '$.pull_request.base')
                      AND json_extract(result.proof, '$.merge_tree') = json_extract(result.proof, '$.reviewed_head_tree')
                    WHEN 'rebase' THEN json_extract(result.proof, '$.merge_parent_count') = 1
                      AND json_type(result.proof, '$.second_parent') IS NULL
                      AND json_type(result.proof, '$.replay.reviewed_commits') = 'array'
                      AND json_array_length(result.proof, '$.replay.reviewed_commits') BETWEEN 1 AND 64
                      AND json_extract(result.proof, '$.replay.reviewed_commits[#-1]') = json_extract(result.proof, '$.head')
                      AND (SELECT COUNT(DISTINCT value) FROM json_each(result.proof, '$.replay.reviewed_commits'))
                            = json_array_length(result.proof, '$.replay.reviewed_commits')
                      AND NOT EXISTS (SELECT 1 FROM json_each(result.proof, '$.replay.reviewed_commits')
                          WHERE type <> 'text' OR length(value) <> 40 OR value GLOB '*[^0-9a-f]*' OR value = '0000000000000000000000000000000000000000' OR value = json_extract(authorization.receipt, '$.pull_request.base'))
                      AND json_type(result.proof, '$.replay.rewritten_commits') = 'array'
                      AND json_array_length(result.proof, '$.replay.rewritten_commits') BETWEEN 1 AND 64
                      AND json_extract(result.proof, '$.replay.rewritten_commits[#-1]') = json_extract(result.proof, '$.merge_commit')
                      AND (SELECT COUNT(DISTINCT value) FROM json_each(result.proof, '$.replay.rewritten_commits'))
                            = json_array_length(result.proof, '$.replay.rewritten_commits')
                      AND NOT EXISTS (SELECT 1 FROM json_each(result.proof, '$.replay.rewritten_commits')
                          WHERE type <> 'text' OR length(value) <> 40 OR value GLOB '*[^0-9a-f]*' OR value = '0000000000000000000000000000000000000000' OR value = json_extract(result.proof, '$.first_parent'))
                      AND json_array_length(result.proof, '$.replay.reviewed_commits')
                            = json_array_length(result.proof, '$.replay.rewritten_commits')
                      AND NOT EXISTS (SELECT 1 FROM json_each(result.proof, '$.replay.reviewed_commits') reviewed
                          JOIN json_each(result.proof, '$.replay.rewritten_commits') rewritten ON rewritten.value = reviewed.value)
                    ELSE 0 END
              )
          )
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

DROP TRIGGER workflow_working_integrator_observation_guard;
CREATE TRIGGER workflow_working_integrator_observation_guard
BEFORE INSERT ON workflow_working_integrator_observations
WHEN EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.request_id))
OR EXISTS (
    SELECT 1 FROM workflow_working_integrator_observations existing
    WHERE existing.task_id = NEW.task_id AND existing.hold_event_id = NEW.hold_event_id
      AND (existing.recorded_at > NEW.recorded_at OR existing.observed_at > NEW.recorded_at - 300000000)
)
OR EXISTS (
    SELECT 1 FROM workflow_working_integrator_observations merged
    WHERE merged.authorization_event_id = NEW.authorization_event_id AND json_extract(merged.evidence, '$.kind') = 'merged'
      AND json_extract(merged.evidence, '$.proof') IS NOT json_extract(NEW.evidence, '$.proof')
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_working_integrator_recovery_holds hold
    JOIN workflow_working_live_integration_authorizations approval ON approval.task_id = hold.task_id
        AND approval.work_revision = hold.work_revision AND approval.artifact_event_id = hold.artifact_event_id
    JOIN grants maintainer ON maintainer.id = approval.grant_id
    WHERE hold.task_id = NEW.task_id AND hold.hold_event_id = NEW.hold_event_id
      AND hold.expected_sequence = NEW.expected_sequence AND hold.recorded_at <= NEW.observed_at
      AND NEW.recorded_at - 300000000 < NEW.observed_at AND NEW.observed_at <= NEW.recorded_at
      AND approval.event_id = NEW.authorization_event_id AND approval.approval_digest = NEW.approval_digest
      AND approval.actor = NEW.actor AND approval.grant_id = NEW.grant_id
      AND approval.authority_lineage = NEW.authority_lineage
      AND (maintainer.expires_at IS NULL OR NEW.recorded_at / 1000000 < maintainer.expires_at)
      AND NOT EXISTS (
          SELECT 1 FROM workflow_working_role_leases prior
          WHERE prior.task_id = NEW.task_id AND prior.holder = NEW.actor
            AND prior.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
      )
      AND CASE json_extract(NEW.evidence, '$.kind')
          WHEN 'open' THEN json_type(NEW.evidence, '$.pull_request.draft') = 'false'
              AND json_type(NEW.evidence, '$.pull_request.merged') = 'false'
              AND NOT EXISTS (
                  SELECT 1 FROM json_each(approval.receipt, '$.pull_request') expected
                  WHERE expected.value IS NOT json_extract(NEW.evidence, '$.pull_request.' || expected.key)
              )
          WHEN 'merged' THEN json_type(NEW.evidence, '$.draft') = 'false'
              AND json_extract(NEW.evidence, '$.proof.pull_request_id') = json_extract(approval.receipt, '$.pull_request.id')
              AND json_extract(NEW.evidence, '$.proof.pull_request_number') = json_extract(approval.receipt, '$.pull_request.number')
              AND json_extract(NEW.evidence, '$.proof.base_repository_id') = json_extract(approval.receipt, '$.pull_request.base_repository_id')
              AND json_extract(NEW.evidence, '$.proof.head_repository_id') = json_extract(approval.receipt, '$.pull_request.head_repository_id')
              AND json_extract(NEW.evidence, '$.proof.target_ref') = json_extract(approval.receipt, '$.pull_request.target_ref')
              AND json_extract(NEW.evidence, '$.proof.head') = json_extract(approval.receipt, '$.pull_request.head')
              AND json_type(NEW.evidence, '$.proof.target_contains_merge') = 'true'
              AND (
                  (NOT EXISTS (SELECT 1 FROM workflow_working_reviewed_merge_profiles WHERE digest = json_extract(approval.receipt, '$.workflow_digest'))
                      AND json_type(NEW.evidence, '$.proof.replay') IS NULL
                      AND json_extract(NEW.evidence, '$.proof.first_parent') = json_extract(approval.receipt, '$.pull_request.base')
                      AND json_extract(NEW.evidence, '$.proof.merge_parent_count') = 1
                      AND json_type(NEW.evidence, '$.proof.second_parent') IS NULL
                      AND json_extract(NEW.evidence, '$.proof.verification') = 'githubSingleParentReviewedTreeAttestation'
                      AND json_extract(NEW.evidence, '$.proof.merge_tree') = json_extract(NEW.evidence, '$.proof.reviewed_head_tree')
                  )
                  OR (EXISTS (SELECT 1 FROM workflow_working_reviewed_merge_profiles WHERE digest = json_extract(approval.receipt, '$.workflow_digest'))
                      AND json_extract(NEW.evidence, '$.proof.replay.reviewed_base') = json_extract(approval.receipt, '$.pull_request.base')
                      AND json_extract(NEW.evidence, '$.proof.verification') = 'githubReviewedReplayAttestation'
                      AND json_extract(NEW.evidence, '$.proof.head') <> json_extract(NEW.evidence, '$.proof.first_parent')
                      AND json_extract(NEW.evidence, '$.proof.head') <> json_extract(NEW.evidence, '$.proof.replay.reviewed_base')
                      AND json_extract(NEW.evidence, '$.proof.merge_commit') NOT IN (json_extract(NEW.evidence, '$.proof.replay.reviewed_base'), json_extract(NEW.evidence, '$.proof.first_parent'), json_extract(NEW.evidence, '$.proof.head'))
                      AND '0000000000000000000000000000000000000000' NOT IN (json_extract(NEW.evidence, '$.proof.first_parent'), json_extract(NEW.evidence, '$.proof.merge_commit'), json_extract(NEW.evidence, '$.proof.merge_tree'), json_extract(NEW.evidence, '$.proof.reviewed_head_tree'), json_extract(NEW.evidence, '$.proof.target_tip'))
                      AND length(json_extract(NEW.evidence, '$.proof.first_parent')) = 40 AND json_extract(NEW.evidence, '$.proof.first_parent') NOT GLOB '*[^0-9a-f]*'
                      AND length(json_extract(NEW.evidence, '$.proof.merge_commit')) = 40 AND json_extract(NEW.evidence, '$.proof.merge_commit') NOT GLOB '*[^0-9a-f]*'
                      AND length(json_extract(NEW.evidence, '$.proof.merge_tree')) = 40 AND json_extract(NEW.evidence, '$.proof.merge_tree') NOT GLOB '*[^0-9a-f]*'
                      AND length(json_extract(NEW.evidence, '$.proof.reviewed_head_tree')) = 40 AND json_extract(NEW.evidence, '$.proof.reviewed_head_tree') NOT GLOB '*[^0-9a-f]*'
                      AND length(json_extract(NEW.evidence, '$.proof.target_tip')) = 40 AND json_extract(NEW.evidence, '$.proof.target_tip') NOT GLOB '*[^0-9a-f]*'
                      AND CASE json_extract(NEW.evidence, '$.proof.replay.method')
                        WHEN 'two_parent' THEN json_extract(NEW.evidence, '$.proof.merge_parent_count') = 2
                          AND json_extract(NEW.evidence, '$.proof.second_parent') = json_extract(NEW.evidence, '$.proof.head')
                        WHEN 'squash' THEN json_extract(NEW.evidence, '$.proof.merge_parent_count') = 1
                          AND json_type(NEW.evidence, '$.proof.second_parent') IS NULL
                          AND json_extract(NEW.evidence, '$.proof.first_parent') = json_extract(approval.receipt, '$.pull_request.base')
                          AND json_extract(NEW.evidence, '$.proof.merge_tree') = json_extract(NEW.evidence, '$.proof.reviewed_head_tree')
                        WHEN 'rebase' THEN json_extract(NEW.evidence, '$.proof.merge_parent_count') = 1
                          AND json_type(NEW.evidence, '$.proof.second_parent') IS NULL
                          AND json_type(NEW.evidence, '$.proof.replay.reviewed_commits') = 'array'
                          AND json_array_length(NEW.evidence, '$.proof.replay.reviewed_commits') BETWEEN 1 AND 64
                          AND json_extract(NEW.evidence, '$.proof.replay.reviewed_commits[#-1]') = json_extract(NEW.evidence, '$.proof.head')
                          AND (SELECT COUNT(DISTINCT value) FROM json_each(NEW.evidence, '$.proof.replay.reviewed_commits'))
                                = json_array_length(NEW.evidence, '$.proof.replay.reviewed_commits')
                          AND NOT EXISTS (SELECT 1 FROM json_each(NEW.evidence, '$.proof.replay.reviewed_commits')
                              WHERE type <> 'text' OR length(value) <> 40 OR value GLOB '*[^0-9a-f]*' OR value = '0000000000000000000000000000000000000000' OR value = json_extract(approval.receipt, '$.pull_request.base'))
                          AND json_type(NEW.evidence, '$.proof.replay.rewritten_commits') = 'array'
                          AND json_array_length(NEW.evidence, '$.proof.replay.rewritten_commits') BETWEEN 1 AND 64
                          AND json_extract(NEW.evidence, '$.proof.replay.rewritten_commits[#-1]') = json_extract(NEW.evidence, '$.proof.merge_commit')
                          AND (SELECT COUNT(DISTINCT value) FROM json_each(NEW.evidence, '$.proof.replay.rewritten_commits'))
                                = json_array_length(NEW.evidence, '$.proof.replay.rewritten_commits')
                          AND NOT EXISTS (SELECT 1 FROM json_each(NEW.evidence, '$.proof.replay.rewritten_commits')
                              WHERE type <> 'text' OR length(value) <> 40 OR value GLOB '*[^0-9a-f]*' OR value = '0000000000000000000000000000000000000000' OR value = json_extract(NEW.evidence, '$.proof.first_parent'))
                          AND json_array_length(NEW.evidence, '$.proof.replay.reviewed_commits')
                                = json_array_length(NEW.evidence, '$.proof.replay.rewritten_commits')
                          AND NOT EXISTS (SELECT 1 FROM json_each(NEW.evidence, '$.proof.replay.reviewed_commits') reviewed
                              JOIN json_each(NEW.evidence, '$.proof.replay.rewritten_commits') rewritten ON rewritten.value = reviewed.value)
                        ELSE 0 END
                  )
              )
              AND json_type(NEW.evidence, '$.proof.reported_merged_at') = 'integer'
              AND json_extract(NEW.evidence, '$.proof.reported_merged_at') * 1000000 > approval.recorded_at
              AND json_extract(NEW.evidence, '$.proof.reported_merged_at') * 1000000 <= NEW.observed_at
          ELSE 0 END
)
BEGIN SELECT RAISE(ABORT, 'working integrator observation requires exact current expiry and approval'); END;

DROP TRIGGER workflow_working_integration_hold_observation_guard;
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
            AND json_extract(NEW.evidence, '$.proof.pull_request_id') = json_extract(approval.receipt, '$.pull_request.id')
            AND json_extract(NEW.evidence, '$.proof.pull_request_number') = json_extract(approval.receipt, '$.pull_request.number')
            AND json_extract(NEW.evidence, '$.proof.base_repository_id') = json_extract(approval.receipt, '$.pull_request.base_repository_id')
            AND json_extract(NEW.evidence, '$.proof.head_repository_id') = json_extract(approval.receipt, '$.pull_request.head_repository_id')
            AND json_extract(NEW.evidence, '$.proof.target_ref') = json_extract(approval.receipt, '$.pull_request.target_ref')
            AND json_type(NEW.evidence, '$.proof.target_contains_merge') = 'true'
            AND (
                (NOT EXISTS (SELECT 1 FROM workflow_working_reviewed_merge_profiles WHERE digest = json_extract(approval.receipt, '$.workflow_digest'))
                    AND json_type(NEW.evidence, '$.proof.replay') IS NULL
                    AND json_extract(NEW.evidence, '$.proof.first_parent') = json_extract(approval.receipt, '$.pull_request.base')
                    AND json_extract(NEW.evidence, '$.proof.merge_parent_count') = 1
                    AND json_type(NEW.evidence, '$.proof.second_parent') IS NULL
                    AND json_extract(NEW.evidence, '$.proof.verification') = 'githubSingleParentReviewedTreeAttestation'
                    AND json_extract(NEW.evidence, '$.proof.merge_tree') = json_extract(NEW.evidence, '$.proof.reviewed_head_tree')
                )
                OR (EXISTS (SELECT 1 FROM workflow_working_reviewed_merge_profiles WHERE digest = json_extract(approval.receipt, '$.workflow_digest'))
                    AND json_extract(NEW.evidence, '$.proof.replay.reviewed_base') = json_extract(approval.receipt, '$.pull_request.base')
                    AND json_extract(NEW.evidence, '$.proof.verification') = 'githubReviewedReplayAttestation'
                    AND json_extract(NEW.evidence, '$.proof.head') <> json_extract(NEW.evidence, '$.proof.first_parent')
                    AND json_extract(NEW.evidence, '$.proof.head') <> json_extract(NEW.evidence, '$.proof.replay.reviewed_base')
                    AND json_extract(NEW.evidence, '$.proof.merge_commit') NOT IN (json_extract(NEW.evidence, '$.proof.replay.reviewed_base'), json_extract(NEW.evidence, '$.proof.first_parent'), json_extract(NEW.evidence, '$.proof.head'))
                    AND '0000000000000000000000000000000000000000' NOT IN (json_extract(NEW.evidence, '$.proof.first_parent'), json_extract(NEW.evidence, '$.proof.merge_commit'), json_extract(NEW.evidence, '$.proof.merge_tree'), json_extract(NEW.evidence, '$.proof.reviewed_head_tree'), json_extract(NEW.evidence, '$.proof.target_tip'))
                    AND length(json_extract(NEW.evidence, '$.proof.first_parent')) = 40 AND json_extract(NEW.evidence, '$.proof.first_parent') NOT GLOB '*[^0-9a-f]*'
                    AND length(json_extract(NEW.evidence, '$.proof.merge_commit')) = 40 AND json_extract(NEW.evidence, '$.proof.merge_commit') NOT GLOB '*[^0-9a-f]*'
                    AND length(json_extract(NEW.evidence, '$.proof.merge_tree')) = 40 AND json_extract(NEW.evidence, '$.proof.merge_tree') NOT GLOB '*[^0-9a-f]*'
                    AND length(json_extract(NEW.evidence, '$.proof.reviewed_head_tree')) = 40 AND json_extract(NEW.evidence, '$.proof.reviewed_head_tree') NOT GLOB '*[^0-9a-f]*'
                    AND length(json_extract(NEW.evidence, '$.proof.target_tip')) = 40 AND json_extract(NEW.evidence, '$.proof.target_tip') NOT GLOB '*[^0-9a-f]*'
                    AND CASE json_extract(NEW.evidence, '$.proof.replay.method')
                      WHEN 'two_parent' THEN json_extract(NEW.evidence, '$.proof.merge_parent_count') = 2
                        AND json_extract(NEW.evidence, '$.proof.second_parent') = json_extract(NEW.evidence, '$.proof.head')
                      WHEN 'squash' THEN json_extract(NEW.evidence, '$.proof.merge_parent_count') = 1
                        AND json_type(NEW.evidence, '$.proof.second_parent') IS NULL
                        AND json_extract(NEW.evidence, '$.proof.first_parent') = json_extract(approval.receipt, '$.pull_request.base')
                        AND json_extract(NEW.evidence, '$.proof.merge_tree') = json_extract(NEW.evidence, '$.proof.reviewed_head_tree')
                      WHEN 'rebase' THEN json_extract(NEW.evidence, '$.proof.merge_parent_count') = 1
                        AND json_type(NEW.evidence, '$.proof.second_parent') IS NULL
                        AND json_type(NEW.evidence, '$.proof.replay.reviewed_commits') = 'array'
                        AND json_array_length(NEW.evidence, '$.proof.replay.reviewed_commits') BETWEEN 1 AND 64
                        AND json_extract(NEW.evidence, '$.proof.replay.reviewed_commits[#-1]') = json_extract(NEW.evidence, '$.proof.head')
                        AND (SELECT COUNT(DISTINCT value) FROM json_each(NEW.evidence, '$.proof.replay.reviewed_commits'))
                              = json_array_length(NEW.evidence, '$.proof.replay.reviewed_commits')
                        AND NOT EXISTS (SELECT 1 FROM json_each(NEW.evidence, '$.proof.replay.reviewed_commits')
                            WHERE type <> 'text' OR length(value) <> 40 OR value GLOB '*[^0-9a-f]*' OR value = '0000000000000000000000000000000000000000' OR value = json_extract(approval.receipt, '$.pull_request.base'))
                        AND json_type(NEW.evidence, '$.proof.replay.rewritten_commits') = 'array'
                        AND json_array_length(NEW.evidence, '$.proof.replay.rewritten_commits') BETWEEN 1 AND 64
                        AND json_extract(NEW.evidence, '$.proof.replay.rewritten_commits[#-1]') = json_extract(NEW.evidence, '$.proof.merge_commit')
                        AND (SELECT COUNT(DISTINCT value) FROM json_each(NEW.evidence, '$.proof.replay.rewritten_commits'))
                              = json_array_length(NEW.evidence, '$.proof.replay.rewritten_commits')
                        AND NOT EXISTS (SELECT 1 FROM json_each(NEW.evidence, '$.proof.replay.rewritten_commits')
                            WHERE type <> 'text' OR length(value) <> 40 OR value GLOB '*[^0-9a-f]*' OR value = '0000000000000000000000000000000000000000' OR value = json_extract(NEW.evidence, '$.proof.first_parent'))
                        AND json_array_length(NEW.evidence, '$.proof.replay.reviewed_commits')
                              = json_array_length(NEW.evidence, '$.proof.replay.rewritten_commits')
                        AND NOT EXISTS (SELECT 1 FROM json_each(NEW.evidence, '$.proof.replay.reviewed_commits') reviewed
                            JOIN json_each(NEW.evidence, '$.proof.replay.rewritten_commits') rewritten ON rewritten.value = reviewed.value)
                      ELSE 0 END
                )
            )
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

-- An investigation names the exact unresolved authorization. The queue closes
-- only when the same authorization has an applied integration proof.
CREATE TABLE workflow_working_integration_investigations (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    authorization_event_id TEXT NOT NULL REFERENCES workflow_working_integration_authorizations(event_id),
    approval_digest TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    expected_sequence INTEGER NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    request_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('unverified_merge', 'wrong_target', 'ambiguous_merge')),
    evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 64 AND evidence_digest NOT GLOB '*[^0-9a-f]*'),
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, authorization_event_id),
    UNIQUE (task_id, actor, request_id)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER workflow_working_integration_investigation_guard
BEFORE INSERT ON workflow_working_integration_investigations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_investigations
     WHERE task_id = NEW.task_id AND authorization_event_id = NEW.authorization_event_id
) OR EXISTS (
    SELECT 1 FROM workflow_working_request_keys
     WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id)
) OR EXISTS (
    SELECT 1 FROM workflow_transition_receipts WHERE task_id = NEW.task_id AND
      (event_id = NEW.event_id OR (actor = NEW.actor AND idempotency_key = NEW.request_id))
) OR NOT EXISTS (
    SELECT 1 FROM workflow_working_integration_candidates candidate
    JOIN workflow_working_live_integration_authorizations approval
      ON approval.task_id = candidate.task_id AND approval.work_revision = candidate.work_revision
        AND approval.artifact_event_id = candidate.artifact_event_id
    WHERE candidate.task_id = NEW.task_id AND candidate.holder = NEW.actor AND candidate.grant_id = NEW.grant_id
      AND candidate.work_revision = NEW.work_revision
      AND candidate.authorized_at <= NEW.recorded_at
      AND approval.event_id = NEW.authorization_event_id AND approval.approval_digest = NEW.approval_digest
      AND (candidate.maintainer_expires_at IS NULL OR NEW.recorded_at / 1000000 < candidate.maintainer_expires_at)
      AND candidate.state IN (
        'https://tixology.dev/workflows/reviewed-build#ready-to-push',
        'https://tixology.dev/workflows/reviewed-build#integrating',
        'https://tixology.dev/workflows/reviewed-build#integrating-hold-unconfirmed',
        'https://tixology.dev/workflows/reviewed-build#integrating-hold-confirmed'
      )
      AND NEW.expected_sequence = (
          SELECT COALESCE(MAX(sequence), 0) + 1 FROM workflow_working_role_events WHERE task_id = NEW.task_id
      )
)
BEGIN SELECT RAISE(ABORT, 'investigation requires the exact scoped authorization and stage'); END;

CREATE TRIGGER workflow_working_integration_investigation_no_update
BEFORE UPDATE ON workflow_working_integration_investigations
BEGIN SELECT RAISE(ABORT, 'integration investigations are immutable'); END;

CREATE TRIGGER workflow_working_integration_investigation_no_delete
BEFORE DELETE ON workflow_working_integration_investigations
BEGIN SELECT RAISE(ABORT, 'integration investigations are immutable'); END;

CREATE VIEW workflow_working_integration_investigation_status AS
SELECT investigation.*, applied.event_id AS resolution_event_id,
       CASE WHEN applied.event_id IS NOT NULL THEN 'resolved'
            WHEN superseded.authorization_event_id IS NOT NULL THEN 'superseded'
            WHEN authorization.event_id IS NULL THEN 'authority_lost'
            ELSE 'open' END AS status
FROM workflow_working_integration_investigations investigation
LEFT JOIN workflow_working_superseded_integrations superseded
  ON superseded.authorization_event_id = investigation.authorization_event_id
LEFT JOIN workflow_working_live_integration_authorizations authorization
  ON authorization.task_id = investigation.task_id AND authorization.event_id = investigation.authorization_event_id
LEFT JOIN workflow_working_integration_proofs proof
  ON proof.task_id = investigation.task_id AND proof.authorization_event_id = investigation.authorization_event_id
LEFT JOIN workflow_working_role_events applied ON applied.task_id = proof.task_id AND applied.event_id = proof.event_id;

-- Keep the investigation key reserved across the signed working ledgers.
CREATE TRIGGER workflow_working_role_events_investigation_key_guard
BEFORE INSERT ON workflow_working_role_events
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_investigations
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id)
)
BEGIN SELECT RAISE(ABORT, 'operation key is reserved by a working integration investigation'); END;

CREATE TRIGGER workflow_working_role_renewals_investigation_key_guard
BEFORE INSERT ON workflow_working_role_renewals
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_investigations
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id)
)
BEGIN SELECT RAISE(ABORT, 'operation key is reserved by a working integration investigation'); END;

CREATE TRIGGER workflow_working_integration_authorizations_investigation_key_guard
BEFORE INSERT ON workflow_working_integration_authorizations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_investigations
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id)
)
BEGIN SELECT RAISE(ABORT, 'operation key is reserved by a working integration investigation'); END;

CREATE TRIGGER workflow_working_integrator_observations_investigation_key_guard
BEFORE INSERT ON workflow_working_integrator_observations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_investigations
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id)
)
BEGIN SELECT RAISE(ABORT, 'operation key is reserved by a working integration investigation'); END;

CREATE TRIGGER workflow_working_integration_hold_observations_investigation_key_guard
BEFORE INSERT ON workflow_working_integration_hold_observations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_investigations
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id)
)
BEGIN SELECT RAISE(ABORT, 'operation key is reserved by a working integration investigation'); END;

CREATE TRIGGER workflow_transition_receipts_investigation_key_guard
BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_working_integration_investigations
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.idempotency_key)
)
BEGIN SELECT RAISE(ABORT, 'operation key is reserved by a working integration investigation'); END;
