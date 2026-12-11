-- Seal the suggestion successor and bind its selected task to exactly one
-- signed approval, staged admission, and ordered lifecycle intake.
CREATE TABLE workflow_staged_suggestion_selections (
    task_id TEXT NOT NULL PRIMARY KEY REFERENCES nodes(id),
    proposal_id TEXT NOT NULL UNIQUE REFERENCES workflow_staged_follow_up_approvals(proposal_id),
    digest TEXT NOT NULL REFERENCES workflow_working_profile_intakes(digest)
        REFERENCES workflow_lifecycle_staged_admissions(digest)
        CHECK (digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'),
    work_revision INTEGER NOT NULL CHECK (work_revision > 0),
    reviewer TEXT NOT NULL,
    proposal_review_grant_id TEXT NOT NULL REFERENCES grants(id),
    review_event_id TEXT NOT NULL,
    enrollment_issuer TEXT NOT NULL,
    workflow_grant_id TEXT NOT NULL REFERENCES grants(id),
    workflow_lineage TEXT NOT NULL CHECK (
        CASE WHEN json_valid(workflow_lineage) THEN json_type(workflow_lineage) = 'array' ELSE 0 END
    ),
    event_id TEXT NOT NULL UNIQUE CHECK (length(event_id) > 0 AND event_id <> review_event_id),
    request_id TEXT NOT NULL CHECK (length(request_id) > 0),
    request_digest TEXT NOT NULL CHECK (
        length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'
    ),
    recorded_at INTEGER NOT NULL CHECK (recorded_at > 0),
    credential_mechanism TEXT NOT NULL CHECK (credential_mechanism IN ('nostr', 'jwt_dpop', 'oidc_dpop')),
    UNIQUE (reviewer, request_id),
    FOREIGN KEY (task_id) REFERENCES task_workflow_pins(task_id) DEFERRABLE INITIALLY DEFERRED
) STRICT, WITHOUT ROWID;

-- Both insertion steps independently check the fresh child and its current
-- dependencies. The view avoids a second copy of the eligibility predicate.
CREATE VIEW workflow_staged_suggestion_unselected AS
SELECT n.id AS task_id, n.path, n.version, COALESCE(w.effective_revision, n.version) AS work_revision
FROM nodes n LEFT JOIN task_work_state w ON w.task_id = n.id
WHERE n.task_open = 1 AND n.accepted_at IS NULL AND n.accepted_by IS NULL
  AND n.accepted_implicitly = 0 AND w.pending_revision IS NULL
  AND NOT EXISTS (SELECT 1 FROM task_workflow_pins WHERE task_id = n.id)
  AND NOT EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE task_id = n.id)
  AND NOT EXISTS (SELECT 1 FROM task_leases WHERE task_id = n.id)
  AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases WHERE task_id = n.id)
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phase_members member
      JOIN workflow_blocked_phase_edges edge ON edge.consumer_id = member.phase_id
      WHERE member.task_id = n.id
  )
  AND NOT EXISTS (
      SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
      WHERE edge.from_id = n.id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
  );

CREATE TRIGGER workflow_staged_suggestion_selection_guard
BEFORE INSERT ON workflow_staged_suggestion_selections
WHEN EXISTS (
    SELECT 1 FROM workflow_staged_suggestion_selections prior
    WHERE prior.task_id = NEW.task_id OR prior.proposal_id = NEW.proposal_id
       OR prior.event_id = NEW.event_id
       OR (prior.reviewer = NEW.reviewer AND prior.request_id = NEW.request_id)
)
OR NOT EXISTS (
    SELECT 1 FROM workflow_staged_follow_up_approvals approval
    JOIN workflow_staged_suggestion_unselected child ON child.task_id = approval.result_task_id
    JOIN workflow_working_profile_intakes intake ON intake.digest = NEW.digest
    JOIN workflow_lifecycle_staged_admissions admission ON admission.digest = intake.digest
    JOIN grants grant ON grant.id = NEW.workflow_grant_id
    WHERE approval.proposal_id = NEW.proposal_id AND approval.result_task_id = NEW.task_id
      AND approval.outcome = 'approved' AND approval.reviewer = NEW.reviewer
      AND approval.grant_id = NEW.proposal_review_grant_id AND approval.review_event_id = NEW.review_event_id
      AND approval.enrollment_issuer = NEW.enrollment_issuer
      AND approval.result_version = child.version AND approval.result_work_revision = child.work_revision
      AND child.work_revision = NEW.work_revision
      AND NEW.recorded_at >= approval.reviewed_at AND NEW.recorded_at >= admission.recorded_at
      AND intake.ordinal = 1
      AND intake.initial_state = 'https://tixology.dev/workflows/reviewed-build#suggestion-review'
      AND intake.intake_transition = 'https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition'
      AND grant.recipient = NEW.reviewer AND grant.tree = 'task' AND (grant.actions & 32) <> 0
      AND substr(child.path, 1, length(grant.branch)) = grant.branch
      AND (EXISTS (SELECT 1 FROM workflow_phase_authority WHERE grant_id = grant.id)
           OR (grant.branch = '/task/' AND grant.parent_id IS NULL
               AND COALESCE(grant.deployment_depth, grant.depth) = 1))
)
OR NOT EXISTS (
    -- Rust checks liveness and compares the historical proposal grant
    -- lineage. This guard binds the complete, ordered workflow grant chain.
    WITH RECURSIVE chain(id, parent_id, issuer, recipient, ordinal) AS (
        SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id),
               grant.issuer, grant.recipient, 0
        FROM grants grant LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
        WHERE grant.id = NEW.workflow_grant_id
        UNION ALL
        SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id),
               grant.issuer, grant.recipient, child.ordinal + 1
        FROM chain child JOIN grants grant ON grant.id = child.parent_id
        LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
        WHERE child.ordinal < 31
    )
    SELECT 1 FROM workflow_staged_follow_up_approvals approval
    WHERE approval.proposal_id = NEW.proposal_id
      AND EXISTS (SELECT 1 FROM chain WHERE parent_id IS NULL)
      AND (SELECT COUNT(*) FROM chain) = json_array_length(NEW.workflow_lineage)
      AND NOT EXISTS (
          SELECT 1 FROM chain
          LEFT JOIN json_each(NEW.workflow_lineage) entry ON entry.key = chain.ordinal
          WHERE chain.recipient IN (approval.proposer, approval.enrollment_issuer)
             OR (chain.parent_id IS NOT NULL AND chain.issuer IN (approval.proposer, approval.enrollment_issuer))
             OR entry.type IS NOT 'object'
             OR (SELECT COUNT(*) FROM json_each(entry.value)) <> 4
             OR json_extract(entry.value, '$.id') IS NOT chain.id
             OR json_extract(entry.value, '$.parent_id') IS NOT chain.parent_id
             OR (chain.parent_id IS NULL AND json_type(entry.value, '$.parent_id') IS NOT 'null')
             OR json_extract(entry.value, '$.issuer') IS NOT chain.issuer
             OR json_extract(entry.value, '$.recipient') IS NOT chain.recipient
      )
)
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion selection requires exact approval and fresh task');
END;

CREATE TRIGGER workflow_staged_suggestion_selection_no_update
BEFORE UPDATE ON workflow_staged_suggestion_selections
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion selection is immutable');
END;

CREATE TRIGGER workflow_staged_suggestion_selection_no_delete
BEFORE DELETE ON workflow_staged_suggestion_selections
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion selection is immutable');
END;

CREATE TRIGGER workflow_staged_suggestion_pin_guard
BEFORE INSERT ON task_workflow_pins
WHEN (NEW.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
      OR EXISTS (SELECT 1 FROM workflow_staged_suggestion_selections WHERE task_id = NEW.task_id))
 AND NOT EXISTS (
    SELECT 1 FROM workflow_staged_suggestion_selections selection
    JOIN workflow_staged_suggestion_unselected child USING (task_id)
    JOIN workflow_working_profile_intakes intake ON intake.digest = selection.digest
    WHERE selection.task_id = NEW.task_id AND selection.digest = NEW.digest
      AND child.work_revision = selection.work_revision AND child.version = selection.work_revision
      AND NEW.state = intake.initial_state AND NEW.enrollment_issuer = selection.enrollment_issuer
      AND NEW.migration_generation = 0
 )
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion pin requires exact selection');
END;

CREATE TRIGGER workflow_staged_suggestion_pin_no_rebind
BEFORE UPDATE OF task_id, digest, enrollment_issuer, migration_generation ON task_workflow_pins
WHEN (OLD.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
      OR NEW.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
      OR EXISTS (SELECT 1 FROM workflow_staged_suggestion_selections WHERE task_id IN (OLD.task_id, NEW.task_id)))
 AND (OLD.task_id IS NOT NEW.task_id OR OLD.digest IS NOT NEW.digest
      OR OLD.enrollment_issuer IS NOT NEW.enrollment_issuer OR OLD.migration_generation IS NOT NEW.migration_generation)
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion pin is immutable');
END;

-- Selecting the exact pin writes its acceptance and queue projection in the
-- same statement. The deferred selection-to-pin reference prevents commit of
-- a selection without the corresponding pin and acceptance.
CREATE TRIGGER workflow_staged_suggestion_pin_accept
AFTER INSERT ON task_workflow_pins
WHEN NEW.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
BEGIN
    UPDATE nodes SET accepted_at = (
        SELECT recorded_at FROM workflow_staged_suggestion_selections WHERE task_id = NEW.task_id
    ), accepted_by = (
        SELECT reviewer FROM workflow_staged_suggestion_selections WHERE task_id = NEW.task_id
    )
    WHERE id = NEW.task_id;
    INSERT INTO task_queue_dirty (task_id) VALUES (NEW.task_id) ON CONFLICT DO NOTHING;
END;

CREATE TRIGGER workflow_staged_suggestion_acceptance_guard
BEFORE UPDATE OF accepted_at, accepted_by, accepted_implicitly ON nodes
WHEN EXISTS (SELECT 1 FROM workflow_staged_suggestion_selections WHERE task_id = OLD.id)
 AND (OLD.accepted_at IS NOT NEW.accepted_at OR OLD.accepted_by IS NOT NEW.accepted_by
      OR OLD.accepted_implicitly IS NOT NEW.accepted_implicitly)
 AND NOT EXISTS (
    SELECT 1 FROM workflow_staged_suggestion_selections selection
    JOIN task_workflow_pins pin ON pin.task_id = selection.task_id AND pin.digest = selection.digest
    WHERE selection.task_id = OLD.id AND OLD.accepted_at IS NULL AND OLD.accepted_by IS NULL
      AND NEW.accepted_at = selection.recorded_at AND NEW.accepted_by = selection.reviewer
      AND NEW.accepted_implicitly = 0
 )
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion acceptance requires exact selection');
END;

CREATE TRIGGER workflow_staged_suggestion_child_no_replace
BEFORE INSERT ON nodes
WHEN EXISTS (SELECT 1 FROM workflow_staged_suggestion_selections WHERE task_id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion selected task cannot be replaced');
END;

-- Preserve the legacy receipt guard and permit receipt-first transition only
-- for a matching selected successor at its exact registered intake edge.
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
      ) OR EXISTS (
          SELECT 1 FROM workflow_staged_suggestion_selections selection
          JOIN workflow_working_profile_intakes intake ON intake.digest = selection.digest
          WHERE selection.task_id = pin.task_id AND selection.digest = pin.digest
            AND NEW.from_state = pin.state AND intake.ordinal = 1
            AND ((intake.intake_transition = NEW.transition AND pin.state = intake.initial_state
                  AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#enrollment')
                 OR (NEW.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
                     AND pin.state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
                     AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#ready'))
      ))
)
BEGIN
    SELECT RAISE(ABORT, 'workflow transition receipt conflicts with the current pin or a prior receipt');
END;

DROP TRIGGER workflow_staged_follow_up_no_legacy_intake;
CREATE TRIGGER workflow_staged_follow_up_no_legacy_intake
BEFORE INSERT ON workflow_transition_receipts
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition'
 AND EXISTS (SELECT 1 FROM workflow_staged_follow_up_approvals WHERE result_task_id = NEW.task_id)
 AND NOT EXISTS (
    SELECT 1 FROM workflow_staged_suggestion_selections selection
    WHERE selection.task_id = NEW.task_id AND selection.digest = NEW.digest
 )
BEGIN
    SELECT RAISE(ABORT, 'staged follow-up approval requires staged suggestion intake');
END;

CREATE TRIGGER workflow_staged_suggestion_intake_guard
BEFORE INSERT ON workflow_transition_receipts
WHEN (NEW.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
      OR EXISTS (SELECT 1 FROM workflow_staged_suggestion_selections WHERE task_id = NEW.task_id))
 AND NOT (
    NEW.digest <> '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
    AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition'
    AND EXISTS (SELECT 1 FROM workflow_staged_follow_up_approvals WHERE result_task_id = NEW.task_id)
 )
 AND NOT (
    NEW.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
    AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
 )
 AND NOT EXISTS (
    SELECT 1 FROM workflow_staged_suggestion_selections selection
    JOIN workflow_transition_receipts enrolled ON enrolled.task_id = selection.task_id
      AND enrolled.digest = selection.digest
      AND enrolled.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
    WHERE selection.task_id = NEW.task_id AND selection.digest = NEW.digest
      AND NEW.transition NOT IN (
          'https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition',
          'https://tixology.dev/workflows/reviewed-build#enroll-transition'
      )
 )
 AND NOT EXISTS (
    SELECT 1 FROM workflow_staged_suggestion_selections selection
    JOIN workflow_staged_follow_up_approvals approval USING (proposal_id)
    JOIN nodes child ON child.id = selection.task_id
    LEFT JOIN task_work_state work ON work.task_id = child.id
    JOIN workflow_working_profile_intakes intake ON intake.digest = selection.digest
    JOIN task_workflow_pins pin ON pin.task_id = selection.task_id AND pin.digest = selection.digest
    WHERE selection.task_id = NEW.task_id AND selection.digest = NEW.digest
      AND NEW.transition = intake.intake_transition AND intake.ordinal = 1
      AND NEW.from_state = intake.initial_state
      AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
      AND pin.state = NEW.from_state AND pin.enrollment_issuer = approval.enrollment_issuer
      AND child.accepted_by = selection.reviewer AND child.accepted_at = selection.recorded_at
      AND NEW.actor = approval.reviewer AND NEW.acceptance_actor = selection.reviewer
      AND NEW.work_revision = selection.work_revision AND NEW.work_revision = approval.result_work_revision
      AND child.task_open = 1 AND work.pending_revision IS NULL
      AND COALESCE(work.effective_revision, child.version) = NEW.work_revision
      AND NEW.authority_grant = selection.workflow_grant_id AND NEW.authority_lineage = selection.workflow_lineage
      AND NEW.event_id <> selection.event_id AND NEW.event_id <> selection.review_event_id
      AND NEW.recorded_at >= selection.recorded_at
      AND NOT EXISTS (SELECT 1 FROM workflow_transition_receipts prior WHERE prior.task_id = NEW.task_id)
 )
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion receipt requires exact ordinal-one selection');
END;

-- A generic pin mutation cannot jump from suggestion review. The exact
-- receipt takes effect on insertion and is the only way out of that state.
CREATE TRIGGER workflow_staged_suggestion_pin_first_transition
BEFORE UPDATE OF state ON task_workflow_pins
WHEN OLD.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
 AND OLD.state IN ('https://tixology.dev/workflows/reviewed-build#suggestion-review',
                   'https://tixology.dev/workflows/reviewed-build#enrollment')
 AND NEW.state <> OLD.state
 AND NOT EXISTS (
    SELECT 1 FROM workflow_staged_suggestion_selections selection
    JOIN workflow_working_profile_intakes intake ON intake.digest = selection.digest
    JOIN workflow_transition_receipts receipt ON receipt.task_id = selection.task_id
      AND receipt.digest = selection.digest
      AND receipt.transition IN (intake.intake_transition,
                                  'https://tixology.dev/workflows/reviewed-build#enroll-transition')
    WHERE selection.task_id = OLD.task_id
      AND receipt.from_state = OLD.state AND receipt.to_state = NEW.state
 )
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion pin requires signed intake or enrollment');
END;

CREATE TRIGGER workflow_staged_suggestion_intake_apply
AFTER INSERT ON workflow_transition_receipts
WHEN NEW.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
 AND NEW.transition IN ('https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition',
                        'https://tixology.dev/workflows/reviewed-build#enroll-transition')
BEGIN
    UPDATE task_workflow_pins SET state = NEW.to_state
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.from_state;
END;

-- Enrollment's actor is the recipient of the exact scoped claim leaf. Its
-- issuer is the selected issuer and the existing provision binding supplies
-- the task, digest, and revision. Rust also checks current live authorization.
CREATE TRIGGER workflow_staged_suggestion_enrollment_guard
BEFORE INSERT ON workflow_transition_receipts
WHEN NEW.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
 AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
 AND NOT EXISTS (
    SELECT 1 FROM workflow_staged_suggestion_selections selection
    JOIN workflow_staged_follow_up_approvals approval USING (proposal_id)
    JOIN task_workflow_pins pin ON pin.task_id = selection.task_id AND pin.digest = selection.digest
    JOIN nodes child ON child.id = pin.task_id
    LEFT JOIN task_work_state work ON work.task_id = child.id
    JOIN workflow_working_profile_intakes intake ON intake.digest = selection.digest
    JOIN workflow_transition_receipts review ON review.task_id = pin.task_id
      AND review.digest = pin.digest AND review.transition = intake.intake_transition
    JOIN workflow_enrollment_grants provision ON provision.grant_id = NEW.authority_grant
      AND provision.task_id = pin.task_id AND provision.digest = pin.digest
      AND provision.work_revision = NEW.work_revision
    JOIN grants leaf ON leaf.id = provision.grant_id
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest
      AND pin.state = NEW.from_state
      AND NEW.from_state = 'https://tixology.dev/workflows/reviewed-build#enrollment'
      AND NEW.to_state = 'https://tixology.dev/workflows/reviewed-build#ready'
      AND child.task_open = 1 AND work.pending_revision IS NULL
      AND COALESCE(work.effective_revision, child.version) = NEW.work_revision
      AND review.work_revision = NEW.work_revision AND selection.work_revision = NEW.work_revision
      AND review.event_id <> NEW.event_id AND review.recorded_at <= NEW.recorded_at
      AND child.accepted_at = selection.recorded_at AND child.accepted_by = selection.reviewer
      AND NEW.acceptance_actor = selection.reviewer AND NEW.builder = NEW.actor
      AND leaf.recipient = NEW.actor AND leaf.issuer = pin.enrollment_issuer
      AND leaf.issuer = approval.enrollment_issuer
      AND leaf.tree = 'task' AND leaf.branch = child.path AND leaf.actions = 4 AND leaf.delegable = 0
      AND NEW.actor NOT IN (selection.reviewer, approval.proposer, approval.enrollment_issuer)
      AND CASE WHEN json_valid(NEW.evidence) THEN
          json_extract(NEW.evidence, '$.kind') = 'worktreeEnrollment'
          AND json_extract(NEW.evidence, '$.source') = 'workflowBoundCredentialProvision'
          AND json_extract(NEW.evidence, '$.issuer') = leaf.issuer
          AND json_extract(NEW.evidence, '$.intake_event_id') = review.event_id
          ELSE 0 END
      AND NOT EXISTS (
          SELECT 1 FROM workflow_transition_receipts prior
          WHERE prior.task_id = NEW.task_id AND prior.event_id <> review.event_id
      )

 )
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion enrollment requires exact ordinal-two authority');
END;


-- Keep lineage verification in its own statement to stay below workerd's
-- SQLite expression depth limit on the shared receipt insertion path.
CREATE TRIGGER workflow_staged_suggestion_enrollment_lineage_guard
BEFORE INSERT ON workflow_transition_receipts
WHEN NEW.digest = '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73'
 AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
BEGIN
    SELECT RAISE(ABORT, 'staged suggestion enrollment requires exact ordinal-two authority')
    WHERE NOT EXISTS (
        SELECT 1 FROM workflow_staged_suggestion_selections selection
        JOIN workflow_staged_follow_up_approvals approval USING (proposal_id)
        JOIN workflow_working_profile_intakes intake ON intake.digest = selection.digest
        JOIN workflow_transition_receipts review ON review.task_id = selection.task_id
          AND review.digest = selection.digest AND review.transition = intake.intake_transition
        JOIN grants leaf ON leaf.id = NEW.authority_grant
        WHERE selection.task_id = NEW.task_id AND EXISTS (
          WITH RECURSIVE chain(id, parent_id, issuer, recipient, ordinal) AS (
              SELECT leaf.id, COALESCE(leaf.parent_id, projected.parent_id), leaf.issuer, leaf.recipient, 0
              FROM grants exact_leaf LEFT JOIN projected_grant_parents projected ON projected.grant_id = exact_leaf.id
              WHERE exact_leaf.id = leaf.id
              UNION ALL
              SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id),
                     grant.issuer, grant.recipient, child.ordinal + 1
              FROM chain child JOIN grants grant ON grant.id = child.parent_id
              LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
              WHERE child.ordinal < 31
          ), review_lineage AS (
              SELECT value FROM json_each(approval.authority_lineage)
              UNION ALL SELECT value FROM json_each(review.authority_lineage)
          ), review_authorities AS (
              SELECT json_extract(value, '$.recipient') AS principal,
                     json_type(value, '$.parent_id') IS NOT 'null' AS delegate FROM review_lineage
              UNION ALL
              SELECT json_extract(value, '$.issuer'), 1 FROM review_lineage entry
              WHERE json_type(entry.value, '$.parent_id') IS NOT 'null'
                AND NOT EXISTS (
                    SELECT 1 FROM review_lineage root
                    WHERE json_type(root.value, '$.parent_id') = 'null'
                      AND json_extract(root.value, '$.id') = json_extract(entry.value, '$.parent_id')
                      AND json_extract(root.value, '$.recipient') = json_extract(entry.value, '$.issuer')
                )
          ), issuer_authorities AS (
              SELECT recipient AS principal, parent_id IS NOT NULL AS delegate
              FROM chain WHERE ordinal > 0
              UNION ALL
              SELECT entry.issuer, 1 FROM chain entry
              WHERE entry.ordinal > 0 AND entry.parent_id IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM chain root
                    WHERE root.parent_id IS NULL AND root.id = entry.parent_id
                      AND root.recipient = entry.issuer)
          )
          SELECT 1
          WHERE EXISTS (SELECT 1 FROM chain WHERE parent_id IS NULL AND ordinal > 0)
            AND (SELECT COUNT(*) FROM chain) = CASE WHEN json_valid(NEW.authority_lineage)
                THEN json_array_length(NEW.authority_lineage) ELSE -1 END
            AND NOT EXISTS (
                SELECT 1 FROM chain
                LEFT JOIN json_each(CASE WHEN json_valid(NEW.authority_lineage)
                    THEN NEW.authority_lineage ELSE '[]' END) entry ON entry.key = chain.ordinal
                WHERE entry.type IS NOT 'object' OR (SELECT COUNT(*) FROM json_each(entry.value)) <> 4
                   OR json_extract(entry.value, '$.id') IS NOT chain.id
                   OR json_extract(entry.value, '$.parent_id') IS NOT chain.parent_id
                   OR (chain.parent_id IS NULL AND json_type(entry.value, '$.parent_id') IS NOT 'null')
                   OR json_extract(entry.value, '$.issuer') IS NOT chain.issuer
                   OR json_extract(entry.value, '$.recipient') IS NOT chain.recipient
            )
            AND NOT EXISTS (
                SELECT 1 FROM review_authorities WHERE principal IN (NEW.actor, leaf.issuer)
            )
            AND NOT EXISTS (
                SELECT 1 FROM issuer_authorities issuer
                WHERE issuer.principal IN (approval.proposer, selection.reviewer, NEW.actor)
                   OR EXISTS (SELECT 1 FROM review_authorities reviewer
                       WHERE reviewer.principal = issuer.principal AND (issuer.delegate OR reviewer.delegate))
            )
        )
    );
END;

-- Register the exact suggestion successor without changing earlier profile seals.
DROP TRIGGER workflow_working_profile_no_insert;
DROP TRIGGER workflow_working_profile_intake_no_insert;
DROP TRIGGER workflow_working_profile_capability_no_insert;

INSERT INTO workflow_working_profiles (digest, approval_gate)
VALUES ('36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73', 0);

INSERT INTO workflow_working_profile_intakes (digest, initial_state, intake_transition, ordinal)
VALUES (
    '36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73',
    'https://tixology.dev/workflows/reviewed-build#suggestion-review',
    'https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition',
    1
);

INSERT INTO workflow_working_profile_capabilities (digest, capability)
VALUES ('36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73', 'explicit-integration-hold');

CREATE TRIGGER workflow_working_profile_no_insert
BEFORE INSERT ON workflow_working_profiles
BEGIN SELECT RAISE(ABORT, 'working workflow profiles are sealed'); END;

CREATE TRIGGER workflow_working_profile_intake_no_insert
BEFORE INSERT ON workflow_working_profile_intakes
BEGIN SELECT RAISE(ABORT, 'working workflow profile intakes are sealed'); END;

CREATE TRIGGER workflow_working_profile_capability_no_insert
BEFORE INSERT ON workflow_working_profile_capabilities
BEGIN SELECT RAISE(ABORT, 'working workflow profile capabilities are sealed'); END;
