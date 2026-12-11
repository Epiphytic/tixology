CREATE TABLE workflow_staged_follow_up_approvals (
    proposal_id TEXT PRIMARY KEY NOT NULL REFERENCES proposals(id),
    proposal_digest TEXT NOT NULL CHECK (
        length(proposal_digest) = 64 AND proposal_digest NOT GLOB '*[^0-9a-f]*'
    ),
    proposer TEXT NOT NULL,
    reviewer TEXT NOT NULL CHECK (reviewer <> proposer),
    parent_id TEXT NOT NULL REFERENCES nodes(id),
    result_task_id TEXT NOT NULL UNIQUE REFERENCES nodes(id),
    result_version INTEGER NOT NULL CHECK (typeof(result_version) = 'integer' AND result_version > 0),
    result_work_revision INTEGER NOT NULL CHECK (
        typeof(result_work_revision) = 'integer' AND result_work_revision = result_version
    ),
    enrollment_issuer TEXT NOT NULL CHECK (enrollment_issuer NOT IN (proposer, reviewer)),
    grant_id TEXT NOT NULL REFERENCES grants(id),
    authority_lineage TEXT NOT NULL CHECK (
        CASE WHEN json_valid(authority_lineage) THEN json_type(authority_lineage) = 'array' ELSE 0 END
    ),
    review_event_id TEXT NOT NULL UNIQUE CHECK (length(review_event_id) > 0),
    request_id TEXT NOT NULL CHECK (length(request_id) > 0),
    request_digest TEXT NOT NULL CHECK (
        length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'
    ),
    reviewed_at INTEGER NOT NULL CHECK (typeof(reviewed_at) = 'integer' AND reviewed_at > 0),
    outcome TEXT NOT NULL CHECK (outcome = 'approved'),
    credential_mechanism TEXT NOT NULL CHECK (credential_mechanism IN ('nostr', 'jwt_dpop', 'oidc_dpop')),
    UNIQUE (reviewer, request_id)
);

-- The writer checks current grant liveness and its complete lineage in the
-- same transaction, using the request clock in seconds. This guard verifies
-- structural identity without a second authorization clock.
CREATE TRIGGER workflow_staged_follow_up_approval_guard
BEFORE INSERT ON workflow_staged_follow_up_approvals
WHEN EXISTS (
    SELECT 1 FROM workflow_staged_follow_up_approvals prior
    WHERE prior.proposal_id = NEW.proposal_id OR prior.result_task_id = NEW.result_task_id
       OR prior.review_event_id = NEW.review_event_id
       OR (prior.reviewer = NEW.reviewer AND prior.request_id = NEW.request_id)
)
OR NOT EXISTS (
    SELECT 1 FROM proposals proposal
    JOIN nodes parent ON parent.id = NEW.parent_id AND parent.task_open = 1
    JOIN nodes child ON child.id = NEW.result_task_id AND child.task_open = 1
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.tree = 'task'
        AND grant.recipient = NEW.reviewer AND (grant.actions & 34) <> 0
    LEFT JOIN task_work_state work ON work.task_id = child.id
    WHERE proposal.id = NEW.proposal_id AND proposal.outcome = 'approved'
      AND proposal.reviewer = NEW.reviewer AND proposal.proposer = NEW.proposer
      AND proposal.reviewed_at = NEW.reviewed_at AND proposal.proposed_at <= NEW.reviewed_at
      AND json_extract(proposal.change, '$.kind') = 'follow_up'
      AND json_extract(proposal.change, '$.id') = child.id
      AND json_extract(proposal.change, '$.parent_id') = parent.id
      AND json_extract(proposal.change, '$.expected_version') = parent.version
      AND json_extract(proposal.change, '$.title') = child.title
      AND json_extract(proposal.change, '$.description') IS json_extract(child.document, '$.description')
      AND json_array_length(proposal.scopes, '$.change') = 1
      AND json_extract(proposal.scopes, '$.change[0]') = parent.path
      AND json_type(proposal.resulting_revisions) = 'array'
      AND json_array_length(proposal.resulting_revisions) = 1
      AND json_extract(proposal.resulting_revisions, '$[0].id') = child.id
      AND json_extract(proposal.resulting_revisions, '$[0].version') = NEW.result_version
      AND child.path = parent.path || child.id || '/'
      AND substr(parent.path, 1, length(grant.branch)) = grant.branch
      AND substr(child.path, 1, length(grant.branch)) = grant.branch
      AND child.version = NEW.result_version
      AND COALESCE(work.effective_revision, child.version) = NEW.result_work_revision
      AND work.pending_revision IS NULL
      AND child.accepted_at IS NULL AND child.accepted_by IS NULL AND child.accepted_implicitly = 0
      AND NOT EXISTS (SELECT 1 FROM task_workflow_pins pin WHERE pin.task_id = child.id)
      AND NOT EXISTS (SELECT 1 FROM task_claim_acquisitions claim WHERE claim.task_id = child.id)
      AND NOT EXISTS (SELECT 1 FROM task_leases lease WHERE lease.task_id = child.id)
)
OR NOT EXISTS (
    WITH RECURSIVE chain(id, parent_id, issuer, recipient, ordinal) AS (
        SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id),
               grant.issuer, grant.recipient, 0
        FROM grants grant LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
        WHERE grant.id = NEW.grant_id
        UNION ALL
        SELECT grant.id, COALESCE(grant.parent_id, projected.parent_id),
               grant.issuer, grant.recipient, child.ordinal + 1
        FROM chain child JOIN grants grant ON grant.id = child.parent_id
        LEFT JOIN projected_grant_parents projected ON projected.grant_id = grant.id
        WHERE child.ordinal < 31
    )
    SELECT 1 WHERE EXISTS (SELECT 1 FROM chain WHERE parent_id IS NULL)
      AND (SELECT COUNT(*) FROM chain) = json_array_length(NEW.authority_lineage)
      AND NOT EXISTS (
          SELECT 1 FROM chain
          LEFT JOIN json_each(NEW.authority_lineage) entry ON entry.key = chain.ordinal
          WHERE chain.recipient IN (NEW.proposer, NEW.enrollment_issuer)
             OR (chain.parent_id IS NOT NULL AND chain.issuer IN (NEW.proposer, NEW.enrollment_issuer))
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
    SELECT RAISE(ABORT, 'staged follow-up approval requires the exact proposal, result and review authority');
END;

CREATE TRIGGER workflow_staged_follow_up_approval_no_update
BEFORE UPDATE ON workflow_staged_follow_up_approvals
BEGIN
    SELECT RAISE(ABORT, 'staged follow-up approval is immutable');
END;

CREATE TRIGGER workflow_staged_follow_up_approval_no_delete
BEFORE DELETE ON workflow_staged_follow_up_approvals
BEGIN
    SELECT RAISE(ABORT, 'staged follow-up approval is immutable');
END;

CREATE TRIGGER workflow_staged_follow_up_proposal_no_replace
BEFORE INSERT ON proposals
WHEN EXISTS (SELECT 1 FROM workflow_staged_follow_up_approvals WHERE proposal_id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'staged follow-up disposition is immutable');
END;

-- No current adapter may consume this approval. A future staged profile
-- must explicitly replace this fence for its reviewed intake route.
CREATE TRIGGER workflow_staged_follow_up_no_legacy_intake
BEFORE INSERT ON workflow_transition_receipts
WHEN NEW.transition = 'https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition'
AND EXISTS (
    SELECT 1 FROM workflow_staged_follow_up_approvals WHERE result_task_id = NEW.task_id
)
BEGIN
    SELECT RAISE(ABORT, 'staged follow-up approval requires staged suggestion intake');
END;
