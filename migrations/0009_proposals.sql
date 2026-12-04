-- Copy the handoff links before rebuilding the grant table with widened masks.
CREATE TABLE proposal_migration_handoffs AS SELECT * FROM task_handoff_grants;
DROP TABLE task_handoff_grants;
ALTER TABLE grants RENAME TO proposal_migration_grants;
DROP INDEX grants_recipient;
DROP INDEX grants_parent_id;

CREATE TABLE grants (
    id TEXT NOT NULL PRIMARY KEY,
    parent_id TEXT REFERENCES grants(id),
    issuer TEXT NOT NULL,
    recipient TEXT NOT NULL,
    tree TEXT NOT NULL CHECK (tree IN ('task', 'spec', 'history')),
    branch TEXT NOT NULL,
    actions INTEGER NOT NULL CHECK (actions BETWEEN 1 AND 63),
    expires_at INTEGER,
    delegable INTEGER NOT NULL CHECK (delegable IN (0, 1)),
    depth INTEGER NOT NULL CHECK (depth BETWEEN 1 AND 32),
    revoked_at INTEGER,
    deployment_depth INTEGER CHECK (deployment_depth BETWEEN 1 AND 32),
    CHECK ((parent_id IS NULL) = (depth = 1)),
    CHECK (substr(branch, 1, length(tree) + 2) = '/' || tree || '/'),
    CHECK (substr(branch, -1) = '/'),
    CHECK (CASE tree WHEN 'task' THEN (actions & 55) = actions
                     WHEN 'spec' THEN (actions & 51) = actions
                     WHEN 'history' THEN actions IN (1, 8, 9) END)
);
INSERT INTO grants
    SELECT id, parent_id, issuer, recipient, tree, branch,
           CASE WHEN parent_id IS NULL AND deployment_depth IS NULL
                     AND tree IN ('task', 'spec') AND branch = '/' || tree || '/'
                     AND (id = 'root-' || tree OR id GLOB ('root-' || tree || '-*'))
                THEN actions | 48 ELSE actions END,
           expires_at, delegable, depth, revoked_at, deployment_depth
    FROM proposal_migration_grants;
DROP TABLE proposal_migration_grants;
CREATE INDEX grants_recipient ON grants(recipient, tree);
CREATE INDEX grants_parent_id ON grants(parent_id);

CREATE TABLE task_handoff_grants (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    grant_id TEXT NOT NULL REFERENCES grants(id),
    PRIMARY KEY (task_id, grant_id)
);
INSERT INTO task_handoff_grants SELECT * FROM proposal_migration_handoffs;
DROP TABLE proposal_migration_handoffs;

ALTER TABLE import_graphs ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

CREATE TABLE proposals (
    id TEXT NOT NULL PRIMARY KEY,
    proposer TEXT NOT NULL,
    proposed_at INTEGER NOT NULL,
    change TEXT NOT NULL,
    scopes TEXT NOT NULL,
    before_change TEXT NOT NULL,
    outcome TEXT NOT NULL DEFAULT 'pending'
        CHECK (outcome IN ('pending','approved','rejected','stale','ineligible')),
    reviewer TEXT,
    reviewed_at INTEGER,
    resulting_revisions TEXT,
    CHECK ((outcome = 'pending') = (reviewer IS NULL)),
    CHECK ((outcome = 'pending') = (reviewed_at IS NULL))
);
CREATE INDEX proposals_recent ON proposals(proposed_at DESC, id DESC);
CREATE INDEX proposals_pending ON proposals(proposed_at DESC, id DESC)
    WHERE outcome = 'pending';

CREATE TRIGGER proposal_outcome_immutable BEFORE UPDATE ON proposals
WHEN old.outcome != 'pending'
BEGIN
    SELECT RAISE(ABORT, 'proposal outcome is immutable');
END;

CREATE TABLE proposal_watch_dirty (
    proposal_id TEXT NOT NULL PRIMARY KEY REFERENCES proposals(id)
);
