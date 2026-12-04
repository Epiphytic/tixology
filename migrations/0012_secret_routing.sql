-- Copy the handoff links before rebuilding the grant table with widened masks.
CREATE TABLE secret_migration_provisioned AS SELECT * FROM provisioned_grants;
DROP TABLE provisioned_grants;
CREATE TABLE secret_migration_handoffs AS SELECT * FROM task_handoff_grants;
DROP TABLE task_handoff_grants;
ALTER TABLE grants RENAME TO secret_migration_grants;
DROP INDEX grants_recipient;
DROP INDEX grants_parent_id;

CREATE TABLE grants (
    id TEXT NOT NULL PRIMARY KEY,
    parent_id TEXT REFERENCES grants(id),
    issuer TEXT NOT NULL,
    recipient TEXT NOT NULL,
    tree TEXT NOT NULL CHECK (tree IN ('task', 'spec', 'history')),
    branch TEXT NOT NULL,
    actions INTEGER NOT NULL CHECK (actions BETWEEN 1 AND 127),
    expires_at INTEGER,
    delegable INTEGER NOT NULL CHECK (delegable IN (0, 1)),
    depth INTEGER NOT NULL CHECK (depth BETWEEN 1 AND 32),
    revoked_at INTEGER,
    deployment_depth INTEGER CHECK (deployment_depth BETWEEN 1 AND 32),
    CHECK ((parent_id IS NULL) = (depth = 1)),
    CHECK (substr(branch, 1, length(tree) + 2) = '/' || tree || '/'),
    CHECK (substr(branch, -1) = '/'),
    CHECK (CASE tree WHEN 'task' THEN (actions & 119) = actions
                     WHEN 'spec' THEN (actions & 51) = actions
                     WHEN 'history' THEN actions IN (1, 8, 9) END)
);
INSERT INTO grants
    SELECT id, parent_id, issuer, recipient, tree, branch,
           CASE WHEN parent_id IS NULL AND deployment_depth IS NULL
                     AND tree = 'task' AND branch = '/task/'
                     AND (id = 'root-' || tree OR id GLOB ('root-' || tree || '-*'))
                THEN actions | 64 ELSE actions END,
           expires_at, delegable, depth, revoked_at, deployment_depth
    FROM secret_migration_grants;
DROP TABLE secret_migration_grants;
CREATE INDEX grants_recipient ON grants(recipient, tree);
CREATE INDEX grants_parent_id ON grants(parent_id);

CREATE TABLE task_handoff_grants (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    grant_id TEXT NOT NULL REFERENCES grants(id),
    PRIMARY KEY (task_id, grant_id)
);
INSERT INTO task_handoff_grants SELECT * FROM secret_migration_handoffs;
DROP TABLE secret_migration_handoffs;

CREATE TABLE provisioned_grants (
    issuer TEXT NOT NULL,
    assignee TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    PRIMARY KEY (issuer, assignee, grant_id)
);
INSERT INTO provisioned_grants SELECT * FROM secret_migration_provisioned;
DROP TABLE secret_migration_provisioned;

CREATE TRIGGER task_queue_grant_revoked AFTER UPDATE OF revoked_at ON grants
WHEN new.revoked_at IS NOT old.revoked_at
BEGIN
    INSERT INTO task_queue_authority_dirty VALUES (1) ON CONFLICT(id) DO NOTHING;
END;

CREATE TRIGGER task_queue_grant_removed AFTER DELETE ON grants
BEGIN
    INSERT INTO task_queue_authority_dirty VALUES (1) ON CONFLICT(id) DO NOTHING;
END;

CREATE TABLE secret_designations (
    scope_kind INTEGER NOT NULL CHECK (scope_kind BETWEEN 0 AND 2),
    scope_path TEXT NOT NULL,
    reference TEXT NOT NULL,
    manager TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    purpose TEXT NOT NULL,
    max_ttl INTEGER NOT NULL,
    recipients TEXT NOT NULL,
    PRIMARY KEY (scope_kind, scope_path, reference, manager)
);

CREATE INDEX secret_designations_manager ON secret_designations(manager, grant_id);

CREATE TABLE secret_blocks (
    scope_kind INTEGER NOT NULL CHECK (scope_kind BETWEEN 1 AND 2),
    scope_path TEXT NOT NULL,
    reference TEXT NOT NULL,
    PRIMARY KEY (scope_kind, scope_path, reference)
);

CREATE TABLE secret_checkouts (
    scope_kind INTEGER NOT NULL,
    scope_path TEXT NOT NULL,
    reference TEXT NOT NULL,
    manager TEXT NOT NULL,
    generation TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (scope_kind, scope_path, reference),
    FOREIGN KEY (scope_kind, scope_path, reference, manager)
        REFERENCES secret_designations(scope_kind, scope_path, reference, manager) ON DELETE CASCADE
);

CREATE TABLE secret_issuance (
    request_id TEXT PRIMARY KEY NOT NULL,
    binding TEXT NOT NULL,
    status TEXT NOT NULL,
    recipe_version TEXT,
    request_event TEXT NOT NULL,
    delivery_event TEXT,
    last_delivery_event TEXT,
    discarded_for TEXT REFERENCES secret_issuance(request_id),
    requested_at INTEGER NOT NULL,
    changed_at INTEGER NOT NULL
);
