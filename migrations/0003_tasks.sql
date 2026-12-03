-- Old task nodes have no assignment, completion or lease rows and can be
-- claimed without a data backfill.
ALTER TABLE nodes ADD COLUMN task_open INTEGER NOT NULL DEFAULT 1 CHECK (task_open IN (0, 1));
CREATE INDEX open_task_paths ON nodes(path)
    WHERE task_open = 1 AND substr(path, 1, 6) = '/task/';

CREATE TABLE task_state (
    task_id TEXT NOT NULL PRIMARY KEY REFERENCES nodes(id),
    assignee TEXT,
    assigned_by TEXT,
    completed_at INTEGER,
    CHECK ((assignee IS NULL) = (assigned_by IS NULL))
);

CREATE TABLE task_leases (
    task_id TEXT NOT NULL PRIMARY KEY REFERENCES nodes(id),
    owner TEXT NOT NULL,
    token TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX task_leases_expires_at ON task_leases(expires_at);

CREATE TABLE task_handoffs (
    principal TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    response TEXT NOT NULL,
    PRIMARY KEY (principal, idempotency_key)
);

CREATE TABLE task_attributions (
    node_id TEXT NOT NULL REFERENCES nodes(id),
    node_version INTEGER NOT NULL,
    task_id TEXT NOT NULL REFERENCES nodes(id),
    principal TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (node_id, node_version)
);

-- Record each handoff-issued grant independently of its tree or branch.
CREATE TABLE task_handoff_grants (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    grant_id TEXT NOT NULL REFERENCES grants(id),
    PRIMARY KEY (task_id, grant_id)
);

-- Resolve revocation subtrees and find their current lease owners by index.
CREATE INDEX grants_parent_id ON grants(parent_id);
CREATE INDEX task_leases_owner ON task_leases(owner);
