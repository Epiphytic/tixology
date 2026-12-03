ALTER TABLE nodes ADD COLUMN version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0);
ALTER TABLE nodes ADD COLUMN document TEXT NOT NULL DEFAULT 'null';

CREATE TABLE typed_edges (
    from_id TEXT NOT NULL REFERENCES nodes(id),
    to_id TEXT NOT NULL REFERENCES nodes(id),
    kind TEXT NOT NULL CHECK (kind IN ('depends_on', 'references', 'records')),
    PRIMARY KEY (from_id, to_id, kind)
);
INSERT INTO typed_edges (from_id, to_id, kind)
    SELECT from_id, to_id, 'references' FROM edges;
DROP TABLE edges;
ALTER TABLE typed_edges RENAME TO edges;
CREATE INDEX edges_to_id ON edges(to_id, from_id, kind);

-- Every database belongs to a single project. Each grant implicitly belongs
-- to that project, including its complete parent chain.
CREATE TABLE grants (
    id TEXT NOT NULL PRIMARY KEY,
    parent_id TEXT REFERENCES grants(id),
    issuer TEXT NOT NULL,
    recipient TEXT NOT NULL,
    tree TEXT NOT NULL CHECK (tree IN ('task', 'spec', 'history')),
    branch TEXT NOT NULL,
    actions INTEGER NOT NULL CHECK (actions BETWEEN 1 AND 15),
    expires_at INTEGER,
    delegable INTEGER NOT NULL CHECK (delegable IN (0, 1)),
    depth INTEGER NOT NULL CHECK (depth BETWEEN 1 AND 32),
    revoked_at INTEGER
);
CREATE INDEX grants_recipient ON grants(recipient, tree);
CREATE TABLE revoked_keys (
    principal TEXT NOT NULL PRIMARY KEY,
    revoked_at INTEGER NOT NULL
);
CREATE TABLE consumed_events (
    id TEXT NOT NULL PRIMARY KEY,
    valid_until INTEGER NOT NULL
);
CREATE INDEX consumed_events_valid_until ON consumed_events(valid_until);
