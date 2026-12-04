CREATE TABLE IF NOT EXISTS deployment_anchors (
    generation INTEGER PRIMARY KEY,
    principal TEXT NOT NULL UNIQUE,
    configured_version INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS deployment_anchors_version ON deployment_anchors(configured_version);

CREATE TABLE IF NOT EXISTS deployment_version (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    version INTEGER NOT NULL,
    ledger TEXT NOT NULL
);
INSERT INTO deployment_version VALUES (1, 0, lower(hex(randomblob(32)))) ON CONFLICT(singleton) DO NOTHING;

CREATE TABLE IF NOT EXISTS deployment_revisions (
    version INTEGER PRIMARY KEY,
    revision TEXT NOT NULL
);
INSERT INTO deployment_revisions VALUES (0, lower(hex(randomblob(32)))) ON CONFLICT(version) DO NOTHING;

CREATE TABLE IF NOT EXISTS deployment_grants (
    sequence INTEGER PRIMARY KEY,
    generation INTEGER NOT NULL REFERENCES deployment_anchors(generation),
    id TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    parent_id TEXT,
    issuer TEXT NOT NULL,
    recipient TEXT NOT NULL,
    project TEXT,
    branch TEXT,
    actions INTEGER,
    expires_at INTEGER,
    delegable INTEGER NOT NULL,
    depth INTEGER NOT NULL CHECK (depth BETWEEN 1 AND 32),
    UNIQUE (generation, id),
    FOREIGN KEY (generation, parent_id) REFERENCES deployment_grants(generation, id)
);
CREATE INDEX IF NOT EXISTS deployment_grants_parent ON deployment_grants(generation, parent_id);
CREATE INDEX IF NOT EXISTS deployment_grants_recipient ON deployment_grants(generation, recipient);

CREATE TABLE IF NOT EXISTS deployment_revocations (
    principal TEXT PRIMARY KEY NOT NULL,
    revoked_at INTEGER NOT NULL,
    version INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS deployment_revocations_version ON deployment_revocations(version);

CREATE TABLE IF NOT EXISTS consumed_events (
    id TEXT NOT NULL PRIMARY KEY,
    valid_until INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS consumed_events_valid_until ON consumed_events(valid_until);

-- Implicit deployment grants inherit the new project action set. Advance the
-- ledger once so existing projections refresh from the original grant masks.
CREATE TABLE IF NOT EXISTS deployment_schema (
    version INTEGER PRIMARY KEY
);
UPDATE deployment_version SET version = version + 1
    WHERE version > 0 AND NOT EXISTS (SELECT 1 FROM deployment_schema WHERE version = 1);
INSERT INTO deployment_revisions
    SELECT version, lower(hex(randomblob(32))) FROM deployment_version
    WHERE NOT EXISTS (SELECT 1 FROM deployment_schema WHERE version = 1)
    ON CONFLICT(version) DO NOTHING;
INSERT INTO deployment_schema VALUES (1) ON CONFLICT(version) DO NOTHING;
