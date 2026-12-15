CREATE TABLE knowledge_policy_revisions (
    id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    effective_at INTEGER NOT NULL,
    expires_at INTEGER CHECK (expires_at > effective_at),
    policy TEXT CHECK (policy IS NULL OR (json_valid(policy) AND json_type(policy) = 'object')),
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (recorded_at <= effective_at),
    PRIMARY KEY (id, revision),
    CHECK (policy IS NOT NULL OR (expires_at IS NULL AND effective_at = recorded_at))
) STRICT, WITHOUT ROWID;

CREATE TRIGGER knowledge_policy_no_update BEFORE UPDATE ON knowledge_policy_revisions
BEGIN SELECT RAISE(ABORT, 'policy revisions are immutable'); END;

CREATE TRIGGER knowledge_policy_no_delete BEFORE DELETE ON knowledge_policy_revisions
BEGIN SELECT RAISE(ABORT, 'policy revisions are immutable'); END;
