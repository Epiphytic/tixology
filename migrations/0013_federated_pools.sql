CREATE TABLE pool_bindings (
    id TEXT PRIMARY KEY,
    recipient TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('oidc', 'spiffe')),
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    claim TEXT NOT NULL,
    value TEXT NOT NULL,
    removed_at INTEGER
);

CREATE INDEX pool_bindings_evidence
    ON pool_bindings(kind, issuer, audience, claim, value)
    WHERE removed_at IS NULL;

CREATE TABLE pool_audit (
    sequence INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    grant_id TEXT REFERENCES grants(id),
    binding_id TEXT REFERENCES pool_bindings(id),
    mechanism TEXT
);

-- Track the latest use of each authorization path without creating a new
-- row for every read. Management actions retain their individual entries.
CREATE UNIQUE INDEX pool_read_audit_path ON pool_audit(actor, grant_id, binding_id, mechanism)
    WHERE action = 'read';

CREATE INDEX projected_grant_children ON projected_grant_parents(parent_id);

CREATE TRIGGER pool_binding_removed AFTER UPDATE OF removed_at ON pool_bindings
WHEN new.removed_at IS NOT old.removed_at
BEGIN
    INSERT INTO task_queue_authority_dirty VALUES (1) ON CONFLICT(id) DO NOTHING;
END;
