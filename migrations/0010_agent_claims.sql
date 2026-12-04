-- Older leases sort before leases issued after this migration. Their original
-- creation times were not stored, so ties are ordered by task ID.
ALTER TABLE task_leases ADD COLUMN claimed_at INTEGER NOT NULL DEFAULT 0;
CREATE INDEX task_leases_owner_claimed ON task_leases(owner, claimed_at, task_id);

CREATE TABLE task_turn_updates (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    owner TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    comment TEXT NOT NULL,
    state TEXT,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, owner, claim_id, turn_id)
);

CREATE TABLE agent_context_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL
);
INSERT INTO agent_context_revision VALUES (1, 0);
CREATE TRIGGER agent_context_node_insert AFTER INSERT ON nodes
WHEN new.path NOT GLOB '/task/*'
BEGIN UPDATE agent_context_revision SET revision = revision + 1 WHERE id = 1; END;
CREATE TRIGGER agent_context_node_update AFTER UPDATE OF path, title, document, version ON nodes
WHEN new.path NOT GLOB '/task/*' OR old.path NOT GLOB '/task/*'
BEGIN UPDATE agent_context_revision SET revision = revision + 1 WHERE id = 1; END;
CREATE TRIGGER agent_context_node_delete AFTER DELETE ON nodes
WHEN old.path NOT GLOB '/task/*'
BEGIN UPDATE agent_context_revision SET revision = revision + 1 WHERE id = 1; END;
CREATE TRIGGER agent_context_edge_insert AFTER INSERT ON edges
WHEN new.kind = 'records' OR (new.kind = 'references' AND EXISTS (
    SELECT 1 FROM nodes WHERE id = new.from_id AND path GLOB '/spec/*'
))
BEGIN UPDATE agent_context_revision SET revision = revision + 1 WHERE id = 1; END;
CREATE TRIGGER agent_context_edge_update AFTER UPDATE ON edges
WHEN new.kind = 'records' OR (new.kind = 'references' AND EXISTS (
    SELECT 1 FROM nodes WHERE id = new.from_id AND path GLOB '/spec/*'
))
BEGIN UPDATE agent_context_revision SET revision = revision + 1 WHERE id = 1; END;
CREATE TRIGGER agent_context_edge_delete AFTER DELETE ON edges
WHEN old.kind = 'records' OR (old.kind = 'references' AND EXISTS (
    SELECT 1 FROM nodes WHERE id = old.from_id AND path GLOB '/spec/*'
))
BEGIN UPDATE agent_context_revision SET revision = revision + 1 WHERE id = 1; END;

CREATE INDEX task_turn_updates_task ON task_turn_updates(task_id);

CREATE TABLE provisioned_grants (
    issuer TEXT NOT NULL,
    assignee TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(id),
    PRIMARY KEY (issuer, assignee, grant_id)
);

CREATE TABLE task_queue_dirty (
    task_id TEXT PRIMARY KEY REFERENCES nodes(id)
);

CREATE TRIGGER task_queue_assigned AFTER UPDATE OF assignee ON task_state
WHEN new.assignee IS NOT old.assignee
BEGIN
    INSERT INTO task_queue_dirty (task_id) VALUES (new.task_id) ON CONFLICT(task_id) DO NOTHING;
END;

CREATE TRIGGER task_queue_assigned_insert AFTER INSERT ON task_state
WHEN new.assignee IS NOT NULL
BEGIN
    INSERT INTO task_queue_dirty (task_id) VALUES (new.task_id) ON CONFLICT(task_id) DO NOTHING;
END;

CREATE TRIGGER task_queue_dependency_completed AFTER UPDATE OF completed_at ON task_state
WHEN new.completed_at IS NOT NULL AND old.completed_at IS NULL
BEGIN
    INSERT INTO task_queue_dirty (task_id)
    SELECT from_id FROM edges WHERE to_id = new.task_id AND kind = 'depends_on'
    ON CONFLICT(task_id) DO NOTHING;
END;

CREATE TRIGGER task_queue_dependency_completed_insert AFTER INSERT ON task_state
WHEN new.completed_at IS NOT NULL
BEGIN
    INSERT INTO task_queue_dirty (task_id)
    SELECT from_id FROM edges WHERE to_id = new.task_id AND kind = 'depends_on'
    ON CONFLICT(task_id) DO NOTHING;
END;

CREATE TRIGGER task_queue_dependency_removed AFTER DELETE ON edges
WHEN old.kind = 'depends_on'
BEGIN
    INSERT INTO task_queue_dirty (task_id) VALUES (old.from_id) ON CONFLICT(task_id) DO NOTHING;
END;

CREATE TRIGGER agent_context_graph_insert AFTER INSERT ON import_graphs
BEGIN UPDATE agent_context_revision SET revision = revision + 1 WHERE id = 1; END;
CREATE TRIGGER agent_context_graph_update AFTER UPDATE ON import_graphs
BEGIN UPDATE agent_context_revision SET revision = revision + 1 WHERE id = 1; END;
CREATE TRIGGER agent_context_graph_delete AFTER DELETE ON import_graphs
BEGIN UPDATE agent_context_revision SET revision = revision + 1 WHERE id = 1; END;

CREATE TABLE task_queue_authority_dirty (id INTEGER PRIMARY KEY CHECK (id = 1));

CREATE TRIGGER task_queue_grant_revoked AFTER UPDATE OF revoked_at ON grants
WHEN new.revoked_at IS NOT old.revoked_at
BEGIN
    INSERT INTO task_queue_authority_dirty VALUES (1) ON CONFLICT(id) DO NOTHING;
END;

CREATE TRIGGER task_queue_grant_removed AFTER DELETE ON grants
BEGIN
    INSERT INTO task_queue_authority_dirty VALUES (1) ON CONFLICT(id) DO NOTHING;
END;

CREATE TRIGGER task_queue_key_revoked AFTER INSERT ON revoked_keys
BEGIN
    INSERT INTO task_queue_authority_dirty VALUES (1) ON CONFLICT(id) DO NOTHING;
END;
