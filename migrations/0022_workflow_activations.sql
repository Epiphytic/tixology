CREATE TABLE workflow_activations (
    workflow_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 1),
    digest TEXT REFERENCES workflow_packages(digest),
    actor TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    event_id TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (workflow_id, generation),
    UNIQUE (actor, idempotency_key)
);

CREATE TRIGGER workflow_activations_package
BEFORE INSERT ON workflow_activations
WHEN NEW.digest IS NOT NULL AND NEW.workflow_id IS NOT (
    SELECT workflow_id FROM workflow_packages WHERE digest = NEW.digest
)
BEGIN
    SELECT RAISE(ABORT, 'activation digest belongs to another workflow');
END;

CREATE TRIGGER workflow_activations_no_update BEFORE UPDATE ON workflow_activations
BEGIN
    SELECT RAISE(ABORT, 'workflow activations are append-only');
END;

CREATE TRIGGER workflow_activations_no_delete BEFORE DELETE ON workflow_activations
BEGIN
    SELECT RAISE(ABORT, 'workflow activations are append-only');
END;
