CREATE TABLE workflow_transition_receipts (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    transition TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    work_revision INTEGER NOT NULL,
    acceptance_actor TEXT NOT NULL,
    builder TEXT,
    authority_grant TEXT NOT NULL,
    authority_lineage TEXT NOT NULL,
    evidence TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, transition),
    UNIQUE (task_id, actor, idempotency_key)
);

CREATE TRIGGER workflow_transition_receipts_no_update BEFORE UPDATE ON workflow_transition_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow transition receipts are immutable');
END;

CREATE TRIGGER workflow_transition_receipts_no_delete BEFORE DELETE ON workflow_transition_receipts
BEGIN
    SELECT RAISE(ABORT, 'workflow transition receipts are immutable');
END;
