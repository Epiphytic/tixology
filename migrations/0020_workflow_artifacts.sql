CREATE TABLE workflow_artifacts (
    task_id TEXT NOT NULL,
    transition TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    base TEXT NOT NULL,
    head TEXT NOT NULL,
    bytes INTEGER NOT NULL CHECK (bytes BETWEEN 1 AND 32768),
    patch TEXT NOT NULL CHECK (length(CAST(patch AS BLOB)) = bytes),
    PRIMARY KEY (task_id, transition),
    FOREIGN KEY (task_id, transition)
        REFERENCES workflow_transition_receipts(task_id, transition)
);

CREATE TRIGGER workflow_artifacts_no_update BEFORE UPDATE ON workflow_artifacts
BEGIN
    SELECT RAISE(ABORT, 'workflow artifacts are immutable');
END;

CREATE TRIGGER workflow_artifacts_no_delete BEFORE DELETE ON workflow_artifacts
BEGIN
    SELECT RAISE(ABORT, 'workflow artifacts are immutable');
END;
