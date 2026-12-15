CREATE TABLE task_completion_suggestions (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    principal TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    requested_revision INTEGER,
    scope_digest TEXT NOT NULL,
    response TEXT NOT NULL CHECK (json_valid(response)),
    PRIMARY KEY (task_id, principal, claim_id)
);
