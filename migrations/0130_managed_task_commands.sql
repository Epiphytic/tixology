-- Operation and grant IDs survive task removal. Reusing a task or an ID must
-- never make a previously delivered command executable again.
CREATE TABLE managed_command_grants (
    grant TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    target TEXT NOT NULL,
    audience TEXT NOT NULL,
    command TEXT NOT NULL,
    generation TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT, WITHOUT ROWID;

CREATE TABLE managed_task_commands (
    operation TEXT PRIMARY KEY,
    grant TEXT NOT NULL REFERENCES managed_command_grants(grant),
    expires_at INTEGER NOT NULL,
    payload TEXT NOT NULL,
    digest TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    state TEXT NOT NULL CHECK (state IN (
        'submitted','accepted','running','cancel_requested','rejected',
        'succeeded','failed','cancelled','expired','outcome_unknown'
    )),
    result TEXT,
    updated_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX managed_command_delivery_grants
    ON managed_command_grants(task_id,target,generation) WHERE revoked_at IS NULL;
CREATE INDEX managed_command_delivery
    ON managed_task_commands(grant,expires_at,updated_at,operation)
    WHERE state IN ('submitted','accepted','running','cancel_requested');
