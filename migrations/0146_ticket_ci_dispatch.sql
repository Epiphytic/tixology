CREATE TABLE ticket_ci_dispatch (
    request_id TEXT NOT NULL REFERENCES ticket_ci_requests(request_id),
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 0 AND 31),
    check_id TEXT NOT NULL,
    operation_id TEXT NOT NULL UNIQUE,
    required INTEGER NOT NULL CHECK (required IN (0,1)),
    PRIMARY KEY (request_id, ordinal),
    UNIQUE (request_id, check_id)
) STRICT;

INSERT INTO ticket_ci_dispatch(request_id,ordinal,check_id,operation_id,required)
SELECT r.request_id,c.key,json_extract(c.value,'$.check_id'),r.request_id || '.' || c.key,1
FROM ticket_ci_requests r, json_each(r.document,'$.checks') c;

CREATE TABLE ticket_ci_listeners (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL UNIQUE,
    last_poll_at INTEGER,
    generation INTEGER NOT NULL CHECK (generation BETWEEN 1 AND 2147483647),
    document TEXT NOT NULL CHECK (json_valid(document))
) STRICT;

CREATE TABLE ticket_ci_assignments (
    run_id TEXT PRIMARY KEY REFERENCES ticket_ci_runs(run_id),
    listener_id TEXT NOT NULL REFERENCES ticket_ci_listeners(id),
    generation INTEGER NOT NULL CHECK (generation BETWEEN 1 AND 2147483647),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    expires_at INTEGER NOT NULL,
    cancellation_confirmed_at INTEGER,
    archive_retention_seconds INTEGER NOT NULL CHECK (archive_retention_seconds > 0),
    document TEXT NOT NULL CHECK (json_valid(document)),
    UNIQUE (listener_id,generation,sequence)
) STRICT;

CREATE INDEX ticket_ci_assignment_expiry ON ticket_ci_assignments(expires_at);

ALTER TABLE ticket_ci_receipts ADD COLUMN verified_outcome TEXT
    CHECK (verified_outcome IN ('passed','failed','timeout','cancelled','infrastructure_error'));
ALTER TABLE ticket_ci_receipts ADD COLUMN archive_key_version INTEGER
    CHECK (archive_key_version > 0);
