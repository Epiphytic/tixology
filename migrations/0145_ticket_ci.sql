CREATE TABLE ticket_ci_plans (
    digest TEXT PRIMARY KEY,
    document TEXT NOT NULL CHECK (json_valid(document))
) STRICT;

CREATE TABLE ticket_ci_requests (
    sequence INTEGER PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL REFERENCES nodes(id),
    revision INTEGER NOT NULL,
    repository TEXT NOT NULL,
    head TEXT NOT NULL,
    tree TEXT NOT NULL,
    plan_digest TEXT NOT NULL REFERENCES ticket_ci_plans(digest),
    document TEXT NOT NULL CHECK (json_valid(document)),
    UNIQUE (task_id, revision, repository, head, tree, plan_digest)
) STRICT;

CREATE INDEX ticket_ci_request_pages ON ticket_ci_requests(task_id, sequence);

CREATE TABLE ticket_ci_request_keys (
    actor TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    request_id TEXT NOT NULL REFERENCES ticket_ci_requests(request_id),
    PRIMARY KEY (actor, operation_key)
) STRICT;

CREATE TABLE ticket_ci_runs (
    sequence INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL REFERENCES ticket_ci_requests(request_id),
    check_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    UNIQUE (request_id, check_id, attempt)
) STRICT;

CREATE INDEX ticket_ci_run_pages ON ticket_ci_runs(request_id, sequence);

CREATE TABLE ticket_ci_run_transitions (
    run_id TEXT NOT NULL REFERENCES ticket_ci_runs(run_id),
    step INTEGER NOT NULL CHECK (step BETWEEN 1 AND 4),
    state TEXT NOT NULL CHECK (state IN ('queued','leased','running','timeout','cancelled','infrastructure_error')),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (run_id, step),
    UNIQUE (run_id, state)
) STRICT;

CREATE TABLE ticket_ci_receipts (
    run_id TEXT PRIMARY KEY REFERENCES ticket_ci_runs(run_id),
    envelope TEXT NOT NULL CHECK (json_valid(envelope) AND length(CAST(envelope AS BLOB)) <= 16384),
    archive_name TEXT NOT NULL,
    archive_sha256 TEXT NOT NULL
) STRICT;

CREATE TRIGGER ticket_ci_receipt_no_update BEFORE UPDATE ON ticket_ci_receipts
BEGIN
    SELECT RAISE(ABORT, 'CI receipt is immutable');
END;

CREATE TRIGGER ticket_ci_receipt_no_delete BEFORE DELETE ON ticket_ci_receipts
BEGIN
    SELECT RAISE(ABORT, 'CI receipt is immutable');
END;
