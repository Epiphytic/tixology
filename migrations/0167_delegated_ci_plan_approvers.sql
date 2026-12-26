CREATE TABLE ticket_ci_plan_delegations (
    principal TEXT PRIMARY KEY,
    repository TEXT NOT NULL,
    allowed_check_kind TEXT NOT NULL,
    granted_by TEXT NOT NULL,
    granted_at INTEGER NOT NULL,
    revoked_at INTEGER
);
