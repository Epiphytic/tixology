CREATE TABLE ticket_ci_plan_delegations (
    principal TEXT NOT NULL,
    repository TEXT NOT NULL,
    allowed_check_kind TEXT NOT NULL,
    granted_by TEXT NOT NULL,
    granted_at INTEGER NOT NULL,
    revoked_at INTEGER,
    PRIMARY KEY (principal, repository)
);

CREATE TABLE ticket_ci_plan_approvals (
    plan_digest TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at INTEGER NOT NULL,
    PRIMARY KEY (plan_digest, approved_by)
);
