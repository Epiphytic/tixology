CREATE TABLE workflow_root_budgets (
    root_id TEXT PRIMARY KEY REFERENCES nodes (id),
    policy TEXT NOT NULL CHECK (json_valid(policy)),
    recorded_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE workflow_budget_reservations (
    lease_event_id TEXT PRIMARY KEY REFERENCES workflow_working_role_leases (event_id),
    root_id TEXT NOT NULL REFERENCES workflow_root_budgets (root_id),
    stage TEXT NOT NULL CHECK (stage IN ('build', 'review', 'integration')),
    retry INTEGER NOT NULL CHECK (retry IN (0, 1)),
    tokens INTEGER NOT NULL CHECK (tokens >= 0),
    cost_micros INTEGER NOT NULL CHECK (cost_micros >= 0),
    seconds INTEGER NOT NULL CHECK (seconds > 0),
    actual_tokens INTEGER CHECK (actual_tokens >= 0),
    actual_cost_micros INTEGER CHECK (actual_cost_micros >= 0),
    actual_seconds INTEGER CHECK (actual_seconds >= 0),
    CHECK ((actual_tokens IS NULL) = (actual_cost_micros IS NULL)),
    CHECK ((actual_tokens IS NULL) = (actual_seconds IS NULL))
) STRICT, WITHOUT ROWID;

CREATE INDEX workflow_budget_reservations_root ON workflow_budget_reservations (root_id);

CREATE TABLE workflow_budget_usage_receipts (
    actor TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    lease_event_id TEXT NOT NULL REFERENCES workflow_budget_reservations (lease_event_id),
    fingerprint TEXT NOT NULL,
    receipt TEXT NOT NULL CHECK (json_valid(receipt)),
    PRIMARY KEY (actor, operation_key)
) STRICT, WITHOUT ROWID;

CREATE INDEX workflow_budget_usage_lease ON workflow_budget_usage_receipts (lease_event_id);

CREATE TABLE workflow_budget_findings (
    root_id TEXT NOT NULL REFERENCES workflow_root_budgets (root_id),
    fingerprint TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES nodes (id),
    child_id TEXT UNIQUE REFERENCES nodes (id),
    PRIMARY KEY (root_id, fingerprint)
) STRICT, WITHOUT ROWID;

CREATE TABLE workflow_budget_finding_evidence (
    root_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES nodes (id),
    revision INTEGER NOT NULL,
    evidence TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    FOREIGN KEY (root_id, fingerprint) REFERENCES workflow_budget_findings (root_id, fingerprint),
    PRIMARY KEY (root_id, fingerprint, task_id, revision, evidence)
) STRICT, WITHOUT ROWID;

CREATE TABLE workflow_budget_finding_receipts (
    actor TEXT NOT NULL,
    root_id TEXT NOT NULL REFERENCES workflow_root_budgets (root_id),
    operation_key TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES nodes (id),
    fingerprint TEXT NOT NULL,
    receipt TEXT NOT NULL CHECK (json_valid(receipt)),
    PRIMARY KEY (actor, operation_key)
) STRICT, WITHOUT ROWID;

CREATE INDEX workflow_budget_finding_receipt_root ON workflow_budget_finding_receipts (root_id);

CREATE TABLE workflow_budget_stop_receipts (
    sequence INTEGER PRIMARY KEY,
    lease_event_id TEXT NOT NULL REFERENCES workflow_budget_reservations (lease_event_id),
    turn TEXT NOT NULL,
    evidence TEXT NOT NULL,
    progress TEXT,
    action TEXT NOT NULL CHECK (action IN ('continue', 'diagnose', 'suspend')),
    event_id TEXT NOT NULL UNIQUE,
    fingerprint TEXT NOT NULL,
    UNIQUE (lease_event_id, turn)
) STRICT;

CREATE TABLE workflow_budget_stalls (
    task_id TEXT NOT NULL REFERENCES nodes (id),
    work_revision INTEGER NOT NULL,
    role TEXT NOT NULL,
    lease_event_id TEXT NOT NULL UNIQUE REFERENCES workflow_budget_reservations (lease_event_id),
    stop_event_id TEXT NOT NULL UNIQUE REFERENCES workflow_budget_stop_receipts (event_id),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, work_revision, role)
) STRICT, WITHOUT ROWID;

CREATE TABLE workflow_budget_cleanup (
    lease_event_id TEXT NOT NULL REFERENCES workflow_budget_stalls (lease_event_id),
    resource TEXT NOT NULL,
    owner TEXT NOT NULL,
    evidence TEXT NOT NULL,
    reason TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    PRIMARY KEY (lease_event_id, resource)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER workflow_budget_stall_notification AFTER INSERT ON workflow_budget_stalls
BEGIN
    INSERT INTO workflow_dispatch_dirty (task_id) VALUES (NEW.task_id)
    ON CONFLICT DO NOTHING;
END;

DROP VIEW workflow_working_lease_fences;
-- Project role retirement from accepted signed work. Preserve the originally
-- recorded lease expiry and its append-only renewals for exact receipt replay.
CREATE VIEW workflow_working_lease_fences AS
WITH finished AS (
    SELECT task_id, lease_role AS role, lease_generation AS generation,
           MIN(recorded_at) AS retired_at
    FROM workflow_working_role_events
    WHERE transition IN (
        'https://tixology.dev/workflows/reviewed-build#submit-transition',
        'https://tixology.dev/workflows/reviewed-build#integrate-transition',
        'https://tixology.dev/workflows/reviewed-build#acknowledge-builder-hold-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-technical-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition',
        'https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition',
        'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition'
    )
    GROUP BY task_id, lease_role, lease_generation
), retirements AS (
    SELECT * FROM finished
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_builder_hold_proofs proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
    WHERE proof.action = 'force'
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_integration_invalidations proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_review_hold_proofs proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
    WHERE proof.action IN ('ack', 'force')
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_technical_review_hold_proofs proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
    WHERE proof.action IN ('ack', 'force')
), all_retirements AS (
    SELECT * FROM retirements
    UNION ALL
    SELECT proof.task_id, lease.role, lease.generation, event.recorded_at
    FROM workflow_working_integration_hold_proofs proof
    JOIN workflow_working_role_events event USING (task_id, event_id)
    JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
    WHERE proof.action IN ('ack', 'force', 'expire')
    UNION ALL
    SELECT stall.task_id, lease.role, lease.generation, stall.recorded_at
    FROM workflow_budget_stalls stall
    JOIN workflow_working_role_leases lease ON lease.event_id = stall.lease_event_id
), first_retirement AS (
    SELECT task_id, role, generation, MIN(retired_at) AS retired_at
    FROM all_retirements GROUP BY task_id, role, generation
)
SELECT lease.*, first_retirement.retired_at,
       MIN(lease.effective_expires_at, COALESCE(first_retirement.retired_at, lease.effective_expires_at)) AS active_until
FROM workflow_working_effective_leases lease
LEFT JOIN first_retirement USING (task_id, role, generation);
