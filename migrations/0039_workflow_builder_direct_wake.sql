CREATE TABLE workflow_builder_wake_versions (
    grant_id TEXT NOT NULL PRIMARY KEY,
    version INTEGER NOT NULL CHECK (typeof(version) = 'integer' AND version >= 1)
) WITHOUT ROWID;

CREATE TABLE workflow_builder_lease_tickets (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    grant_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt, generation),
    UNIQUE (task_id, attempt)
) WITHOUT ROWID;

CREATE INDEX workflow_builder_lease_tickets_due
ON workflow_builder_lease_tickets (expires_at, task_id, attempt, generation);

-- Load current tickets, including leases that are already due. Leave the
-- version table empty until the first direct mutation or expiry. The frozen
-- pin still qualifies if the project changed its active digest.
INSERT INTO workflow_builder_lease_tickets (task_id, attempt, generation, grant_id, expires_at)
SELECT lease.task_id, lease.attempt, lease.generation, lease.grant_id, lease.expires_at
FROM task_workflow_pins pin
JOIN workflow_attempts attempt ON attempt.task_id = pin.task_id AND attempt.digest = pin.digest
    AND attempt.attempt = (SELECT MAX(latest.attempt) FROM workflow_attempts latest WHERE latest.task_id = pin.task_id)
JOIN workflow_role_lease_claims lease ON lease.task_id = attempt.task_id AND lease.attempt = attempt.attempt
    AND lease.digest = attempt.digest AND lease.work_revision = attempt.work_revision AND lease.state = pin.state
    AND lease.role = 'https://tixology.dev/workflows/reviewed-build#builder'
    AND lease.generation = (
        SELECT MAX(latest.generation) FROM workflow_role_lease_claims latest
        WHERE latest.task_id = attempt.task_id AND latest.attempt = attempt.attempt AND latest.role = lease.role
    )
WHERE pin.digest = 'cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984'
  AND pin.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready'
  AND EXISTS (
      SELECT 1 FROM workflow_attempt_effective_enrollments enrollment
      WHERE enrollment.task_id = attempt.task_id AND enrollment.attempt = attempt.attempt
        AND enrollment.enrollment_event = attempt.enrollment_event
        AND enrollment.grant_id = lease.grant_id AND enrollment.actor = lease.holder
  )
  AND NOT EXISTS (
      SELECT 1 FROM workflow_attempt_receipts receipt
      WHERE receipt.task_id = attempt.task_id AND receipt.attempt = attempt.attempt
        AND receipt.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
  );

-- Both rework receipts open their attempt before they move its pin.
CREATE TRIGGER workflow_attempts_builder_wake AFTER INSERT ON workflow_attempts
WHEN NEW.digest = 'cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984'
BEGIN
    DELETE FROM workflow_builder_lease_tickets WHERE task_id = NEW.task_id AND attempt < NEW.attempt;

    INSERT INTO workflow_builder_wake_versions (grant_id, version)
    SELECT enrollment.grant_id, 1
    FROM workflow_attempt_effective_enrollments enrollment
    WHERE enrollment.task_id = NEW.task_id AND enrollment.attempt = NEW.attempt
      AND enrollment.digest = NEW.digest AND enrollment.work_revision = NEW.work_revision
      AND enrollment.enrollment_event = NEW.enrollment_event
    ON CONFLICT (grant_id) DO UPDATE SET version = version + 1;
END;

-- The existing claim guard verifies the current attempt, exact grant and
-- generation before this trigger sees the immutable receipt.
CREATE TRIGGER workflow_role_lease_claims_builder_wake AFTER INSERT ON workflow_role_lease_claims
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#builder'
  AND NEW.digest = 'cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984'
BEGIN
    DELETE FROM workflow_builder_lease_tickets
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt AND generation < NEW.generation;

    INSERT INTO workflow_builder_lease_tickets (task_id, attempt, generation, grant_id, expires_at)
    VALUES (NEW.task_id, NEW.attempt, NEW.generation, NEW.grant_id, NEW.expires_at);

    INSERT INTO workflow_builder_wake_versions (grant_id, version)
    VALUES (NEW.grant_id, 1)
    ON CONFLICT (grant_id) DO UPDATE SET version = version + 1;
END;

-- Use the verified receipt, since the pin can move in another AFTER trigger.
-- A receipt still invalidates the grant if the scheduler removed the ticket.
CREATE TRIGGER workflow_attempt_receipts_builder_wake AFTER INSERT ON workflow_attempt_receipts
WHEN NEW.role = 'https://tixology.dev/workflows/reviewed-build#builder'
  AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#submit-transition'
  AND NEW.digest = 'cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984'
BEGIN
    DELETE FROM workflow_builder_lease_tickets
    WHERE task_id = NEW.task_id AND attempt = NEW.attempt
      AND generation = NEW.generation AND grant_id = NEW.grant_id;

    INSERT INTO workflow_builder_wake_versions (grant_id, version)
    VALUES (NEW.grant_id, 1)
    ON CONFLICT (grant_id) DO UPDATE SET version = version + 1;
END;
