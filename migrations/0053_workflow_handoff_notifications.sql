-- Store notifications with the receipts that authorize the handoff. The existing
-- receipt handlers still apply the pin and lease rules in the same transaction.
-- Historical receipts stay readable and do not send new notifications on replay.
CREATE TABLE workflow_handoff_notifications (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    workflow_digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    attempt INTEGER NOT NULL,
    work_revision INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'transition',
    transition TEXT,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    actor TEXT NOT NULL,
    request_id TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (typeof(recorded_at) = 'integer' AND recorded_at >= 0),
    lease_role TEXT,
    lease_generation INTEGER,
    UNIQUE (task_id, actor, request_id),
    CHECK ((kind = 'transition' AND transition IS NOT NULL)
        OR (kind = 'integration-authorization' AND transition IS NULL AND from_state = to_state)),
    CHECK ((lease_role IS NULL AND lease_generation IS NULL)
        OR (lease_role IS NOT NULL AND lease_generation IS NOT NULL AND lease_generation > 0))
);

CREATE VIEW workflow_handoff_notification_packages AS
SELECT digest FROM workflow_role_preview_packages
WHERE version IN ('2.0.0-role-lease-preview.7', '2.0.0-role-lease-preview.8',
                  '2.0.0-role-lease-preview.9', '2.0.0-role-lease-preview.10',
                  '2.0.0-role-lease-preview.11');

CREATE TRIGGER workflow_handoff_notifications_no_replace BEFORE INSERT ON workflow_handoff_notifications
WHEN EXISTS (
    SELECT 1 FROM workflow_handoff_notifications WHERE sequence = NEW.sequence
) OR EXISTS (
    SELECT 1 FROM workflow_handoff_notifications WHERE event_id = NEW.event_id
) OR EXISTS (
    SELECT 1 FROM workflow_handoff_notifications
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id
)
BEGIN
    SELECT RAISE(ABORT, 'workflow notification already exists');
END;

CREATE TRIGGER workflow_handoff_notifications_no_update BEFORE UPDATE ON workflow_handoff_notifications
BEGIN
    SELECT RAISE(ABORT, 'workflow notifications are immutable');
END;

CREATE TRIGGER workflow_handoff_notifications_no_delete BEFORE DELETE ON workflow_handoff_notifications
BEGIN
    SELECT RAISE(ABORT, 'workflow notifications are immutable');
END;

CREATE TRIGGER workflow_transition_receipts_notify AFTER INSERT ON workflow_transition_receipts
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
  AND NEW.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
         actor, request_id, event_id, recorded_at, lease_role, lease_generation)
    VALUES (NEW.task_id, NEW.digest, 1, NEW.work_revision,
            NEW.transition, NEW.from_state, NEW.to_state,
            NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at, NULL, NULL);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;

CREATE TRIGGER workflow_attempt_receipts_notify AFTER INSERT ON workflow_attempt_receipts
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
         actor, request_id, event_id, recorded_at, lease_role, lease_generation)
    VALUES (NEW.task_id, NEW.digest, NEW.attempt, NEW.work_revision,
            NEW.transition, NEW.from_state, NEW.to_state,
            NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at, NEW.role, NEW.generation);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;

CREATE TRIGGER workflow_attempt_dispatch_receipts_notify AFTER INSERT ON workflow_attempt_dispatch_receipts
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
         actor, request_id, event_id, recorded_at, lease_role, lease_generation)
    VALUES (NEW.task_id, NEW.digest, NEW.attempt, NEW.work_revision,
            NEW.transition, NEW.from_state, NEW.to_state,
            NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at, NULL, NULL);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;

CREATE TRIGGER workflow_attempt_review_receipts_notify AFTER INSERT ON workflow_attempt_review_receipts
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
         actor, request_id, event_id, recorded_at, lease_role, lease_generation)
    VALUES (NEW.task_id, NEW.digest, NEW.attempt, NEW.work_revision,
            NEW.transition, NEW.from_state, NEW.to_state,
            NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at, NEW.role, NEW.generation);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;

CREATE TRIGGER workflow_rework_enrollments_notify AFTER INSERT ON workflow_rework_enrollments
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
         actor, request_id, event_id, recorded_at, lease_role, lease_generation)
    VALUES (NEW.task_id, NEW.digest, NEW.attempt, NEW.work_revision,
            'https://tixology.dev/workflows/reviewed-build#enroll-rework-transition',
            'https://tixology.dev/workflows/reviewed-build#rework-enrollment',
            'https://tixology.dev/workflows/reviewed-build#artifact-ready',
            NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at, NULL, NULL);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;

CREATE TRIGGER workflow_attempt_integration_authorizations_notify AFTER INSERT ON workflow_attempt_integration_authorizations
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, kind, from_state, to_state,
         actor, request_id, event_id, recorded_at)
    VALUES (NEW.task_id, NEW.digest, NEW.attempt, NEW.work_revision,
            'integration-authorization',
            'https://tixology.dev/workflows/reviewed-build#integration-ready',
            'https://tixology.dev/workflows/reviewed-build#integration-ready',
            NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;

CREATE TRIGGER workflow_attempt_single_parent_integration_receipts_notify AFTER INSERT ON workflow_attempt_single_parent_integration_receipts
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
         actor, request_id, event_id, recorded_at, lease_role, lease_generation)
    VALUES (NEW.task_id, NEW.digest, NEW.attempt, NEW.work_revision,
            NEW.transition, NEW.from_state, NEW.to_state,
            NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at, NEW.role, NEW.generation);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;

CREATE TRIGGER workflow_attempt_changed_head_receipts_notify AFTER INSERT ON workflow_attempt_changed_head_receipts
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
         actor, request_id, event_id, recorded_at, lease_role, lease_generation)
    SELECT NEW.task_id, NEW.digest, NEW.attempt, NEW.work_revision,
           NEW.transition, NEW.from_state, NEW.to_state,
           NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at, lease.role, lease.generation
    FROM (SELECT 1) AS receipt
    LEFT JOIN workflow_attempt_integration_claims lease
      ON lease.task_id = NEW.task_id AND lease.attempt = NEW.attempt
      AND lease.role = 'https://tixology.dev/workflows/reviewed-build#integrator'
      AND lease.authorization_event = NEW.authorization_event
      AND lease.recorded_at <= NEW.recorded_at AND lease.expires_at > NEW.recorded_at
      AND lease.generation = (
          SELECT MAX(latest.generation) FROM workflow_attempt_integration_claims latest
          WHERE latest.task_id = lease.task_id AND latest.attempt = lease.attempt AND latest.role = lease.role
      );
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;

CREATE TRIGGER workflow_changed_head_rework_enrollments_notify AFTER INSERT ON workflow_changed_head_rework_enrollments
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
         actor, request_id, event_id, recorded_at, lease_role, lease_generation)
    VALUES (NEW.task_id, NEW.digest, NEW.attempt, NEW.work_revision,
            'https://tixology.dev/workflows/reviewed-build#enroll-rework-transition',
            'https://tixology.dev/workflows/reviewed-build#rework-enrollment',
            'https://tixology.dev/workflows/reviewed-build#artifact-ready',
            NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at, NULL, NULL);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;

CREATE TRIGGER workflow_attempt_closeout_receipts_notify AFTER INSERT ON workflow_attempt_closeout_receipts
WHEN EXISTS (SELECT 1 FROM workflow_handoff_notification_packages WHERE digest = NEW.digest)
BEGIN
    INSERT INTO workflow_handoff_notifications
        (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
         actor, request_id, event_id, recorded_at, lease_role, lease_generation)
    VALUES (NEW.task_id, NEW.digest, NEW.attempt, NEW.work_revision,
            NEW.transition, NEW.from_state, NEW.to_state,
            NEW.actor, NEW.idempotency_key, NEW.event_id, NEW.recorded_at, NULL, NULL);
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'workflow notification was not recorded') END;
END;
