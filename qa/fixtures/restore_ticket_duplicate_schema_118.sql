DROP TABLE IF EXISTS workflow_dispatch_waiter_eligibility;
DROP TABLE IF EXISTS project_eligibility_policy_revisions;
DROP TABLE IF EXISTS task_secret_authoring_policy;

DROP TABLE IF EXISTS task_completion_suggestions;

DROP TABLE IF EXISTS phase_plan_receipts;

DROP TABLE IF EXISTS task_lifecycle_review_evidence;
DROP TABLE IF EXISTS task_lifecycle_pins;
DROP INDEX IF EXISTS knowledge_policy_lifecycle_effective;
-- Remove the schema 119 projection before running an older schema fixture.
DROP TRIGGER IF EXISTS ticket_duplicate_signal_insert;
DROP TRIGGER IF EXISTS ticket_duplicate_signal_update;
DROP TRIGGER IF EXISTS ticket_duplicate_signal_status;
DROP VIEW IF EXISTS ticket_duplicate_signal_source;
DROP VIEW IF EXISTS ticket_duplicate_signal_fields;
DROP TABLE IF EXISTS ticket_duplicate_signals;
