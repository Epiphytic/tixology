-- Undo migrations 128 through 138 before replaying the older schema.
DROP TABLE IF EXISTS managed_claim_admission;
DROP TRIGGER IF EXISTS ticket_archive_document_fence;
DROP VIEW IF EXISTS ticket_archive_swap;
DROP VIEW IF EXISTS ticket_archive_restore;
DROP TABLE IF EXISTS ticket_archive_documents;
DROP TABLE IF EXISTS ticket_archive_restoring;
DROP TABLE IF EXISTS ticket_archive_holds;
DROP TABLE IF EXISTS ticket_archive_access;
DROP INDEX IF EXISTS ticket_archive_completed_path;
DROP TABLE IF EXISTS ticket_archive_policy_audit;
DROP TABLE IF EXISTS ticket_archive_policy;
DROP TRIGGER IF EXISTS human_condition_legacy_completion_update_guard;
DROP TRIGGER IF EXISTS human_condition_legacy_completion_insert_guard;
DROP TRIGGER IF EXISTS human_condition_legacy_lease_update_guard;
DROP TRIGGER IF EXISTS human_condition_legacy_claim_guard;
DROP TABLE IF EXISTS human_condition_events;
DROP TABLE IF EXISTS human_condition_gates;
DROP TABLE IF EXISTS scoped_secret_recipients;
DROP INDEX IF EXISTS task_turn_updates_turns;
DROP TABLE IF EXISTS managed_status_refreshes;
DROP TABLE IF EXISTS managed_status_hosts;
DROP TABLE IF EXISTS managed_task_commands;
DROP TABLE IF EXISTS managed_command_grants;
DROP TABLE IF EXISTS managed_stream_retirements;
DROP TABLE IF EXISTS managed_stream_watch_dirty;
DROP TABLE IF EXISTS managed_task_stream_events;
DROP TABLE IF EXISTS managed_task_streams;

DROP TRIGGER IF EXISTS claim_eligibility_fence_workflow_pin;
DROP TRIGGER IF EXISTS claim_eligibility_fence_workflow_document;
DROP TRIGGER IF EXISTS claim_eligibility_fence_workflow_policy;
DROP TRIGGER IF EXISTS claim_eligibility_recheck_document;
DROP TRIGGER IF EXISTS claim_eligibility_revoke_identity;
DROP TRIGGER IF EXISTS claim_eligibility_revoke_issuer_authority;
DROP TABLE IF EXISTS claim_eligibility_acquisitions;
DROP TABLE IF EXISTS claim_eligibility_sessions;
DROP VIEW IF EXISTS claim_eligibility_protected_tasks;
DROP VIEW IF EXISTS claim_eligibility_mandatory_fields;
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
