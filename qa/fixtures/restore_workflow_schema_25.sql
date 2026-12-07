-- Test fixture for projects with no managed role attempts.
DROP VIEW IF EXISTS workflow_attempt_integration_results;
DROP TABLE IF EXISTS workflow_attempt_single_parent_integration_receipts;
DROP TRIGGER IF EXISTS task_workflow_pins_build_dispatch_initial_guard;
DROP TRIGGER IF EXISTS task_workflow_pins_build_dispatch_preattempt_guard;
DROP TRIGGER IF EXISTS workflow_attempt_artifacts_build_start_guard;
DROP TRIGGER IF EXISTS workflow_attempt_builder_evidence_build_start_guard;
DROP TRIGGER IF EXISTS workflow_transition_receipts_build_dispatch_key_guard;
DROP TRIGGER IF EXISTS workflow_role_lease_claims_build_dispatch_key_guard;
DROP TRIGGER IF EXISTS workflow_attempt_receipts_build_dispatch_key_guard;
DROP VIEW IF EXISTS workflow_build_dispatch_context;
DROP VIEW IF EXISTS workflow_build_start_context;
DROP VIEW IF EXISTS workflow_current_build_execution;
DROP VIEW IF EXISTS workflow_build_dispatch_operation_keys;
DROP TABLE IF EXISTS workflow_attempt_dispatch_receipts;
DROP TABLE IF EXISTS workflow_attempt_build_starts;
DROP TRIGGER IF EXISTS workflow_phase_authority_task_authorization_guard;
DROP TRIGGER IF EXISTS workflow_phase_authority_task_authorization_update_guard;
DROP TRIGGER IF EXISTS workflow_review_authority_task_authorization_guard;
DROP TRIGGER IF EXISTS workflow_review_authority_task_authorization_update_guard;
DROP TRIGGER IF EXISTS workflow_integration_authority_task_authorization_guard;
DROP TRIGGER IF EXISTS workflow_hold_authority_task_authorization_guard;
DROP TRIGGER IF EXISTS task_workflow_pins_task_authorization_initial_guard;
DROP TRIGGER IF EXISTS task_workflow_pins_task_authorization_state_guard;
DROP TRIGGER IF EXISTS workflow_transition_receipts_task_authorization_intake_guard;
DROP TRIGGER IF EXISTS workflow_transition_receipts_task_authorization_apply;
DROP TRIGGER IF EXISTS workflow_transition_receipts_task_authorization_key_guard;
DROP TRIGGER IF EXISTS workflow_role_lease_claims_task_authorization_key_guard;
DROP TRIGGER IF EXISTS workflow_attempt_receipts_task_authorization_key_guard;
DROP TRIGGER workflow_transition_receipts_guard;
DROP VIEW IF EXISTS workflow_task_authorization_intake_context;
DROP VIEW IF EXISTS workflow_task_authorization_context;
DROP VIEW IF EXISTS workflow_current_task_authorization;
DROP VIEW IF EXISTS workflow_task_authorization_operation_keys;
DROP TABLE IF EXISTS workflow_task_authorization_decisions;
DROP TABLE IF EXISTS workflow_task_authorization_requests;
DROP TABLE IF EXISTS workflow_task_authorization_authority;
CREATE TRIGGER workflow_transition_receipts_guard BEFORE INSERT ON workflow_transition_receipts
WHEN EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND transition = NEW.transition
) OR EXISTS (
    SELECT 1 FROM workflow_transition_receipts
    WHERE task_id = NEW.task_id AND actor = NEW.actor AND idempotency_key = NEW.idempotency_key
) OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins
    WHERE task_id = NEW.task_id AND digest = NEW.digest AND state = NEW.to_state
)
BEGIN
    SELECT RAISE(ABORT, 'workflow transition receipt conflicts with the current pin or a prior receipt');
END;
DROP TRIGGER IF EXISTS workflow_review_authority_hold_guard;
DROP TRIGGER IF EXISTS workflow_review_authority_hold_update_guard;
DROP TRIGGER IF EXISTS workflow_integration_authority_hold_guard;
DROP TRIGGER IF EXISTS workflow_transition_receipts_hold_guard;
DROP TRIGGER IF EXISTS workflow_role_lease_claims_hold_guard;
DROP TRIGGER IF EXISTS workflow_attempt_receipts_hold_guard;
DROP TRIGGER IF EXISTS workflow_attempt_artifacts_hold_guard;
DROP TRIGGER IF EXISTS workflow_attempt_builder_evidence_hold_guard;
DROP TRIGGER IF EXISTS task_workflow_pins_hold_state_guard;
DROP VIEW IF EXISTS workflow_hold_controller_context;
DROP VIEW IF EXISTS workflow_hold_builder_context;
DROP VIEW IF EXISTS workflow_hold_operation_keys;
DROP TABLE IF EXISTS workflow_attempt_hold_current;
DROP TABLE IF EXISTS workflow_attempt_hold_resumes;
DROP TABLE IF EXISTS workflow_attempt_hold_resolutions;
DROP TABLE IF EXISTS workflow_attempt_hold_checkpoints;
DROP TABLE IF EXISTS workflow_attempt_holds;
DROP TABLE IF EXISTS workflow_hold_authority;
DROP TRIGGER IF EXISTS task_workflow_pins_integration_target_guard;
DROP TRIGGER IF EXISTS workflow_phase_members_integration_guard;
DROP TRIGGER IF EXISTS workflow_phase_members_integration_update_guard;
DROP TRIGGER IF EXISTS workflow_review_authority_integration_guard;
DROP TRIGGER IF EXISTS workflow_review_authority_integration_update_guard;
DROP VIEW IF EXISTS workflow_current_integration_lease;
DROP VIEW IF EXISTS workflow_current_integrator_authority;
DROP VIEW IF EXISTS workflow_integration_designated_grants;
DROP VIEW IF EXISTS workflow_current_integration_context;
DROP VIEW IF EXISTS workflow_integration_operation_keys;
DROP TABLE IF EXISTS workflow_attempt_integration_receipts;
DROP TABLE IF EXISTS workflow_attempt_integration_claims;
DROP TABLE IF EXISTS workflow_attempt_integration_authorizations;
DROP TABLE IF EXISTS workflow_integration_authority;
DROP TABLE IF EXISTS workflow_task_integration_targets;
DROP TRIGGER task_workflow_pins_attempt_state_guard;
DROP TRIGGER task_workflow_pins_review_activation_guard;
DROP TRIGGER workflow_transition_receipts_attempt_guard;
DROP TRIGGER workflow_transition_receipts_review_key_guard;
DROP TRIGGER workflow_transition_receipts_rework_guard;
DROP TRIGGER workflow_pin_migrations_attempt_guard;
DROP TRIGGER workflow_role_lease_claims_guard;
DROP TRIGGER workflow_role_lease_claims_review_key_guard;
DROP TRIGGER workflow_role_lease_claims_rework_guard;
DROP TRIGGER workflow_attempt_receipts_review_key_guard;
DROP TRIGGER workflow_attempt_receipts_rework_guard;
DROP TRIGGER workflow_attempt_review_claims_rework_guard;
DROP TRIGGER workflow_attempt_review_receipts_rework_guard;
DROP TRIGGER workflow_attempt_artifacts_rework_guard;
DROP TRIGGER task_handoffs_workflow_guard;
DROP TRIGGER task_handoffs_workflow_no_update;
DROP TRIGGER task_handoffs_workflow_no_delete;
DROP VIEW workflow_attempt_application_sources;
DROP VIEW workflow_attempt_operation_events;
DROP VIEW workflow_attempt_operation_keys;
DROP VIEW workflow_rework_operation_keys;
DROP VIEW workflow_attempt_review_keys;
DROP VIEW workflow_current_review_lease;
DROP VIEW workflow_attempt_review_authority;
DROP VIEW workflow_attempt_review_edges;
DROP VIEW workflow_attempt_review_stages;
DROP VIEW workflow_builder_attempt_authority;
DROP VIEW workflow_latest_rework_bindings;
DROP VIEW workflow_rework_authority;
DROP VIEW workflow_attempt_effective_enrollments;
DROP VIEW workflow_role_preview_packages;
DROP TABLE workflow_attempt_pin_applications;
DROP TABLE workflow_rework_enrollments;
DROP TABLE workflow_rework_grant_bindings;
DROP TABLE workflow_attempt_review_receipts;
DROP TABLE workflow_attempt_review_claims;
DROP TABLE workflow_attempt_builder_evidence;
DROP TABLE workflow_attempt_receipts;
DROP TABLE workflow_attempt_artifacts;
DROP TABLE workflow_role_lease_claims;
DROP TABLE workflow_attempts;
DROP INDEX workflow_transition_receipts_event;
DROP INDEX task_handoffs_workflow_event;
DROP INDEX task_handoffs_workflow_key;
ALTER TABLE task_handoffs DROP COLUMN workflow_event_id;
ALTER TABLE task_handoffs DROP COLUMN workflow_operation_key;
ALTER TABLE task_handoffs DROP COLUMN workflow_task_id;
