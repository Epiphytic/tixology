-- Undo migration 168 before removing the earlier schema.
DROP VIEW IF EXISTS workflow_blocked_phase_edges;
CREATE VIEW workflow_blocked_phase_edges AS
SELECT edge.consumer_id, edge.producer_id
FROM workflow_phase_prerequisites edge
JOIN workflow_phases producer ON producer.id = edge.producer_id
WHERE producer.stage IS NOT 'verified_integration'
  AND (producer.stage IS NOT 'review_approved' OR edge.override_revision IS NULL
       OR edge.override_revision IS NOT producer.revision);
DROP TRIGGER IF EXISTS workflow_phase_retirements_no_delete;
DROP TRIGGER IF EXISTS workflow_phase_retirements_no_update;
DROP INDEX IF EXISTS workflow_phase_retirements_replacement;
DROP TABLE IF EXISTS workflow_phase_retirements;
-- Undo migrations 164 through 167 before removing the earlier schema.
DROP TABLE IF EXISTS ticket_ci_plan_approvals;
DROP TABLE IF EXISTS ticket_ci_plan_delegations;
ALTER TABLE task_detached_review DROP COLUMN requeue_reason;
ALTER TABLE task_detached_review DROP COLUMN state_since;
DROP TRIGGER IF EXISTS rdf_search_entities_update;
DROP TRIGGER IF EXISTS rdf_search_entities_delete;
DROP TRIGGER IF EXISTS rdf_search_entities_insert;
DROP TABLE IF EXISTS rdf_search_fts;
DROP INDEX IF EXISTS rdf_search_entities_binding;
DROP INDEX IF EXISTS rdf_search_entities_revision;
DROP TABLE IF EXISTS rdf_search_entities;
-- Undo migrations 149 through 161 before removing the ticket CI schema.
DROP TRIGGER IF EXISTS artifact_retention_epoch_rdf_publications_delete;
DROP TRIGGER IF EXISTS artifact_retention_epoch_import_graphs_delete;
DROP TRIGGER IF EXISTS artifact_retention_epoch_rdf_index_revisions_delete;
DROP TRIGGER IF EXISTS artifact_retention_epoch_rdf_publications_update;
DROP TRIGGER IF EXISTS artifact_retention_epoch_import_graphs_update;
DROP TRIGGER IF EXISTS artifact_retention_epoch_rdf_index_revisions_update;
DROP TRIGGER IF EXISTS artifact_retention_epoch_rdf_publications_insert;
DROP TRIGGER IF EXISTS artifact_retention_epoch_import_graphs_insert;
DROP TRIGGER IF EXISTS artifact_retention_epoch_rdf_index_revisions_insert;
DROP TRIGGER IF EXISTS artifact_reference_ticket_reopen;
DROP TRIGGER IF EXISTS artifact_reference_ticket_close;
DROP TRIGGER IF EXISTS artifact_reference_ticket_insert;
DROP VIEW IF EXISTS workspace_retirement_derivatives;
DROP VIEW IF EXISTS artifact_reference_pending_preparations;
DROP TABLE IF EXISTS workspace_collection_reference_fences;
DROP TABLE IF EXISTS workspace_collection_receipts;
DROP TABLE IF EXISTS workspace_retirement_objects;
DROP TABLE IF EXISTS workspace_artifact_write_reservations;
DROP TABLE IF EXISTS workspace_retirement_members;
DROP TABLE IF EXISTS workspace_retirement_closed_leases;
DROP TABLE IF EXISTS workspace_retirements;
DROP TABLE IF EXISTS artifact_retention_reference_epochs;
DROP TABLE IF EXISTS artifact_retention_audits;
DROP TABLE IF EXISTS artifact_retention_notices;
DROP TABLE IF EXISTS artifact_retention_audit_epoch;
DROP TABLE IF EXISTS artifact_reference_ticket_completion;
DROP TABLE IF EXISTS artifact_retention_usage;
DROP TABLE IF EXISTS artifact_retention_overrides;
DROP TABLE IF EXISTS artifact_retention_policy;
DROP TABLE IF EXISTS artifact_retention_legacy_inventory;
DROP TABLE IF EXISTS artifact_link_preparations;
DROP TABLE IF EXISTS artifact_link_tombstones;
DROP TABLE IF EXISTS artifact_link_outbox;
DROP TABLE IF EXISTS artifact_source_holds;
DROP TABLE IF EXISTS artifact_legacy_holds;
DROP TABLE IF EXISTS conversation_action_receipts;
DROP TABLE IF EXISTS workspace_transcription_jobs;
DROP TABLE IF EXISTS workspace_transcription_consent;
DROP TABLE IF EXISTS workspace_transcription_policy;
DROP TABLE IF EXISTS build_evidence_log_sizes;
DROP TABLE IF EXISTS build_evidence_readers;
DROP TABLE IF EXISTS build_evidence_pins;
DROP TABLE IF EXISTS build_evidence;
DROP TABLE IF EXISTS graph_artifact_links;
DROP TABLE IF EXISTS artifact_links;
DROP TABLE IF EXISTS workspace_upload_chunks;
DROP TABLE IF EXISTS workspace_uploads;
DROP TABLE IF EXISTS workspace_artifacts;
-- Undo migrations 128 through 148 before replaying the older schema.
DROP TABLE IF EXISTS task_lease_releases;
DROP TRIGGER IF EXISTS nodes_ticket_ci_completion_guard;
DROP VIEW IF EXISTS ticket_ci_passing_requests;
DROP TABLE IF EXISTS ticket_ci_supersessions;
DROP TABLE IF EXISTS ticket_ci_reruns;
DROP TABLE IF EXISTS ticket_ci_assignments;
DROP TABLE IF EXISTS ticket_ci_listeners;
DROP TABLE IF EXISTS ticket_ci_dispatch;
DROP TRIGGER IF EXISTS ticket_ci_receipt_no_delete;
DROP TRIGGER IF EXISTS ticket_ci_receipt_no_update;
DROP TABLE IF EXISTS ticket_ci_receipts;
DROP TABLE IF EXISTS ticket_ci_run_transitions;
DROP TABLE IF EXISTS ticket_ci_runs;
DROP TABLE IF EXISTS ticket_ci_request_keys;
DROP TABLE IF EXISTS ticket_ci_requests;
DROP TABLE IF EXISTS ticket_ci_plans;
DROP TABLE IF EXISTS ticket_archive_restore_receipts;
DROP TRIGGER IF EXISTS task_retained_review_resolution_change;
DROP TRIGGER IF EXISTS task_retained_review_replacement_completion;
DROP TRIGGER IF EXISTS task_retained_review_replacement_revision;
DROP VIEW IF EXISTS task_retained_review_satisfied;
DROP TABLE IF EXISTS task_retained_review_dispositions;
DROP TABLE IF EXISTS ticket_archive_compaction_failures;
DROP TABLE IF EXISTS ticket_archive_compaction_usage;
DROP TABLE IF EXISTS ticket_archive_compaction;
DROP VIEW IF EXISTS ticket_archive_description_swap;
DROP TRIGGER IF EXISTS ticket_archive_replay_handoff_insert;
DROP TRIGGER IF EXISTS ticket_archive_replay_handoff_update;
DROP TRIGGER IF EXISTS ticket_archive_replay_handoff_delete;
DROP TRIGGER IF EXISTS ticket_archive_replay_capture_insert;
DROP TRIGGER IF EXISTS ticket_archive_replay_capture_update;
DROP TRIGGER IF EXISTS ticket_archive_replay_capture_delete;
DROP TRIGGER IF EXISTS ticket_archive_replay_phase_insert;
DROP TRIGGER IF EXISTS ticket_archive_replay_phase_update;
DROP TRIGGER IF EXISTS ticket_archive_replay_phase_delete;
DROP TRIGGER IF EXISTS ticket_archive_replay_budget_insert;
DROP TRIGGER IF EXISTS ticket_archive_replay_budget_update;
DROP TRIGGER IF EXISTS ticket_archive_replay_budget_delete;
DROP TABLE IF EXISTS ticket_archive_replay_references;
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

-- Remove operational deferral state and restore the previous watch projection.
DROP TRIGGER IF EXISTS task_deferral_close;
DROP TRIGGER IF EXISTS task_deferral_watch_start;
DROP TRIGGER IF EXISTS task_deferral_watch_end;
DROP TABLE IF EXISTS task_deferrals;
DROP TABLE IF EXISTS task_deferral_events;

DROP VIEW task_watch_state;
CREATE VIEW task_watch_state AS
SELECT n.id, n.path, l.expires_at,
       CASE WHEN s.completed_at IS NOT NULL THEN 'completed'
            WHEN resolution.task_id IS NOT NULL AND resolution.outcome <> 'fixed' THEN 'resolved'
            WHEN l.task_id IS NOT NULL THEN 'claimed'
            WHEN r.state IN ('awaiting_review', 'reviewing', 'held', 'accepted') THEN r.state
            ELSE 'open' END AS status
FROM nodes n
LEFT JOIN task_state s ON s.task_id = n.id
LEFT JOIN task_leases l ON l.task_id = n.id
LEFT JOIN task_detached_review r ON r.task_id = n.id
LEFT JOIN task_resolution_current resolution ON resolution.task_id = n.id
WHERE substr(n.path, 1, 6) = '/task/';
