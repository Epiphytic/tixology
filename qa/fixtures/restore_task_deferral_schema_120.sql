-- Undo migrations 128 through 148 before replaying the older schema.
DROP TABLE IF EXISTS task_lease_releases;
DROP TRIGGER IF EXISTS nodes_ticket_ci_completion_guard;
DROP VIEW IF EXISTS ticket_ci_passing_requests;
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
