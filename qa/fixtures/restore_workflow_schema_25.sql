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
-- Undo migrations 164 through 167 before removing the earlier schema (task_detached_review is dropped below).
DROP TABLE IF EXISTS ticket_ci_plan_approvals;
DROP TABLE IF EXISTS ticket_ci_plan_delegations;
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

DROP TABLE IF EXISTS dashboard_invitations;

DROP TRIGGER IF EXISTS task_resolution_phase_gate;
DROP TRIGGER IF EXISTS task_resolution_watch;
DROP TRIGGER IF EXISTS task_resolution_no_update;
DROP TRIGGER IF EXISTS task_resolution_no_delete;
DROP TRIGGER IF EXISTS task_resolution_no_reopen;
DROP TRIGGER IF EXISTS task_resolution_no_completion_insert;
DROP TRIGGER IF EXISTS task_resolution_no_completion_update;

DROP TABLE IF EXISTS finding_capture_receipts;


-- Remove the schema 114 path index before replaying task migrations.
DROP INDEX IF EXISTS unfinished_ticket_paths;

-- Retire adaptive admission before the phase schedule and lease tables.
DROP TRIGGER IF EXISTS workflow_schedule_scaling_role_capacity;
DROP TRIGGER IF EXISTS workflow_schedule_scaling_ordinary_insert;
DROP TRIGGER IF EXISTS workflow_schedule_scaling_ordinary_update;
DROP VIEW IF EXISTS workflow_schedule_scaling_limits;
DROP TABLE IF EXISTS workflow_schedule_scaling_events;
DROP TABLE IF EXISTS workflow_schedule_scaling_decisions;

-- Remove the search index, views and triggers before their source tables.
DROP TRIGGER IF EXISTS knowledge_search_document_insert;
DROP TRIGGER IF EXISTS knowledge_search_document_delete;
DROP TRIGGER IF EXISTS knowledge_search_node_insert;
DROP TRIGGER IF EXISTS knowledge_search_node_update;
DROP TRIGGER IF EXISTS knowledge_search_node_delete;
DROP TRIGGER IF EXISTS knowledge_search_comment_insert;
DROP TRIGGER IF EXISTS knowledge_search_comment_update;
DROP TRIGGER IF EXISTS knowledge_search_comment_delete;
DROP TRIGGER IF EXISTS knowledge_search_memory_insert;
DROP TRIGGER IF EXISTS knowledge_search_memory_update;
DROP VIEW IF EXISTS knowledge_search_sources;
DROP VIEW IF EXISTS knowledge_search_memory;
DROP VIEW IF EXISTS knowledge_search_comments;
DROP VIEW IF EXISTS knowledge_search_nodes;
DROP TABLE IF EXISTS knowledge_search_fts;
DROP TABLE IF EXISTS knowledge_search_documents;

-- Remove memory lifecycle records and triggers before their dependencies.
DROP TRIGGER IF EXISTS knowledge_memory_ticket_close;
DROP TRIGGER IF EXISTS knowledge_memory_ticket_delete;
DROP TRIGGER IF EXISTS knowledge_memory_phase_finish;
DROP TRIGGER IF EXISTS knowledge_memory_phase_delete;
DROP TABLE IF EXISTS knowledge_memory_anchor_epochs;
DROP TABLE IF EXISTS knowledge_memory_versions;
DROP TABLE IF EXISTS knowledge_memory_retention;
DROP TABLE IF EXISTS knowledge_memory_lifecycle;
DROP TABLE IF EXISTS knowledge_memory;
DROP TABLE IF EXISTS knowledge_policy_revisions;
DROP TABLE IF EXISTS task_progress_handoffs;

-- Remove registry state before rewinding its grant and manifest dependencies.
DROP TABLE IF EXISTS registry_mirror_checkpoints;
DROP TABLE IF EXISTS registry_mirrored_manifests;
DROP TABLE IF EXISTS registry_mirror_rules;
DROP TABLE IF EXISTS registry_revocations;
DROP TABLE IF EXISTS registry_manifests;
DROP TABLE IF EXISTS registry_publishers;
DROP TABLE IF EXISTS registry_identity;

-- The budget trigger writes to the dispatch table. The budget ledger stays
-- until its working lease fence view is removed below.
DROP TRIGGER IF EXISTS workflow_budget_stall_notification;

DROP TABLE IF EXISTS rdf_local_sources;

-- Remove schema registry state (0094–0099) before rewinding its dependencies.
DROP TABLE IF EXISTS rdf_proposal_schema;
DROP TABLE IF EXISTS schema_heads;
DROP TABLE IF EXISTS schema_activations;
DROP TABLE IF EXISTS schema_previews;
DROP TABLE IF EXISTS schema_versions;
DROP TABLE IF EXISTS schema_managers;

-- Remove staged dispatch before restoring its workflow and task dependencies.
DROP TRIGGER IF EXISTS workflow_dispatch_coverage_closeout;
DROP TRIGGER IF EXISTS workflow_dispatch_coverage_revision;
DROP TRIGGER IF EXISTS workflow_dispatch_coverage_decision;
DROP TRIGGER IF EXISTS workflow_dispatch_notification;
DROP TRIGGER IF EXISTS workflow_dispatch_schedule_insert;
DROP TRIGGER IF EXISTS workflow_dispatch_schedule_update;
DROP INDEX IF EXISTS workflow_dispatch_live_holder;
DROP TABLE IF EXISTS workflow_dispatch_waiters;
DROP TABLE IF EXISTS workflow_dispatch_repairs;
DROP TABLE IF EXISTS workflow_dispatch_claims;
DROP TABLE IF EXISTS workflow_dispatch_dirty;

-- Remove phase scheduling before the task and role lease ledgers.
DROP TRIGGER IF EXISTS workflow_schedule_role_capacity;
DROP TRIGGER IF EXISTS workflow_schedule_staged_started;
DROP TRIGGER IF EXISTS workflow_schedule_ordinary_started;
DROP VIEW IF EXISTS workflow_schedule_phase_leases;
DROP TABLE IF EXISTS workflow_schedule_listeners;
DROP TABLE IF EXISTS workflow_schedule_started;
DROP TABLE IF EXISTS workflow_phase_schedule_policy;

DROP TABLE IF EXISTS workflow_working_artifact_attachments;
DROP TABLE IF EXISTS workflow_working_artifact_parts;

DROP TRIGGER IF EXISTS workflow_task_coverage_staged_covering_closed;
DROP TRIGGER IF EXISTS workflow_task_coverage_settlements_guard;
DROP TRIGGER IF EXISTS workflow_task_coverage_staged_claim_event_guard;
DROP TRIGGER IF EXISTS workflow_task_coverage_staged_builder_guard;
DROP TRIGGER IF EXISTS workflow_task_coverage_staged_decision_guard;
DROP VIEW IF EXISTS workflow_task_coverage_verified_settlements;
DROP VIEW IF EXISTS workflow_task_coverage_staged_participants;
DROP VIEW IF EXISTS workflow_task_coverage_staged_live_builders;

-- Keep early ALTER TABLE operations able to resolve the legacy scope until
-- its decision dependencies are removed.
DROP VIEW workflow_task_coverage_scope;
CREATE VIEW workflow_task_coverage_scope AS
SELECT node.id AS task_id, node.path, node.task_open, pin.digest, pin.state,
       work.effective_revision AS revision, work.pending_revision, revision.author,
       CASE WHEN json_type(revision.content, '$.document.coverage_requirements') = 'array'
            THEN json_extract(revision.content, '$.document.coverage_requirements')
       END AS requirements,
       target.owning_phase_id AS phase_id, target.actor AS acceptance_actor,
       target.initial_enrollment_issuer, 0 AS staged,
       pin.state = 'https://tixology.dev/workflows/reviewed-build#artifact-ready' AS coverage_ready
FROM task_workflow_pins pin
JOIN workflow_phase_child_integration_ownership ownership
    ON ownership.task_id = pin.task_id AND ownership.digest = pin.digest
JOIN workflow_task_integration_targets target
    ON target.task_id = pin.task_id AND target.digest = pin.digest
JOIN nodes node ON node.id = pin.task_id
JOIN task_work_state work ON work.task_id = pin.task_id
JOIN task_work_revisions revision
    ON revision.task_id = work.task_id AND revision.revision = work.effective_revision
WHERE pin.digest = 'cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984';

DROP TRIGGER IF EXISTS workflow_phase_coverage_receipts_apply;
DROP TRIGGER IF EXISTS workflow_phase_coverage_receipts_guard;
DROP TRIGGER IF EXISTS workflow_staged_phase_coverage_pin;
DROP VIEW IF EXISTS workflow_phase_coverage_all_children;
DROP VIEW IF EXISTS workflow_staged_phase_coverage_participants;
DROP VIEW IF EXISTS workflow_staged_phase_coverage_terminal_children;
DROP TABLE IF EXISTS workflow_phase_coverage_staged_children;
DROP TABLE IF EXISTS workflow_staged_phase_coverage_owners;

-- Remove the schema 68 exact claim columns before replaying migrations.
DROP INDEX task_claim_exact_operations;
ALTER TABLE task_claim_acquisitions DROP COLUMN exact_request_digest;
ALTER TABLE task_claim_acquisitions DROP COLUMN exact_operation_id;

-- Remove linked claim context before restoring the RDF and task tables.
DROP TRIGGER IF EXISTS rdf_inline_claim_head_update;
DROP TRIGGER IF EXISTS rdf_inline_claim_head_delete;
DROP TRIGGER IF EXISTS rdf_inline_claim_unpin;
DROP INDEX IF EXISTS rdf_linked_claim_reference_index;
DROP INDEX IF EXISTS rdf_inline_claim_pins;
DROP TABLE IF EXISTS rdf_linked_claim_link_gaps;
DROP TABLE IF EXISTS rdf_linked_claim_context;
ALTER TABLE task_revision_context DROP COLUMN inline_archive_id;
DROP TABLE IF EXISTS rdf_inline_claim_archive;

-- Remove mirror queue rows before the retained RDF publications they pin.
DROP TABLE IF EXISTS rdf_mirror_delivery;
DROP TABLE IF EXISTS rdf_mirror_snapshots;
DROP TABLE IF EXISTS rdf_mirror_events;
DROP TABLE IF EXISTS rdf_mirror_bindings;
DROP TABLE IF EXISTS rdf_mirror_managers;
DROP TABLE IF EXISTS rdf_mirror_previous_coverage;
DROP TABLE IF EXISTS rdf_mirror_deleted_heads;

-- Drop later qualification and staged selection dependents before the ledgers they reference.
DROP TRIGGER IF EXISTS workflow_phased_coordinator_pin;
DROP TRIGGER IF EXISTS workflow_phased_coordinator_builder_capacity;
DROP TRIGGER IF EXISTS workflow_phased_coordinator_dispatch;
DROP VIEW IF EXISTS workflow_phased_active_builders;
DROP VIEW IF EXISTS workflow_phased_current_owners;
DROP TABLE IF EXISTS workflow_phased_coordinator_owners;

DROP TRIGGER IF EXISTS task_workflow_pins_managed_activation_guard;
DROP TRIGGER IF EXISTS workflow_pin_migrations_managed_activation_guard;
DROP TABLE IF EXISTS workflow_activation_qualifications;
DROP TABLE IF EXISTS workflow_managed_project;

DROP TRIGGER workflow_transition_receipts_guard;
DROP TRIGGER IF EXISTS workflow_hold_authority_guard;
DROP TRIGGER IF EXISTS workflow_legacy_task_working_task_approval_guard;
DROP TRIGGER IF EXISTS workflow_coverage_working_task_approval_guard;
DROP TRIGGER IF EXISTS workflow_hold_working_task_approval_guard;
DROP TRIGGER IF EXISTS workflow_phase_working_task_approval_guard;
DROP TRIGGER IF EXISTS workflow_phase_working_task_approval_update_guard;
DROP VIEW IF EXISTS workflow_working_task_approval_integration_basis;
DROP VIEW IF EXISTS workflow_working_task_approval_effects;
DROP VIEW IF EXISTS workflow_working_task_approval_context;
DROP TABLE IF EXISTS workflow_working_task_approval_claim_observations;
DROP TABLE IF EXISTS workflow_working_task_approval_decisions;
DROP TABLE IF EXISTS workflow_working_task_approval_requests;
DROP TABLE IF EXISTS workflow_working_task_approval_authority;

DROP TRIGGER IF EXISTS workflow_staged_follow_up_no_legacy_intake;
DROP TRIGGER IF EXISTS workflow_staged_follow_up_proposal_no_replace;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_acceptance_guard;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_child_no_replace;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_enrollment_guard;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_enrollment_lineage_guard;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_intake_apply;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_intake_guard;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_pin_accept;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_pin_first_transition;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_pin_guard;
DROP TRIGGER IF EXISTS workflow_staged_suggestion_pin_no_rebind;
DROP VIEW IF EXISTS workflow_staged_suggestion_unselected;
DROP TABLE IF EXISTS workflow_staged_suggestion_selections;
DROP TABLE IF EXISTS workflow_staged_follow_up_approvals;

DROP VIEW IF EXISTS workflow_working_superseded_integrations;
DROP VIEW IF EXISTS workflow_working_pinned_integration_merges;
DROP VIEW IF EXISTS workflow_working_explicit_pinned_merges;
DROP VIEW IF EXISTS workflow_working_integration_hold_resolutions;
DROP VIEW IF EXISTS workflow_working_integration_hold_edges;
DROP TABLE IF EXISTS workflow_working_integration_hold_proofs;
DROP TABLE IF EXISTS workflow_working_integration_hold_observations;
DROP TABLE IF EXISTS workflow_working_profile_capabilities;
DROP TABLE IF EXISTS workflow_working_profile_intakes;

DROP TRIGGER IF EXISTS workflow_working_disabled_approval_guard;

-- Remove integrator recovery before its hold, proof and approval ledgers.
DROP TRIGGER IF EXISTS workflow_working_integrator_resume_event_guard;
DROP TRIGGER IF EXISTS workflow_working_recovered_integrator_lease_guard;
DROP TRIGGER IF EXISTS workflow_working_recovered_integrator_claim_guard;
DROP TRIGGER IF EXISTS workflow_working_recovered_integrator_terminal_guard;
DROP TRIGGER IF EXISTS workflow_working_pinned_recovery_proof_guard;
DROP TRIGGER IF EXISTS workflow_working_pinned_recovery_invalidation_guard;
DROP VIEW IF EXISTS workflow_working_integrator_recovery_exclusions;
DROP VIEW IF EXISTS workflow_working_integrator_recovery_holds;
DROP TABLE IF EXISTS workflow_working_integrator_resumes;
DROP TABLE IF EXISTS workflow_working_integrator_observations;

-- Remove the staged invalidation ledger before its approval and lease targets.
DROP TRIGGER IF EXISTS workflow_working_integrator_successor_guard;
DROP VIEW IF EXISTS workflow_working_integrator_predecessors;
DROP TRIGGER IF EXISTS workflow_working_invalidation_transition_guard;
DROP TABLE IF EXISTS workflow_working_integration_invalidations;

-- Remove staged closeout and integration before their referenced ledgers.
DROP TRIGGER IF EXISTS workflow_working_closeout_apply;
DROP TRIGGER IF EXISTS workflow_working_closeout_notification_guard;
DROP TRIGGER IF EXISTS workflow_working_closeout_guard;
DROP TRIGGER IF EXISTS task_state_workflow_closeout_insert_guard;
DROP TRIGGER IF EXISTS task_state_workflow_closeout_update_guard;
DROP TRIGGER IF EXISTS task_state_workflow_closeout_delete_guard;
DROP TRIGGER IF EXISTS nodes_workflow_closeout_open_guard;
DROP TRIGGER IF EXISTS nodes_workflow_closeout_replace_guard;
DROP VIEW IF EXISTS workflow_authorized_task_completion;
DROP VIEW IF EXISTS workflow_closeout_managed_pins;
DROP VIEW IF EXISTS workflow_working_closeout_completion;
DROP TABLE IF EXISTS workflow_working_closeouts;
DROP TRIGGER IF EXISTS workflow_working_integration_authority_guard;
DROP VIEW IF EXISTS workflow_working_closeout_context;
DROP TRIGGER IF EXISTS workflow_working_integration_claim_witness_create;
DROP TRIGGER IF EXISTS workflow_working_integration_claim_witness_transition_guard;
DROP TRIGGER IF EXISTS workflow_working_integration_event_guard;
DROP TRIGGER IF EXISTS workflow_working_integration_lease_guard;
DROP TRIGGER IF EXISTS workflow_working_integration_proof_transition_guard;
DROP TRIGGER IF EXISTS workflow_review_authority_working_integration_guard;
DROP TRIGGER IF EXISTS workflow_hold_authority_working_integration_guard;
DROP TRIGGER IF EXISTS workflow_task_authorization_working_integration_guard;
DROP TRIGGER IF EXISTS workflow_legacy_authority_working_integration_guard;
DROP TRIGGER IF EXISTS workflow_phase_authority_working_integration_guard;
DROP TRIGGER IF EXISTS workflow_phase_authority_working_integration_update_guard;
DROP TRIGGER IF EXISTS workflow_phase_coverage_working_integration_guard;
DROP VIEW IF EXISTS workflow_working_request_keys;
DROP VIEW IF EXISTS workflow_working_reviewed_merge_profiles;
DROP VIEW IF EXISTS workflow_working_integration_investigation_status;
DROP TRIGGER IF EXISTS workflow_working_role_events_investigation_key_guard;
DROP TRIGGER IF EXISTS workflow_working_role_renewals_investigation_key_guard;
DROP TRIGGER IF EXISTS workflow_working_integration_authorizations_investigation_key_guard;
DROP TRIGGER IF EXISTS workflow_working_integrator_observations_investigation_key_guard;
DROP TRIGGER IF EXISTS workflow_working_integration_hold_observations_investigation_key_guard;
DROP TRIGGER IF EXISTS workflow_transition_receipts_investigation_key_guard;
DROP TABLE IF EXISTS workflow_working_integration_investigations;
DROP VIEW IF EXISTS workflow_working_integration_candidates;
DROP VIEW IF EXISTS workflow_working_live_integration_authorizations;
DROP TABLE IF EXISTS workflow_working_integration_claim_witnesses;
DROP TABLE IF EXISTS workflow_working_integration_proofs;
DROP TABLE IF EXISTS workflow_working_integration_authorizations;
DROP TABLE IF EXISTS workflow_working_integration_authority;

-- Remove working-role adapters before rebuilding their referenced pin tables.
DROP TRIGGER IF EXISTS workflow_working_pin_guard;
DROP TRIGGER IF EXISTS workflow_working_pin_initial_guard;
DROP TRIGGER IF EXISTS workflow_working_legacy_key_guard;
DROP TRIGGER IF EXISTS workflow_working_ontology_resume_guard;
DROP VIEW IF EXISTS workflow_working_ontology_expiries;
DROP VIEW IF EXISTS workflow_working_technical_expiries;
DROP VIEW IF EXISTS workflow_working_current_enrollments;
DROP TABLE IF EXISTS workflow_working_rework_enrollments;
DROP TRIGGER IF EXISTS workflow_working_rework_provision_no_insert;
DROP TRIGGER IF EXISTS workflow_working_rework_provision_no_update;
DROP TRIGGER IF EXISTS workflow_working_rework_provision_no_delete;
DROP TABLE IF EXISTS workflow_working_rework_bindings;
DROP VIEW IF EXISTS workflow_working_rework_rounds;
DROP TRIGGER IF EXISTS workflow_working_builder_hold_guard;
DROP VIEW IF EXISTS workflow_working_lease_fences;
DROP TABLE IF EXISTS workflow_budget_cleanup;
DROP TABLE IF EXISTS workflow_budget_stalls;
DROP TABLE IF EXISTS workflow_budget_stop_receipts;
DROP TABLE IF EXISTS workflow_budget_usage_receipts;
DROP TABLE IF EXISTS workflow_budget_finding_evidence;
DROP TABLE IF EXISTS workflow_budget_findings;
DROP TABLE IF EXISTS workflow_budget_finding_receipts;
DROP TABLE IF EXISTS workflow_budget_reservations;
DROP TABLE IF EXISTS workflow_root_budgets;
DROP TABLE IF EXISTS workflow_working_technical_review_hold_proofs;
DROP TABLE IF EXISTS workflow_working_review_hold_proofs;
DROP TABLE IF EXISTS workflow_working_builder_hold_proofs;
DROP VIEW IF EXISTS workflow_working_request_keys;
DROP VIEW IF EXISTS workflow_working_role_transitions;
DROP VIEW IF EXISTS workflow_working_effective_leases;
DROP TABLE IF EXISTS workflow_working_unconfirmed_holds;
DROP TABLE IF EXISTS workflow_working_reviews;
DROP TABLE IF EXISTS workflow_working_role_renewals;
DROP TABLE IF EXISTS workflow_working_role_events;
DROP TABLE IF EXISTS workflow_working_artifacts;
DROP TABLE IF EXISTS workflow_working_role_leases;
DROP TABLE IF EXISTS workflow_working_profiles;
-- Remove RDF neighborhood sidecars before restoring their RDF index.
DROP TABLE IF EXISTS rdf_neighborhood_cursors;
DROP TABLE IF EXISTS rdf_neighborhood_sessions;
DROP TRIGGER IF EXISTS rdf_neighborhood_assign_after_insert;
DROP TRIGGER IF EXISTS rdf_neighborhood_unqualified_insert;
DROP TRIGGER IF EXISTS rdf_neighborhood_assign_once;
DROP TRIGGER IF EXISTS rdf_neighborhood_count_assertion;
DROP TRIGGER IF EXISTS rdf_neighborhood_remove_assertion;
DROP TABLE IF EXISTS rdf_neighborhood_degree;
DROP TABLE IF EXISTS rdf_neighborhood_requirements;
-- Drop staged role guards before their ledger and referenced pin tables.
DROP TRIGGER IF EXISTS workflow_staged_claim_pin_guard;
DROP TRIGGER IF EXISTS workflow_staged_claim_legacy_key_guard;
DROP TABLE IF EXISTS workflow_staged_role_events;
DROP TABLE IF EXISTS workflow_staged_builder_leases;
-- Remove committed RDF proofs before restoring the older source tables.
DROP TRIGGER IF EXISTS rdf_indexed_bytes_inserted;
DROP TRIGGER IF EXISTS rdf_indexed_part_removed;
DROP TRIGGER IF EXISTS rdf_indexed_part_inserted;
DROP TRIGGER IF EXISTS rdf_prepared_bytes_removed;
DROP TRIGGER IF EXISTS rdf_prepared_bytes_inserted;
DROP TRIGGER IF EXISTS rdf_prepared_bytes_changed;
DROP TRIGGER IF EXISTS rdf_uploaded_bytes_changed;
DROP TRIGGER IF EXISTS rdf_indexed_part_changed;
DROP TRIGGER IF EXISTS rdf_indexed_bytes_changed;
DROP TRIGGER IF EXISTS rdf_staged_proof_delete;
DROP TRIGGER IF EXISTS rdf_inline_proof_delete;
DROP TRIGGER IF EXISTS rdf_inline_proof_update;
DROP TABLE IF EXISTS rdf_committed_proofs;
DROP INDEX IF EXISTS rdf_source_head_checksum;
-- Drop the proposal pins before restoring their referenced RDF index.
DROP TRIGGER IF EXISTS rdf_proposal_pin_release;
DROP TABLE IF EXISTS rdf_proposal_revisions;
DROP INDEX IF EXISTS proposals_expiry;
-- Remove staged RDF validation before restoring the older publication schema.
DROP TRIGGER IF EXISTS rdf_validation_grant_added;
DROP TRIGGER IF EXISTS rdf_validation_grant_changed;
DROP TRIGGER IF EXISTS rdf_validation_grant_removed;
DROP TRIGGER IF EXISTS rdf_validation_key_revoked;
DROP TRIGGER IF EXISTS rdf_validation_pool_added;
DROP TRIGGER IF EXISTS rdf_validation_pool_changed;
DROP TRIGGER IF EXISTS rdf_validation_projection_added;
DROP TRIGGER IF EXISTS rdf_validation_projection_changed;
DROP TRIGGER IF EXISTS rdf_validation_node_added;
DROP TRIGGER IF EXISTS rdf_validation_node_moved;
DROP TRIGGER IF EXISTS rdf_validation_node_removed;
DROP TRIGGER IF EXISTS rdf_validation_source_added;
DROP TRIGGER IF EXISTS rdf_validation_source_changed;
DROP TRIGGER IF EXISTS rdf_validation_source_removed;
DROP TABLE IF EXISTS rdf_validation_named;
DROP TABLE IF EXISTS rdf_validation_blank;
DROP TRIGGER IF EXISTS rdf_publication_payload_collect;
DROP TABLE IF EXISTS rdf_transfer_payload_parts;
DROP TABLE IF EXISTS rdf_stage_validation;
DROP TABLE IF EXISTS rdf_validation_generation;
-- Remove the schema 53 and 54 notification and admission objects.
DROP VIEW IF EXISTS workflow_handoff_notification_packages;
DROP TRIGGER IF EXISTS workflow_handoff_notifications_no_replace;
DROP TRIGGER IF EXISTS workflow_handoff_notifications_no_update;
DROP TRIGGER IF EXISTS workflow_handoff_notifications_no_delete;
DROP TRIGGER IF EXISTS workflow_transition_receipts_notify;
DROP TRIGGER IF EXISTS workflow_attempt_receipts_notify;
DROP TRIGGER IF EXISTS workflow_attempt_dispatch_receipts_notify;
DROP TRIGGER IF EXISTS workflow_attempt_review_receipts_notify;
DROP TRIGGER IF EXISTS workflow_rework_enrollments_notify;
DROP TRIGGER IF EXISTS workflow_attempt_integration_authorizations_notify;
DROP TRIGGER IF EXISTS workflow_attempt_single_parent_integration_receipts_notify;
DROP TRIGGER IF EXISTS workflow_attempt_changed_head_receipts_notify;
DROP TRIGGER IF EXISTS workflow_changed_head_rework_enrollments_notify;
DROP TRIGGER IF EXISTS workflow_attempt_closeout_receipts_notify;
DROP TABLE IF EXISTS workflow_handoff_notifications;
DROP TABLE IF EXISTS workflow_lifecycle_staged_admissions;
-- Remove the schema 47 command-history index before replaying migrations.
DROP INDEX task_actions_command_history;
-- Test fixture for projects with no managed role attempts.
-- Remove the immutable revision index before restoring publication schema 44.
DROP TRIGGER IF EXISTS rdf_source_head_insert;
DROP TRIGGER IF EXISTS rdf_source_head_update;
DROP TRIGGER IF EXISTS rdf_source_head_delete;
DROP TRIGGER IF EXISTS rdf_index_publication_collect;
DROP TRIGGER IF EXISTS rdf_index_stage_retire;
DROP TABLE IF EXISTS rdf_assertions;
DROP TABLE IF EXISTS rdf_neighborhood_partitions;
DROP TABLE IF EXISTS rdf_index_parts;
DROP TABLE IF EXISTS rdf_part_content;
DROP TABLE IF EXISTS rdf_index_revisions;
DROP TABLE IF EXISTS rdf_backfill_pending;
DROP TABLE IF EXISTS rdf_backfill_scan;
DROP TABLE IF EXISTS rdf_source_head_history;
DROP TABLE IF EXISTS rdf_publication_sequence;
-- Restore the original watch view before removing schema 45 review storage.
DROP VIEW task_watch_state;
CREATE VIEW task_watch_state AS
SELECT n.id, n.path, l.expires_at,
       CASE WHEN s.completed_at IS NOT NULL THEN 'completed'
            WHEN l.task_id IS NOT NULL THEN 'claimed'
            ELSE 'open' END AS status
FROM nodes n
LEFT JOIN task_state s ON s.task_id = n.id
LEFT JOIN task_leases l ON l.task_id = n.id
WHERE substr(n.path, 1, 6) = '/task/';
DROP VIEW IF EXISTS task_resolution_current;
DROP TABLE IF EXISTS task_resolution_events;
DROP TABLE task_detached_review_receipts;
DROP TABLE task_detached_review;
-- Remove the schema 44 publication objects before replaying migrations.
DROP INDEX rdf_publication_pins;
DROP TABLE rdf_publication_parts;
DROP TABLE rdf_publications;
DROP TABLE rdf_stage_parts;
DROP TABLE rdf_stages;
ALTER TABLE import_graphs DROP COLUMN staged;
DROP TRIGGER IF EXISTS workflow_task_coverage_dependency_guard;
DROP TRIGGER IF EXISTS workflow_builder_claim_task_coverage_guard;
DROP TRIGGER IF EXISTS workflow_task_coverage_covering_closed;
DROP TRIGGER IF EXISTS workflow_task_coverage_work_revision_wake;
DROP TRIGGER IF EXISTS task_state_workflow_closeout_insert_guard;
DROP TRIGGER IF EXISTS task_state_workflow_closeout_update_guard;
DROP TRIGGER IF EXISTS nodes_workflow_closeout_open_guard;
DROP VIEW IF EXISTS workflow_authorized_task_completion;
DROP VIEW IF EXISTS workflow_task_coverage_settleable;
DROP VIEW IF EXISTS workflow_task_coverage_participants;
DROP VIEW IF EXISTS workflow_task_coverage_active;
DROP VIEW IF EXISTS workflow_task_coverage_graph;
DROP VIEW IF EXISTS workflow_task_coverage_current_approval;
DROP VIEW IF EXISTS workflow_task_coverage_latest;
DROP VIEW IF EXISTS workflow_task_coverage_scope;
DROP TABLE IF EXISTS workflow_task_coverage_settlements;
DROP TABLE IF EXISTS workflow_task_coverage_decisions;
DROP TABLE IF EXISTS workflow_task_coverage_authority;
DROP TABLE task_claim_review_consumptions;
DROP TABLE task_claim_review_dispositions;
DROP TABLE task_claim_review_acquisitions;
DROP INDEX task_turn_updates_readiness_turn;
DROP INDEX task_turn_updates_readiness;
ALTER TABLE task_turn_updates DROP COLUMN revision;
ALTER TABLE task_turn_updates DROP COLUMN artifact_head;
ALTER TABLE task_turn_updates DROP COLUMN generation;
DROP TRIGGER IF EXISTS workflow_attempts_builder_wake;
DROP TRIGGER IF EXISTS workflow_role_lease_claims_builder_wake;
DROP TRIGGER IF EXISTS workflow_attempt_receipts_builder_wake;
DROP TABLE IF EXISTS workflow_builder_lease_tickets;
DROP TABLE IF EXISTS workflow_builder_wake_versions;
DROP INDEX IF EXISTS grants_builder_ready_seek;
DROP TRIGGER IF EXISTS workflow_phases_coverage_epoch_replace_guard;
DROP TRIGGER IF EXISTS workflow_phases_coverage_epoch_identity_guard;
DROP TRIGGER IF EXISTS workflow_phases_coverage_epoch_seed;
DROP TRIGGER IF EXISTS workflow_phases_coverage_epoch_advance;
DROP TRIGGER IF EXISTS workflow_phase_audit_phase_coverage_guard;
DROP TRIGGER IF EXISTS workflow_phase_audit_phase_coverage_no_update;
DROP TRIGGER IF EXISTS workflow_phase_audit_phase_coverage_no_delete;
DROP TRIGGER IF EXISTS workflow_phase_authority_phase_coverage_guard;
DROP TRIGGER IF EXISTS workflow_phase_authority_phase_coverage_update_guard;
DROP TRIGGER IF EXISTS workflow_review_authority_phase_coverage_guard;
DROP TRIGGER IF EXISTS workflow_review_authority_phase_coverage_update_guard;
DROP TRIGGER IF EXISTS workflow_integration_authority_phase_coverage_guard;
DROP TRIGGER IF EXISTS workflow_hold_authority_phase_coverage_guard;
DROP TRIGGER IF EXISTS workflow_task_authorization_authority_phase_coverage_guard;
DROP VIEW IF EXISTS workflow_phase_coverage_terminal_children;
DROP VIEW IF EXISTS workflow_phase_coverage_terminal_chain;
DROP VIEW IF EXISTS workflow_phase_coverage_designated_grants;
DROP VIEW IF EXISTS workflow_phase_coverage_phase_participants;
DROP VIEW IF EXISTS workflow_current_phase_coverage_scope;
DROP TABLE IF EXISTS workflow_phase_coverage_children;
DROP TABLE IF EXISTS workflow_phase_coverage_receipts;
DROP TABLE IF EXISTS workflow_phase_coverage_authority;
DROP TABLE IF EXISTS workflow_phase_epochs;
DROP TRIGGER IF EXISTS workflow_phase_members_integration_delete_guard;
DROP TRIGGER IF EXISTS workflow_phases_integration_insert_guard;
DROP TRIGGER IF EXISTS workflow_phases_integration_update_guard;
DROP TRIGGER IF EXISTS workflow_phases_integration_delete_guard;
DROP TRIGGER IF EXISTS nodes_phase_child_integration_update_guard;
DROP TRIGGER IF EXISTS nodes_phase_child_integration_replace_guard;
DROP VIEW IF EXISTS workflow_current_forward_integration_context;
DROP VIEW IF EXISTS workflow_phase_child_integration_blockers;
DROP VIEW IF EXISTS workflow_phase_child_integration_ownership;
DROP VIEW IF EXISTS workflow_nearest_task_phase;
DROP VIEW IF EXISTS workflow_integration_target_paths;
DROP TRIGGER IF EXISTS workflow_rework_grant_bindings_changed_head_guard;
DROP TRIGGER IF EXISTS workflow_attempt_artifacts_changed_head_guard;
DROP VIEW IF EXISTS workflow_current_changed_head_context;
DROP VIEW IF EXISTS workflow_changed_head_prior_participants;
DROP VIEW IF EXISTS workflow_changed_head_reusable_artifacts;
DROP VIEW IF EXISTS workflow_current_rework_gate;
DROP VIEW IF EXISTS workflow_latest_changed_head_rework_bindings;
DROP VIEW IF EXISTS workflow_rework_binding_history;
DROP VIEW IF EXISTS workflow_rework_enrollment_history;
DROP TABLE IF EXISTS workflow_changed_head_rework_enrollments;
DROP TABLE IF EXISTS workflow_changed_head_rework_grant_bindings;
DROP TABLE IF EXISTS workflow_attempt_changed_head_receipts;
DROP TRIGGER IF EXISTS task_workflow_pins_closeout_admission_guard;
DROP TRIGGER IF EXISTS task_state_workflow_closeout_delete_guard;
DROP TRIGGER IF EXISTS nodes_workflow_closeout_replace_guard;
DROP VIEW IF EXISTS workflow_closeout_completion_witness;
DROP VIEW IF EXISTS workflow_current_closeout_context;
DROP TABLE IF EXISTS workflow_attempt_closeout_receipts;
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
