pub use deployment::iam_attachment_delegations;
use std::{cell::RefCell, collections::BTreeSet};

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

mod actions;
pub use actions::{next_action_deadline, reap_action_evidence};
mod authority;
pub use authority::{is_nostr_principal, parse_root_recipient};
mod dashboard_access;
mod dashboard_invitations;
pub use dashboard_invitations::{
    is_dashboard_invitation_target, is_dashboard_web_target, next_dashboard_invitation_deadline,
    reap_dashboard_invitations,
};
mod context;
mod deployment;
pub use deployment::iam_human_runs::{
    HumanRunRef, HumanRunState, VerifiedHumanRun, dispatch_human_run, is_human_run_route,
    require_human_run,
};
pub use deployment::iam_sessions::{
    AgentSessionAccess, agent_session_route, authorize_agent_session,
    dispatch_agent_session_project,
};
pub use deployment::{
    DEPLOYMENT_MIGRATION, DeploymentProgress, DeploymentSnapshot, DeploymentVersion,
    applied_deployment_version, apply_deployment_page, authorize_deployment_bootstrap,
    authorize_human_home, deployment_projection_pending, deployment_snapshot,
    deployment_snapshot_page, deployment_snapshot_since, deployment_version, dispatch_deployment,
    is_human_home_project, reconcile_deployment, require_agent_conversation,
    require_legacy_authority, require_passkey_signer, require_queued_message,
};
pub use deployment::{iam_attachment_models, iam_conversation_attachments};
mod archive_consumers;
pub mod artifact_links;
pub mod artifact_reference_attestation;
mod build_evidence;
pub use build_evidence::is_route as is_build_evidence_route;
pub mod artifact_retention_audit;
mod claim_eligibility;
mod dispatch_explanation;
mod eligibility_policy;
mod execution_brief;
mod export;
mod external_references;
mod finding_capture;
mod forest;
mod graph_check;
pub mod graph_solvability;
mod history;
pub mod iam_browser;
pub mod iam_requests;
mod imports;
mod knowledge_memory;
mod ticket_ci;
pub mod workspace_artifacts;
mod workspace_media;
mod workspace_retention;
pub mod workspace_retirement;
mod workspace_transcription;
pub mod workspace_uploads;
pub use knowledge_memory::{MEMORY_LIFECYCLE_SCHEMA_VERSION, next_memory_deadline, reap_memory};
pub use ticket_ci::read as ticket_ci_read;
pub use ticket_ci::receipt as ticket_ci_receipt;
pub use ticket_ci::upload as ticket_ci_upload;
mod knowledge_policy;
mod managed_commands;
mod managed_status;
mod managed_stream;
mod manifest_registry;
pub use imports::{mirror_delivery, schema_shapes};
pub mod mirror_github;
pub mod mirror_host;

pub use imports::{RDF_STAGE_EXPIRY_SCHEMA_VERSION, next_rdf_stage_deadline, reap_rdf_stages};
mod completion_suggestions;
mod phase_acceptance;
#[cfg(feature = "workflow-role-preview")]
mod phase_coverage_preview;
mod phase_plan;
mod phase_status;
#[cfg(feature = "workflow-role-preview")]
mod task_coverage_preview;
pub use phase_acceptance::{VerifiedPhaseIntegration, record_verified_phase_integration};
mod pools;
pub use pools::PoolEvidence;
mod proposals;
mod provision;
mod search;
mod secret_authoring;
mod secrets;
mod task_claim_review;
mod task_detached_review;
mod task_handoffs;
mod task_lease_release;
mod task_priority;
mod task_progress;
mod task_resolution;
mod task_revisions;
mod ticket_archive;
pub mod ticket_archive_compaction;
pub mod ticket_archive_document;
pub mod ticket_archive_restore;
pub use ticket_archive::{
    TICKET_ARCHIVE_SCHEMA_VERSION, maintain_ticket_archive, next_ticket_archive_deadline,
};
mod ticket_duplicates;
pub mod ticket_fields;
mod ticket_list;
pub use secrets::SecretTransport;
pub use tixology_identity::SecretBinding;
mod human_condition_gate;
mod role_preflight;
#[cfg(test)]
mod role_preflight_tests;
#[cfg(test)]
mod task_deferral_tests;
mod task_deferrals;
mod tasks;
mod watch;
mod worker_selection;
mod workflow_activations;
mod workflow_artifacts;
#[cfg(feature = "workflow-role-preview")]
mod workflow_budget;
#[cfg(feature = "workflow-role-preview")]
mod workflow_dispatch;
mod workflow_enrollment;
mod workflow_events;
#[cfg(feature = "workflow-role-preview")]
mod workflow_hold_preview;
#[cfg(feature = "workflow-role-preview")]
pub use workflow_hold_preview::{
    HOLD_SCHEMA_VERSION, expire_due_builder_holds, next_builder_hold_deadline,
};
#[cfg(feature = "workflow-role-preview")]
mod workflow_integration_preview;
mod workflow_integration_target;
#[cfg(feature = "workflow-role-preview")]
mod workflow_lifecycle_admission;
mod workflow_managed_activation;
mod workflow_packages;
mod workflow_pin_migrations;
mod workflow_registry;
#[cfg(feature = "workflow-role-preview")]
mod workflow_review_role_preview;
mod workflow_reviews;
#[cfg(feature = "workflow-role-preview")]
mod workflow_rework_preview;
#[cfg(feature = "workflow-role-preview")]
mod workflow_role_preview;
mod workflow_schedule;
#[cfg(feature = "workflow-role-preview")]
mod workflow_task_authorization_preview;

pub use managed_stream::authorize_managed_stream_read;
pub use tasks::{next_deadline, reap_expired};
pub use watch::{
    WatchEvent, WatchFilter, authorize_federated_watch, authorize_federated_watch_event,
    authorize_watch, authorize_watch_event, drain_watch_events,
};
#[cfg(feature = "workflow-role-preview")]
pub use workflow_role_preview::{expire_due_builder_wakes, next_builder_wake_deadline};

pub use tixology::MAX_BODY_BYTES;

pub const MIGRATION_SEARCH: &str = include_str!("../../../migrations/0004_search.sql");
pub const MIGRATION_HISTORY: &str = include_str!("../../../migrations/0004_history.sql");

pub const MIGRATION_V3: &str = include_str!("../../../migrations/0003_tasks.sql");

pub const MIGRATION_V2: &str = include_str!("../../../migrations/0002_authority.sql");

pub const MIGRATION_V4: &str = concat!(
    include_str!("../../../migrations/0004_history.sql"),
    "\n",
    include_str!("../../../migrations/0004_search.sql")
);
pub const MIGRATION_V5: &str = include_str!("../../../migrations/0005_watch.sql");

pub const MIGRATION_V6: &str = include_str!("../../../migrations/0006_imports.sql");

pub const MIGRATION_V7: &str = include_str!("../../../migrations/0007_deployment_projection.sql");

pub const MIGRATION_V8: &str = include_str!("../../../migrations/0008_deployment_sync.sql");

pub const MIGRATION_PROPOSALS: &str = include_str!("../../../migrations/0009_proposals.sql");
pub const MIGRATION_V10: &str = include_str!("../../../migrations/0010_agent_claims.sql");

pub const MIGRATION_V11: &str = include_str!("../../../migrations/0011_claim_revisions.sql");
pub const MIGRATION_SECRETS: &str = include_str!("../../../migrations/0012_secret_routing.sql");

pub const MIGRATION_POOLS: &str = include_str!("../../../migrations/0013_federated_pools.sql");

pub const MIGRATION_PHASE_ACCEPTANCE: &str =
    include_str!("../../../migrations/0014_phase_acceptance.sql");

pub const ACTION_SCHEMA_VERSION: u32 = 15;
#[cfg(feature = "workflow-role-preview")]
pub const BUILDER_WAKE_SCHEMA_VERSION: u32 = 39;
pub const MIGRATION_ACTIONS: &str = include_str!("../../../migrations/0015_task_actions.sql");

const MIGRATION_TASK_PRIORITY: &str = include_str!("../../../migrations/0016_task_priority.sql");

// The disposable fixture applies this SQL outside the production migration ledger.
#[cfg(feature = "mirror-fixture")]
pub const MIRROR_FIXTURE_SQL: &str =
    include_str!("../../../migrations/provisional/rdf_mirror_delivery_fixture.sql");
#[cfg(feature = "mirror-fixture")]
pub const MIRROR_FIXTURE_RETRY_SQL: &str =
    include_str!("../../../migrations/provisional/rdf_mirror_retry_fixture.sql");

pub const MIGRATIONS: &[&str] = &[
    tixology::MIGRATION_V1,
    MIGRATION_V2,
    MIGRATION_V3,
    MIGRATION_V4,
    MIGRATION_V5,
    MIGRATION_V6,
    MIGRATION_V7,
    MIGRATION_V8,
    MIGRATION_PROPOSALS,
    MIGRATION_V10,
    MIGRATION_V11,
    MIGRATION_SECRETS,
    MIGRATION_POOLS,
    MIGRATION_PHASE_ACCEPTANCE,
    MIGRATION_ACTIONS,
    MIGRATION_TASK_PRIORITY,
    include_str!("../../../migrations/0017_workflow_packages.sql"),
    include_str!("../../../migrations/0018_workflow_transition_receipts.sql"),
    include_str!("../../../migrations/0019_workflow_enrollment.sql"),
    include_str!("../../../migrations/0020_workflow_artifacts.sql"),
    include_str!("../../../migrations/0021_workflow_review_authority.sql"),
    include_str!("../../../migrations/0022_workflow_activations.sql"),
    include_str!("../../../migrations/0023_workflow_package_admissions.sql"),
    include_str!("../../../migrations/0024_workflow_pin_migrations.sql"),
    include_str!("../../../migrations/0025_workflow_reviewed_pin_migrations.sql"),
    include_str!("../../../migrations/0026_workflow_role_leases.sql"),
    include_str!("../../../migrations/0027_workflow_review_role_leases.sql"),
    include_str!("../../../migrations/0028_workflow_rework_attempts.sql"),
    include_str!("../../../migrations/0029_workflow_task_integration.sql"),
    include_str!("../../../migrations/0030_workflow_builder_holds.sql"),
    include_str!("../../../migrations/0031_workflow_task_authorization.sql"),
    include_str!("../../../migrations/0032_workflow_build_dispatch.sql"),
    include_str!("../../../migrations/0033_workflow_single_parent_integration.sql"),
    include_str!("../../../migrations/0034_workflow_terminal_closeout.sql"),
    include_str!("../../../migrations/0035_workflow_changed_head_rework.sql"),
    include_str!("../../../migrations/0036_workflow_phase_child_integration.sql"),
    include_str!("../../../migrations/0037_workflow_phase_coverage.sql"),
    include_str!("../../../migrations/0038_workflow_builder_ready_index.sql"),
    include_str!("../../../migrations/0039_workflow_builder_direct_wake.sql"),
    include_str!("../../../migrations/0040_pool_review_readiness.sql"),
    include_str!("../../../migrations/0041_task_claim_review.sql"),
    include_str!("../../../migrations/0042_task_claim_review_acquisitions.sql"),
    include_str!("../../../migrations/0043_workflow_task_coverage.sql"),
    include_str!("../../../migrations/0044_rdf_staged_publications.sql"),
    include_str!("../../../migrations/0045_detached_claim_review.sql"),
    include_str!("../../../migrations/0046_rdf_revision_index.sql"),
    include_str!("../../../migrations/0047_command_execution_index.sql"),
    include_str!("../../../migrations/0048_rdf_transfer_identity.sql"),
    include_str!("../../../migrations/0049_rdf_stage_reservations.sql"),
    include_str!("../../../migrations/0050_rdf_stage_expiry.sql"),
    include_str!("../../../migrations/0051_workflow_build_start_transition.sql"),
    include_str!("../../../migrations/0052_detached_review_claim_receipts.sql"),
    include_str!("../../../migrations/0053_workflow_handoff_notifications.sql"),
    include_str!("../../../migrations/0054_workflow_lifecycle_staged_admissions.sql"),
    include_str!("../../../migrations/0055_rdf_validation_generation.sql"),
    include_str!("../../../migrations/0056_rdf_proposal_pins.sql"),
    include_str!("../../../migrations/0057_rdf_committed_proofs.sql"),
    include_str!("../../../migrations/0058_workflow_staged_role_ledger.sql"),
    include_str!("../../../migrations/0059_rdf_neighborhood_adjacency.sql"),
    include_str!("../../../migrations/0060_workflow_staged_working_roles.sql"),
    include_str!("../../../migrations/0061_rdf_mirror_capture.sql"),
    include_str!("../../../migrations/0062_workflow_working_rework.sql"),
    include_str!("../../../migrations/0063_linked_claim_context.sql"),
    include_str!("../../../migrations/0064_workflow_working_ontology_resume.sql"),
    include_str!("../../../migrations/0065_workflow_staged_builder_hold.sql"),
    include_str!("../../../migrations/0066_workflow_staged_integration.sql"),
    include_str!("../../../migrations/0067_workflow_staged_closeout.sql"),
    include_str!("../../../migrations/0068_exact_claim_acquisitions.sql"),
    include_str!("../../../migrations/0069_workflow_staged_approval_attempts.sql"),
    include_str!("../../../migrations/0070_workflow_staged_changed_head.sql"),
    include_str!("../../../migrations/0071_workflow_staged_approval_independence.sql"),
    include_str!("../../../migrations/0072_workflow_staged_integrator_successor.sql"),
    include_str!("../../../migrations/0073_workflow_staged_integrator_recovery.sql"),
    include_str!("../../../migrations/0074_workflow_disabled_approval_fence.sql"),
    include_str!("../../../migrations/0075_workflow_working_profiles.sql"),
    include_str!("../../../migrations/0076_workflow_working_technical_resume.sql"),
    include_str!("../../../migrations/0077_workflow_staged_review_hold.sql"),
    include_str!("../../../migrations/0078_workflow_staged_follow_up_approvals.sql"),
    include_str!("../../../migrations/0079_workflow_staged_technical_review_hold.sql"),
    include_str!("../../../migrations/0080_workflow_working_profile_intakes.sql"),
    include_str!("../../../migrations/0081_workflow_working_profile_guards.sql"),
    include_str!("../../../migrations/0082_workflow_staged_integration_hold.sql"),
    include_str!("../../../migrations/0083_workflow_held_successor_qualification.sql"),
    include_str!("../../../migrations/0084_workflow_staged_suggestion_selections.sql"),
    include_str!("../../../migrations/0085_workflow_working_task_approval.sql"),
    include_str!("../../../migrations/0086_workflow_managed_activation.sql"),
    include_str!("../../../migrations/0087_workflow_phased_coordinator.sql"),
    include_str!("../../../migrations/0088_workflow_staged_phase_coverage.sql"),
    include_str!("../../../migrations/0089_workflow_reviewed_merge_recovery.sql"),
    include_str!("../../../migrations/0090_workflow_staged_task_coverage.sql"),
    include_str!("../../../migrations/0091_workflow_large_artifacts.sql"),
    include_str!("../../../migrations/0092_workflow_phase_schedule.sql"),
    include_str!("../../../migrations/0093_workflow_dispatch.sql"),
    include_str!("../../../migrations/0094_schema_registry.sql"),
    include_str!("../../../migrations/0095_schema_previews.sql"),
    include_str!("../../../migrations/0096_schema_activations.sql"),
    include_str!("../../../migrations/0097_schema_rollback.sql"),
    include_str!("../../../migrations/0098_schema_writes.sql"),
    include_str!("../../../migrations/0099_proposal_schema.sql"),
    include_str!("../../../migrations/0100_schema_warnings.sql"),
    include_str!("../../../migrations/0101_claim_schema.sql"),
    include_str!("../../../migrations/0102_local_sources.sql"),
    include_str!("../../../migrations/0103_workflow_root_budget.sql"),
    include_str!("../../../migrations/0104_manifest_registry.sql"),
    include_str!("../../../migrations/0105_manifest_registry_mirror.sql"),
    include_str!("../../../migrations/0106_manifest_registry_checkpoint.sql"),
    include_str!("../../../migrations/0107_task_handoffs.sql"),
    include_str!("../../../migrations/0108_knowledge_policy.sql"),
    include_str!("../../../migrations/0109_task_progress_order.sql"),
    include_str!("../../../migrations/0110_knowledge_memory.sql"),
    include_str!("../../../migrations/0111_knowledge_memory_lifecycle.sql"),
    include_str!("../../../migrations/0112_knowledge_search.sql"),
    include_str!("../../../migrations/0113_workflow_schedule_scaling.sql"),
    include_str!("../../../migrations/0114_unfinished_ticket_paths.sql"),
    include_str!("../../../migrations/0115_finding_capture_receipts.sql"),
    include_str!("../../../migrations/0116_task_resolutions.sql"),
    include_str!("../../../migrations/0117_dashboard_invitations.sql"),
    include_str!("../../../migrations/0118_knowledge_memory_criticality.sql"),
    include_str!("../../../migrations/0119_ticket_duplicate_signals.sql"),
    include_str!("../../../migrations/0120_task_lifecycle_policy.sql"),
    include_str!("../../../migrations/0121_task_deferrals.sql"),
    include_str!("../../../migrations/0122_phase_plan_receipts.sql"),
    include_str!("../../../migrations/0123_completion_suggestions.sql"),
    include_str!("../../../migrations/0124_task_secret_authoring.sql"),
    include_str!("../../../migrations/0125_project_eligibility_policy.sql"),
    include_str!("../../../migrations/0126_dispatch_waiter_eligibility.sql"),
    include_str!("../../../migrations/0127_claim_eligibility_sessions.sql"),
    include_str!("../../../migrations/0128_managed_task_streams.sql"),
    include_str!("../../../migrations/0129_managed_stream_retirement.sql"),
    include_str!("../../../migrations/0130_managed_task_commands.sql"),
    include_str!("../../../migrations/0131_managed_task_status.sql"),
    include_str!("../../../migrations/0132_task_turn_tail.sql"),
    include_str!("../../../migrations/0133_scoped_secret_recipients.sql"),
    include_str!("../../../migrations/0134_human_condition_gates.sql"),
    include_str!("../../../migrations/0135_ticket_archive_policy.sql"),
    include_str!("../../../migrations/0136_ticket_archive_access.sql"),
    include_str!("../../../migrations/0137_ticket_archive_documents.sql"),
    include_str!("../../../migrations/0138_managed_claim_admission.sql"),
    include_str!("../../../migrations/0139_ticket_archive_replay.sql"),
    include_str!("../../../migrations/0140_ticket_archive_description.sql"),
    include_str!("../../../migrations/0141_ticket_archive_compaction.sql"),
    include_str!("../../../migrations/0142_ticket_archive_restore_receipts.sql"),
    include_str!("../../../migrations/0143_ticket_archive_quarantine.sql"),
    include_str!("../../../migrations/0144_retained_review_disposition.sql"),
    include_str!("../../../migrations/0145_ticket_ci.sql"),
    include_str!("../../../migrations/0146_ticket_ci_dispatch.sql"),
    include_str!("../../../migrations/0147_ticket_ci_completion.sql"),
    include_str!("../../../migrations/0148_task_lease_release.sql"),
    include_str!("../../../migrations/0149_workspace_artifacts.sql"),
    include_str!("../../../migrations/0150_workspace_uploads.sql"),
    include_str!("../../../migrations/0151_artifact_links.sql"),
    include_str!("../../../migrations/0152_workspace_media.sql"),
    include_str!("../../../migrations/0153_build_evidence.sql"),
    include_str!("../../../migrations/0154_workspace_transcription.sql"),
    include_str!("../../../migrations/0155_conversation_actions.sql"),
    include_str!("../../../migrations/0156_artifact_source_holds.sql"),
    include_str!("../../../migrations/0157_artifact_retention_preview.sql"),
    include_str!("../../../migrations/0158_artifact_reference_attestations.sql"),
    include_str!("../../../migrations/0159_artifact_retention_audits.sql"),
    include_str!("../../../migrations/0160_workspace_retirement.sql"),
    include_str!("../../../migrations/0161_workspace_collection.sql"),
    include_str!("../../../migrations/0162_ticket_ci_supersession.sql"),
    include_str!("../../../migrations/0163_ticket_ci_request_recorded_at.sql"),
    include_str!("../../../migrations/0164_rdf_ontology_search.sql"),
    include_str!("../../../migrations/0165_detached_review_state_since.sql"),
    include_str!("../../../migrations/0166_detached_review_requeue_reason.sql"),
    include_str!("../../../migrations/0167_delegated_ci_plan_approvers.sql"),
    include_str!("../../../migrations/0168_workflow_phase_retirements.sql"),
];

/// Execute SQL against the current project's transaction. Return rows as JSON
/// objects with SQL column names as keys and SQL integers as JSON numbers.
pub trait Db {
    fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String>;
}

/// Resolve the migrations against the schema inside the host's write transaction.
pub fn pending_project_migrations(
    db: &dyn Db,
    version: usize,
) -> Result<impl Iterator<Item = &'static str> + use<>, String> {
    // The prerelease workflow branch used versions 16–19 before priority
    // claimed slot 16. Its workflow migrations have identical SQL at 17–20.
    let prerelease_workflow = (16..=19).contains(&version)
        && !db
            .query(
                "SELECT 1 AS workflow_only FROM sqlite_schema
                 WHERE type = 'table' AND name = 'task_workflow_pins'
                   AND NOT EXISTS (
                       SELECT 1 FROM sqlite_schema
                       WHERE type = 'index' AND name = 'open_task_priorities'
                   )",
                &[],
            )?
            .is_empty();
    let installed = version + usize::from(prerelease_workflow);
    let pending = MIGRATIONS
        .get(installed..)
        .ok_or_else(|| format!("unsupported project schema version {version}"))?;
    Ok(prerelease_workflow
        .then_some(MIGRATION_TASK_PRIORITY)
        .into_iter()
        .chain(pending.iter().copied()))
}

/// Hosts populate the principal, replay ID, and inclusive replay deadline
/// after authentication. The relative route contains the verified resource path.
#[derive(Clone)]
pub struct Request {
    pub method: String,
    pub route: String,
    pub body: Vec<u8>,
    pub principal: String,
    pub event_id: String,
    pub valid_until: i64,
    pub now: i64,
    pub operator: String,
}

impl Request {
    pub fn is_read_only(&self) -> bool {
        is_read_only(&self.method, &self.route)
    }
}

pub use tixology::is_read_only;

/// Bound raw, numbered N-Triples before either host buffers the public body.
pub fn request_body_limit(method: &str, target: &str) -> usize {
    target
        .strip_prefix("/projects/")
        .and_then(|rest| rest.split_once('/'))
        .map_or(MAX_BODY_BYTES, |(_, route)| {
            project_body_limit(method, route)
        })
}

fn project_body_limit(method: &str, route: &str) -> usize {
    let route = route.strip_prefix('/').unwrap_or(route);
    if method == "PUT" && route.starts_with("artifact-uploads/") && route.contains("/chunks/") {
        return workspace_uploads::CHUNK;
    }
    if method == "PUT" && route.starts_with("artifacts/") {
        return workspace_artifacts::MAX_BODY;
    }
    if method == "POST" && route == "ci/log" {
        return ticket_ci_receipt::MAX_LOG_UPLOAD_BODY;
    }
    if method == "POST" && route == "ci/receipts" {
        return ticket_ci_receipt::MAX_BODY_BYTES;
    }
    if method == "POST" && route.starts_with("archive/restore/") {
        return ticket_archive_restore::MAX_BODY_BYTES;
    }
    if method == "POST"
        && (route.ends_with("/detached-review/retire")
            || route.ends_with("/detached-review/retire-authorization"))
    {
        return 64 * 1024;
    }
    if route.starts_with("dashboard/") {
        return 2048;
    }
    if method == "POST"
        && matches!(
            route.split('/').collect::<Vec<_>>().as_slice(),
            ["tasks", _, "managed-status", ..]
        )
    {
        return managed_status::MAX_BODY_BYTES;
    }
    if method == "POST"
        && matches!(
            route.split('/').collect::<Vec<_>>().as_slice(),
            ["tasks", _, "managed-commands", ..]
        )
    {
        return managed_commands::MAX_BODY_BYTES;
    }
    if method == "POST"
        && matches!(
            route.split('/').collect::<Vec<_>>().as_slice(),
            ["tasks", _, "managed-events"] | ["tasks", _, "managed-events", "checkpoint"]
        )
    {
        return tixology_identity::managed_stream::MAX_SIGNED_BYTES;
    }
    if method == "POST" && route.starts_with("memory/") {
        return knowledge_memory::MAX_MEMORY_INPUT_BYTES;
    }
    if method == "POST"
        && let Some((id, part)) = route
            .strip_prefix("imports/rdf-stage/")
            .and_then(|rest| rest.split_once("/parts/"))
        && !id.contains('/')
        && !part.contains('/')
    {
        return tixology::rdf::packing::MAX_PART_BYTES;
    }
    MAX_BODY_BYTES
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
}

#[derive(Debug)]
pub struct Failure {
    pub status: u16,
    pub body: Value,
}

impl Failure {
    fn new(status: u16, error: impl Into<String>) -> Self {
        Self {
            status,
            body: json!({"error": error.into()}),
        }
    }

    fn bad_request(error: impl Into<String>) -> Self {
        Self::new(400, error)
    }

    fn forbidden() -> Self {
        Self::new(403, "permission denied")
    }

    fn internal() -> Self {
        Self::new(500, "project database error")
    }
}

/// Run one authenticated operation. Commit on success and roll back on error.
/// SQLite transactions must serialize concurrent writers (or fail closed).
pub fn dispatch(db: &dyn Db, req: &Request) -> Result<Reply, Failure> {
    dispatch_project(db, req, "", req.now.saturating_mul(1_000_000))
}

/// Run an operation with the host's project ID and committed revision clock.
pub fn dispatch_project(
    db: &dyn Db,
    req: &Request,
    project: &str,
    now_micros: i64,
) -> Result<Reply, Failure> {
    dispatch_bound_project(db, req, project, now_micros, None)
}

/// The hosts bind secret authorization to the verified public project URL.
/// Relay context is supplied only by authenticated WebSocket handlers.
pub fn dispatch_bound_project(
    db: &dyn Db,
    req: &Request,
    project: &str,
    now_micros: i64,
    transport: Option<SecretTransport<'_>>,
) -> Result<Reply, Failure> {
    dispatch_federated_project(db, req, project, now_micros, transport, None)
}

/// Hosts supply membership evidence only from the verified credential.
pub fn dispatch_federated_project(
    db: &dyn Db,
    req: &Request,
    project: &str,
    now_micros: i64,
    transport: Option<SecretTransport<'_>>,
    evidence: Option<&PoolEvidence>,
) -> Result<Reply, Failure> {
    dispatch_with_context(
        db, req, project, now_micros, transport, evidence, None, None,
    )
}

/// Hosts pass the exact mechanism from the same verified credential as evidence.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_authenticated_project(
    db: &dyn Db,
    req: &Request,
    project: &str,
    now_micros: i64,
    transport: Option<SecretTransport<'_>>,
    evidence: Option<&PoolEvidence>,
    mechanism: &'static str,
    credential_expires_at: Option<i64>,
) -> Result<Reply, Failure> {
    dispatch_with_context(
        db,
        req,
        project,
        now_micros,
        transport,
        evidence,
        Some(mechanism),
        credential_expires_at,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_with_context(
    db: &dyn Db,
    req: &Request,
    project: &str,
    now_micros: i64,
    transport: Option<SecretTransport<'_>>,
    evidence: Option<&PoolEvidence>,
    mechanism: Option<&'static str>,
    credential_expires_at: Option<i64>,
) -> Result<Reply, Failure> {
    if req.body.len() > project_body_limit(&req.method, &req.route) {
        return Err(Failure::new(413, "request body too large"));
    }
    if credential_expires_at.is_some_and(|expires| req.now >= expires) {
        return Err(Failure::new(401, "authentication event expired"));
    }
    let mut operation = Operation::new(db, req, project, now_micros);
    if req.principal.starts_with("pool:") || operation.key_revoked(&req.principal)? {
        return Err(Failure::forbidden());
    }

    operation.evidence = evidence;
    operation.mechanism = mechanism;
    operation.credential_expires_at = credential_expires_at;

    if let Some(SecretTransport::Relay {
        deployment,
        binding,
        recipe,
        event_id,
    }) = transport
    {
        let body = operation.relay_secret(deployment, binding, recipe, event_id)?;
        return Ok(Reply { status: 200, body });
    }

    let path = req
        .route
        .split_once('?')
        .map_or(req.route.as_str(), |(path, _)| path);
    let parts: Vec<_> = path
        .strip_prefix('/')
        .unwrap_or_default()
        .split('/')
        .collect();
    if req.method == "POST" && req.route == path {
        match parts.as_slice() {
            ["phases", "plan", "preview"] => return operation.run_phase_plan(true),
            ["phases", "plan"] => return operation.run_phase_plan(false),
            _ => {}
        }
    }
    if graph_check::guard::route(req, &parts) {
        return graph_check::guard::guard_request(&operation, &parts, || {
            dispatch_route(&operation, path, &parts, transport)
        });
    }
    dispatch_route(&operation, path, &parts, transport)
}

pub use graph_check::guard::guard_graph_mutation;

/// Retention reports may contain private archive and reference metadata.
pub fn is_artifact_retention_route(route: &str) -> bool {
    let route = route.split('?').next().unwrap_or(route);
    route == "/artifact-retention" || route.starts_with("/artifact-retention/")
}

fn dispatch_route(
    operation: &Operation<'_>,
    path: &str,
    parts: &[&str],
    transport: Option<SecretTransport<'_>>,
) -> Result<Reply, Failure> {
    let req = operation.req;
    if build_evidence::is_route(path) {
        let Some(SecretTransport::Http { deployment }) = transport else {
            return Err(Failure::new(404, "route not found"));
        };
        return build_evidence::dispatch(operation, deployment, parts);
    }
    if artifact_links::private_route(path) {
        return artifact_links::local(operation, parts);
    }
    if is_artifact_retention_route(path) {
        return workspace_retention::dispatch(operation, parts);
    }
    if let Some(reply) = workspace_transcription::dispatch(operation, parts) {
        return reply;
    }
    if workspace_artifacts::matches(&req.method, &req.route) {
        let Some(SecretTransport::Http { deployment }) = transport else {
            return Err(workspace_artifacts::unavailable());
        };
        return match workspace_artifacts::prepare(
            operation.db,
            req,
            operation.project,
            deployment,
            operation.now_micros,
            operation.credential_expires_at,
        )? {
            workspace_artifacts::Prepared::Reply(reply) => Ok(reply),
            _ => Err(workspace_artifacts::unavailable()),
        };
    }
    if ticket_ci_read::is_route(&req.method, &req.route) {
        ticket_ci_read::prepare(
            operation.db,
            req,
            operation.project,
            operation.now_micros,
            operation.credential_expires_at,
        )?;
        return Err(ticket_ci_read::unavailable());
    }
    if ticket_ci_receipt::is_log_route(&req.method, &req.route) {
        return Err(Failure::new(503, "CI archive unavailable"));
    }
    if ticket_ci_receipt::is_route(&req.method, &req.route) {
        return ticket_ci_receipt::without_storage(operation);
    }
    if ticket_archive_restore::is_route(&req.method, &req.route) {
        return ticket_archive_restore::restore_without_storage(
            operation.db,
            req,
            operation.project,
            operation.evidence,
            operation.credential_expires_at,
        );
    }
    if req.route == path {
        let compaction = match (req.method.as_str(), parts) {
            ("GET", ["archive", "compaction"]) => Some("read"),
            ("PUT", ["archive", "compaction"]) => Some("configure"),
            (
                "POST",
                [
                    "archive",
                    "compaction",
                    action @ ("approve" | "resume" | "pause" | "revoke"),
                ],
            ) => Some(*action),
            _ => None,
        };
        if let Some(action) = compaction {
            return operation.archive_compaction(action);
        }
    }
    if req.route == path {
        let archive = match (req.method.as_str(), parts) {
            ("GET", ["archive", "policy"]) => Some("read"),
            ("PUT", ["archive", "policy"]) => Some("configure"),
            ("GET", ["archive", "preview"]) => Some("preview"),
            (
                "POST",
                [
                    "archive",
                    action @ ("approve" | "pause" | "resume" | "revoke"),
                ],
            ) => Some(*action),
            _ => None,
        };
        if let ("PUT", ["archive", "holds", id]) = (req.method.as_str(), parts) {
            return operation.set_ticket_archive_hold(id);
        }
        if let Some(action) = archive {
            return operation.ticket_archive(action);
        }
    }
    if let ["tasks", task, "managed-commands", rest @ ..] = parts
        && req.route == path
    {
        return operation.managed_commands(task, rest);
    }
    if let ["tasks", task, "managed-status", rest @ ..] = parts
        && req.route == path
    {
        return operation.managed_status(task, rest);
    }
    match (req.method.as_str(), parts) {
        ("GET", ["tasks", "claim-admission"]) if req.route == path => {
            return Ok(Reply {
                status: 200,
                body: json!({"protocol":"managed-claim-admission-v1"}),
            });
        }
        ("GET", ["tasks", task, "managed-events", "head"]) => {
            return operation.managed_stream_head(task);
        }
        ("POST", ["tasks", task, "managed-events", "retire"]) if req.route == path => {
            return operation.retire_managed_stream(task);
        }
        ("GET", ["tasks", task, "managed-events"]) => return operation.replay_managed_stream(task),
        ("POST", ["tasks", task, "managed-events"]) if req.route == path => {
            return operation.publish_managed_stream_event(task);
        }
        ("POST", ["tasks", task, "managed-events", "checkpoint"]) if req.route == path => {
            return operation.publish_managed_stream_checkpoint(task);
        }
        _ => {}
    }
    let created = match (req.method.as_str(), parts) {
        ("POST", ["dashboard", "invitations", "issue"]) if req.route == path => true,
        (
            "POST",
            [
                "dashboard",
                "invitations",
                "preview" | "pair" | "approve" | "cancel" | "receipt",
            ],
        ) if req.route == path => false,
        ("POST", ["dashboard", "access" | "read" | "status" | "task" | "phase"])
            if req.route == path =>
        {
            false
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "GET",
            [
                "workflow",
                "dispatch",
                view @ ("explain" | "blocked" | "why"),
            ],
        ) => {
            return operation
                .explain_workflow_dispatch(view)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["workflow", "dispatch"]) => {
            return operation
                .read_workflow_dispatch()
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["tasks", id, "workflow", "budget"]) if req.route == path => {
            return operation
                .read_root_budget(id)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["tasks", id, "workflow", "budget", "findings"]) if req.route == path => {
            return operation
                .read_budget_findings(id)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["tasks", id, "workflow", "budget", "stops"]) if req.route == path => {
            return operation
                .read_budget_stops(id)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["tasks", id, "workflow", "dispatch-repair"]) if req.route == path => {
            return operation
                .read_dispatch_repairs(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["proposals"] | ["history", "proposals", "outcomes"]) => {
            return operation
                .list_proposals(parts[0] == "history")
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["proposals", id, "diff"]) => {
            return operation
                .staged_proposal_diff(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["proposals", id]) => {
            return operation
                .inspect_proposal(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["workspace", "mount", grant]) => {
            let scope = req
                .route
                .strip_prefix(path)
                .and_then(|query| query.strip_prefix("?scope="))
                .filter(|scope| tixology::validate_path(scope).is_ok())
                .ok_or_else(forest::not_found)?;
            validate_id(grant).map_err(|_| forest::not_found())?;
            let grant = operation
                .live_grant(grant)?
                .filter(|grant| {
                    grant.recipient == req.principal
                        && scope.starts_with(&grant.branch)
                        && grant.actions & authority::READ != 0
                })
                .ok_or_else(forest::not_found)?;
            return Ok(Reply {
                status: 200,
                body: json!({"grant":grant.id, "scope":scope}),
            });
        }
        ("GET", ["nodes", id, "external-references"]) => {
            return operation
                .list_external_references(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["nodes", id]) => {
            let mut body = operation.get_node(id)?;
            // Hosts without authenticated hydration must never return a
            // projected document as though it were the original.
            if body["tree"] == "task" {
                ticket_archive_document::require_hot_detail(operation.db, id)?;
            }
            // Only request-bound proofs authenticate the exact foreground
            // query. A bearer or SVID read still receives the ordinary detail.
            if tixology::is_foreground_node_detail(&req.method, &req.route)
                && matches!(
                    operation.mechanism,
                    Some("nostr" | "jwt_dpop" | "oidc_dpop")
                )
                && let Some(path) = body["path"]
                    .as_str()
                    .filter(|path| path.starts_with("/task/"))
            {
                operation.record_archive_access(id, path)?;
            }
            if req
                .route
                .split_once('?')
                .is_some_and(|(_, query)| query == "duplicates=1")
                && body["path"]
                    .as_str()
                    .is_some_and(|path| path.starts_with("/task/"))
            {
                body["duplicates"] = operation.inspect_ticket_duplicates(id)?;
            }
            return Ok(Reply { status: 200, body });
        }
        ("GET", ["history", id]) => {
            return operation
                .get_history(id)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["memory-eligibility"]) if req.route == path => {
            return operation
                .memory_eligibility()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["memory", id]) if req.route == path => {
            return operation
                .read_memory(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["memory", id, "suggest"]) if req.route == path => {
            return operation
                .read_memory_suggestion(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["memory", id, "receipt", sequence]) if req.route == path => {
            return operation
                .read_memory_change(id, sequence)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["memory-versions", track]) if req.route == path => {
            return operation
                .read_memory_version(track)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["phases"]) => {
            return operation
                .list_workflow_phases()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["phases", id]) if req.route == path => {
            return operation
                .read_workflow_phase(id)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["memory-permissions"]) if req.route == path => {
            return operation
                .memory_permissions()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["knowledge", "current"]) if req.route == path => {
            return operation
                .read_current_work()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["history", "query"]) => {
            return operation
                .query_history()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "secrets"]) => {
            return operation
                .get_secret_catalog(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["eligibility-policy"] | ["eligibility-policy", "rdf"]) if req.route == path => {
            return operation
                .read_eligibility_policy(parts.len() == 2)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["eligibility-policy", "validate"]) if req.route == path => {
            return operation
                .validate_eligibility_labels()
                .map(|body| Reply { status: 200, body });
        }
        ("PUT", ["eligibility-policy", "sessions", _])
        | ("POST", ["eligibility-policy", "sessions", _, "revoke"])
            if req.route == path =>
        {
            false
        }
        ("PUT", ["eligibility-policy"]) if req.route == path => false,
        ("GET", ["secrets", "authoring-policy"]) if req.route == path => {
            return operation
                .get_secret_authoring_policy()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["secrets", "authoring-preview"]) if req.route == path => {
            return operation
                .preview_secret_authoring()
                .map(|body| Reply { status: 200, body });
        }
        ("PUT", ["secrets", "authoring-policy"]) if req.route == path => false,
        ("POST", ["tasks", id, "secret-readiness"]) if req.route == path => {
            return operation
                .task_secret_readiness(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["secrets", "relay"]) => {
            return operation
                .authorize_secret_relay()
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            [
                "secrets",
                "authorize-recipient" | "revoke-recipient" | "recipient-status" | "recipient-check",
            ],
        ) if req.route == path => {
            operation.consume_event()?;
            return operation
                .recipient_authority(parts[1], transport)
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            [
                "secrets",
                "check" | "status" | "discard" | "begin" | "outcome",
            ],
        ) => {
            operation.consume_event()?;
            return operation
                .secret_issuance(parts[1], transport)
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            [
                "secrets",
                "designate" | "withdraw" | "block" | "unblock" | "checkout" | "renew" | "release",
            ],
        ) => false,
        ("POST", ["ci", "plans"]) if req.route == path => {
            return operation
                .approve_ci_plan()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["ci", "plans", "delegations"]) if req.route == path => {
            return operation
                .grant_ci_plan_delegation()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["ci", "plans", "delegations", "revoke"]) if req.route == path => {
            return operation
                .revoke_ci_plan_delegation()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["ci", "plans", "delegations"]) if req.route == path => {
            return operation
                .list_ci_plan_delegations()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["ci", "queue"]) if req.route == path => {
            return operation
                .ci_queue_telemetry()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["ci", "listeners", pk, "assignments", "pending"]) => {
            return operation
                .pending_ci_assignment_for_listener(pk, &req.route)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["ci", action @ ("listeners" | "ready" | "claim" | "update")])
            if req.route == path =>
        {
            return operation
                .ci_dispatch_action(action)
                .map(|body| Reply { status: 200, body });
        }
        (_, ["tasks", id, "ci", rest @ ..]) => {
            return operation.ticket_ci(id, rest, req.route == path);
        }
        ("GET", ["tasks", id, "actions"]) => {
            return operation
                .list_actions(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "command-executions"]) => {
            return operation
                .list_command_executions(id, false)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "command-executions", "latest"]) => {
            return operation
                .list_command_executions(id, true)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", id, "actions"]) => {
            return operation
                .append_actions(id)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", id, "actions", "runs"]) => {
            return operation
                .register_action_run(id)
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            ["tasks", _, "actions", "purge"] | ["tasks", _, "workflow", "events" | "migrate"],
        ) => false,
        ("GET", ["workflow", "activations"]) => {
            return operation
                .read_workflow_activations()
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["workflow", "packages", digest, "staged-admission"]) if req.route == path => {
            return operation
                .read_staged_lifecycle_admission(digest)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["workflow", "activations" | "packages"]) => false,
        ("POST", ["workflow", "review-authority"]) => true,
        ("GET", ["tasks", id, "workflow", "artifacts", sha256]) => {
            return operation
                .read_workflow_artifact(id, sha256)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "POST",
            [
                "tasks",
                _,
                "workflow",
                "leases"
                | "review-leases"
                | "lease-renewals"
                | "working-role-expiry"
                | "working-role-resume"
                | "working-integrator-observation"
                | "working-integrator-resume",
            ]
            | [
                "tasks",
                _,
                "workflow",
                "working-builder-hold",
                "request" | "ack" | "expire" | "force" | "resume",
            ]
            | [
                "tasks",
                _,
                "workflow",
                "working-review-hold",
                "ontology" | "technical",
                "request" | "ack" | "expire" | "force" | "resume",
            ]
            | [
                "tasks",
                _,
                "workflow",
                "working-integration-hold",
                "request" | "ack" | "expire" | "force" | "observation" | "resume" | "invalidate",
            ]
            | [
                "tasks",
                _,
                "workflow",
                "attempts",
                _,
                "events" | "reviews" | "enroll" | "start" | "dispatch" | "artifact-parts",
            ],
        ) if req.route == path => false,
        #[cfg(feature = "workflow-role-preview")]
        (
            "GET",
            [
                "tasks",
                id,
                "workflow",
                "working-integration-hold",
                "observation",
                grant,
            ],
        ) => {
            return operation
                .read_explicit_integration_hold_observation_scope(id, grant)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "GET",
            [
                "tasks",
                id,
                "workflow",
                "working-builder-hold",
                "checkpoint",
                event,
            ],
        ) => {
            return operation
                .read_working_builder_checkpoint(id, event)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "GET",
            [
                "tasks",
                id,
                "workflow",
                "attempts",
                attempt,
                "artifact",
                sha256,
                "parts",
                part,
            ],
        ) => {
            return operation
                .read_preview_artifact_part(id, attempt, sha256, part)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "GET",
            [
                "tasks",
                id,
                "workflow",
                "attempts",
                attempt,
                "artifact",
                sha256,
            ],
        ) => {
            return operation
                .read_preview_artifact(id, attempt, sha256)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "GET",
            [
                "tasks",
                id,
                "workflow",
                "attempts",
                attempt,
                "integration-context",
                kind,
                grant,
            ],
        ) if req.route == path => {
            return operation
                .read_integration_context(id, attempt, kind, grant)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "GET",
            [
                "tasks",
                id,
                "workflow",
                "attempts",
                attempt,
                "integration-receipts",
                kind,
                grant,
                key,
            ],
        ) if req.route == path => {
            return operation
                .read_integration_receipt(id, attempt, kind, grant, key)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "GET",
            [
                "tasks",
                id,
                "workflow",
                "attempts",
                attempt,
                "integration-invalidation-receipts",
                grant,
                key,
            ],
        ) if req.route == path => {
            return operation
                .read_invalidation_receipt(id, attempt, grant, key)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["workflow", "integration-investigations"]) => {
            let after = match req.route.split_once('?') {
                None => None,
                Some((_, query)) => Some(
                    query
                        .strip_prefix("after=")
                        .filter(|after| !after.is_empty())
                        .ok_or_else(|| Failure::bad_request("invalid investigation cursor"))?,
                ),
            };
            return operation
                .list_integration_investigations(after)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "POST",
            ["workflow", "integration-authority"]
            | [
                "tasks",
                _,
                "workflow",
                "attempts",
                _,
                "integration-authorizations"
                | "integration-leases"
                | "integrations"
                | "integration-investigations"
                | "closeout"
                | "integration-invalidations",
            ],
        ) if req.route == path => false,
        #[cfg(feature = "workflow-role-preview")]
        (
            "GET",
            [
                "tasks",
                id,
                "workflow",
                "attempts",
                attempt,
                "holds",
                hold,
                "checkpoint",
            ],
        ) if req.route == path => {
            return operation
                .read_builder_hold_checkpoint(id, attempt, hold)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "POST",
            ["workflow", "hold-authority"]
            | ["tasks", _, "workflow", "attempts", _, "holds"]
            | [
                "tasks",
                _,
                "workflow",
                "attempts",
                _,
                "holds",
                _,
                "ack" | "resume",
            ],
        ) if req.route == path => false,
        #[cfg(feature = "workflow-role-preview")]
        (
            "POST",
            [
                "workflow",
                "task-authorization-authority" | "working-task-approval-authority",
            ]
            | [
                "tasks",
                _,
                "workflow",
                "working-task-approval",
                "request" | "decision",
            ]
            | ["tasks", _, "workflow", "authorization-requests"]
            | [
                "tasks",
                _,
                "workflow",
                "authorization-requests",
                _,
                "decision",
            ],
        ) if req.route == path => false,
        #[cfg(feature = "workflow-role-preview")]
        (
            "POST",
            ["workflow", "dispatch", "claim"] | ["tasks", _, "workflow", "dispatch-repair"],
        ) if req.route == path => false,
        #[cfg(feature = "workflow-role-preview")]
        (
            "POST",
            ["tasks", _, "workflow", "budget"]
            | [
                "tasks",
                _,
                "workflow",
                "budget",
                "settlements" | "stops" | "findings" | "retention",
            ],
        ) if req.route == path => false,
        ("GET", ["tasks", id, "workflow"]) => {
            return operation
                .read_workflow(id)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["tasks", id, "coverage"]) => {
            return operation
                .read_task_coverage(id)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("POST", ["tasks", _, "coverage" | "coverage-authority"]) if req.route == path => false,
        ("GET", ["tasks", "detached-review", "queue"]) => {
            return operation
                .detached_review_queue()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "detached-review"]) if req.route == path => {
            return operation
                .read_detached_review(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "detached-review", "recovery-approval", op]) if req.route == path => {
            return operation
                .read_detached_recovery_approval(id, op)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "detached-review", "receipts", "by-claim"]) if req.route != path => {
            return operation
                .read_detached_release_receipt(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "detached-review", "receipts", op]) if req.route == path => {
            return operation
                .read_detached_review_receipt(id, op)
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            [
                "tasks",
                _,
                "detached-review",
                "submit"
                | "hold"
                | "acquire"
                | "decision"
                | "resume"
                | "invalidate-acceptance"
                | "closeout"
                | "recovery-approval"
                | "checkpoint"
                | "retire-authorization"
                | "retire",
            ],
        ) if req.route == path => false,
        ("GET", ["tasks", id, "preflight"]) => {
            let query = req.route.split_once('?').map_or("", |(_, query)| query);
            return operation
                .read_role_preflight(id, query)
                .map(|report| Reply {
                    status: 200,
                    body: json!(report),
                });
        }
        ("GET", ["tasks", id, "deferral"]) if req.route == path => {
            return operation
                .read_task_deferral(id)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", id, action @ ("defer" | "undefer")]) if req.route == path => {
            return operation
                .change_task_deferral(id, *action == "defer")
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "release", operation_id]) if req.route == path => {
            return operation
                .read_lease_release(id, operation_id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "resolution"]) if req.route == path => {
            return operation
                .read_task_resolution(id)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", id, "resolve"]) if req.route == path => {
            return operation
                .resolve_task(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "human-condition"]) if req.route == path => {
            return operation
                .read_human_condition(id, false)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "human-condition", "audit"]) if req.route == path => {
            return operation
                .read_human_condition(id, true)
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            [
                "tasks",
                _,
                "human-condition",
                "policy" | "withdrawal" | "receipts",
            ],
        ) if req.route == path => false,
        ("GET", ["tasks", id, "status"]) => {
            let include_latest =
                req.route.strip_prefix(path) == Some(tixology::TASK_STATUS_LATEST_COMMAND_QUERY);
            return operation
                .get_task_status(id, include_latest)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "claim-enrollment"]) => {
            return operation
                .get_claim_enrollment(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "review-readiness", turn_id]) if req.route == path => {
            return operation
                .read_claim_review(id, turn_id)
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            ["tasks", _, "review-readiness", _] | ["tasks", _, "review-readiness", _, "acquire"],
        ) if req.route == path => false,
        ("GET", ["tasks", id, "turns"]) => {
            return operation
                .list_turn_updates(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "revision", revision]) => {
            return operation
                .get_work_revision(id, revision)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", "intake-capabilities"]) if req.route == path => {
            return Ok(Reply {
                status: 200,
                body: execution_brief::intake_capabilities(operation.project),
            });
        }
        ("GET", ["tasks", id, "execution-brief"]) if req.route == path => {
            return operation
                .read_execution_brief(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "policy"]) if req.route == path => {
            return operation
                .resolve_task_policy(id)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", id, "policy", "check"]) if req.route == path => {
            return operation
                .check_path_policy(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "context", "linked"]) => {
            return operation
                .get_linked_claim_context(id)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, view @ ("context" | "intake")]) => {
            return operation
                .get_claim_context(id, *view == "intake")
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", "worker-selection"]) if req.route == path => {
            return operation
                .worker_selection_protocol()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", "ready"]) => {
            return operation
                .ready_tasks()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", "blocked"]) => {
            return operation
                .blocked_tasks()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", id, "why"]) => {
            let (after, _, selection) = dispatch_explanation::queue_arguments(&req.route, false)?;
            if !after.is_empty() {
                return Err(Failure::bad_request("why does not accept a queue cursor"));
            }
            return operation
                .explain_ordinary_selection(id, selection)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["tasks", "queue-summary"]) if req.route == path => {
            return operation
                .task_queue_summary()
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["workflow", "builder-ready"]) => {
            return operation
                .ready_preview_builders()
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["workflow", "builder-ready", "changes"]) => {
            return operation
                .read_preview_builder_wake()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["exports", "jsonld" | "yaml" | "turtle"]) => {
            return operation.export().map(|body| Reply { status: 200, body });
        }
        ("POST", ["graph", "dependencies"]) if req.route == path => {
            return operation
                .dependency_view()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["graph", "check"]) if req.route == path => {
            return operation
                .check_graph()
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("POST", ["workflow", "stale"]) if req.route == path => {
            return operation
                .read_stale_work()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", "duplicates"]) if req.route == path => {
            return operation
                .duplicate_tickets()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", "list"]) if req.route == path => {
            return operation
                .list_tickets()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["search"]) => {
            return operation.search().map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["phases", phase, "coverage-scope"]) if req.route == path => {
            return operation
                .read_phase_coverage_scope(phase)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["phases", phase, "coverage-receipts", grant, key]) if req.route == path => {
            return operation
                .read_phase_coverage_receipt(phase, grant, key)
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["phases", id, "status"]) if req.route == path => {
            return operation
                .read_phase_status(id)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        ("GET", ["phases", id, "schedule"]) if req.route == path => {
            return operation
                .read_phase_schedule(id)
                .map(|body| Reply { status: 200, body });
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            "POST",
            ["phases", _, "schedule"] | ["phases", _, "schedule", "listeners" | "scaling"],
        ) if req.route == path => false,
        #[cfg(feature = "workflow-role-preview")]
        ("POST", ["phases", _, "coverage" | "coverage-authority"]) if req.route == path => false,
        ("POST", ["phases"] | ["phases", "authority"] | ["phases", _, "prerequisites"]) => true,
        (
            "POST",
            ["phases", _, "accept" | "progress" | "retire"]
            | ["phases", _, "prerequisites", _, "override"]
            | ["tasks", _, "accept"],
        ) => false,
        ("GET", ["imports", "rdf-stage"]) if req.route == path => {
            return Ok(Reply {
                status: 200,
                body: Operation::rdf_stage_capabilities(),
            });
        }
        ("GET", ["imports", "rdf-stage", "quota"]) if req.route == path => {
            return operation
                .rdf_stage_quota()
                .map(|body| Reply { status: 200, body });
        }
        ("GET", ["imports", "rdf-stage", id]) if req.route == path => {
            return operation
                .rdf_stage_status(id)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", id, "intake", "linked"]) if req.route == path => {
            return operation
                .linked_claim_intake(id)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["imports", "rdf-neighborhood", "backfill"]) if req.route == path => {
            return operation
                .backfill_rdf_neighborhood()
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            [
                "imports",
                "rdf-retrieval",
                action @ ("find" | "follow" | "explain"),
            ],
        ) if req.route == path => {
            return operation
                .rdf_retrieval(action)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", "add", "preview"]) if req.route == path => {
            return operation
                .capture_finding(true)
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["tasks", "add"]) if req.route == path => {
            return operation
                .capture_finding(false)
                .map(|body| Reply { status: 201, body });
        }
        ("POST", ["imports", "validate"]) if req.route == path => {
            return operation
                .validate_candidate()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["schemas", "read"]) if req.route == path => {
            return operation
                .read_schema()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["schemas", "effective"]) if req.route == path => {
            return operation
                .effective_schema()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["schemas", "history"]) if req.route == path => {
            return operation
                .schema_history()
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            [
                "registry",
                action @ ("read" | "receipt" | "payload" | "discover"),
            ],
        ) if req.route == path => {
            return match *action {
                "payload" => operation.read_manifest_registry_payload(),
                "discover" => operation.discover_manifest_registry(),
                view => operation.read_manifest_registry(view == "receipt"),
            }
            .map(|body| Reply { status: 200, body });
        }
        ("POST", ["registry", "mirror", "export" | "read" | "receipt"]) if req.route == path => {
            return match parts[2] {
                "export" => operation.export_manifest_mirror(),
                view => operation.read_manifest_mirror(view == "receipt"),
            }
            .map(|body| Reply { status: 200, body });
        }
        ("POST", ["registry", "mirror", "checkpoint", "export" | "status"])
            if req.route == path =>
        {
            return if parts[3] == "export" {
                operation.export_mirror_checkpoint()
            } else {
                operation.status_mirror_checkpoint()
            }
            .map(|body| Reply { status: 200, body });
        }
        ("POST", ["registry", "mirror", "checkpoint", "register" | "import"])
            if req.route == path =>
        {
            false
        }
        ("POST", ["registry", "mirror", "authority" | "import"]) if req.route == path => false,
        ("POST", ["registry", "configure" | "authority" | "publish" | "revoke"])
            if req.route == path =>
        {
            false
        }
        (
            "POST",
            [
                "schemas",
                "authority" | "publish" | "preview" | "activate" | "rollback" | "clear",
            ],
        ) if req.route == path => false,
        ("POST", ["imports", "rdf-neighborhood"]) if req.route == path => {
            return operation
                .rdf_neighborhood()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["imports", "rdf-stage", "version"]) if req.route == path => {
            return operation
                .rdf_stage_version()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["imports", "rdf-stage", "checksum"]) if req.route == path => {
            return operation
                .rdf_checksum()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["imports", "rdf-stage", "checksum", "part"]) if req.route == path => {
            return operation
                .rdf_checksum_part()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["imports", "rdf-stage", "checksum", "backfill"]) if req.route == path => false,
        ("POST", ["imports", "rdf-stage", "read"]) if req.route == path => {
            return operation
                .read_rdf_publication_part()
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            ["imports", "rdf-stage"]
            | ["imports", "rdf-stage", _, "advance" | "commit" | "abort"]
            | ["imports", "rdf-stage", _, "parts", _],
        ) if req.route == path => false,
        ("POST", ["imports", "rdf-mirror", "pending"]) if req.route == path => {
            return operation
                .pending_rdf_mirror()
                .map(|body| Reply { status: 200, body });
        }
        ("POST", ["imports", "rdf-mirror", "status"]) if req.route == path => {
            return operation
                .rdf_mirror_status()
                .map(|body| Reply { status: 200, body });
        }
        (
            "POST",
            [
                "imports",
                "rdf-mirror",
                "authority" | "bind" | "unbind" | "delete" | "retry",
            ],
        ) if req.route == path => false,
        ("POST", ["imports"] | ["search", "rebuild"] | ["nodes", _, "external-references"]) => {
            false
        }
        #[cfg(feature = "workflow-role-preview")]
        ("POST", ["tasks", _, "workflow", "staged-suggestion-selection"])
            if crate::workflow_registry::StagedProfile::SuggestionWorking.qualified_on_build() =>
        {
            false
        }
        ("POST", ["tasks", "handoff" | "provision"] | ["proposals"]) => true,
        ("POST", ["tasks", "provision", _, "revoke"]) => false,
        #[cfg(feature = "workflow-role-preview")]
        ("POST", ["proposals", _, "staged", "approve"]) => false,
        ("POST", ["proposals", _, "approve" | "reject" | "advance"]) => false,
        ("POST", ["tasks", "claim-admission", _, "acquire" | "cancel"]) if req.route == path => {
            false
        }
        ("POST", ["tasks", _, "release"]) if req.route == path => false,
        (
            "POST",
            ["tasks", "claim-next"]
            | [
                "tasks",
                _,
                "claim" | "force" | "heartbeat" | "complete" | "reassign" | "turn" | "ack"
                | "comment" | "withdraw",
            ],
        ) => false,
        (
            "POST",
            ["bootstrap" | "grants" | "nodes" | "edges" | "history" | "pool-bindings"]
            | ["roots", "recover"],
        ) => true,
        ("POST", ["rules", _, "promote" | "revoke"]) if req.route == path => true,
        ("POST", ["memory", _] | ["memory", _, "suggest"]) if req.route == path => true,
        ("POST", ["memory", _, "suggest", "approve" | "reject"]) if req.route == path => false,
        (
            "POST",
            ["memory", _, "confirm" | "challenge" | "replace" | "retire"]
            | ["memory-retention"]
            | ["memory-versions", _],
        ) if req.route == path => false,
        ("POST", ["pool-bindings", _, "remove"] | ["principals", _, "disable"]) => false,
        ("POST", ["grants" | "keys", _, "revoke"]) | ("PUT" | "PATCH", ["nodes", _]) => false,
        _ => return Err(Failure::new(404, "route not found")),
    };

    // These handlers check current authority and exact content before returning
    // a saved receipt. They consume the request event before the first write.
    if !matches!(
        parts,
        ["imports", "rdf-stage", _, "parts", _]
            | ["imports", "rdf-stage", _, "commit"]
            | ["registry", "publish" | "revoke"]
            | ["registry", "mirror", "import"]
            | ["registry", "mirror", "checkpoint", "register" | "import"]
            | ["tasks", _, "complete" | "release"]
            | [
                "tasks",
                _,
                "detached-review",
                "retire" | "retire-authorization"
            ]
    ) {
        operation.consume_event()?;
    }
    let body = match parts {
        ["proposals"] => operation.propose(),
        ["eligibility-policy", "sessions", session] => operation.attest_claim_session(session),
        ["eligibility-policy", "sessions", session, "revoke"] => {
            operation.revoke_claim_session(session)
        }
        ["eligibility-policy"] => operation.replace_eligibility_policy(),
        ["secrets", "authoring-policy"] => operation.put_secret_authoring_policy(),
        ["secrets", action] => operation.manage_secrets(action),
        #[cfg(feature = "workflow-role-preview")]
        ["proposals", id, "staged", "approve"] => operation.approve_staged_follow_up(id),
        ["proposals", id, action] => operation.review_proposal(id, action),
        ["bootstrap"] => operation.issue_roots(false),
        ["roots", "recover"] => operation.issue_roots(true),
        ["grants"] => operation.delegate(),
        ["dashboard", "invitations", "issue"] => operation.dashboard_invitation_issue(),
        ["dashboard", "access"] => operation.dashboard_access(),
        ["dashboard", "read"] => operation.dashboard_read(),
        ["dashboard", "status"] => operation.dashboard_status(),
        ["dashboard", "task"] => operation.dashboard_task(),
        ["dashboard", "phase"] => operation.dashboard_phase(),
        ["dashboard", "invitations", "preview"] => operation.dashboard_invitation_preview(),
        ["dashboard", "invitations", "pair"] => operation.dashboard_invitation_pair(),
        ["dashboard", "invitations", "approve"] => operation.dashboard_invitation_approve(),
        ["dashboard", "invitations", "cancel"] => operation.dashboard_invitation_cancel(),
        ["dashboard", "invitations", "receipt"] => operation.dashboard_invitation_receipt(),
        ["pool-bindings"] => operation.add_pool_binding(),
        ["pool-bindings", id, "remove"] => operation.remove_pool_binding(id),
        ["principals", principal, "disable"] => operation.disable_principal(principal),
        ["grants", id, "revoke"] => operation.revoke_grant(id),
        ["keys", key, "revoke"] => operation.revoke_key(key),
        ["nodes"] => operation.create_node(),
        ["rules", id, "promote"] => operation.promote_policy(id),
        ["rules", id, "revoke"] => operation.revoke_policy(id),
        ["memory", id] => operation.store_memory(id, false),
        ["memory", id, "suggest"] => operation.store_memory(id, true),
        ["memory", id, "suggest", decision] => operation.review_memory(id, *decision == "approve"),
        ["memory", id, action] => operation.change_memory(id, action),
        ["memory-retention"] => operation.configure_memory_retention(),
        ["memory-versions", track] => operation.activate_memory_version(track),
        ["history"] => operation.append_history(),
        ["nodes", id] => operation.update_node(id),
        ["nodes", id, "external-references"] => operation.attach_external_reference(id),
        ["edges"] => operation.create_edge(),
        ["imports"] => operation.import(),
        ["schemas", "authority"] => operation.set_schema_authority(),
        ["schemas", "publish"] => operation.publish_schema(),
        ["schemas", "preview"] => operation.preview_schema(),
        ["schemas", op @ ("rollback" | "clear")] => operation.change_schema(op),
        ["schemas", "activate"] => operation.activate_schema(),
        ["registry", "configure"] => operation.configure_manifest_registry(),
        ["registry", "authority"] => operation.set_manifest_registry_authority(),
        ["registry", "publish"] => operation.publish_manifest_registry(),
        ["registry", "revoke"] => operation.revoke_manifest_registry(),
        ["registry", "mirror", "authority"] => operation.set_manifest_mirror_authority(),
        ["registry", "mirror", "import"] => operation.import_manifest_mirror(),
        ["registry", "mirror", "checkpoint", "register"] => operation.register_mirror_checkpoint(),
        ["registry", "mirror", "checkpoint", "import"] => operation.import_mirror_checkpoint(),
        ["imports", "rdf-mirror", "authority"] => operation.set_rdf_mirror_authority(),
        ["imports", "rdf-mirror", "bind"] => operation.bind_rdf_mirror(),
        ["imports", "rdf-mirror", "unbind"] => operation.unbind_rdf_mirror(),
        ["imports", "rdf-mirror", "retry"] => operation.retry_rdf_mirror(),
        ["imports", "rdf-mirror", "delete"] => operation.delete_rdf_source(),
        ["imports", "rdf-stage", "checksum", "backfill"] => operation.backfill_rdf_checksum(),
        ["imports", "rdf-stage"] => operation.begin_rdf_stage(),
        ["imports", "rdf-stage", id, "parts", part] => operation.put_rdf_stage_part(id, part),
        ["imports", "rdf-stage", id, "advance"] => operation.advance_rdf_stage(id),
        ["imports", "rdf-stage", id, "commit"] => operation.commit_rdf_stage(id),
        ["imports", "rdf-stage", id, "abort"] => operation.abort_rdf_stage(id),
        ["search", "rebuild"] => operation.rebuild_search(),
        ["phases"] => operation.create_workflow_phase(),
        ["phases", "authority"] => operation.designate_phase_authority(),
        ["workflow", "activations"] => operation.record_workflow_activation(),
        ["workflow", "packages"] => operation.admit_workflow_package(),
        ["workflow", "review-authority"] => operation.designate_workflow_reviewer(),
        #[cfg(feature = "workflow-role-preview")]
        ["phases", phase, "coverage"] => operation.attest_phase_coverage(phase),
        #[cfg(feature = "workflow-role-preview")]
        ["phases", phase, "coverage-authority"] => operation.designate_phase_coverage(phase),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "coverage"] => operation.record_task_coverage(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "coverage-authority"] => operation.designate_task_coverage(id),
        #[cfg(feature = "workflow-role-preview")]
        ["phases", id, "schedule"] => operation.set_phase_schedule(id),
        #[cfg(feature = "workflow-role-preview")]
        ["phases", id, "schedule", "listeners"] => operation.record_phase_schedule_listener(id),
        #[cfg(feature = "workflow-role-preview")]
        ["phases", id, "schedule", "scaling"] => operation.record_phase_scaling(id),
        ["phases", id, "accept"] => operation.accept_workflow_phase(id),
        ["phases", id, "progress"] => operation.record_phase_progress(id),
        ["phases", id, "retire"] => operation.retire_workflow_phase(id),
        ["phases", id, "prerequisites"] => operation.add_phase_prerequisite(id),
        ["phases", id, "prerequisites", producer, "override"] => {
            operation.override_phase_prerequisite(id, producer)
        }
        ["tasks", id, "accept"] => operation.accept_workflow_task(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "staged-suggestion-selection"] => {
            operation.select_staged_suggestion(id)
        }
        ["tasks", id, "workflow", "events"] => operation.apply_workflow_event(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "leases"] => operation.claim_preview_lease(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "lease-renewals"] => operation.renew_working_role_lease(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "working-role-expiry"] => operation.expire_working_role_lease(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "working-role-resume"] => operation.resume_working_review(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "working-integrator-observation"] => {
            operation.observe_working_integrator_expiry(id)
        }
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "working-integrator-resume"] => {
            operation.resume_working_integrator(id)
        }
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "working-builder-hold",
            action @ ("request" | "ack" | "expire" | "force" | "resume"),
        ] => operation.apply_working_builder_hold(id, action),
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "working-review-hold",
            stage @ ("ontology" | "technical"),
            action @ ("request" | "ack" | "expire" | "force" | "resume"),
        ] => operation.apply_working_review_hold(id, stage, action),
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "working-integration-hold",
            "observation",
        ] => operation.observe_explicit_working_integration_hold(id),
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "working-integration-hold",
            action @ ("request" | "ack" | "expire" | "force" | "resume" | "invalidate"),
        ] => operation.apply_working_integration_hold(id, action),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "attempts", attempt, "events"] => {
            operation.submit_preview_artifact(id, attempt)
        }
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "review-leases"] => operation.claim_preview_review_lease(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "attempts", attempt, "reviews"] => {
            operation.approve_preview_review(id, attempt)
        }
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "attempts", attempt, "enroll"] => {
            operation.enroll_workflow_attempt(id, workflow_role_preview::attempt_number(attempt)?)
        }
        #[cfg(feature = "workflow-role-preview")]
        ["workflow", "integration-authority"] => operation.designate_integration_authority(),
        #[cfg(feature = "workflow-role-preview")]
        ["workflow", "working-task-approval-authority"] => {
            operation.designate_working_task_approver()
        }
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "working-task-approval", "request"] => {
            operation.request_working_task_approval(id)
        }
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "working-task-approval", "decision"] => {
            operation.decide_working_task_approval(id)
        }
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "attempts",
            attempt,
            "integration-authorizations",
        ] => operation.authorize_integration(id, attempt),
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "attempts",
            attempt,
            "integration-leases",
        ] => operation.claim_integration(id, attempt),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "attempts", attempt, "integrations"] => {
            operation.record_integration(id, attempt)
        }
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "attempts",
            attempt,
            "integration-investigations",
        ] => operation.record_integration_investigation(id, attempt),
        #[cfg(feature = "workflow-role-preview")]
        ["workflow", "hold-authority"] => operation.designate_hold_authority(),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "attempts", attempt, "holds"] => {
            operation.open_builder_hold(id, attempt)
        }
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "attempts",
            attempt,
            "holds",
            hold,
            "ack",
        ] => operation.acknowledge_builder_hold(id, attempt, hold),
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "attempts",
            attempt,
            "holds",
            hold,
            "resume",
        ] => operation.resume_builder_hold(id, attempt, hold),
        #[cfg(feature = "workflow-role-preview")]
        ["workflow", "task-authorization-authority"] => operation.designate_task_authorization(),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "authorization-requests"] => {
            operation.request_task_authorization(id)
        }
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "authorization-requests",
            generation,
            "decision",
        ] => operation.decide_task_authorization(id, generation),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "attempts", attempt, "start"] => {
            operation.start_preview_build(id, attempt)
        }
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "attempts",
            attempt,
            "artifact-parts",
        ] => operation.stage_working_artifact_part(id, attempt),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "attempts", attempt, "dispatch"] => {
            operation.dispatch_preview_artifact(id, attempt)
        }
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "attempts", attempt, "closeout"] => {
            operation.close_preview_workflow(id, attempt)
        }
        #[cfg(feature = "workflow-role-preview")]
        [
            "tasks",
            id,
            "workflow",
            "attempts",
            attempt,
            "integration-invalidations",
        ] => operation.invalidate_workflow_integration_head(id, attempt),
        ["tasks", id, "workflow", "migrate"] => operation.migrate_workflow_pin(id),
        ["tasks", "handoff"] => operation.handoff(),
        ["tasks", "provision"] => operation.provision(),
        ["tasks", "provision", assignee, "revoke"] => operation.revoke_provision(assignee),
        ["tasks", id, "actions", "purge"] => operation.purge_actions(id),
        ["tasks", id, "detached-review", "recovery-approval"] => {
            operation.approve_detached_recovery(id)
        }
        ["tasks", id, "detached-review", "checkpoint"] => operation.checkpoint_handoff(id),
        ["tasks", id, "detached-review", "submit"] => {
            operation.release_for_detached_review(id, false)
        }
        ["tasks", id, "detached-review", "hold"] => operation.release_for_detached_review(id, true),
        ["tasks", id, "detached-review", "acquire"] => operation.acquire_detached_review(id),
        ["tasks", id, "detached-review", "decision"] => operation.decide_detached_review(id),
        ["tasks", id, "detached-review", "resume"] => operation.resume_detached_review(id),
        ["tasks", id, "detached-review", "invalidate-acceptance"] => {
            operation.invalidate_acceptance_and_requeue(id)
        }
        ["tasks", id, "detached-review", "retire-authorization"] => {
            operation.authorize_retained_disposition(id)
        }
        ["tasks", id, "detached-review", "retire"] => operation.retire_retained_review(id),
        ["tasks", id, "detached-review", "closeout"] => operation.close_detached_review(id),
        ["tasks", id, "turn"] => operation.update_turn(id),
        ["tasks", id, "review-readiness", turn_id, "acquire"] => {
            operation.acquire_claim_review(id, turn_id)
        }
        ["tasks", id, "review-readiness", turn_id] => operation.record_claim_review(id, turn_id),
        #[cfg(feature = "workflow-role-preview")]
        ["workflow", "dispatch", "claim"] => operation.claim_workflow_dispatch(),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "dispatch-repair"] => operation.record_dispatch_repair(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "budget"] => operation.configure_root_budget(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "budget", "settlements"] => operation.settle_working_budget(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "budget", "stops"] => operation.record_budget_stop(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "budget", "findings"] => operation.record_budget_finding(id),
        #[cfg(feature = "workflow-role-preview")]
        ["tasks", id, "workflow", "budget", "retention"] => operation.record_budget_retention(id),
        ["tasks", id, "human-condition", "policy"] => operation.change_human_condition(id, false),
        ["tasks", id, "human-condition", "withdrawal"] => {
            operation.change_human_condition(id, true)
        }
        ["tasks", id, "human-condition", "receipts"] => operation.deliver_human_condition(id),
        ["tasks", "claim-next"] => operation.claim_next(),
        ["tasks", "claim-admission", id, action] => {
            operation.claim_admission(id, *action == "cancel")
        }
        ["tasks", id, "claim"] => operation.claim_task(id),
        ["tasks", id, "force"] => operation.force_claim(id),
        ["tasks", id, "ack"] => operation.ack_work_revision(id),
        ["tasks", id, "withdraw"] => operation.withdraw_work_revision(id),
        ["tasks", id, "comment"] => operation.comment_task(id),
        ["tasks", id, "heartbeat"] => operation.heartbeat(id),
        ["tasks", id, "release"] => operation.release_task_lease(id),
        ["tasks", id, "complete"] => operation.complete_task(id),
        ["tasks", id, "reassign"] => operation.reassign_task(id),
        _ => unreachable!("route matched above"),
    }?;
    operation.record_managed_workflow_enrollment()?;
    Ok(Reply {
        status: if created { 201 } else { 200 },
        body,
    })
}

struct Operation<'a> {
    db: &'a dyn Db,
    req: &'a Request,
    project: &'a str,
    now_micros: i64,
    evidence: Option<&'a PoolEvidence>,
    mechanism: Option<&'static str>,
    credential_expires_at: Option<i64>,
    #[cfg(feature = "workflow-role-preview")]
    dispatch_selection: Option<&'a worker_selection::Filter>,
    audited_mutations: RefCell<BTreeSet<(&'static str, String, String)>>,
}

impl<'a> Operation<'a> {
    fn new(db: &'a dyn Db, req: &'a Request, project: &'a str, now_micros: i64) -> Self {
        Self {
            db,
            req,
            project,
            now_micros,
            evidence: None,
            mechanism: None,
            credential_expires_at: None,
            #[cfg(feature = "workflow-role-preview")]
            dispatch_selection: None,
            audited_mutations: RefCell::default(),
        }
    }

    fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
        self.db.query(sql, args).map_err(|error| {
            if error.contains("artifact reference inventory is locked")
                || error.contains("attachment source is retiring")
            {
                Failure::new(409, "artifact retirement in progress")
            } else if error.contains("required CI checks have not passed") {
                Failure::new(409, "required CI checks have not passed")
            } else {
                Failure::internal()
            }
        })
    }

    fn parse<T: DeserializeOwned>(&self) -> Result<T, Failure> {
        parse_body(&self.req.body)
    }

    fn consume_event(&self) -> Result<(), Failure> {
        if !self.record_event()? {
            return Err(Failure::new(409, "mutation event already consumed"));
        }
        Ok(())
    }

    fn record_event(&self) -> Result<bool, Failure> {
        if self.req.valid_until < self.req.now {
            return Err(Failure::new(401, "authentication event expired"));
        }
        self.query(
            "DELETE FROM consumed_events WHERE valid_until < ?1",
            &[json!(self.req.now)],
        )?;
        let inserted = self.query(
            "INSERT INTO consumed_events (id, valid_until) VALUES (?1, ?2)
             ON CONFLICT(id) DO NOTHING RETURNING id",
            &[json!(self.req.event_id), json!(self.req.valid_until)],
        )?;
        Ok(!inserted.is_empty())
    }

    fn parse_empty(&self) -> Result<(), Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Empty {}

        if !self.req.body.is_empty() {
            self.parse::<Empty>()?;
        }
        Ok(())
    }
}

fn validate_id(id: &str) -> Result<(), Failure> {
    tixology::validate_id(id).map_err(|error| Failure::bad_request(error.to_string()))
}

fn parse_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, Failure> {
    serde_json::from_slice(body)
        .map_err(|error| Failure::bad_request(format!("invalid request body: {error}")))
}

mod passkeys;
pub use passkeys::{
    PASSKEY_ASSET, PASSKEY_CSP, PASSKEY_MIGRATION, PasskeyRequest, PasskeyResponse,
    dispatch_passkey, dispatch_passkey_with_deployment,
};

#[cfg(test)]
mod iam_device_tests;
