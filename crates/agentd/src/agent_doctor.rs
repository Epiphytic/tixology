//! Host-side Agent Doctor runtime, read-first RCP-08 collectors, strict
//! `ExternalFailure` vs `HarnessBug` classifier, safe idempotent orphan
//! worktree pruning, and private persistent `AgentDoctorLedger` (`AAF-06`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    ci_listener::principal,
    files::{uid, valid_id},
    fleet_orchestrator::{
        FleetOrchestratorLedger, SlotState, pid_is_definitely_dead, sanitize_telemetry_text,
    },
    review_fix::{GrantAction, TreeGrant, TreeKind},
};

pub const DEFAULT_HOURLY_INTERVAL_SECS: u64 = 3600;
pub const DEFAULT_DWELL_SLA_SECS: u64 = 1800;
pub const DEFAULT_DEDUP_COOLDOWN_SECS: u64 = 21_600;
pub const BACKOFF_SECS: [u64; 4] = [300, 900, 1800, 3600];
pub const MAX_RECENT_RUNS: usize = 64;
pub const MAX_ADVISORIES: usize = 64;
pub const MAX_PRUNED_WORKTREES: usize = 64;
pub const MAX_FILED_FINDINGS: usize = 256;

const LEDGER_FILE: &str = "agent-doctor-ledger.json";
const LOCK_FILE: &str = "agent-doctor-ledger.lock";
const PENDING_FILE: &str = ".agent-doctor-ledger.json.pending";
const MAX_LEDGER_BYTES: usize = 4 * 1024 * 1024;
const LOCK_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(15);

fn grant_action_name(a: GrantAction) -> &'static str {
    match a {
        GrantAction::Read => "read",
        GrantAction::Claim => "claim",
        GrantAction::Suggest => "suggest",
        GrantAction::Write => "write",
        GrantAction::Approve => "approve",
        GrantAction::SecretsManage => "secrets_manage",
        GrantAction::Append => "append",
    }
}

fn grant_tree_name(t: TreeKind) -> &'static str {
    match t {
        TreeKind::Task => "task",
        TreeKind::Spec => "spec",
        TreeKind::History => "history",
    }
}

pub fn validate_agent_doctor_grants(grants: &[TreeGrant]) -> Result<()> {
    let action_vecs: Vec<Vec<&'static str>> = grants
        .iter()
        .map(|g| g.actions.iter().copied().map(grant_action_name).collect())
        .collect();
    let tuples: Vec<(&'static str, &str, &[&'static str], bool)> = grants
        .iter()
        .zip(action_vecs.iter())
        .map(|(g, actions)| {
            (
                grant_tree_name(g.tree),
                g.branch.as_str(),
                actions.as_slice(),
                false,
            )
        })
        .collect();
    tixology_identity::validate_agent_doctor_grants_canonical(&tuples)
        .map_err(|(_code, msg)| msg.into())
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDoctorEnrollment {
    pub id: String,
    pub project: String,
    pub audience: String,
    pub doctor_npub: String,
    /// Map of fleet role / builder slot name -> dedicated BIP-340 npub.
    /// Must include `fleet_orchestrator`, `reviewer`, `review_fixer`,
    /// `detached_integrator`, and `release_agent`.
    pub fleet_role_npubs: BTreeMap<String, String>,
    #[serde(default = "default_hourly_interval")]
    pub interval_seconds: u64,
    #[serde(default = "default_dwell_sla")]
    pub dwell_sla_secs: u64,
    #[serde(default = "default_dedup_cooldown")]
    pub dedup_cooldown_secs: u64,
    #[serde(default = "default_max_recovery")]
    pub max_recovery_attempts: u32,
    #[serde(default = "default_investigation_branch")]
    pub investigation_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_parent_id: Option<String>,
}

fn default_hourly_interval() -> u64 {
    DEFAULT_HOURLY_INTERVAL_SECS
}

fn default_dwell_sla() -> u64 {
    DEFAULT_DWELL_SLA_SECS
}

fn default_dedup_cooldown() -> u64 {
    DEFAULT_DEDUP_COOLDOWN_SECS
}

fn default_max_recovery() -> u32 {
    3
}

fn default_investigation_branch() -> String {
    "/task/investigations/".into()
}

impl AgentDoctorEnrollment {
    pub fn validate(&self) -> Result<()> {
        if !valid_id(&self.id)
            || !valid_id(&self.project)
            || !valid_id(&self.audience)
            || !(300..=86_400).contains(&self.interval_seconds)
            || !(60..=86_400).contains(&self.dwell_sla_secs)
            || !(60..=604_800).contains(&self.dedup_cooldown_secs)
            || !(1..=16).contains(&self.max_recovery_attempts)
            || !tixology_identity::is_agent_doctor_diagnostic_branch(&self.investigation_branch)
            || self
                .investigation_parent_id
                .as_deref()
                .is_some_and(|p| !valid_id(p))
        {
            return Err("invalid agent-doctor enrollment metadata or bounds".into());
        }
        let doctor_hex = principal(&self.doctor_npub)?;
        let mut role_hexes = Vec::with_capacity(self.fleet_role_npubs.len());
        for (role, npub) in &self.fleet_role_npubs {
            if !valid_id(role) {
                return Err(format!("invalid fleet role id '{role}'").into());
            }
            role_hexes.push((role.clone(), principal(npub)?));
        }
        let role_refs: Vec<(&str, &str)> = role_hexes
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        tixology_identity::validate_agent_doctor_signer_separation_canonical(
            &doctor_hex,
            &role_refs,
        )
        .map_err(|(_code, msg)| msg.into())
    }

    pub fn doctor_pubkey(&self) -> Result<String> {
        principal(&self.doctor_npub)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorTriggerKind {
    HourlyTimer,
    AllTicketsBlockedOrStalled,
    ReadyTicketsNotIngested,
    BrokenSessionOrCredentials,
    WedgedLease,
    OrphanedWorktree,
    StalledReviewQueue,
    StalledMergeQueue,
    StalledReleaseQueue,
    LostTicketNoReceipt,
    UncertainWriteUnreconciled,
    JournalHeldOperations,
    CaptureRetentionAnomaly,
    HarnessReadinessFailure,
    OrchestratorDaemonUnhealthy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorExternalReason {
    AiProviderAuthOrQuota,
    GitHubOutage,
    CloudflareOutage,
    OriginNetworkOutage,
    MissingOperatorSecret,
    HostResourceExhausted,
    HumanHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorHarnessBugReason {
    HookProtocolFailure,
    InvalidHarnessSchemaOutput,
    PathPolicyFalseDenial,
    LostTicketMissingReceipt,
    ReviewerHarnessVersionOrModelMismatch,
    ReplayIdempotencyViolation,
    LeanOntologyDrift,
    RepeatedDeterministicCrash,
    OrchestratorStuckNoProgress,
    WedgedLeaseUnrecovered,
    StalledQueueSlaBreach,
    OrphanedWorktreeLeak,
    UncertainWriteStuck,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(tag = "class", content = "reason", rename_all = "snake_case")]
pub enum DoctorFailureClass {
    ExternalFailure(DoctorExternalReason),
    HarnessBug(DoctorHarnessBugReason),
}

impl DoctorFailureClass {
    pub fn is_external(self) -> bool {
        matches!(self, Self::ExternalFailure(_))
    }

    pub fn is_harness_bug(self) -> bool {
        matches!(self, Self::HarnessBug(_))
    }

    pub fn reason_code(self) -> &'static str {
        match self {
            Self::ExternalFailure(r) => match r {
                DoctorExternalReason::AiProviderAuthOrQuota => "ai_provider_auth_or_quota",
                DoctorExternalReason::GitHubOutage => "github_outage",
                DoctorExternalReason::CloudflareOutage => "cloudflare_outage",
                DoctorExternalReason::OriginNetworkOutage => "origin_network_outage",
                DoctorExternalReason::MissingOperatorSecret => "missing_operator_secret",
                DoctorExternalReason::HostResourceExhausted => "host_resource_exhausted",
                DoctorExternalReason::HumanHold => "human_hold",
            },
            Self::HarnessBug(r) => match r {
                DoctorHarnessBugReason::HookProtocolFailure => "hook_protocol_failure",
                DoctorHarnessBugReason::InvalidHarnessSchemaOutput => {
                    "invalid_harness_schema_output"
                }
                DoctorHarnessBugReason::PathPolicyFalseDenial => "path_policy_false_denial",
                DoctorHarnessBugReason::LostTicketMissingReceipt => "lost_ticket_missing_receipt",
                DoctorHarnessBugReason::ReviewerHarnessVersionOrModelMismatch => {
                    "reviewer_harness_version_or_model_mismatch"
                }
                DoctorHarnessBugReason::ReplayIdempotencyViolation => {
                    "replay_idempotency_violation"
                }
                DoctorHarnessBugReason::LeanOntologyDrift => "lean_ontology_drift",
                DoctorHarnessBugReason::RepeatedDeterministicCrash => {
                    "repeated_deterministic_crash"
                }
                DoctorHarnessBugReason::OrchestratorStuckNoProgress => {
                    "orchestrator_stuck_no_progress"
                }
                DoctorHarnessBugReason::WedgedLeaseUnrecovered => "wedged_lease_unrecovered",
                DoctorHarnessBugReason::StalledQueueSlaBreach => "stalled_queue_sla_breach",
                DoctorHarnessBugReason::OrphanedWorktreeLeak => "orphaned_worktree_leak",
                DoctorHarnessBugReason::UncertainWriteStuck => "uncertain_write_stuck",
            },
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorLeaseObs {
    pub task_id: String,
    #[serde(default)]
    pub slot_id: Option<String>,
    #[serde(default)]
    pub claim_generation: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<u64>,
    #[serde(default)]
    pub owner_pid_alive: bool,
    #[serde(default)]
    pub dwell_secs: u64,
    #[serde(default)]
    pub uncertain_write: bool,
    #[serde(default)]
    pub human_blocked: bool,
    #[serde(default)]
    pub worker_exited_without_receipt: bool,
    #[serde(default)]
    pub receipt_ids: Vec<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorWorktreeObs {
    pub path: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub is_registered_worktree: bool,
    #[serde(default)]
    pub bound_to_live_slot: bool,
    #[serde(default)]
    pub owner_pid_alive: bool,
    #[serde(default)]
    pub is_dirty: bool,
    #[serde(default)]
    pub unpushed_commits: u64,
    #[serde(default)]
    pub age_secs: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorQueueObs {
    #[serde(default)]
    pub total_open: u64,
    #[serde(default)]
    pub ready_count: u64,
    #[serde(default)]
    pub blocked_count: u64,
    #[serde(default)]
    pub claimed_count: u64,
    #[serde(default)]
    pub awaiting_review_count: u64,
    #[serde(default)]
    pub accepted_count: u64,
    #[serde(default)]
    pub held_count: u64,
    #[serde(default)]
    pub release_pending_count: u64,
    #[serde(default)]
    pub max_ready_dwell_secs: u64,
    #[serde(default)]
    pub max_review_dwell_secs: u64,
    #[serde(default)]
    pub max_merge_dwell_secs: u64,
    #[serde(default)]
    pub max_release_dwell_secs: u64,
    #[serde(default)]
    pub orchestrator_ingested_ready: bool,
    #[serde(default)]
    pub human_hold_active: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorSymptomSignal {
    pub component: String,
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub claim_generation: Option<String>,
    #[serde(default)]
    pub workflow_version: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub receipt_ids: Vec<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub repeat_count: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorJournalObs {
    #[serde(default)]
    pub pending_effects: u64,
    #[serde(default)]
    pub held_effects: u64,
    #[serde(default)]
    pub pending_deliveries: u64,
    #[serde(default)]
    pub held_deliveries: u64,
    #[serde(default)]
    pub retention_gap_count: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorDiagnosisInput {
    pub observed_at: u64,
    #[serde(default)]
    pub hourly_due: bool,
    #[serde(default = "default_dwell_sla")]
    pub dwell_sla_secs: u64,
    #[serde(default = "default_max_recovery")]
    pub max_recovery_attempts: u32,
    #[serde(default)]
    pub consecutive_external_failures: u32,
    #[serde(default = "default_true")]
    pub orchestrator_daemon_healthy: bool,
    #[serde(default = "default_true")]
    pub session_valid: bool,
    #[serde(default = "default_true")]
    pub credentials_valid: bool,
    #[serde(default = "default_true")]
    pub keychain_unlocked: bool,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub workflow_version: Option<String>,
    #[serde(default)]
    pub queue: DoctorQueueObs,
    #[serde(default)]
    pub leases: Vec<DoctorLeaseObs>,
    #[serde(default)]
    pub worktrees: Vec<DoctorWorktreeObs>,
    #[serde(default)]
    pub journal: DoctorJournalObs,
    #[serde(default)]
    pub symptoms: Vec<DoctorSymptomSignal>,
    #[serde(default)]
    pub fallback_presets: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DoctorRecoveryAction {
    NoOpHealthy,
    LogAndBackoff {
        reason: DoctorExternalReason,
        backoff_secs: u64,
        fallback_preset: Option<String>,
        operator_alert: bool,
        message: String,
    },
    AdviseOrchestratorReconcile {
        task_id: Option<String>,
        reason: String,
    },
    AdviseReceiptReconciliation {
        task_id: String,
        claim_generation: Option<String>,
        reason: String,
    },
    PruneSafeOrphanWorktree {
        path: String,
        branch: Option<String>,
    },
    FileHarnessBugProposal {
        error_signature: String,
        reason: DoctorHarnessBugReason,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorClassifiedFinding {
    pub trigger: DoctorTriggerKind,
    pub classification: DoctorFailureClass,
    pub component: String,
    pub code: String,
    pub summary: String,
    pub error_signature: String,
    pub task_ids: Vec<String>,
    pub claim_generation: Option<String>,
    pub workflow_version: Option<String>,
    pub run_id: Option<String>,
    pub receipt_ids: Vec<String>,
    pub exit_code: Option<i32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorBugProposalDraft {
    pub error_signature: String,
    pub idempotency_key: String,
    pub title: String,
    pub description: String,
    pub reason: DoctorHarnessBugReason,
    pub component: String,
    pub task_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorDiagnosisReport {
    pub observed_at: u64,
    pub healthy: bool,
    pub triggers: Vec<DoctorTriggerKind>,
    pub findings: Vec<DoctorClassifiedFinding>,
    pub external_count: usize,
    pub harness_bug_count: usize,
    pub backoff_secs: Option<u64>,
    pub actions: Vec<DoctorRecoveryAction>,
    pub bug_proposals: Vec<DoctorBugProposalDraft>,
    pub summary: String,
}

pub fn backoff_for_attempt(attempt: u32) -> u64 {
    let idx = (attempt as usize).min(BACKOFF_SECS.len() - 1);
    BACKOFF_SECS[idx]
}

fn sanitize_structured_id(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        "unknown".into()
    } else {
        cleaned
    }
}

fn normalize_symptom_for_signature(raw: &str) -> String {
    let scrubbed = sanitize_telemetry_text(raw, 256).to_ascii_lowercase();
    let mut tokens = Vec::new();
    for word in scrubbed.split_whitespace().take(24) {
        if word.starts_with("pid=") || word.starts_with("ts=") || word.starts_with("at=") {
            continue;
        }
        if word.chars().all(|c| c.is_ascii_digit()) && word.len() >= 3 {
            tokens.push("<num>");
        } else {
            tokens.push(word);
        }
    }
    tokens.join(" ")
}

pub fn compute_doctor_error_signature(
    classification: DoctorFailureClass,
    component: &str,
    code: &str,
    symptom: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tix-agent-doctor-sig-v1\0");
    hasher.update(classification.reason_code().as_bytes());
    hasher.update(b"\0");
    hasher.update(component.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(code.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(normalize_symptom_for_signature(symptom).as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn classify_doctor_symptom(sig: &DoctorSymptomSignal) -> DoctorFailureClass {
    let code = sig.code.trim().to_ascii_lowercase();
    let msg = sig.message.trim().to_ascii_lowercase();
    let comp = sig.component.trim().to_ascii_lowercase();

    if code.contains("human_hold")
        || code.contains("human_blocked")
        || msg.contains("human hold")
        || msg.contains("awaiting operator")
    {
        return DoctorFailureClass::ExternalFailure(DoctorExternalReason::HumanHold);
    }
    if sig.http_status == Some(429)
        || code.contains("rate_limit")
        || code.contains("quota")
        || code.contains("billing")
        || msg.contains("rate limit")
        || msg.contains("quota exceeded")
        || msg.contains("credit")
        || (code.contains("auth") && !code.contains("hook"))
        || code.contains("oidc_expired")
        || code.contains("chatgpt_auth")
        || code.contains("claude_auth")
        || code.contains("token_expired")
    {
        return DoctorFailureClass::ExternalFailure(DoctorExternalReason::AiProviderAuthOrQuota);
    }
    if code.contains("missing_secret")
        || code.contains("keychain")
        || code.contains("operator_secret")
        || msg.contains("keychain locked")
        || msg.contains("missing operator secret")
        || msg.contains("secret not configured")
    {
        return DoctorFailureClass::ExternalFailure(DoctorExternalReason::MissingOperatorSecret);
    }
    if (comp.contains("github") || code.contains("github") || msg.contains("github"))
        && (sig.http_status.is_some_and(|s| s >= 500 || s == 429)
            || code.contains("outage")
            || code.contains("timeout")
            || code.contains("network")
            || code.contains("unavailable"))
    {
        return DoctorFailureClass::ExternalFailure(DoctorExternalReason::GitHubOutage);
    }
    if (comp.contains("cloudflare")
        || comp.contains("workerd")
        || code.contains("cloudflare")
        || msg.contains("cloudflare"))
        && (sig.http_status.is_some_and(|s| s >= 500 || s == 429)
            || code.contains("outage")
            || code.contains("timeout")
            || code.contains("unavailable"))
    {
        return DoctorFailureClass::ExternalFailure(DoctorExternalReason::CloudflareOutage);
    }
    if sig.http_status.is_some_and(|s| (502..=504).contains(&s))
        || code.contains("dns")
        || code.contains("connection_refused")
        || code.contains("network_outage")
        || code.contains("upstream_unavailable")
    {
        return DoctorFailureClass::ExternalFailure(DoctorExternalReason::OriginNetworkOutage);
    }
    if code.contains("disk_full")
        || code.contains("enospc")
        || code.contains("oom")
        || code.contains("out_of_memory")
        || code.contains("docker_unavailable")
        || code.contains("podman_unavailable")
        || msg.contains("no space left on device")
    {
        return DoctorFailureClass::ExternalFailure(DoctorExternalReason::HostResourceExhausted);
    }
    if code.contains("path_policy") || msg.contains("path-policy") {
        return DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::PathPolicyFalseDenial);
    }
    if code.contains("invalid_json")
        || code.contains("schema_mismatch")
        || code.contains("invalid_harness_output")
    {
        return DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::InvalidHarnessSchemaOutput);
    }
    if code.contains("version_banner")
        || code.contains("model_mismatch")
        || code.contains("model_check")
    {
        return DoctorFailureClass::HarnessBug(
            DoctorHarnessBugReason::ReviewerHarnessVersionOrModelMismatch,
        );
    }
    if code.contains("replay") || code.contains("idempotency") {
        return DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::ReplayIdempotencyViolation);
    }
    if code.contains("ontology_drift") || code.contains("lean_drift") {
        return DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::LeanOntologyDrift);
    }
    if code.contains("lost_ticket") || code.contains("missing_receipt") {
        return DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::LostTicketMissingReceipt);
    }
    if code.contains("hook") || code.contains("protocol") {
        return DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::HookProtocolFailure);
    }
    if sig.repeat_count >= 2 || code.contains("crash") || code.contains("panic") {
        return DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::RepeatedDeterministicCrash);
    }
    DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::OrchestratorStuckNoProgress)
}

fn trigger_for_symptom(sig: &DoctorSymptomSignal, class: DoctorFailureClass) -> DoctorTriggerKind {
    match class {
        DoctorFailureClass::ExternalFailure(
            DoctorExternalReason::AiProviderAuthOrQuota
            | DoctorExternalReason::MissingOperatorSecret,
        ) => DoctorTriggerKind::BrokenSessionOrCredentials,
        DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::LostTicketMissingReceipt) => {
            DoctorTriggerKind::LostTicketNoReceipt
        }
        DoctorFailureClass::HarnessBug(
            DoctorHarnessBugReason::ReviewerHarnessVersionOrModelMismatch,
        ) => DoctorTriggerKind::HarnessReadinessFailure,
        _ => {
            let code = sig.code.to_ascii_lowercase();
            if code.contains("review") {
                DoctorTriggerKind::StalledReviewQueue
            } else if code.contains("merge") || code.contains("integrator") {
                DoctorTriggerKind::StalledMergeQueue
            } else if code.contains("release") {
                DoctorTriggerKind::StalledReleaseQueue
            } else if code.contains("worktree") {
                DoctorTriggerKind::OrphanedWorktree
            } else if code.contains("lease") {
                DoctorTriggerKind::WedgedLease
            } else if code.contains("daemon") || code.contains("orchestrator") {
                DoctorTriggerKind::OrchestratorDaemonUnhealthy
            } else {
                DoctorTriggerKind::HarnessReadinessFailure
            }
        }
    }
}

fn sanitize_worktree_label(path: &str) -> String {
    let scrubbed = sanitize_telemetry_text(path, 256);
    if scrubbed == "[REDACTED]" {
        let leaf = path.rsplit('/').next().unwrap_or("worktree");
        format!("<redacted>/{}", sanitize_structured_id(leaf, 64))
    } else {
        scrubbed
    }
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    findings: &mut Vec<DoctorClassifiedFinding>,
    triggers: &mut BTreeSet<DoctorTriggerKind>,
    trigger: DoctorTriggerKind,
    classification: DoctorFailureClass,
    component: &str,
    code: &str,
    summary: &str,
    task_ids: Vec<String>,
    claim_generation: Option<String>,
    workflow_version: Option<String>,
    run_id: Option<String>,
    receipt_ids: Vec<String>,
    exit_code: Option<i32>,
) {
    triggers.insert(trigger);
    let safe_component = sanitize_structured_id(component, 64);
    let safe_code = sanitize_structured_id(code, 64);
    let safe_summary = sanitize_telemetry_text(summary, 512);
    let error_signature =
        compute_doctor_error_signature(classification, &safe_component, &safe_code, summary);
    let safe_tasks: Vec<String> = task_ids
        .into_iter()
        .take(16)
        .map(|id| sanitize_structured_id(&id, 128))
        .collect();
    let safe_receipts: Vec<String> = receipt_ids
        .into_iter()
        .take(16)
        .map(|id| sanitize_structured_id(&id, 128))
        .collect();
    findings.push(DoctorClassifiedFinding {
        trigger,
        classification,
        component: safe_component,
        code: safe_code,
        summary: safe_summary,
        error_signature,
        task_ids: safe_tasks,
        claim_generation: claim_generation.map(|g| sanitize_structured_id(&g, 128)),
        workflow_version: workflow_version.map(|v| sanitize_structured_id(&v, 64)),
        run_id: run_id.map(|r| sanitize_structured_id(&r, 128)),
        receipt_ids: safe_receipts,
        exit_code,
    });
}

/// Deterministic read-first diagnosis, strict classification, safe recovery
/// planning, and redacted proposal generation (`AAF-06`).
pub fn diagnose_doctor_input(input: &DoctorDiagnosisInput) -> DoctorDiagnosisReport {
    let mut triggers = BTreeSet::new();
    let mut findings = Vec::new();
    let mut actions = Vec::new();

    if input.hourly_due {
        triggers.insert(DoctorTriggerKind::HourlyTimer);
    }

    let mut has_external_blocker = input.queue.human_hold_active;

    for sig in &input.symptoms {
        let class = classify_doctor_symptom(sig);
        if class.is_external() {
            has_external_blocker = true;
        }
        let trigger = trigger_for_symptom(sig, class);
        let task_ids = sig.task_id.clone().into_iter().collect();
        push_finding(
            &mut findings,
            &mut triggers,
            trigger,
            class,
            &sig.component,
            &sig.code,
            &sig.message,
            task_ids,
            sig.claim_generation.clone(),
            sig.workflow_version
                .clone()
                .or_else(|| input.workflow_version.clone()),
            sig.run_id.clone().or_else(|| input.run_id.clone()),
            sig.receipt_ids.clone(),
            sig.exit_code,
        );
    }

    if !input.keychain_unlocked {
        has_external_blocker = true;
        push_finding(
            &mut findings,
            &mut triggers,
            DoctorTriggerKind::BrokenSessionOrCredentials,
            DoctorFailureClass::ExternalFailure(DoctorExternalReason::MissingOperatorSecret),
            "keychain",
            "keychain_locked",
            "Signing keychain is locked or unavailable; operator unlock required.",
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if !input.credentials_valid {
        has_external_blocker = true;
        push_finding(
            &mut findings,
            &mut triggers,
            DoctorTriggerKind::BrokenSessionOrCredentials,
            DoctorFailureClass::ExternalFailure(DoctorExternalReason::AiProviderAuthOrQuota),
            "credentials",
            "credentials_invalid",
            "Provider or signing credentials are expired or invalid.",
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if !input.session_valid {
        has_external_blocker = true;
        push_finding(
            &mut findings,
            &mut triggers,
            DoctorTriggerKind::BrokenSessionOrCredentials,
            DoctorFailureClass::ExternalFailure(DoctorExternalReason::MissingOperatorSecret),
            "signing_session",
            "session_unavailable",
            "Signing session is missing or expired; operator relaunch required.",
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if input.queue.human_hold_active {
        push_finding(
            &mut findings,
            &mut triggers,
            DoctorTriggerKind::AllTicketsBlockedOrStalled,
            DoctorFailureClass::ExternalFailure(DoctorExternalReason::HumanHold),
            "queue",
            "human_hold_active",
            "Queue progression paused by explicit human hold or condition gate.",
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if !input.orchestrator_daemon_healthy {
        let class = if has_external_blocker {
            DoctorFailureClass::ExternalFailure(DoctorExternalReason::HostResourceExhausted)
        } else {
            DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::OrchestratorStuckNoProgress)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            DoctorTriggerKind::OrchestratorDaemonUnhealthy,
            class,
            "agentd",
            "daemon_unhealthy",
            "Fleet Orchestrator daemon failed health probe.",
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }

    let sla = input.dwell_sla_secs.max(1);
    let q = &input.queue;
    if q.total_open > 0
        && q.ready_count == 0
        && q.claimed_count == 0
        && q.blocked_count == q.total_open
        && !q.human_hold_active
    {
        let class = if has_external_blocker {
            DoctorFailureClass::ExternalFailure(DoctorExternalReason::OriginNetworkOutage)
        } else {
            DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::OrchestratorStuckNoProgress)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            DoctorTriggerKind::AllTicketsBlockedOrStalled,
            class,
            "queue",
            "all_tickets_blocked",
            "All open tickets are blocked with zero ready or claimed work.",
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if q.ready_count > 0 && !q.orchestrator_ingested_ready && q.max_ready_dwell_secs >= sla {
        let class = if has_external_blocker {
            DoctorFailureClass::ExternalFailure(DoctorExternalReason::HumanHold)
        } else {
            DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::OrchestratorStuckNoProgress)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            DoctorTriggerKind::ReadyTicketsNotIngested,
            class,
            "orchestrator",
            "ready_not_ingested",
            "Ready tickets exceeded dwell SLA without orchestrator ingestion.",
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    for (count, dwell, trigger, component, code, label) in [
        (
            q.awaiting_review_count,
            q.max_review_dwell_secs,
            DoctorTriggerKind::StalledReviewQueue,
            "reviewer",
            "stalled_review_queue",
            "Review queue exceeded dwell SLA.",
        ),
        (
            q.accepted_count,
            q.max_merge_dwell_secs,
            DoctorTriggerKind::StalledMergeQueue,
            "detached_integrator",
            "stalled_merge_queue",
            "Merge queue exceeded dwell SLA.",
        ),
        (
            q.release_pending_count,
            q.max_release_dwell_secs,
            DoctorTriggerKind::StalledReleaseQueue,
            "release_agent",
            "stalled_release_queue",
            "Release queue exceeded dwell SLA.",
        ),
    ] {
        if count > 0 && dwell >= sla {
            let class = if has_external_blocker {
                DoctorFailureClass::ExternalFailure(DoctorExternalReason::GitHubOutage)
            } else {
                DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::StalledQueueSlaBreach)
            };
            push_finding(
                &mut findings,
                &mut triggers,
                trigger,
                class,
                component,
                code,
                label,
                vec![],
                None,
                input.workflow_version.clone(),
                input.run_id.clone(),
                vec![],
                None,
            );
        }
    }

    for lease in &input.leases {
        if lease.human_blocked {
            push_finding(
                &mut findings,
                &mut triggers,
                DoctorTriggerKind::AllTicketsBlockedOrStalled,
                DoctorFailureClass::ExternalFailure(DoctorExternalReason::HumanHold),
                "lease",
                "human_blocked_lease",
                "Lease is parked behind a human hold.",
                vec![lease.task_id.clone()],
                lease.claim_generation.clone(),
                input.workflow_version.clone(),
                input.run_id.clone(),
                lease.receipt_ids.clone(),
                lease.exit_code,
            );
            continue;
        }
        if lease.uncertain_write {
            push_finding(
                &mut findings,
                &mut triggers,
                DoctorTriggerKind::UncertainWriteUnreconciled,
                DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::UncertainWriteStuck),
                "receipts",
                "uncertain_write_unreconciled",
                "Uncertain write requires signed server receipt reconciliation before retry.",
                vec![lease.task_id.clone()],
                lease.claim_generation.clone(),
                input.workflow_version.clone(),
                input.run_id.clone(),
                lease.receipt_ids.clone(),
                lease.exit_code,
            );
            actions.push(DoctorRecoveryAction::AdviseReceiptReconciliation {
                task_id: sanitize_structured_id(&lease.task_id, 128),
                claim_generation: lease
                    .claim_generation
                    .as_deref()
                    .map(|g| sanitize_structured_id(g, 128)),
                reason: "reconcile signed server receipt before retry".into(),
            });
            continue;
        }
        if lease.worker_exited_without_receipt {
            push_finding(
                &mut findings,
                &mut triggers,
                DoctorTriggerKind::LostTicketNoReceipt,
                DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::LostTicketMissingReceipt),
                "handoff",
                "lost_ticket_no_receipt",
                "Worker exited without a durable handoff receipt.",
                vec![lease.task_id.clone()],
                lease.claim_generation.clone(),
                input.workflow_version.clone(),
                input.run_id.clone(),
                lease.receipt_ids.clone(),
                lease.exit_code,
            );
            continue;
        }
        let lease_live = lease
            .lease_expires_at
            .is_some_and(|exp| exp > input.observed_at)
            && lease.owner_pid_alive;
        if lease_live {
            continue;
        }
        let expired = lease
            .lease_expires_at
            .is_some_and(|exp| exp <= input.observed_at);
        if expired || (!lease.owner_pid_alive && lease.dwell_secs >= sla) {
            push_finding(
                &mut findings,
                &mut triggers,
                DoctorTriggerKind::WedgedLease,
                DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::WedgedLeaseUnrecovered),
                "lease",
                "wedged_lease",
                "Expired or dead-PID lease has not been recovered by orchestrator.",
                vec![lease.task_id.clone()],
                lease.claim_generation.clone(),
                input.workflow_version.clone(),
                input.run_id.clone(),
                lease.receipt_ids.clone(),
                lease.exit_code,
            );
            actions.push(DoctorRecoveryAction::AdviseOrchestratorReconcile {
                task_id: Some(sanitize_structured_id(&lease.task_id, 128)),
                reason: "expired or dead-PID lease detected; orchestrator should reconcile".into(),
            });
        }
    }

    for wt in &input.worktrees {
        if wt.bound_to_live_slot || wt.owner_pid_alive || !wt.is_registered_worktree {
            continue;
        }
        push_finding(
            &mut findings,
            &mut triggers,
            DoctorTriggerKind::OrphanedWorktree,
            DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::OrphanedWorktreeLeak),
            "worktree",
            if wt.is_dirty || wt.unpushed_commits > 0 {
                "orphaned_worktree_preserved"
            } else {
                "orphaned_worktree_clean"
            },
            if wt.is_dirty || wt.unpushed_commits > 0 {
                "Orphaned worktree has uncommitted or unpushed work; preserved for inspection."
            } else {
                "Clean unpushed-free orphaned worktree eligible for safe removal."
            },
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
        if !wt.is_dirty && wt.unpushed_commits == 0 {
            actions.push(DoctorRecoveryAction::PruneSafeOrphanWorktree {
                path: sanitize_worktree_label(&wt.path),
                branch: wt
                    .branch
                    .as_deref()
                    .map(|b| sanitize_telemetry_text(b, 128)),
            });
        }
    }

    if input.journal.held_effects > 0 || input.journal.held_deliveries > 0 {
        push_finding(
            &mut findings,
            &mut triggers,
            DoctorTriggerKind::JournalHeldOperations,
            DoctorFailureClass::HarnessBug(DoctorHarnessBugReason::UncertainWriteStuck),
            "agent_journal",
            "journal_held_operations",
            "Agent journal contains held effects or deliveries pending reconciliation.",
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if input.journal.retention_gap_count > 0 {
        triggers.insert(DoctorTriggerKind::CaptureRetentionAnomaly);
    }

    let mut deduped: Vec<DoctorClassifiedFinding> = Vec::new();
    for f in findings {
        if let Some(existing) = deduped
            .iter_mut()
            .find(|e| e.error_signature == f.error_signature)
        {
            for tid in f.task_ids {
                if !existing.task_ids.contains(&tid) && existing.task_ids.len() < 16 {
                    existing.task_ids.push(tid);
                }
            }
            for rid in f.receipt_ids {
                if !existing.receipt_ids.contains(&rid) && existing.receipt_ids.len() < 16 {
                    existing.receipt_ids.push(rid);
                }
            }
        } else {
            deduped.push(f);
        }
    }

    let external_count = deduped
        .iter()
        .filter(|f| f.classification.is_external())
        .count();
    let harness_bug_count = deduped
        .iter()
        .filter(|f| f.classification.is_harness_bug())
        .count();

    let mut backoff_secs = None;
    let mut bug_proposals = Vec::new();
    let mut seen_proposals = BTreeSet::new();

    for f in &deduped {
        match f.classification {
            DoctorFailureClass::ExternalFailure(reason) => {
                let wait = backoff_for_attempt(input.consecutive_external_failures);
                backoff_secs = Some(backoff_secs.map_or(wait, |cur: u64| cur.max(wait)));
                let fallback_preset = match reason {
                    DoctorExternalReason::AiProviderAuthOrQuota => {
                        input.fallback_presets.first().cloned()
                    }
                    _ => None,
                };
                actions.push(DoctorRecoveryAction::LogAndBackoff {
                    reason,
                    backoff_secs: wait,
                    fallback_preset,
                    operator_alert: input.consecutive_external_failures
                        >= input.max_recovery_attempts,
                    message: f.summary.clone(),
                });
            }
            DoctorFailureClass::HarnessBug(reason) => {
                if seen_proposals.insert(f.error_signature.clone()) {
                    let short_sig = &f.error_signature[..12];
                    let idempotency_key = format!("agent-doctor-{}", &f.error_signature[..32]);
                    let title = format!(
                        "Agent Doctor: {} in {} ({short_sig})",
                        f.classification.reason_code(),
                        f.component
                    );
                    let mut desc_lines = vec![
                        format!(
                            "Classification: harness_bug ({})",
                            f.classification.reason_code()
                        ),
                        format!("Component: {}", f.component),
                        format!("Code: {}", f.code),
                        format!("Error signature: {}", f.error_signature),
                        format!("Summary: {}", f.summary),
                    ];
                    if !f.task_ids.is_empty() {
                        desc_lines.push(format!("Affected tasks: {}", f.task_ids.join(", ")));
                    }
                    if let Some(ref claim_gen) = f.claim_generation {
                        desc_lines.push(format!("Claim generation: {claim_gen}"));
                    }
                    if let Some(ref ver) = f.workflow_version {
                        desc_lines.push(format!("Workflow version: {ver}"));
                    }
                    if let Some(ref run_id) = f.run_id {
                        desc_lines.push(format!("Run ID: {run_id}"));
                    }
                    if !f.receipt_ids.is_empty() {
                        desc_lines.push(format!("Receipts: {}", f.receipt_ids.join(", ")));
                    }
                    if let Some(code) = f.exit_code {
                        desc_lines.push(format!("Exit code: {code}"));
                    }
                    let description = desc_lines.join("\n");
                    actions.push(DoctorRecoveryAction::FileHarnessBugProposal {
                        error_signature: f.error_signature.clone(),
                        reason,
                    });
                    bug_proposals.push(DoctorBugProposalDraft {
                        error_signature: f.error_signature.clone(),
                        idempotency_key,
                        title,
                        description,
                        reason,
                        component: f.component.clone(),
                        task_ids: f.task_ids.clone(),
                    });
                }
            }
        }
    }

    let healthy =
        deduped.is_empty() && !triggers.contains(&DoctorTriggerKind::CaptureRetentionAnomaly);
    if actions.is_empty() {
        actions.push(DoctorRecoveryAction::NoOpHealthy);
    }

    let summary = if healthy {
        "healthy: no stuck-state triggers detected".to_owned()
    } else {
        format!(
            "unhealthy: {external_count} external failure(s), {harness_bug_count} harness bug(s), {} action(s)",
            actions.len()
        )
    };

    DoctorDiagnosisReport {
        observed_at: input.observed_at,
        healthy,
        triggers: triggers.into_iter().collect(),
        findings: deduped,
        external_count,
        harness_bug_count,
        backoff_secs,
        actions,
        bug_proposals,
        summary,
    }
}

/// Read-only inspection of an RCP-08 `tixology-agent-journal` SQLite database.
/// Never modifies or checkpoints the journal.
pub fn inspect_agent_journal_readonly(
    path: &Path,
    instance_id: &str,
    minimum_generation: u64,
    minimum_watermark: u64,
) -> Result<DoctorJournalObs> {
    let report = tixology_agent_journal::inspect_journal(
        path,
        instance_id,
        minimum_generation,
        minimum_watermark,
    )?;
    Ok(DoctorJournalObs {
        pending_effects: report.pending_effects,
        held_effects: report.held_effects,
        pending_deliveries: report.pending_deliveries,
        held_deliveries: report.held_deliveries,
        retention_gap_count: 0,
    })
}

/// Read-only inspection of a `FleetOrchestratorLedger` returning lease
/// observations and active worktree paths without mutating the fleet ledger.
pub fn inspect_fleet_ledger_readonly(
    fleet_dir: &Path,
    now: u64,
) -> Result<(Vec<DoctorLeaseObs>, BTreeSet<String>)> {
    let ledger = FleetOrchestratorLedger::open(fleet_dir)?;
    let mut leases = Vec::new();
    let mut active_worktrees = BTreeSet::new();
    for slot in ledger.slots().values() {
        let is_live_slot = matches!(slot.state, SlotState::Active | SlotState::Draining);
        if is_live_slot && let Some(ref wt) = slot.worktree_path {
            active_worktrees.insert(wt.clone());
        }
        if let Some(ref task_id) = slot.task_id {
            let pid_alive = slot.owner_pid.is_some_and(|p| !pid_is_definitely_dead(p));
            let dwell_secs = now.saturating_sub(slot.last_heartbeat_at.max(slot.started_at));
            leases.push(DoctorLeaseObs {
                task_id: task_id.clone(),
                slot_id: Some(slot.slot_id.clone()),
                claim_generation: slot.generation.clone(),
                lease_expires_at: slot.lease_expires_at,
                owner_pid_alive: pid_alive,
                dwell_secs,
                uncertain_write: false,
                human_blocked: false,
                worker_exited_without_receipt: is_live_slot
                    && slot.owner_pid.is_some_and(pid_is_definitely_dead),
                receipt_ids: vec![],
                exit_code: None,
            });
        }
    }
    Ok((leases, active_worktrees))
}

fn parse_worktree_porcelain(output: &str) -> Vec<(String, Option<String>)> {
    let mut entries = Vec::new();
    let mut cur_path: Option<String> = None;
    let mut cur_branch: Option<String> = None;
    for line in output.lines() {
        if let Some(p) = line.strip_prefix("worktree ") {
            if let Some(prev) = cur_path.take() {
                entries.push((prev, cur_branch.take()));
            }
            cur_path = Some(p.to_owned());
            cur_branch = None;
        } else if let Some(b) = line.strip_prefix("branch refs/heads/") {
            cur_branch = Some(b.to_owned());
        } else if line.is_empty()
            && let Some(prev) = cur_path.take()
        {
            entries.push((prev, cur_branch.take()));
        }
    }
    if let Some(prev) = cur_path.take() {
        entries.push((prev, cur_branch.take()));
    }
    entries
}

fn is_dirty_worktree(wt_path: &Path) -> bool {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(wt_path)
        .args(["status", "--porcelain", "--untracked-files=all"])
        .output()
    else {
        return true;
    };
    if !out.status.success() {
        return true;
    }
    !out.stdout.is_empty()
}

fn unpushed_commit_count(wt_path: &Path) -> u64 {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(wt_path)
        .args(["rev-list", "--count", "HEAD", "--not", "--remotes"])
        .output()
    else {
        return 1;
    };
    if !out.status.success() {
        return 1;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .unwrap_or(1)
}

/// Read-only scan of linked Git worktrees under `pool_root`.
pub fn inspect_worktrees_readonly(
    repo_root: &Path,
    pool_root: &Path,
    active_worktrees: &BTreeSet<String>,
) -> Result<Vec<DoctorWorktreeObs>> {
    let canonical_pool = pool_root.canonicalize()?;
    let canonical_repo = repo_root.canonicalize()?;
    let out = Command::new("git")
        .arg("-C")
        .arg(&canonical_repo)
        .args(["worktree", "list", "--porcelain"])
        .output()?;
    if !out.status.success() {
        return Err("git worktree list failed".into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut result = Vec::new();
    for (wt_str, branch) in parse_worktree_porcelain(&text) {
        let wt_path = PathBuf::from(&wt_str);
        let Ok(canon_wt) = wt_path.canonicalize() else {
            continue;
        };
        if canon_wt == canonical_repo || !canon_wt.starts_with(&canonical_pool) {
            continue;
        }
        let bound = active_worktrees.contains(&wt_str)
            || active_worktrees.contains(&canon_wt.to_string_lossy().into_owned());
        let is_dirty = is_dirty_worktree(&canon_wt);
        let unpushed_commits = unpushed_commit_count(&canon_wt);
        result.push(DoctorWorktreeObs {
            path: canon_wt.to_string_lossy().into_owned(),
            branch,
            is_registered_worktree: true,
            bound_to_live_slot: bound,
            owner_pid_alive: false,
            is_dirty,
            unpushed_commits,
            age_secs: 0,
        });
    }
    Ok(result)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafePruneOutcome {
    Removed,
    AlreadyAbsent,
}

/// Safely and idempotently remove an orphaned linked Git worktree strictly
/// contained inside `pool_root`. Refuses symlinks, root/repo/home paths,
/// active-slot bindings, live PIDs, dirty files, and unpushed commits.
pub fn safe_prune_orphan_worktree(
    repo_root: &Path,
    pool_root: &Path,
    candidate_path: &Path,
    active_worktrees: &BTreeSet<String>,
    owner_pid: Option<u32>,
) -> Result<SafePruneOutcome> {
    if let Some(pid) = owner_pid
        && !pid_is_definitely_dead(pid)
    {
        return Err("refusing to prune worktree with live owner PID".into());
    }
    let canonical_repo = repo_root.canonicalize()?;
    let canonical_pool = pool_root.canonicalize()?;
    if canonical_pool == Path::new("/") || canonical_pool == canonical_repo {
        return Err("refusing unsafe pool_root for worktree prune".into());
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && let Ok(canon_home) = home.canonicalize()
        && canonical_pool == canon_home
    {
        return Err("refusing HOME directory as pool_root for worktree prune".into());
    }
    if !candidate_path.exists() {
        return Ok(SafePruneOutcome::AlreadyAbsent);
    }
    let meta = fs::symlink_metadata(candidate_path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("refusing to prune symlink or non-directory worktree".into());
    }
    let canonical_target = candidate_path.canonicalize()?;
    if !canonical_target.starts_with(&canonical_pool)
        || canonical_target == canonical_pool
        || canonical_target == canonical_repo
    {
        return Err("refusing to prune worktree outside pool_root".into());
    }
    let target_str = canonical_target.to_string_lossy().into_owned();
    let cand_str = candidate_path.to_string_lossy().into_owned();
    if active_worktrees.contains(&target_str) || active_worktrees.contains(&cand_str) {
        return Err("refusing to prune worktree bound to an active slot".into());
    }
    let list_out = Command::new("git")
        .arg("-C")
        .arg(&canonical_repo)
        .args(["worktree", "list", "--porcelain"])
        .output()?;
    if !list_out.status.success() {
        return Err("git worktree list failed".into());
    }
    let registered = parse_worktree_porcelain(&String::from_utf8_lossy(&list_out.stdout))
        .into_iter()
        .any(|(p, _)| {
            PathBuf::from(&p)
                .canonicalize()
                .is_ok_and(|c| c == canonical_target)
        });
    if !registered {
        return Err("refusing to prune unregistered directory".into());
    }
    if is_dirty_worktree(&canonical_target) {
        return Err("refusing to prune dirty worktree".into());
    }
    if unpushed_commit_count(&canonical_target) > 0 {
        return Err("refusing to prune worktree with unpushed commits".into());
    }
    let rm_out = Command::new("git")
        .arg("-C")
        .arg(&canonical_repo)
        .args(["worktree", "remove"])
        .arg(&canonical_target)
        .output()?;
    if !rm_out.status.success() {
        return Err(format!(
            "git worktree remove failed: {}",
            String::from_utf8_lossy(&rm_out.stderr).trim()
        )
        .into());
    }
    Ok(SafePruneOutcome::Removed)
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct FiledFindingRecord {
    pub error_signature: String,
    pub idempotency_key: String,
    pub finding_id: String,
    pub proposal_mode: String,
    pub title: String,
    pub component: String,
    pub reason_code: String,
    pub first_seen_at: u64,
    pub last_seen_at: u64,
    pub cooldown_until: u64,
    pub occurrences: u64,
    #[serde(default)]
    pub dedup_hits: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorRunRecord {
    pub observed_at: u64,
    pub healthy: bool,
    pub triggers: Vec<DoctorTriggerKind>,
    pub external_count: usize,
    pub harness_bug_count: usize,
    pub backoff_secs: Option<u64>,
    pub summary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorAdvisoryRecord {
    pub recorded_at: u64,
    pub kind: String,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorPrunedRecord {
    pub recorded_at: u64,
    pub path: String,
    pub outcome: SafePruneOutcome,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct DoctorLedgerState {
    version: u32,
    last_run_at: Option<u64>,
    last_hourly_run_at: Option<u64>,
    last_healthy: Option<bool>,
    consecutive_external_failures: u32,
    backoff_until: Option<u64>,
    #[serde(default)]
    filed_findings: BTreeMap<String, FiledFindingRecord>,
    #[serde(default)]
    recent_runs: Vec<DoctorRunRecord>,
    #[serde(default)]
    advisories: Vec<DoctorAdvisoryRecord>,
    #[serde(default)]
    pruned_worktrees: Vec<DoctorPrunedRecord>,
}

pub struct AgentDoctorLedger {
    dir: PathBuf,
    _lock: File,
    state: DoctorLedgerState,
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("agent-doctor state directory must be a real directory".into());
    }
    if meta.uid() != uid() {
        return Err("agent-doctor state directory must be owned by current user".into());
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn acquire_dir_lock(dir: &Path) -> Result<File> {
    let lock_path = dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)?;
    let deadline = std::time::Instant::now() + LOCK_WAIT_TIMEOUT;
    loop {
        // SAFETY: file is an open descriptor owned by this scope.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) || std::time::Instant::now() >= deadline {
            return Err(format!("failed to acquire agent-doctor ledger lock: {err}").into());
        }
        std::thread::sleep(LOCK_POLL_INTERVAL);
    }
}

impl AgentDoctorLedger {
    pub fn open(dir: &Path) -> Result<Self> {
        ensure_private_dir(dir)?;
        let lock = acquire_dir_lock(dir)?;
        let ledger_path = dir.join(LEDGER_FILE);
        let state = if ledger_path.exists() {
            let meta = fs::symlink_metadata(&ledger_path)?;
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.uid() != uid()
                || meta.mode() & 0o077 != 0
            {
                return Err("agent-doctor ledger must be a private 0600 file".into());
            }
            if meta.len() as usize > MAX_LEDGER_BYTES {
                return Err("agent-doctor ledger exceeds size limit".into());
            }
            let mut bytes = Vec::new();
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&ledger_path)?
                .take((MAX_LEDGER_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_LEDGER_BYTES {
                return Err("agent-doctor ledger exceeds size limit".into());
            }
            serde_json::from_slice(&bytes)?
        } else {
            DoctorLedgerState {
                version: 1,
                ..Default::default()
            }
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            _lock: lock,
            state,
        })
    }

    fn persist(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.state)?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err("agent-doctor ledger exceeds size limit".into());
        }
        let pending = self.dir.join(PENDING_FILE);
        let target = self.dir.join(LEDGER_FILE);
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&pending)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&pending, &target)?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    pub fn is_hourly_due(&self, now: u64, interval_secs: u64) -> bool {
        match self.state.last_hourly_run_at {
            None => true,
            Some(prev) => now.saturating_sub(prev) >= interval_secs.max(1),
        }
    }

    pub fn consecutive_external_failures(&self) -> u32 {
        self.state.consecutive_external_failures
    }

    pub fn backoff_until(&self) -> Option<u64> {
        self.state.backoff_until
    }

    pub fn should_file_finding(&self, error_signature: &str, now: u64) -> bool {
        match self.state.filed_findings.get(error_signature) {
            None => true,
            Some(rec) => now >= rec.cooldown_until,
        }
    }

    pub fn record_diagnosis(&mut self, report: &DoctorDiagnosisReport, now: u64) -> Result<()> {
        self.state.last_run_at = Some(now);
        self.state.last_healthy = Some(report.healthy);
        if report.triggers.contains(&DoctorTriggerKind::HourlyTimer) {
            self.state.last_hourly_run_at = Some(now);
        }
        if report.external_count > 0 {
            self.state.consecutive_external_failures =
                self.state.consecutive_external_failures.saturating_add(1);
            let wait = report
                .backoff_secs
                .unwrap_or_else(|| backoff_for_attempt(self.state.consecutive_external_failures));
            self.state.backoff_until = Some(now.saturating_add(wait));
        } else if report.healthy {
            self.state.consecutive_external_failures = 0;
            self.state.backoff_until = None;
        }
        self.state.recent_runs.push(DoctorRunRecord {
            observed_at: report.observed_at,
            healthy: report.healthy,
            triggers: report.triggers.clone(),
            external_count: report.external_count,
            harness_bug_count: report.harness_bug_count,
            backoff_secs: report.backoff_secs,
            summary: sanitize_telemetry_text(&report.summary, 256),
        });
        if self.state.recent_runs.len() > MAX_RECENT_RUNS {
            let overflow = self.state.recent_runs.len() - MAX_RECENT_RUNS;
            self.state.recent_runs.drain(..overflow);
        }
        for action in &report.actions {
            match action {
                DoctorRecoveryAction::LogAndBackoff {
                    reason,
                    backoff_secs,
                    operator_alert,
                    message,
                    ..
                } => {
                    self.push_advisory(
                        now,
                        if *operator_alert {
                            "external_operator_alert"
                        } else {
                            "external_backoff"
                        },
                        &format!("{reason:?} backoff={backoff_secs}s: {message}"),
                    );
                }
                DoctorRecoveryAction::AdviseOrchestratorReconcile { task_id, reason } => {
                    self.push_advisory(
                        now,
                        "orchestrator_reconcile",
                        &format!("task={}: {reason}", task_id.as_deref().unwrap_or("none")),
                    );
                }
                DoctorRecoveryAction::AdviseReceiptReconciliation {
                    task_id, reason, ..
                } => {
                    self.push_advisory(
                        now,
                        "receipt_reconcile",
                        &format!("task={task_id}: {reason}"),
                    );
                }
                _ => {}
            }
        }
        self.persist()
    }

    fn push_advisory(&mut self, now: u64, kind: &str, message: &str) {
        self.state.advisories.push(DoctorAdvisoryRecord {
            recorded_at: now,
            kind: sanitize_structured_id(kind, 64),
            message: sanitize_telemetry_text(message, 256),
        });
        if self.state.advisories.len() > MAX_ADVISORIES {
            let overflow = self.state.advisories.len() - MAX_ADVISORIES;
            self.state.advisories.drain(..overflow);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_filed_finding(
        &mut self,
        error_signature: &str,
        idempotency_key: &str,
        finding_id: &str,
        proposal_mode: &str,
        title: &str,
        component: &str,
        reason_code: &str,
        now: u64,
        cooldown_secs: u64,
    ) -> Result<()> {
        if let Some(existing) = self.state.filed_findings.get_mut(error_signature) {
            existing.last_seen_at = now;
            existing.cooldown_until = now.saturating_add(cooldown_secs);
            existing.occurrences = existing.occurrences.saturating_add(1);
            existing.finding_id = sanitize_structured_id(finding_id, 128);
            existing.proposal_mode = sanitize_structured_id(proposal_mode, 32);
        } else {
            if self.state.filed_findings.len() >= MAX_FILED_FINDINGS
                && let Some(oldest_key) = self
                    .state
                    .filed_findings
                    .iter()
                    .min_by_key(|(_, v)| v.last_seen_at)
                    .map(|(k, _)| k.clone())
            {
                self.state.filed_findings.remove(&oldest_key);
            }
            self.state.filed_findings.insert(
                error_signature.to_owned(),
                FiledFindingRecord {
                    error_signature: error_signature.to_owned(),
                    idempotency_key: sanitize_structured_id(idempotency_key, 128),
                    finding_id: sanitize_structured_id(finding_id, 128),
                    proposal_mode: sanitize_structured_id(proposal_mode, 32),
                    title: sanitize_telemetry_text(title, 256),
                    component: sanitize_structured_id(component, 64),
                    reason_code: sanitize_structured_id(reason_code, 64),
                    first_seen_at: now,
                    last_seen_at: now,
                    cooldown_until: now.saturating_add(cooldown_secs),
                    occurrences: 1,
                    dedup_hits: 0,
                },
            );
        }
        self.persist()
    }

    pub fn record_dedup_hit(&mut self, error_signature: &str, now: u64) -> Result<()> {
        if let Some(existing) = self.state.filed_findings.get_mut(error_signature) {
            existing.last_seen_at = now;
            existing.occurrences = existing.occurrences.saturating_add(1);
            existing.dedup_hits = existing.dedup_hits.saturating_add(1);
            self.persist()?;
        }
        Ok(())
    }

    pub fn record_pruned_worktree(
        &mut self,
        path: &str,
        outcome: SafePruneOutcome,
        now: u64,
    ) -> Result<()> {
        self.state.pruned_worktrees.push(DoctorPrunedRecord {
            recorded_at: now,
            path: sanitize_worktree_label(path),
            outcome,
        });
        if self.state.pruned_worktrees.len() > MAX_PRUNED_WORKTREES {
            let overflow = self.state.pruned_worktrees.len() - MAX_PRUNED_WORKTREES;
            self.state.pruned_worktrees.drain(..overflow);
        }
        self.persist()
    }

    pub fn sanitized_status(&self, observed_at: u64) -> Value {
        let mut findings: Vec<Value> = self
            .state
            .filed_findings
            .values()
            .map(|f| {
                json!({
                    "error_signature": f.error_signature,
                    "finding_id": f.finding_id,
                    "proposal_mode": f.proposal_mode,
                    "title": sanitize_telemetry_text(&f.title, 256),
                    "component": f.component,
                    "reason_code": f.reason_code,
                    "first_seen_at": f.first_seen_at,
                    "last_seen_at": f.last_seen_at,
                    "cooldown_until": f.cooldown_until,
                    "occurrences": f.occurrences,
                    "dedup_hits": f.dedup_hits,
                })
            })
            .collect();
        findings.sort_by_key(|v| std::cmp::Reverse(v["last_seen_at"].as_u64().unwrap_or(0)));
        findings.truncate(32);

        let recent_runs: Vec<Value> = self
            .state
            .recent_runs
            .iter()
            .rev()
            .take(16)
            .map(|r| {
                json!({
                    "observed_at": r.observed_at,
                    "healthy": r.healthy,
                    "triggers": r.triggers,
                    "external_count": r.external_count,
                    "harness_bug_count": r.harness_bug_count,
                    "backoff_secs": r.backoff_secs,
                    "summary": sanitize_telemetry_text(&r.summary, 256),
                })
            })
            .collect();

        let advisories: Vec<Value> = self
            .state
            .advisories
            .iter()
            .rev()
            .take(16)
            .map(|a| {
                json!({
                    "recorded_at": a.recorded_at,
                    "kind": a.kind,
                    "message": sanitize_telemetry_text(&a.message, 256),
                })
            })
            .collect();

        let backoff_active = self.state.backoff_until.is_some_and(|u| u > observed_at);
        json!({
            "version": 1,
            "observed_at": observed_at,
            "last_run_at": self.state.last_run_at,
            "last_hourly_run_at": self.state.last_hourly_run_at,
            "last_healthy": self.state.last_healthy,
            "consecutive_external_failures": self.state.consecutive_external_failures,
            "backoff_until": self.state.backoff_until,
            "backoff_active": backoff_active,
            "filed_findings_count": self.state.filed_findings.len(),
            "filed_findings": findings,
            "recent_runs": recent_runs,
            "advisories": advisories,
            "pruned_worktrees_count": self.state.pruned_worktrees.len(),
        })
    }
}
