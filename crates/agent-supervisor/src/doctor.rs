//! Deterministic read-first diagnosis, strict binary failure classification
//! (`ExternalFailure` vs `HarnessBug`), safe idempotent recovery planning, and
//! redacted self-filing bug proposal generation for Agent Doctor (`AAF-06`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fleet::sanitize_text;

pub const DEFAULT_HOURLY_INTERVAL_SECS: u64 = 3600;
pub const DEFAULT_DWELL_SLA_SECS: u64 = 1800;
pub const DEFAULT_DEDUP_COOLDOWN_SECS: u64 = 21_600;
pub const BACKOFF_SECS: [u64; 4] = [300, 900, 1800, 3600];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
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
pub enum ExternalFailureReason {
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
pub enum HarnessBugReason {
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
pub enum FailureClass {
    ExternalFailure(ExternalFailureReason),
    HarnessBug(HarnessBugReason),
}

impl FailureClass {
    pub fn is_external(self) -> bool {
        matches!(self, Self::ExternalFailure(_))
    }

    pub fn is_harness_bug(self) -> bool {
        matches!(self, Self::HarnessBug(_))
    }

    pub fn reason_code(self) -> &'static str {
        match self {
            Self::ExternalFailure(r) => match r {
                ExternalFailureReason::AiProviderAuthOrQuota => "ai_provider_auth_or_quota",
                ExternalFailureReason::GitHubOutage => "github_outage",
                ExternalFailureReason::CloudflareOutage => "cloudflare_outage",
                ExternalFailureReason::OriginNetworkOutage => "origin_network_outage",
                ExternalFailureReason::MissingOperatorSecret => "missing_operator_secret",
                ExternalFailureReason::HostResourceExhausted => "host_resource_exhausted",
                ExternalFailureReason::HumanHold => "human_hold",
            },
            Self::HarnessBug(r) => match r {
                HarnessBugReason::HookProtocolFailure => "hook_protocol_failure",
                HarnessBugReason::InvalidHarnessSchemaOutput => "invalid_harness_schema_output",
                HarnessBugReason::PathPolicyFalseDenial => "path_policy_false_denial",
                HarnessBugReason::LostTicketMissingReceipt => "lost_ticket_missing_receipt",
                HarnessBugReason::ReviewerHarnessVersionOrModelMismatch => {
                    "reviewer_harness_version_or_model_mismatch"
                }
                HarnessBugReason::ReplayIdempotencyViolation => "replay_idempotency_violation",
                HarnessBugReason::LeanOntologyDrift => "lean_ontology_drift",
                HarnessBugReason::RepeatedDeterministicCrash => "repeated_deterministic_crash",
                HarnessBugReason::OrchestratorStuckNoProgress => "orchestrator_stuck_no_progress",
                HarnessBugReason::WedgedLeaseUnrecovered => "wedged_lease_unrecovered",
                HarnessBugReason::StalledQueueSlaBreach => "stalled_queue_sla_breach",
                HarnessBugReason::OrphanedWorktreeLeak => "orphaned_worktree_leak",
                HarnessBugReason::UncertainWriteStuck => "uncertain_write_stuck",
            },
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct LeaseObservation {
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
pub struct WorktreeObservation {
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
pub struct QueueHealthObservation {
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
pub struct SymptomSignal {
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
pub struct JournalObservation {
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
pub struct DoctorInput {
    pub observed_at: u64,
    #[serde(default)]
    pub hourly_due: bool,
    #[serde(default = "default_dwell_sla")]
    pub dwell_sla_secs: u64,
    #[serde(default = "default_max_recovery")]
    pub max_recovery_attempts: u32,
    #[serde(default)]
    pub consecutive_external_failures: u32,
    #[serde(default)]
    pub orchestrator_daemon_healthy: bool,
    #[serde(default)]
    pub session_valid: bool,
    #[serde(default)]
    pub credentials_valid: bool,
    #[serde(default)]
    pub keychain_unlocked: bool,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub workflow_version: Option<String>,
    #[serde(default)]
    pub queue: QueueHealthObservation,
    #[serde(default)]
    pub leases: Vec<LeaseObservation>,
    #[serde(default)]
    pub worktrees: Vec<WorktreeObservation>,
    #[serde(default)]
    pub journal: JournalObservation,
    #[serde(default)]
    pub symptoms: Vec<SymptomSignal>,
    #[serde(default)]
    pub fallback_presets: Vec<String>,
}

fn default_dwell_sla() -> u64 {
    DEFAULT_DWELL_SLA_SECS
}

fn default_max_recovery() -> u32 {
    3
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SafeRecoveryAction {
    NoOpHealthy,
    LogAndBackoff {
        reason: ExternalFailureReason,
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
        reason: HarnessBugReason,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct ClassifiedFinding {
    pub trigger: TriggerKind,
    pub classification: FailureClass,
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
pub struct HarnessBugProposalDraft {
    pub error_signature: String,
    pub idempotency_key: String,
    pub title: String,
    pub description: String,
    pub reason: HarnessBugReason,
    pub component: String,
    pub task_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorReport {
    pub observed_at: u64,
    pub healthy: bool,
    pub triggers: Vec<TriggerKind>,
    pub findings: Vec<ClassifiedFinding>,
    pub external_count: usize,
    pub harness_bug_count: usize,
    pub backoff_secs: Option<u64>,
    pub actions: Vec<SafeRecoveryAction>,
    pub bug_proposals: Vec<HarnessBugProposalDraft>,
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
    let scrubbed = sanitize_text(raw, 256).to_ascii_lowercase();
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

/// Stable SHA-256 signature over normalized failure fields so identical bugs
/// deduplicate cleanly across retries, PIDs, timestamps, and hosts.
pub fn compute_error_signature(
    classification: FailureClass,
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

pub fn classify_symptom(sig: &SymptomSignal) -> FailureClass {
    let code = sig.code.trim().to_ascii_lowercase();
    let msg = sig.message.trim().to_ascii_lowercase();
    let comp = sig.component.trim().to_ascii_lowercase();

    // 1. Explicit human holds always classify as external.
    if code.contains("human_hold")
        || code.contains("human_blocked")
        || msg.contains("human hold")
        || msg.contains("awaiting operator")
    {
        return FailureClass::ExternalFailure(ExternalFailureReason::HumanHold);
    }

    // 2. HTTP 429 / 5xx and provider auth/quota failures.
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
        return FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota);
    }

    // 3. Keychain / missing operator secret.
    if code.contains("missing_secret")
        || code.contains("keychain")
        || code.contains("operator_secret")
        || msg.contains("keychain locked")
        || msg.contains("missing operator secret")
        || msg.contains("secret not configured")
    {
        return FailureClass::ExternalFailure(ExternalFailureReason::MissingOperatorSecret);
    }

    // 4. GitHub / Cloudflare / Origin network outages.
    if (comp.contains("github") || code.contains("github") || msg.contains("github"))
        && (sig.http_status.is_some_and(|s| s >= 500 || s == 429)
            || code.contains("outage")
            || code.contains("timeout")
            || code.contains("network")
            || code.contains("unavailable"))
    {
        return FailureClass::ExternalFailure(ExternalFailureReason::GitHubOutage);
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
        return FailureClass::ExternalFailure(ExternalFailureReason::CloudflareOutage);
    }
    if sig.http_status.is_some_and(|s| (502..=504).contains(&s))
        || code.contains("dns")
        || code.contains("connection_refused")
        || code.contains("network_outage")
        || code.contains("upstream_unavailable")
    {
        return FailureClass::ExternalFailure(ExternalFailureReason::OriginNetworkOutage);
    }

    // 5. Host resource exhaustion.
    if code.contains("disk_full")
        || code.contains("enospc")
        || code.contains("oom")
        || code.contains("out_of_memory")
        || code.contains("docker_unavailable")
        || code.contains("podman_unavailable")
        || msg.contains("no space left on device")
    {
        return FailureClass::ExternalFailure(ExternalFailureReason::HostResourceExhausted);
    }

    // 6. Deterministic harness / orchestrator bugs.
    if code.contains("path_policy") || msg.contains("path-policy") {
        return FailureClass::HarnessBug(HarnessBugReason::PathPolicyFalseDenial);
    }
    if code.contains("invalid_json")
        || code.contains("schema_mismatch")
        || code.contains("invalid_harness_output")
    {
        return FailureClass::HarnessBug(HarnessBugReason::InvalidHarnessSchemaOutput);
    }
    if code.contains("version_banner")
        || code.contains("model_mismatch")
        || code.contains("model_check")
    {
        return FailureClass::HarnessBug(HarnessBugReason::ReviewerHarnessVersionOrModelMismatch);
    }
    if code.contains("replay") || code.contains("idempotency") {
        return FailureClass::HarnessBug(HarnessBugReason::ReplayIdempotencyViolation);
    }
    if code.contains("ontology_drift") || code.contains("lean_drift") {
        return FailureClass::HarnessBug(HarnessBugReason::LeanOntologyDrift);
    }
    if code.contains("lost_ticket") || code.contains("missing_receipt") {
        return FailureClass::HarnessBug(HarnessBugReason::LostTicketMissingReceipt);
    }
    if code.contains("hook") || code.contains("protocol") {
        return FailureClass::HarnessBug(HarnessBugReason::HookProtocolFailure);
    }
    if sig.repeat_count >= 2 || code.contains("crash") || code.contains("panic") {
        return FailureClass::HarnessBug(HarnessBugReason::RepeatedDeterministicCrash);
    }
    FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
}

fn trigger_for_symptom(sig: &SymptomSignal, class: FailureClass) -> TriggerKind {
    match class {
        FailureClass::ExternalFailure(
            ExternalFailureReason::AiProviderAuthOrQuota
            | ExternalFailureReason::MissingOperatorSecret,
        ) => TriggerKind::BrokenSessionOrCredentials,
        FailureClass::HarnessBug(HarnessBugReason::LostTicketMissingReceipt) => {
            TriggerKind::LostTicketNoReceipt
        }
        FailureClass::HarnessBug(HarnessBugReason::ReviewerHarnessVersionOrModelMismatch) => {
            TriggerKind::HarnessReadinessFailure
        }
        _ => {
            let code = sig.code.to_ascii_lowercase();
            if code.contains("review") {
                TriggerKind::StalledReviewQueue
            } else if code.contains("merge") || code.contains("integrator") {
                TriggerKind::StalledMergeQueue
            } else if code.contains("release") {
                TriggerKind::StalledReleaseQueue
            } else if code.contains("worktree") {
                TriggerKind::OrphanedWorktree
            } else if code.contains("lease") {
                TriggerKind::WedgedLease
            } else if code.contains("daemon") || code.contains("orchestrator") {
                TriggerKind::OrchestratorDaemonUnhealthy
            } else {
                TriggerKind::HarnessReadinessFailure
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    findings: &mut Vec<ClassifiedFinding>,
    triggers: &mut BTreeSet<TriggerKind>,
    trigger: TriggerKind,
    classification: FailureClass,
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
    let safe_summary = sanitize_text(summary, 512);
    let error_signature =
        compute_error_signature(classification, &safe_component, &safe_code, summary);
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
    findings.push(ClassifiedFinding {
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

fn sanitize_worktree_label(path: &str) -> String {
    let scrubbed = sanitize_text(path, 256);
    if scrubbed == "[REDACTED]" {
        let leaf = path.rsplit('/').next().unwrap_or("worktree");
        format!("<redacted>/{}", sanitize_structured_id(leaf, 64))
    } else {
        scrubbed
    }
}

/// Evaluate one read-only snapshot and produce a deterministic diagnosis,
/// strict binary classification, safe idempotent actions, and redacted
/// harness-bug proposal drafts.
pub fn diagnose(input: &DoctorInput) -> DoctorReport {
    let mut triggers = BTreeSet::new();
    let mut findings = Vec::new();
    let mut actions = Vec::new();

    if input.hourly_due {
        triggers.insert(TriggerKind::HourlyTimer);
    }

    let mut has_external_blocker = input.queue.human_hold_active;

    // 1. Evaluate explicit symptom signals first so external outages/holds
    //    are recognized before evaluating queue stalls.
    for sig in &input.symptoms {
        let class = classify_symptom(sig);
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

    // 2. Broken sessions, credentials, or locked keychain -> ExternalFailure.
    if !input.keychain_unlocked {
        has_external_blocker = true;
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::BrokenSessionOrCredentials,
            FailureClass::ExternalFailure(ExternalFailureReason::MissingOperatorSecret),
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
            TriggerKind::BrokenSessionOrCredentials,
            FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota),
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
            TriggerKind::BrokenSessionOrCredentials,
            FailureClass::ExternalFailure(ExternalFailureReason::MissingOperatorSecret),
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

    // 3. Human hold flag on queue.
    if input.queue.human_hold_active {
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::AllTicketsBlockedOrStalled,
            FailureClass::ExternalFailure(ExternalFailureReason::HumanHold),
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

    // 4. Orchestrator daemon health.
    if !input.orchestrator_daemon_healthy {
        let class = if has_external_blocker {
            FailureClass::ExternalFailure(ExternalFailureReason::HostResourceExhausted)
        } else {
            FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::OrchestratorDaemonUnhealthy,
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

    // 5. Queue stall triggers (external outage/hold suppresses false harness-bug filing).
    let sla = input.dwell_sla_secs.max(1);
    let q = &input.queue;
    if q.total_open > 0
        && q.ready_count == 0
        && q.claimed_count == 0
        && q.blocked_count == q.total_open
        && !q.human_hold_active
    {
        let class = if has_external_blocker {
            FailureClass::ExternalFailure(ExternalFailureReason::OriginNetworkOutage)
        } else {
            FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::AllTicketsBlockedOrStalled,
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
            FailureClass::ExternalFailure(ExternalFailureReason::HumanHold)
        } else {
            FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::ReadyTicketsNotIngested,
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
            TriggerKind::StalledReviewQueue,
            "reviewer",
            "stalled_review_queue",
            "Review queue exceeded dwell SLA.",
        ),
        (
            q.accepted_count,
            q.max_merge_dwell_secs,
            TriggerKind::StalledMergeQueue,
            "detached_integrator",
            "stalled_merge_queue",
            "Merge queue exceeded dwell SLA.",
        ),
        (
            q.release_pending_count,
            q.max_release_dwell_secs,
            TriggerKind::StalledReleaseQueue,
            "release_agent",
            "stalled_release_queue",
            "Release queue exceeded dwell SLA.",
        ),
    ] {
        if count > 0 && dwell >= sla {
            let class = if has_external_blocker {
                FailureClass::ExternalFailure(ExternalFailureReason::GitHubOutage)
            } else {
                FailureClass::HarnessBug(HarnessBugReason::StalledQueueSlaBreach)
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

    // 6. Leases: strictly preserve live leases and uncertain writes.
    for lease in &input.leases {
        if lease.human_blocked {
            push_finding(
                &mut findings,
                &mut triggers,
                TriggerKind::AllTicketsBlockedOrStalled,
                FailureClass::ExternalFailure(ExternalFailureReason::HumanHold),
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
                TriggerKind::UncertainWriteUnreconciled,
                FailureClass::HarnessBug(HarnessBugReason::UncertainWriteStuck),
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
            actions.push(SafeRecoveryAction::AdviseReceiptReconciliation {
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
                TriggerKind::LostTicketNoReceipt,
                FailureClass::HarnessBug(HarnessBugReason::LostTicketMissingReceipt),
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
            // Live leases with live PIDs are never forcibly wedged or revoked.
            continue;
        }
        let expired = lease
            .lease_expires_at
            .is_some_and(|exp| exp <= input.observed_at);
        if expired || (!lease.owner_pid_alive && lease.dwell_secs >= sla) {
            push_finding(
                &mut findings,
                &mut triggers,
                TriggerKind::WedgedLease,
                FailureClass::HarnessBug(HarnessBugReason::WedgedLeaseUnrecovered),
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
            actions.push(SafeRecoveryAction::AdviseOrchestratorReconcile {
                task_id: Some(sanitize_structured_id(&lease.task_id, 128)),
                reason: "expired or dead-PID lease detected; orchestrator should reconcile".into(),
            });
        }
    }

    // 7. Orphaned worktrees: only prune clean, unpushed, registered, dead-PID orphans.
    for wt in &input.worktrees {
        if wt.bound_to_live_slot || wt.owner_pid_alive {
            continue;
        }
        if !wt.is_registered_worktree {
            continue;
        }
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::OrphanedWorktree,
            FailureClass::HarnessBug(HarnessBugReason::OrphanedWorktreeLeak),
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
            actions.push(SafeRecoveryAction::PruneSafeOrphanWorktree {
                path: sanitize_worktree_label(&wt.path),
                branch: wt.branch.as_deref().map(|b| sanitize_text(b, 128)),
            });
        }
    }

    // 8. Journal held operations and capture retention anomalies.
    if input.journal.held_effects > 0 || input.journal.held_deliveries > 0 {
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::JournalHeldOperations,
            FailureClass::HarnessBug(HarnessBugReason::UncertainWriteStuck),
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
        triggers.insert(TriggerKind::CaptureRetentionAnomaly);
    }

    // Deduplicate findings by error_signature while merging task_ids and receipt_ids.
    let mut deduped: Vec<ClassifiedFinding> = Vec::new();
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
            FailureClass::ExternalFailure(reason) => {
                let wait = backoff_for_attempt(input.consecutive_external_failures);
                backoff_secs = Some(backoff_secs.map_or(wait, |cur: u64| cur.max(wait)));
                let fallback_preset = match reason {
                    ExternalFailureReason::AiProviderAuthOrQuota => {
                        input.fallback_presets.first().cloned()
                    }
                    _ => None,
                };
                actions.push(SafeRecoveryAction::LogAndBackoff {
                    reason,
                    backoff_secs: wait,
                    fallback_preset,
                    operator_alert: input.consecutive_external_failures
                        >= input.max_recovery_attempts,
                    message: f.summary.clone(),
                });
            }
            FailureClass::HarnessBug(reason) => {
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
                    actions.push(SafeRecoveryAction::FileHarnessBugProposal {
                        error_signature: f.error_signature.clone(),
                        reason,
                    });
                    bug_proposals.push(HarnessBugProposalDraft {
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

    let healthy = deduped.is_empty() && !triggers.contains(&TriggerKind::CaptureRetentionAnomaly);
    if actions.is_empty() {
        actions.push(SafeRecoveryAction::NoOpHealthy);
    }

    let summary = if healthy {
        "healthy: no stuck-state triggers detected".to_owned()
    } else {
        format!(
            "unhealthy: {external_count} external failure(s), {harness_bug_count} harness bug(s), {} action(s)",
            actions.len()
        )
    };

    DoctorReport {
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
