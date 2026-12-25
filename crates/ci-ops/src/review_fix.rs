//! Configurable Layer 2 Review-Fix, PR, Ontology Prep & Integrator-Handoff engine (`AAF-02`).
//!
//! Enforces the ratified `autonomous-agent-fleet-v2` Section 3.3 / 3.4 boundaries:
//! - Distinct signer identity (`secret://roles/review-fixer`), disjoint from Reviewer and Integrator.
//! - Least-privilege grant ceiling: `/task/` `READ|CLAIM`, `/spec/repository/` `READ|SUGGEST`,
//!   `/history/repository/` `READ` only (never `SUGGEST` on history, never `WRITE`/`APPROVE`/`APPEND`).
//! - Sole owner of `requeued` tickets with `changes_requested` or `acceptance_invalidated`
//!   (with or without `builder_feedback`, plus interim fallback `reviewer.is_some()`).
//! - Bounded retries with crash-safe replay idempotency and redacted escalation.
//! - On `REQUEST_CHANGES`: isolated worktree fix, ontology check, tests, broker push/PR update,
//!   resubmission of exact new HEAD to Independent Reviewer, and immediate worktree cleanup.
//! - On `APPROVED`: rebase, ontology & Lean drift check, PR update, required CI check gating,
//!   immediate worktree cleanup, and explicit handoff to Detached-Review Integrator
//!   (`--match-head-commit` squash-merge). Never self-approves and never self-merges.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tixology_config_core::{
    model::CentralConfig,
    validate::{
        check_secret_hygiene_args, check_secret_hygiene_string, has_errors, is_valid_git_ref,
        validate_central_config, validate_secret_ref,
    },
};
use tixology_identity::evidence::checks::{ReviewRecord, Verdict, verify_review_record};
use tixology_plugin_sdk::HarnessPlugin;

use crate::{
    error::{CiOpsError, CiResult},
    process::{
        ProcessOptions, canonical_json_bytes, canonical_json_sha256, is_sha1_hex, is_sha256_hex,
        run_with_deadline, sha256_hex,
    },
    review::verify_git_workspace,
};

pub const DEFAULT_REVIEW_FIX_SIGNER_REF: &str = "secret://roles/review-fixer";
pub const INTEGRATOR_ROLE_SIGNER_REF: &str = "secret://roles/detached-integrator";
pub const ONTOLOGY_STATEMENT_BUDGET: usize = 20_480;
pub const MAX_REVIEW_FIX_PROMPT_BYTES: usize = 512 * 1024;
const MAX_DETAIL_CHARS: usize = 1024;
const SPEC_REPO_PREFIX: &str = "/spec/repository/";
const HISTORY_REPO_PREFIX: &str = "/history/repository/";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFixConfigOverrides {
    pub harness: Option<String>,
    pub placement: Option<String>,
    pub model: Option<String>,
    pub args: Option<Vec<String>>,
    pub profile: Option<String>,
    pub preset: Option<String>,
    pub max_slots: Option<u32>,
    pub max_retries: Option<u32>,
    pub base_branch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedReviewFixConfig {
    pub harness: String,
    pub placement: String,
    pub signer_ref: String,
    pub model: String,
    pub args: Vec<String>,
    pub max_slots: u32,
    pub max_retries: u32,
    pub base_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_endpoint: Option<String>,
    pub config_digest: String,
}

/// Resolve `[listeners.review_fix]` strictly from `CentralConfig` plus optional
/// CLI overrides with zero hardcoded harness execution logic.
pub fn resolve_review_fix_listener_config(
    central: &CentralConfig,
    overrides: &ReviewFixConfigOverrides,
) -> CiResult<ResolvedReviewFixConfig> {
    let diags = validate_central_config(central);
    if has_errors(&diags) {
        return Err(CiOpsError::new(
            "invalid_config",
            "central configuration failed validation",
        ));
    }
    let rf = central.listeners.review_fix.clone().unwrap_or_default();
    if !rf.enabled {
        return Err(CiOpsError::new(
            "review_fix_disabled",
            "listeners.review_fix.enabled is false",
        ));
    }

    let harness = overrides
        .harness
        .clone()
        .unwrap_or_else(|| rf.harness.clone());
    let placement = overrides
        .placement
        .clone()
        .unwrap_or_else(|| rf.placement.clone());
    let signer_ref = rf.signer_ref.clone();
    let max_slots = overrides.max_slots.or(rf.max_slots).unwrap_or(1);
    let max_retries = overrides.max_retries.unwrap_or(rf.max_retries);
    let base_branch = overrides
        .base_branch
        .clone()
        .unwrap_or_else(|| rf.base_branch.clone());

    if max_slots == 0 || max_slots > 64 {
        return Err(CiOpsError::new(
            "invalid_config",
            "review_fix max_slots must be within 1..=64",
        ));
    }
    if max_retries == 0 || max_retries > 16 {
        return Err(CiOpsError::new(
            "invalid_config",
            "review_fix max_retries must be within 1..=16",
        ));
    }
    if !is_valid_git_ref(&base_branch) {
        return Err(CiOpsError::new(
            "invalid_config",
            "review_fix base_branch must be a safe git ref",
        ));
    }
    if !central.placement.allowed.iter().any(|p| p == &placement) {
        return Err(CiOpsError::new(
            "disallowed_placement",
            format!("placement target '{placement}' is not in placement.allowed"),
        ));
    }
    if !central.plugins.enabled.iter().any(|p| p == &harness) {
        return Err(CiOpsError::new(
            "plugin_disabled",
            format!("harness plugin '{harness}' is not enabled in plugins.enabled"),
        ));
    }
    if !validate_secret_ref(&signer_ref) {
        return Err(CiOpsError::new(
            "invalid_config",
            "listeners.review_fix.signer_ref must be a valid secret:// reference",
        ));
    }
    if signer_ref == central.listeners.review.signer_ref
        || central
            .listeners
            .ci
            .signer_ref
            .as_deref()
            .is_some_and(|s| s == signer_ref)
    {
        return Err(CiOpsError::new(
            "duplicate_listener_signer_ref",
            "listeners.review_fix.signer_ref must be disjoint from other listeners",
        ));
    }

    let explicit_preset = match overrides.preset.as_deref() {
        Some(name) => Some(central.agents.presets.get(name).ok_or_else(|| {
            CiOpsError::new(
                "not_found",
                format!("unknown agent preset '{name}' in central configuration"),
            )
        })?),
        None => None,
    };
    let explicit_profile = match overrides.profile.as_deref() {
        Some(name) => Some(central.agents.profiles.get(name).ok_or_else(|| {
            CiOpsError::new(
                "not_found",
                format!("unknown agent profile '{name}' in central configuration"),
            )
        })?),
        None => None,
    };
    if let Some(p) = explicit_preset
        && p.harness != harness
    {
        return Err(CiOpsError::new(
            "invalid_config",
            "selected agent preset harness does not match review_fix harness",
        ));
    }
    if let Some(p) = explicit_profile
        && p.harness != harness
    {
        return Err(CiOpsError::new(
            "invalid_config",
            "selected agent profile harness does not match review_fix harness",
        ));
    }

    let use_defaults =
        overrides.harness.is_none() && explicit_preset.is_none() && explicit_profile.is_none();
    let model = overrides
        .model
        .clone()
        .or_else(|| explicit_preset.map(|p| p.model.clone()))
        .or_else(|| explicit_profile.map(|p| p.model.clone()))
        .or_else(|| rf.model.clone().filter(|_| use_defaults))
        .unwrap_or_else(|| "configured-default".to_owned());
    let args = overrides
        .args
        .clone()
        .or_else(|| explicit_preset.map(|p| p.args.clone()))
        .or_else(|| explicit_profile.map(|p| p.args.clone()))
        .or_else(|| {
            if use_defaults && !rf.args.is_empty() {
                Some(rf.args.clone())
            } else {
                None
            }
        })
        .unwrap_or_default();

    let mut hygiene = Vec::new();
    check_secret_hygiene_string("listeners.review_fix.model", &model, &mut hygiene);
    check_secret_hygiene_args("listeners.review_fix.args", &args, &mut hygiene);
    if has_errors(&hygiene) {
        return Err(CiOpsError::new(
            "invalid_config",
            "review_fix model or args contain forbidden inline secret material",
        ));
    }

    let config_digest = canonical_json_sha256(&json!({
        "harness": harness,
        "placement": placement,
        "signer_ref": signer_ref,
        "model": model,
        "args": args,
        "max_slots": max_slots,
        "max_retries": max_retries,
        "base_branch": base_branch,
        "broker_endpoint": rf.broker_endpoint,
    }))?;

    Ok(ResolvedReviewFixConfig {
        harness,
        placement,
        signer_ref,
        model,
        args,
        max_slots,
        max_retries,
        base_branch,
        broker_endpoint: rf.broker_endpoint,
        config_digest,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequeueReason {
    ChangesRequested,
    AcceptanceInvalidated,
    Resumed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketSnapshot {
    pub task_id: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requeue_reason: Option<RequeueReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_feedback: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ownership", rename_all = "snake_case")]
pub enum TicketOwnership {
    OwnedByReviewFix { used_interim_signal: bool },
    NotOwned { owner_role: &'static str },
}

/// Deterministic ownership rule matching AAF-01 Section 3.3 / 3.6:
/// - `requeued` + `changes_requested` | `acceptance_invalidated` (with or without `builder_feedback`) -> Review-Fix
/// - interim signal before AAF-03 `requeue_reason`: `requeued` + `None` + `reviewer.is_some()` -> Review-Fix
/// - `requeued` + `resumed` / `ready` -> Builder
/// - `awaiting_review` / `reviewing` -> Independent Reviewer
/// - `accepted` / `held` -> Detached-Review Integrator
pub fn classify_ticket_ownership(snapshot: &TicketSnapshot) -> TicketOwnership {
    match snapshot.state.as_str() {
        "requeued" => match snapshot.requeue_reason {
            Some(RequeueReason::ChangesRequested | RequeueReason::AcceptanceInvalidated) => {
                TicketOwnership::OwnedByReviewFix {
                    used_interim_signal: false,
                }
            }
            Some(RequeueReason::Resumed) => TicketOwnership::NotOwned {
                owner_role: "builder",
            },
            None if snapshot.reviewer.is_some() => TicketOwnership::OwnedByReviewFix {
                used_interim_signal: true,
            },
            None => TicketOwnership::NotOwned {
                owner_role: "builder",
            },
        },
        "ready" => TicketOwnership::NotOwned {
            owner_role: "builder",
        },
        "awaiting_review" | "reviewing" => TicketOwnership::NotOwned {
            owner_role: "reviewer",
        },
        "accepted" | "held" => TicketOwnership::NotOwned {
            owner_role: "detached-integrator",
        },
        _ => TicketOwnership::NotOwned {
            owner_role: "fleet-orchestrator",
        },
    }
}

/// Validate a list of `(tree, branch, actions)` tuples against AAF-01 Section 3.3.
pub fn validate_review_fix_grant_boundary(
    grants: &[(String, String, Vec<String>)],
) -> CiResult<()> {
    if grants.is_empty() || grants.len() > 64 {
        return Err(CiOpsError::new(
            "invalid_grants",
            "review-fix grants must contain 1..=64 entries",
        ));
    }
    let mut saw_task = false;
    for (tree, branch, actions) in grants {
        if !branch.starts_with('/') || !branch.ends_with('/') || branch.contains("..") {
            return Err(CiOpsError::new("invalid_grants", "invalid grant branch"));
        }
        let set: BTreeSet<&str> = actions.iter().map(String::as_str).collect();
        if set.is_empty() {
            return Err(CiOpsError::new("invalid_grants", "empty grant actions"));
        }
        match tree.as_str() {
            "task" => {
                if !branch.starts_with("/task/") {
                    return Err(CiOpsError::new(
                        "invalid_grants",
                        "task grant must start with /task/",
                    ));
                }
                if !set.iter().all(|a| matches!(*a, "read" | "claim")) {
                    return Err(CiOpsError::new(
                        "forbidden_grant",
                        "task grants for review-fix allow only read and claim",
                    ));
                }
                if !set.contains("read") || !set.contains("claim") {
                    return Err(CiOpsError::new(
                        "invalid_grants",
                        "task grant for review-fix requires both read and claim",
                    ));
                }
                saw_task = true;
            }
            "spec" => {
                if !branch.starts_with(SPEC_REPO_PREFIX) {
                    return Err(CiOpsError::new(
                        "forbidden_grant",
                        "spec grants for review-fix must be under /spec/repository/",
                    ));
                }
                if !set.iter().all(|a| matches!(*a, "read" | "suggest")) {
                    return Err(CiOpsError::new(
                        "forbidden_grant",
                        "spec grants for review-fix allow only read and suggest",
                    ));
                }
            }
            "history" => {
                if !branch.starts_with(HISTORY_REPO_PREFIX) {
                    return Err(CiOpsError::new(
                        "forbidden_grant",
                        "history grants for review-fix must be under /history/repository/",
                    ));
                }
                if !set.iter().all(|a| *a == "read") {
                    return Err(CiOpsError::new(
                        "forbidden_history_grant",
                        "history grants for review-fix are strictly read-only (never suggest)",
                    ));
                }
            }
            _ => {
                return Err(CiOpsError::new(
                    "invalid_grants",
                    "unknown grant tree; expected task, spec, or history",
                ));
            }
        }
    }
    if !saw_task {
        return Err(CiOpsError::new(
            "invalid_grants",
            "review-fix requires at least one /task/ read+claim grant",
        ));
    }
    Ok(())
}

/// Fail-closed check ensuring Review-Fix never acts as Reviewer or Integrator.
pub fn assert_no_self_approve_or_self_merge(
    fixer_pubkey: &str,
    reviewer_pubkey: &str,
    fixer_signer_ref: &str,
    integrator_signer_ref: &str,
) -> CiResult<()> {
    if fixer_pubkey.is_empty() || reviewer_pubkey.is_empty() || fixer_pubkey == reviewer_pubkey {
        return Err(CiOpsError::new(
            "forbidden_self_approve",
            "review-fix signer must differ from reviewer signer",
        ));
    }
    if fixer_signer_ref.is_empty()
        || integrator_signer_ref.is_empty()
        || fixer_signer_ref == integrator_signer_ref
    {
        return Err(CiOpsError::new(
            "forbidden_self_merge",
            "review-fix signer_ref must differ from detached-integrator signer_ref",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVerdict {
    pub record: ReviewRecord,
    pub record_sha256: String,
    pub signer_pubkey: String,
}

/// Cryptographically verify a consumed BIP-340 DSSE `ReviewRecord`, enforcing
/// independent signer separation and exact `(task_id, artifact_head)` binding.
pub fn verify_consumed_verdict(
    envelope_bytes: &[u8],
    expected_reviewer_pubkey: &str,
    fixer_pubkey: &str,
    expected_task_id: &str,
    expected_head: &str,
) -> CiResult<VerifiedVerdict> {
    if expected_reviewer_pubkey == fixer_pubkey {
        return Err(CiOpsError::new(
            "forbidden_self_approve",
            "review-fix cannot consume a verdict signed by its own key",
        ));
    }
    let verified = verify_review_record(envelope_bytes, expected_reviewer_pubkey)
        .map_err(|e| CiOpsError::new("invalid_signature", format!("verdict rejected: {e}")))?;
    if verified.signer_key() == fixer_pubkey {
        return Err(CiOpsError::new(
            "forbidden_self_approve",
            "verdict signer matches review-fix signer",
        ));
    }
    let rec = verified.record();
    if rec.ticket != expected_task_id || rec.head != expected_head {
        return Err(CiOpsError::new(
            "stale_verdict",
            "verdict ticket or head SHA does not match assigned work item",
        ));
    }
    Ok(VerifiedVerdict {
        record: rec.clone(),
        record_sha256: verified.record_sha256().to_owned(),
        signer_pubkey: verified.signer_key().to_owned(),
    })
}

fn redact_text(input: &str, literals: &[Vec<u8>]) -> String {
    let mut out = input.to_owned();
    for lit in literals {
        if !lit.is_empty()
            && let Ok(needle) = std::str::from_utf8(lit)
        {
            out = out.replace(needle, "[REDACTED]");
        }
    }
    out = out
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_DETAIL_CHARS)
        .collect();
    let mut diags = Vec::new();
    check_secret_hygiene_string("detail", &out, &mut diags);
    if has_errors(&diags) {
        "[REDACTED: inline secret pattern detected]".to_owned()
    } else {
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFixContext {
    pub project: String,
    pub model: String,
    pub args: Vec<String>,
    pub fixer_pubkey: String,
    pub reviewer_pubkey: String,
    pub fixer_signer_ref: String,
    pub reviewer_signer_ref: String,
    pub integrator_signer_ref: String,
    pub base_branch: String,
    pub max_retries: u32,
    pub redaction_literals: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFixWorkItem {
    pub snapshot: TicketSnapshot,
    pub handoff_operation_id: String,
    pub artifact_head: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u32>,
    pub signed_verdict_envelope: Vec<u8>,
    pub now_secs: u64,
}

/// Render a deterministic, secret-checked fix prompt containing structured findings.
pub fn render_review_fix_prompt(
    item: &ReviewFixWorkItem,
    record: &ReviewRecord,
    redaction_literals: &[Vec<u8>],
) -> CiResult<String> {
    let safe_feedback = item
        .snapshot
        .builder_feedback
        .as_deref()
        .map(|f| redact_text(f, redaction_literals));
    let safe_summary = redact_text(&record.summary, redaction_literals);
    let findings_json: Vec<_> = record
        .findings
        .iter()
        .map(|f| {
            json!({
                "severity": f.severity,
                "file": f.file,
                "line": f.line,
                "end_line": f.end_line,
                "code": f.code,
                "message": redact_text(&f.message, redaction_literals),
            })
        })
        .collect();
    let payload = json!({
        "task_id": item.snapshot.task_id,
        "artifact_head": item.artifact_head,
        "verdict": record.verdict,
        "summary": safe_summary,
        "builder_feedback": safe_feedback,
        "findings": findings_json,
    });
    let canonical = String::from_utf8(canonical_json_bytes(&payload)?)
        .map_err(|_| CiOpsError::new("invalid_input", "prompt payload not UTF-8"))?;
    let prompt = format!(
        "Apply minimal, scoped fixes for the structured review findings in JSON below. \
         Reconcile docs/ontology/{{specification,history}}/ as Git edits (spec proposals only; never history SUGGEST). \
         Do not self-approve or merge.\n{canonical}"
    );
    if prompt.len() > MAX_REVIEW_FIX_PROMPT_BYTES {
        return Err(CiOpsError::new(
            "invalid_input",
            "review-fix prompt exceeds 512 KiB",
        ));
    }
    Ok(prompt)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeHandle {
    pub path: PathBuf,
    pub branch: String,
    pub initial_head: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixApplyResult {
    pub new_head: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologySpecProposal {
    pub destination: String,
    pub source: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyReconcileResult {
    pub statement_count: usize,
    pub repository_ontology_passed: bool,
    pub lean_drift_passed: bool,
    #[serde(default)]
    pub spec_proposals: Vec<OntologySpecProposal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationOutcome {
    pub passed: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CiCheckState {
    Passed,
    Pending,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiStatusReport {
    pub head: String,
    pub state: CiCheckState,
    pub required_checks: Vec<String>,
    #[serde(default)]
    pub failed_checks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrUpsertResult {
    pub pr_number: u32,
    pub url: String,
    pub head: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratorMergeHandoff {
    pub task_id: String,
    pub handoff_operation_id: String,
    pub pr_number: u32,
    pub pr_url: String,
    pub target_role: String,
    pub target_signer_ref: String,
    pub merge_strategy: String,
    pub match_head_commit: String,
    pub reviewed_record_sha256: String,
    pub ontology_statement_count: usize,
    pub self_merge_prohibited: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationReason {
    RetryCapExceeded,
    NonActionableVerdict,
    VerificationFailed,
    OntologyFailed,
    RebaseConflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReviewFixOutcome {
    Replayed {
        attempt: u32,
        previous_action: String,
    },
    ResubmittedForReview {
        attempt: u32,
        new_head_sha: String,
        pr_number: u32,
        resubmit_operation_id: String,
        worktree_cleaned: bool,
    },
    ReadyForIntegratorMerge {
        handoff: IntegratorMergeHandoff,
        worktree_cleaned: bool,
    },
    ReReviewRequiredAfterRebase {
        attempt: u32,
        approved_head: String,
        rebased_head: String,
        pr_number: u32,
        requires_acceptance_invalidation: bool,
        resubmit_operation_id: String,
        worktree_cleaned: bool,
    },
    BlockedOnCi {
        pr_number: u32,
        head: String,
        state: CiCheckState,
        failed_checks: Vec<String>,
        worktree_cleaned: bool,
    },
    Escalated {
        reason: EscalationReason,
        detail: String,
        worktree_cleaned: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct RetryAttemptKey {
    pub task_id: String,
    pub handoff_operation_id: String,
    pub artifact_head: String,
    pub verdict_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryReservation {
    Reserved { attempt: u32 },
    AlreadyCompleted { attempt: u32, action: String },
    RetryCapExceeded { attempts_used: u32 },
}

pub trait WorktreeManager {
    fn create_worktree(&self, task_id: &str, head: &str, branch: &str) -> CiResult<WorktreeHandle>;
    fn rebase_onto(&self, wt: &WorktreeHandle, base_ref: &str) -> CiResult<String>;
    fn verify_clean_head(&self, wt: &WorktreeHandle) -> CiResult<String>;
    fn cleanup_worktree(&self, wt: &WorktreeHandle) -> CiResult<()>;
}

pub trait FixExecutor {
    fn apply_fix(
        &self,
        plan: &tixology_plugin_sdk::LaunchPlan,
        wt: &WorktreeHandle,
        prompt: &str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> CiResult<FixApplyResult>;
}

pub trait OntologyReconciler {
    fn reconcile(
        &self,
        wt: &WorktreeHandle,
        item: &ReviewFixWorkItem,
    ) -> CiResult<OntologyReconcileResult>;
}

pub trait VerificationRunner {
    fn verify(
        &self,
        wt: &WorktreeHandle,
        item: &ReviewFixWorkItem,
    ) -> CiResult<VerificationOutcome>;
}

/// Broker boundary exposed to Review-Fix: strictly branch push, PR upsert, and
/// required CI status reads. Intentionally has NO merge or tag-push method.
pub trait PrBrokerClient {
    fn push_branch(&self, wt: &WorktreeHandle, branch: &str, head: &str) -> CiResult<()>;
    fn upsert_pr(
        &self,
        item: &ReviewFixWorkItem,
        branch: &str,
        head: &str,
        title: &str,
        body: &str,
    ) -> CiResult<PrUpsertResult>;
    fn check_required_ci(&self, pr_number: u32, head: &str) -> CiResult<CiStatusReport>;
}

pub trait ReviewHandoffClient {
    fn resubmit_for_review(
        &self,
        task_id: &str,
        handoff_operation_id: &str,
        new_head: &str,
        evidence: &str,
    ) -> CiResult<String>;
    fn record_escalation(
        &self,
        task_id: &str,
        reason: EscalationReason,
        redacted_detail: &str,
    ) -> CiResult<()>;
}

pub trait RetryStateStore {
    fn reserve(&self, key: &RetryAttemptKey, now_secs: u64) -> CiResult<RetryReservation>;
    fn complete(&self, key: &RetryAttemptKey, action: &str, now_secs: u64) -> CiResult<()>;
    fn record_failure(&self, key: &RetryAttemptKey, code: &str, now_secs: u64) -> CiResult<()>;
    fn attempts_used(&self, task_id: &str) -> u32;
}

type RetryRecordsMap = BTreeMap<RetryAttemptKey, (u32, Option<String>)>;

/// In-memory `RetryStateStore` for deterministic unit and integration testing.
pub struct InMemoryRetryStore {
    max_retries: u32,
    state: RefCell<(BTreeMap<String, u32>, RetryRecordsMap)>,
}

impl InMemoryRetryStore {
    pub fn new(max_retries: u32) -> Self {
        Self {
            max_retries,
            state: RefCell::new((BTreeMap::new(), BTreeMap::new())),
        }
    }
}

impl RetryStateStore for InMemoryRetryStore {
    fn reserve(&self, key: &RetryAttemptKey, _now_secs: u64) -> CiResult<RetryReservation> {
        let mut st = self.state.borrow_mut();
        if let Some((attempt, Some(action))) = st.1.get(key) {
            return Ok(RetryReservation::AlreadyCompleted {
                attempt: *attempt,
                action: action.clone(),
            });
        }
        let used = *st.0.get(&key.task_id).unwrap_or(&0);
        if used >= self.max_retries {
            return Ok(RetryReservation::RetryCapExceeded {
                attempts_used: used,
            });
        }
        let next = used + 1;
        st.0.insert(key.task_id.clone(), next);
        st.1.insert(key.clone(), (next, None));
        Ok(RetryReservation::Reserved { attempt: next })
    }

    fn complete(&self, key: &RetryAttemptKey, action: &str, _now_secs: u64) -> CiResult<()> {
        let mut st = self.state.borrow_mut();
        if let Some(entry) = st.1.get_mut(key) {
            entry.1 = Some(action.to_owned());
        }
        Ok(())
    }

    fn record_failure(&self, _key: &RetryAttemptKey, _code: &str, _now_secs: u64) -> CiResult<()> {
        Ok(())
    }

    fn attempts_used(&self, task_id: &str) -> u32 {
        *self.state.borrow().0.get(task_id).unwrap_or(&0)
    }
}

fn validate_ontology_result(res: &OntologyReconcileResult) -> CiResult<()> {
    if res.statement_count > ONTOLOGY_STATEMENT_BUDGET {
        return Err(CiOpsError::new(
            "ontology_budget_exceeded",
            format!(
                "ontology statement count {} exceeds budget {}",
                res.statement_count, ONTOLOGY_STATEMENT_BUDGET
            ),
        ));
    }
    if !res.repository_ontology_passed || !res.lean_drift_passed {
        return Err(CiOpsError::new(
            "ontology_verification_failed",
            "repository_ontology or strict Lean drift verification failed",
        ));
    }
    for prop in &res.spec_proposals {
        if prop.destination.starts_with(HISTORY_REPO_PREFIX)
            || prop.destination.starts_with("/history/")
        {
            return Err(CiOpsError::new(
                "forbidden_history_proposal",
                "Review-Fix may propose /spec/repository/ updates only; history is Git-only",
            ));
        }
        if !prop.destination.starts_with(SPEC_REPO_PREFIX) {
            return Err(CiOpsError::new(
                "forbidden_spec_destination",
                "spec proposals must target /spec/repository/",
            ));
        }
    }
    Ok(())
}

fn cleanup_and_check(wt_mgr: &dyn WorktreeManager, wt: &WorktreeHandle) -> CiResult<()> {
    wt_mgr.cleanup_worktree(wt)
}

#[allow(clippy::too_many_arguments)]
fn run_request_changes(
    ctx: &ReviewFixContext,
    harness: &dyn HarnessPlugin,
    item: &ReviewFixWorkItem,
    record: &ReviewRecord,
    verdict_sha: &str,
    attempt: u32,
    key: &RetryAttemptKey,
    wt_mgr: &dyn WorktreeManager,
    fixer: &dyn FixExecutor,
    ontology: &dyn OntologyReconciler,
    verifier: &dyn VerificationRunner,
    broker: &dyn PrBrokerClient,
    handoff: &dyn ReviewHandoffClient,
    retries: &dyn RetryStateStore,
    cancelled: &mut dyn FnMut() -> bool,
) -> CiResult<ReviewFixOutcome> {
    let prompt = render_review_fix_prompt(item, record, &ctx.redaction_literals)?;
    let wt = wt_mgr.create_worktree(&item.snapshot.task_id, &item.artifact_head, &item.branch)?;
    let result = (|| -> CiResult<ReviewFixOutcome> {
        let delivery_id = format!(
            "rf-{}-{}-{attempt}",
            item.snapshot.task_id,
            &verdict_sha[..12]
        );
        let plan = harness
            .launch_command(&tixology_plugin_sdk::TurnLaunchSpec {
                delivery_id,
                revision: 1,
                role: "review-fixer".into(),
                model: ctx.model.clone(),
                args: ctx.args.clone(),
                workspace_path: wt.path.to_string_lossy().into_owned(),
                env_refs: BTreeMap::new(),
            })
            .map_err(|e| CiOpsError::new("harness_error", e.message))?;
        let applied = fixer.apply_fix(&plan, &wt, &prompt, cancelled)?;
        if !is_sha1_hex(&applied.new_head) || applied.new_head == item.artifact_head {
            return Err(CiOpsError::new(
                "invalid_fix_head",
                "fix executor must produce a new 40-hex commit SHA",
            ));
        }
        let verified_head = wt_mgr.verify_clean_head(&wt)?;
        if verified_head != applied.new_head {
            return Err(CiOpsError::new(
                "dirty_fix_head",
                "verified worktree HEAD does not match applied fix commit",
            ));
        }
        let onto = ontology.reconcile(&wt, item)?;
        validate_ontology_result(&onto)?;

        let ver = verifier.verify(&wt, item)?;
        if !ver.passed {
            let safe = redact_text(&ver.summary, &ctx.redaction_literals);
            retries.record_failure(key, "verification_failed", item.now_secs)?;
            handoff.record_escalation(
                &item.snapshot.task_id,
                EscalationReason::VerificationFailed,
                &safe,
            )?;
            return Ok(ReviewFixOutcome::Escalated {
                reason: EscalationReason::VerificationFailed,
                detail: safe,
                worktree_cleaned: false,
            });
        }
        broker.push_branch(&wt, &item.branch, &verified_head)?;
        let pr = broker.upsert_pr(
            item,
            &item.branch,
            &verified_head,
            &format!("fix({}): address review findings", item.snapshot.task_id),
            &redact_text(&applied.summary, &ctx.redaction_literals),
        )?;
        let resubmit_op = handoff.resubmit_for_review(
            &item.snapshot.task_id,
            &item.handoff_operation_id,
            &verified_head,
            &format!(
                "review-fix attempt {attempt} verified (ontology {} stmts)",
                onto.statement_count
            ),
        )?;
        retries.complete(key, "resubmitted_for_review", item.now_secs)?;
        Ok(ReviewFixOutcome::ResubmittedForReview {
            attempt,
            new_head_sha: verified_head,
            pr_number: pr.pr_number,
            resubmit_operation_id: resubmit_op,
            worktree_cleaned: false,
        })
    })();

    let cleanup_res = cleanup_and_check(wt_mgr, &wt);
    let mut outcome = match result {
        Ok(o) => o,
        Err(e) => {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(match cleanup_res {
                Ok(()) => e,
                Err(ce) => CiOpsError::new(
                    e.code,
                    format!("{}; cleanup failed: {}", e.message, ce.message),
                ),
            });
        }
    };
    cleanup_res?;
    match &mut outcome {
        ReviewFixOutcome::ResubmittedForReview {
            worktree_cleaned, ..
        }
        | ReviewFixOutcome::Escalated {
            worktree_cleaned, ..
        } => *worktree_cleaned = true,
        _ => {}
    }
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
fn run_approved_delivery_prep(
    ctx: &ReviewFixContext,
    item: &ReviewFixWorkItem,
    verdict_sha: &str,
    attempt: u32,
    key: &RetryAttemptKey,
    wt_mgr: &dyn WorktreeManager,
    ontology: &dyn OntologyReconciler,
    verifier: &dyn VerificationRunner,
    broker: &dyn PrBrokerClient,
    handoff: &dyn ReviewHandoffClient,
    retries: &dyn RetryStateStore,
) -> CiResult<ReviewFixOutcome> {
    let wt = wt_mgr.create_worktree(&item.snapshot.task_id, &item.artifact_head, &item.branch)?;
    let result = (|| -> CiResult<ReviewFixOutcome> {
        let rebased_head = match wt_mgr.rebase_onto(&wt, &ctx.base_branch) {
            Ok(h) => h,
            Err(e) if e.code == "rebase_conflict" => {
                let safe = redact_text(&e.message, &ctx.redaction_literals);
                retries.record_failure(key, "rebase_conflict", item.now_secs)?;
                handoff.record_escalation(
                    &item.snapshot.task_id,
                    EscalationReason::RebaseConflict,
                    &safe,
                )?;
                return Ok(ReviewFixOutcome::Escalated {
                    reason: EscalationReason::RebaseConflict,
                    detail: safe,
                    worktree_cleaned: false,
                });
            }
            Err(e) => return Err(e),
        };
        let verified_head = wt_mgr.verify_clean_head(&wt)?;
        if verified_head != rebased_head {
            return Err(CiOpsError::new(
                "dirty_rebase_head",
                "verified worktree HEAD does not match rebased commit",
            ));
        }

        let onto = ontology.reconcile(&wt, item)?;
        validate_ontology_result(&onto)?;

        let ver = verifier.verify(&wt, item)?;
        if !ver.passed {
            let safe = redact_text(&ver.summary, &ctx.redaction_literals);
            retries.record_failure(key, "verification_failed", item.now_secs)?;
            handoff.record_escalation(
                &item.snapshot.task_id,
                EscalationReason::VerificationFailed,
                &safe,
            )?;
            return Ok(ReviewFixOutcome::Escalated {
                reason: EscalationReason::VerificationFailed,
                detail: safe,
                worktree_cleaned: false,
            });
        }

        broker.push_branch(&wt, &item.branch, &verified_head)?;
        let pr = broker.upsert_pr(
            item,
            &item.branch,
            &verified_head,
            &format!("feat({}): prepared for integrator merge", item.snapshot.task_id),
            "Prepared by Review-Fix agent; final squash-merge routed to Detached-Review Integrator.",
        )?;

        // Per AAF-01 Section 3.3 / 3.4: if rebase altered HEAD, acceptance is
        // invalidated and a fresh independent review on the new SHA is mandatory.
        if verified_head != item.artifact_head {
            let resubmit_op = handoff.resubmit_for_review(
                &item.snapshot.task_id,
                &item.handoff_operation_id,
                &verified_head,
                "rebase changed HEAD after approval; requires acceptance invalidation and fresh review",
            )?;
            retries.complete(key, "re_review_required_after_rebase", item.now_secs)?;
            return Ok(ReviewFixOutcome::ReReviewRequiredAfterRebase {
                attempt,
                approved_head: item.artifact_head.clone(),
                rebased_head: verified_head,
                pr_number: pr.pr_number,
                requires_acceptance_invalidation: true,
                resubmit_operation_id: resubmit_op,
                worktree_cleaned: false,
            });
        }

        let ci = broker.check_required_ci(pr.pr_number, &verified_head)?;
        if ci.required_checks.is_empty()
            || ci.state != CiCheckState::Passed
            || ci.head != verified_head
        {
            return Ok(ReviewFixOutcome::BlockedOnCi {
                pr_number: pr.pr_number,
                head: verified_head,
                state: if ci.required_checks.is_empty() {
                    CiCheckState::Pending
                } else {
                    ci.state
                },
                failed_checks: ci.failed_checks,
                worktree_cleaned: false,
            });
        }

        retries.complete(key, "ready_for_integrator_merge", item.now_secs)?;
        Ok(ReviewFixOutcome::ReadyForIntegratorMerge {
            handoff: IntegratorMergeHandoff {
                task_id: item.snapshot.task_id.clone(),
                handoff_operation_id: item.handoff_operation_id.clone(),
                pr_number: pr.pr_number,
                pr_url: pr.url,
                target_role: "detached-integrator".into(),
                target_signer_ref: ctx.integrator_signer_ref.clone(),
                merge_strategy: "squash".into(),
                match_head_commit: verified_head,
                reviewed_record_sha256: verdict_sha.to_owned(),
                ontology_statement_count: onto.statement_count,
                self_merge_prohibited: true,
            },
            worktree_cleaned: false,
        })
    })();

    let cleanup_res = cleanup_and_check(wt_mgr, &wt);
    let mut outcome = match result {
        Ok(o) => o,
        Err(e) => {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(match cleanup_res {
                Ok(()) => e,
                Err(ce) => CiOpsError::new(
                    e.code,
                    format!("{}; cleanup failed: {}", e.message, ce.message),
                ),
            });
        }
    };
    cleanup_res?;
    match &mut outcome {
        ReviewFixOutcome::ReadyForIntegratorMerge {
            worktree_cleaned, ..
        }
        | ReviewFixOutcome::ReReviewRequiredAfterRebase {
            worktree_cleaned, ..
        }
        | ReviewFixOutcome::BlockedOnCi {
            worktree_cleaned, ..
        }
        | ReviewFixOutcome::Escalated {
            worktree_cleaned, ..
        } => *worktree_cleaned = true,
        _ => {}
    }
    Ok(outcome)
}

/// Execute one deterministic Review-Fix listener tick for an assigned work item.
#[allow(clippy::too_many_arguments)]
pub fn run_review_fix_tick(
    ctx: &ReviewFixContext,
    harness: &dyn HarnessPlugin,
    grants: &[(String, String, Vec<String>)],
    item: &ReviewFixWorkItem,
    wt_mgr: &dyn WorktreeManager,
    fixer: &dyn FixExecutor,
    ontology: &dyn OntologyReconciler,
    verifier: &dyn VerificationRunner,
    broker: &dyn PrBrokerClient,
    handoff: &dyn ReviewHandoffClient,
    retries: &dyn RetryStateStore,
    cancelled: &mut dyn FnMut() -> bool,
) -> CiResult<ReviewFixOutcome> {
    assert_no_self_approve_or_self_merge(
        &ctx.fixer_pubkey,
        &ctx.reviewer_pubkey,
        &ctx.fixer_signer_ref,
        &ctx.integrator_signer_ref,
    )?;
    validate_review_fix_grant_boundary(grants)?;
    match classify_ticket_ownership(&item.snapshot) {
        TicketOwnership::OwnedByReviewFix { .. } => {}
        TicketOwnership::NotOwned { owner_role } => {
            return Err(CiOpsError::new(
                "not_owned_by_review_fix",
                format!("ticket belongs to role '{owner_role}', not review-fix"),
            ));
        }
    }
    if !is_sha1_hex(&item.artifact_head) {
        return Err(CiOpsError::new(
            "invalid_input",
            "artifact_head must be 40-hex SHA",
        ));
    }
    let verified = verify_consumed_verdict(
        &item.signed_verdict_envelope,
        &ctx.reviewer_pubkey,
        &ctx.fixer_pubkey,
        &item.snapshot.task_id,
        &item.artifact_head,
    )?;
    if !is_sha256_hex(&verified.record_sha256) {
        return Err(CiOpsError::new("invalid_digest", "invalid verdict digest"));
    }

    let key = RetryAttemptKey {
        task_id: item.snapshot.task_id.clone(),
        handoff_operation_id: item.handoff_operation_id.clone(),
        artifact_head: item.artifact_head.clone(),
        verdict_sha256: verified.record_sha256.clone(),
    };
    let attempt = match retries.reserve(&key, item.now_secs)? {
        RetryReservation::AlreadyCompleted { attempt, action } => {
            return Ok(ReviewFixOutcome::Replayed {
                attempt,
                previous_action: action,
            });
        }
        RetryReservation::RetryCapExceeded { attempts_used } => {
            let detail = format!(
                "retry cap reached ({attempts_used}/{}) for task {}",
                ctx.max_retries, item.snapshot.task_id
            );
            handoff.record_escalation(
                &item.snapshot.task_id,
                EscalationReason::RetryCapExceeded,
                &detail,
            )?;
            return Ok(ReviewFixOutcome::Escalated {
                reason: EscalationReason::RetryCapExceeded,
                detail,
                worktree_cleaned: true,
            });
        }
        RetryReservation::Reserved { attempt } => attempt,
    };

    match verified.record.verdict {
        Verdict::ChangesRequested => run_request_changes(
            ctx,
            harness,
            item,
            &verified.record,
            &verified.record_sha256,
            attempt,
            &key,
            wt_mgr,
            fixer,
            ontology,
            verifier,
            broker,
            handoff,
            retries,
            cancelled,
        ),
        Verdict::Approved => run_approved_delivery_prep(
            ctx,
            item,
            &verified.record_sha256,
            attempt,
            &key,
            wt_mgr,
            ontology,
            verifier,
            broker,
            handoff,
            retries,
        ),
        Verdict::Inconclusive | Verdict::ExecutionFailure => {
            let detail = redact_text(
                &format!("non-actionable verdict: {:?}", verified.record.verdict),
                &ctx.redaction_literals,
            );
            retries.record_failure(&key, "non_actionable_verdict", item.now_secs)?;
            handoff.record_escalation(
                &item.snapshot.task_id,
                EscalationReason::NonActionableVerdict,
                &detail,
            )?;
            Ok(ReviewFixOutcome::Escalated {
                reason: EscalationReason::NonActionableVerdict,
                detail,
                worktree_cleaned: true,
            })
        }
    }
}

/// Real local Git linked-worktree manager reusing `verify_git_workspace`.
pub struct LocalGitWorktreeManager {
    repo_root: PathBuf,
    worktree_root: PathBuf,
}

impl LocalGitWorktreeManager {
    pub fn new(repo_root: PathBuf, worktree_root: PathBuf) -> CiResult<Self> {
        let canonical = repo_root
            .canonicalize()
            .map_err(|_| CiOpsError::new("invalid_input", "repo_root does not exist"))?;
        fs::create_dir_all(&worktree_root)?;
        let wt_root = worktree_root.canonicalize()?;
        Ok(Self {
            repo_root: canonical,
            worktree_root: wt_root,
        })
    }

    fn git_env() -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for key in ["PATH", "HOME", "USER", "LANG", "TMPDIR"] {
            if let Ok(v) = std::env::var(key) {
                env.insert(key.to_owned(), v);
            }
        }
        env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        env.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
        env.insert("GIT_AUTHOR_NAME".into(), "tix-review-fix".into());
        env.insert(
            "GIT_AUTHOR_EMAIL".into(),
            "review-fix@tixology.invalid".into(),
        );
        env.insert("GIT_COMMITTER_NAME".into(), "tix-review-fix".into());
        env.insert(
            "GIT_COMMITTER_EMAIL".into(),
            "review-fix@tixology.invalid".into(),
        );
        env
    }

    fn run_git(&self, cwd: &Path, args: &[&str]) -> CiResult<String> {
        let env = Self::git_env();
        let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let opts = ProcessOptions {
            cwd: Some(cwd),
            env: Some(&env),
            clear_env: true,
            stdin: None,
            timeout: Duration::from_secs(60),
            max_output_bytes: 256 * 1024,
        };
        let out = run_with_deadline("git", &arg_vec, &opts, None)?;
        if out.timed_out || out.cancelled || out.truncated || out.status != 0 {
            return Err(CiOpsError::new(
                "git_failed",
                format!("git {} failed (status {})", args.join(" "), out.status),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }
}

impl WorktreeManager for LocalGitWorktreeManager {
    fn create_worktree(&self, task_id: &str, head: &str, branch: &str) -> CiResult<WorktreeHandle> {
        if !is_sha1_hex(head) || !is_valid_git_ref(branch) {
            return Err(CiOpsError::new(
                "invalid_input",
                "invalid head or branch ref",
            ));
        }
        let slug = sha256_hex(format!("{task_id}:{branch}:{head}").as_bytes());
        let wt_path = self.worktree_root.join(format!("rf-{}", &slug[..16]));
        let wt_str = wt_path
            .to_str()
            .ok_or_else(|| CiOpsError::new("invalid_input", "worktree path is not valid UTF-8"))?;
        self.run_git(
            &self.repo_root,
            &["worktree", "add", "-B", branch, wt_str, head],
        )?;
        Ok(WorktreeHandle {
            path: wt_path,
            branch: branch.to_owned(),
            initial_head: head.to_owned(),
        })
    }

    fn rebase_onto(&self, wt: &WorktreeHandle, base_ref: &str) -> CiResult<String> {
        if !is_valid_git_ref(base_ref) {
            return Err(CiOpsError::new("invalid_input", "invalid base_ref"));
        }
        if let Err(_e) = self.run_git(&wt.path, &["rebase", base_ref]) {
            let _ = self.run_git(&wt.path, &["rebase", "--abort"]);
            return Err(CiOpsError::new(
                "rebase_conflict",
                format!("rebase onto {base_ref} conflicted and was aborted"),
            ));
        }
        self.run_git(&wt.path, &["rev-parse", "--verify", "HEAD"])
    }

    fn verify_clean_head(&self, wt: &WorktreeHandle) -> CiResult<String> {
        let head = self.run_git(&wt.path, &["rev-parse", "--verify", "HEAD"])?;
        let tree = self.run_git(&wt.path, &["rev-parse", "--verify", "HEAD^{tree}"])?;
        verify_git_workspace(&wt.path, &head, &tree)
    }

    fn cleanup_worktree(&self, wt: &WorktreeHandle) -> CiResult<()> {
        let wt_str = wt
            .path
            .to_str()
            .ok_or_else(|| CiOpsError::new("invalid_input", "worktree path is not valid UTF-8"))?;
        let _ = self.run_git(&self.repo_root, &["worktree", "remove", "--force", wt_str]);
        if wt.path.exists() {
            fs::remove_dir_all(&wt.path)?;
        }
        let _ = self.run_git(&self.repo_root, &["worktree", "prune"]);
        let _ = self.run_git(&self.repo_root, &["branch", "-D", &wt.branch]);
        Ok(())
    }
}
