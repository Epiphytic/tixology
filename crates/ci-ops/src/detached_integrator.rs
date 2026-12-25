//! Layer 2 independent Detached-Review and Integrator closeout agent (`AAF-03`).
//!
//! Enforces the ratified `autonomous-agent-fleet-v2` Section 3.4 boundaries:
//! - Strict cryptographic 3-party separation (`builder != accepting reviewer != closeout integrator`)
//!   verified via canonical BIP-340 key decoding (rejecting hex vs `npub1` aliases).
//! - Least-privilege grant ceiling: `/task/` `READ|WRITE`, `/spec/repository/` `READ|WRITE`,
//!   `/history/repository/` `READ|APPEND` (never `CLAIM`, `APPROVE`, `SECRETS_MANAGE`, or `SUGGEST`).
//! - Handles all 4 governed flows:
//!   1. Accepted `detached-review-v1` handoff closeout (`--match-head-commit` merge, base-branch
//!      landing verification, post-merge ontology batch publish, idempotent closeout + receipt
//!      readback, downstream dependent unlock verification, builder signer revocation, slot
//!      worktree & credential cleanup).
//!   2. Post-accepted PR head change -> `invalidate_acceptance_and_requeue` (keeping `task_open=1`
//!      and `reviewer` populated; never calling `retire` for a rebase).
//!   3. Held detached-review `resume` (when `next_owner == integrator`).
//!   4. Governed terminal `retire` (requiring independent `retire-authorization` and verified
//!      replacement) and accepted `releases/vX.Y.Z.md` PR merges (`Check::PrReview`).

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_config_core::{
    model::CentralConfig,
    validate::{
        has_errors, is_forbidden_detached_integrator_signer_ref, is_valid_git_ref,
        validate_central_config, validate_secret_ref,
    },
};
use tixology_identity::{
    evidence::checks::{
        Verdict, assert_three_party_separation_canonical, decode_canonical_bip340_pubkey,
        verify_review_record,
    },
    validate_detached_integrator_grants_canonical,
};

use crate::{
    error::{CiOpsError, CiResult},
    process::{ProcessOptions, canonical_json_sha256, is_sha1_hex, run_with_deadline, sha256_hex},
    review_fix::{CiCheckState, CiStatusReport, parse_broker_endpoint_url},
};

pub const DEFAULT_DETACHED_INTEGRATOR_SIGNER_REF: &str = "secret://roles/detached-integrator";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachedIntegratorConfigOverrides {
    pub placement: Option<String>,
    pub max_slots: Option<u32>,
    pub max_retries: Option<u32>,
    pub base_branch: Option<String>,
    pub merge_strategy: Option<String>,
    pub publish_ontology_on_merge: Option<bool>,
    pub revoke_builder_on_closeout: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDetachedIntegratorConfig {
    pub placement: String,
    pub signer_ref: String,
    pub max_slots: u32,
    pub max_retries: u32,
    pub base_branch: String,
    pub merge_strategy: String,
    pub publish_ontology_on_merge: bool,
    pub revoke_builder_on_closeout: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_endpoint: Option<String>,
    pub config_digest: String,
}

/// Resolve `[listeners.detached_integrator]` strictly from `CentralConfig` plus
/// optional CLI overrides.
pub fn resolve_detached_integrator_config(
    central: &CentralConfig,
    overrides: &DetachedIntegratorConfigOverrides,
) -> CiResult<ResolvedDetachedIntegratorConfig> {
    let diags = validate_central_config(central);
    if has_errors(&diags) {
        if diags
            .iter()
            .any(|d| d.code == "forbidden_listener_signer_ref")
        {
            return Err(CiOpsError::new(
                "forbidden_listener_signer_ref",
                "listeners.detached_integrator.signer_ref must not reuse another role signer",
            ));
        }
        if diags
            .iter()
            .any(|d| d.code == "duplicate_listener_signer_ref")
        {
            return Err(CiOpsError::new(
                "duplicate_listener_signer_ref",
                "listeners.detached_integrator.signer_ref must be disjoint from other listeners",
            ));
        }
        return Err(CiOpsError::new(
            "invalid_config",
            "central configuration failed validation",
        ));
    }
    let di = central
        .listeners
        .detached_integrator
        .clone()
        .unwrap_or_default();
    if !di.enabled {
        return Err(CiOpsError::new(
            "integrator_disabled",
            "listeners.detached_integrator.enabled is false",
        ));
    }
    let placement = overrides
        .placement
        .clone()
        .unwrap_or_else(|| di.placement.clone());
    let max_slots = overrides.max_slots.or(di.max_slots).unwrap_or(1);
    let max_retries = overrides.max_retries.unwrap_or(di.max_retries);
    let base_branch = overrides
        .base_branch
        .clone()
        .unwrap_or_else(|| di.base_branch.clone());
    let merge_strategy = overrides
        .merge_strategy
        .clone()
        .unwrap_or_else(|| di.merge_strategy.clone());
    let publish_ontology_on_merge = overrides
        .publish_ontology_on_merge
        .unwrap_or(di.publish_ontology_on_merge);
    let revoke_builder_on_closeout = overrides
        .revoke_builder_on_closeout
        .unwrap_or(di.revoke_builder_on_closeout);

    if max_slots == 0 || max_slots > 64 {
        return Err(CiOpsError::new(
            "invalid_config",
            "detached_integrator max_slots must be within 1..=64",
        ));
    }
    if max_retries == 0 || max_retries > 16 {
        return Err(CiOpsError::new(
            "invalid_config",
            "detached_integrator max_retries must be within 1..=16",
        ));
    }
    if !is_valid_git_ref(&base_branch) {
        return Err(CiOpsError::new(
            "invalid_config",
            "detached_integrator base_branch must be a safe git ref",
        ));
    }
    if !matches!(merge_strategy.as_str(), "squash" | "merge" | "rebase") {
        return Err(CiOpsError::new(
            "invalid_config",
            "detached_integrator merge_strategy must be squash, merge, or rebase",
        ));
    }
    if !central.placement.allowed.iter().any(|p| p == &placement) {
        return Err(CiOpsError::new(
            "disallowed_placement",
            format!("placement target '{placement}' is not in placement.allowed"),
        ));
    }
    if !validate_secret_ref(&di.signer_ref) {
        return Err(CiOpsError::new(
            "invalid_config",
            "listeners.detached_integrator.signer_ref must be a valid secret:// reference",
        ));
    }
    if is_forbidden_detached_integrator_signer_ref(&di.signer_ref) {
        return Err(CiOpsError::new(
            "forbidden_listener_signer_ref",
            "listeners.detached_integrator.signer_ref must not reuse another role signer",
        ));
    }
    if let Some(ref ep) = di.merge_endpoint {
        let _ = parse_broker_endpoint_url(ep, true)?;
    }

    let config_digest = canonical_json_sha256(&json!({
        "placement": placement,
        "signer_ref": di.signer_ref,
        "max_slots": max_slots,
        "max_retries": max_retries,
        "base_branch": base_branch,
        "merge_strategy": merge_strategy,
        "publish_ontology_on_merge": publish_ontology_on_merge,
        "revoke_builder_on_closeout": revoke_builder_on_closeout,
        "merge_endpoint": di.merge_endpoint,
    }))?;

    Ok(ResolvedDetachedIntegratorConfig {
        placement,
        signer_ref: di.signer_ref,
        max_slots,
        max_retries,
        base_branch,
        merge_strategy,
        publish_ontology_on_merge,
        revoke_builder_on_closeout,
        merge_endpoint: di.merge_endpoint,
        config_digest,
    })
}

/// Validate `(tree, branch, actions)` tuples against AAF-01 Section 3.4 using
/// the canonical validator shared with `tixology-agentd`.
pub fn validate_integrator_grant_boundary(
    grants: &[(String, String, Vec<String>)],
) -> CiResult<()> {
    let action_slices: Vec<Vec<&str>> = grants
        .iter()
        .map(|(_, _, actions)| actions.iter().map(String::as_str).collect())
        .collect();
    let tuples: Vec<(&str, &str, &[&str])> = grants
        .iter()
        .zip(action_slices.iter())
        .map(|((tree, branch, _), actions)| (tree.as_str(), branch.as_str(), actions.as_slice()))
        .collect();
    validate_detached_integrator_grants_canonical(&tuples)
        .map_err(|(code, msg)| CiOpsError::new(code, msg))
}

/// Enforce strict canonical BIP-340 three-party separation:
/// `builder != accepting reviewer != closeout integrator`.
pub fn verify_three_party_separation(
    builder_pubkey: &str,
    reviewer_pubkey: &str,
    integrator_pubkey: &str,
) -> CiResult<([u8; 32], [u8; 32], [u8; 32])> {
    assert_three_party_separation_canonical(builder_pubkey, reviewer_pubkey, integrator_pubkey)
        .map_err(|(code, msg)| CiOpsError::new(code, msg))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratorStepState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_commit: Option<String>,
    #[serde(default)]
    pub ontology_published: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closeout_operation_id: Option<String>,
    #[serde(default)]
    pub revocation_recorded: bool,
    #[serde(default)]
    pub cleanup_recorded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratorKey {
    pub task_id: String,
    pub handoff_operation_id: String,
    pub artifact_head: String,
    pub revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegratorReservation {
    Reserved {
        attempt: u32,
        steps: IntegratorStepState,
    },
    AlreadyCompleted {
        attempt: u32,
        action: String,
        merge_commit: Option<String>,
    },
    InFlight {
        attempt: u32,
    },
    RetryCapExceeded {
        attempts_used: u32,
        max_retries: u32,
    },
}

pub trait IntegratorStateStore {
    fn reserve(&mut self, key: &IntegratorKey, now_secs: u64) -> CiResult<IntegratorReservation>;
    fn release_in_flight(&mut self, key: &IntegratorKey, now_secs: u64) -> CiResult<()>;
    fn save_steps(
        &mut self,
        key: &IntegratorKey,
        steps: &IntegratorStepState,
        now_secs: u64,
    ) -> CiResult<()>;
    fn complete(
        &mut self,
        key: &IntegratorKey,
        action: &str,
        merge_commit: Option<String>,
        summary: &str,
        now_secs: u64,
    ) -> CiResult<()>;
    fn record_failure(&mut self, key: &IntegratorKey, code: &str, now_secs: u64) -> CiResult<()>;
}

pub trait IntegratorServerClient {
    fn poll_queue(&mut self, after: Option<&str>) -> CiResult<Value>;
    fn inspect_detached_review(&self, task_id: &str) -> CiResult<Value>;
    fn inspect_effective_revision(&self, task_id: &str) -> CiResult<Value>;
    fn inspect_task_status(&self, task_id: &str) -> CiResult<Value>;
    fn closeout(&mut self, task_id: &str, body: &Value) -> CiResult<Value>;
    fn invalidate_acceptance(&mut self, task_id: &str, body: &Value) -> CiResult<Value>;
    fn resume(&mut self, task_id: &str, body: &Value) -> CiResult<Value>;
    fn retire(&mut self, task_id: &str, body: &Value) -> CiResult<Value>;
    fn inspect_receipt(&self, task_id: &str, operation_id: &str) -> CiResult<Value>;
    fn inspect_dependents(&self, task_id: &str) -> CiResult<Vec<Value>>;
}

pub trait IntegratorMergeClient {
    fn inspect_pr_head_and_checks(&self, pr_number: u32) -> CiResult<CiStatusReport>;
    fn merge_head_conditional(
        &mut self,
        pr_number: u32,
        match_head_commit: &str,
        strategy: &str,
    ) -> CiResult<String>;
    fn verify_merge_on_base(
        &self,
        artifact_head: &str,
        merge_commit: &str,
        base_branch: &str,
    ) -> CiResult<String>;
}

pub trait IntegratorOntologyClient {
    fn publish_post_merge(&mut self, merge_commit: &str) -> CiResult<Value>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupReceipt {
    pub builder_pubkey: String,
    pub revoked: bool,
    pub worktree_removed: bool,
    pub credentials_wiped: bool,
    pub detail: String,
}

pub trait IntegratorCleanupClient {
    fn revoke_builder_signer(&mut self, builder_pubkey: &str) -> CiResult<Value>;
    fn cleanup_slot_worktree_and_credentials(
        &mut self,
        slot_worktree: Option<&Path>,
        credential_dir: Option<&Path>,
    ) -> CiResult<CleanupReceipt>;
}

/// Real local read-only Git landing verifier matching `detached_review_cli.rs`.
pub struct LocalReadOnlyGitVerifier {
    pub repo_path: PathBuf,
}

impl LocalReadOnlyGitVerifier {
    fn git(&self, args: &[&str]) -> CiResult<String> {
        let mut env = BTreeMap::new();
        for key in ["PATH", "HOME", "USER", "LANG"] {
            if let Ok(v) = std::env::var(key) {
                env.insert(key.to_owned(), v);
            }
        }
        env.insert("GIT_NO_REPLACE_OBJECTS".to_owned(), "1".to_owned());
        env.insert("GIT_NO_LAZY_FETCH".to_owned(), "1".to_owned());
        env.insert("GIT_GRAFT_FILE".to_owned(), "/dev/null".to_owned());
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let opts = ProcessOptions {
            cwd: Some(&self.repo_path),
            env: Some(&env),
            clear_env: true,
            stdin: None,
            timeout: Duration::from_secs(30),
            cancel_grace: Duration::ZERO,
            max_output_bytes: 64 * 1024,
        };
        let out = run_with_deadline("git", &owned, &opts, None)?;
        if out.timed_out || out.cancelled || out.status != 0 {
            return Err(CiOpsError::new(
                "landing_verification_failed",
                format!("git {} failed during landing verification", args.join(" ")),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    pub fn verify_landing(
        &self,
        artifact_head: &str,
        merge_commit: &str,
        base_branch: &str,
    ) -> CiResult<String> {
        if !is_sha1_hex(artifact_head) || !is_sha1_hex(merge_commit) {
            return Err(CiOpsError::new(
                "invalid_commit",
                "artifact_head and merge_commit must be full 40-hex SHAs",
            ));
        }
        let base_tip = self.git(&[
            "rev-parse",
            "--verify",
            &format!("{base_branch}^{{commit}}"),
        ])?;
        let merge_obj = self.git(&[
            "rev-parse",
            "--verify",
            &format!("{merge_commit}^{{commit}}"),
        ])?;
        if merge_obj != merge_commit {
            return Err(CiOpsError::new(
                "landing_verification_failed",
                "merge_commit does not resolve to the exact requested commit",
            ));
        }
        // merge_commit must be on base_branch.
        if self
            .git(&["merge-base", "--is-ancestor", merge_commit, &base_tip])
            .is_err()
        {
            return Err(CiOpsError::new(
                "landing_verification_failed",
                "merge_commit is not contained in base_branch",
            ));
        }
        // artifact_head must match merge_commit by exact tree equality (squash merge) or ancestry.
        let art_tree = self.git(&[
            "rev-parse",
            "--verify",
            &format!("{artifact_head}^{{tree}}"),
        ])?;
        let mrg_tree = self.git(&["rev-parse", "--verify", &format!("{merge_commit}^{{tree}}")])?;
        if art_tree == mrg_tree {
            return Ok("identical tree".to_owned());
        }
        if self
            .git(&["merge-base", "--is-ancestor", artifact_head, merge_commit])
            .is_ok()
        {
            return Ok("ancestor".to_owned());
        }
        Err(CiOpsError::new(
            "landing_verification_failed",
            "artifact_head is neither an ancestor of nor tree-identical to merge_commit",
        ))
    }
}

pub type RevokeFn = Box<dyn FnMut(&str) -> CiResult<Value>>;

/// Real local slot worktree & ephemeral credential directory cleanup helper.
/// Refuses to remove dirty worktrees (preserving uncommitted changes).
pub struct LocalSlotCleanupClient {
    pub repo_root: PathBuf,
    pub revoke_fn: RevokeFn,
}

impl IntegratorCleanupClient for LocalSlotCleanupClient {
    fn revoke_builder_signer(&mut self, builder_pubkey: &str) -> CiResult<Value> {
        let _ = decode_canonical_bip340_pubkey(builder_pubkey)
            .map_err(|_| CiOpsError::new("invalid_pubkey", "invalid builder_pubkey for revoke"))?;
        (self.revoke_fn)(builder_pubkey)
    }

    fn cleanup_slot_worktree_and_credentials(
        &mut self,
        slot_worktree: Option<&Path>,
        credential_dir: Option<&Path>,
    ) -> CiResult<CleanupReceipt> {
        let mut wt_removed = false;
        let mut creds_wiped = false;
        let mut notes = Vec::new();

        if let Some(wt) = slot_worktree
            && wt.exists()
        {
            let mut env = BTreeMap::new();
            for key in ["PATH", "HOME", "USER", "LANG"] {
                if let Ok(v) = std::env::var(key) {
                    env.insert(key.to_owned(), v);
                }
            }
            let status_args = vec![
                "status".to_owned(),
                "--porcelain".to_owned(),
                "--untracked-files=all".to_owned(),
            ];
            let status_opts = ProcessOptions {
                cwd: Some(wt),
                env: Some(&env),
                clear_env: true,
                stdin: None,
                timeout: Duration::from_secs(15),
                cancel_grace: Duration::ZERO,
                max_output_bytes: 64 * 1024,
            };
            let st = run_with_deadline("git", &status_args, &status_opts, None)?;
            if st.status != 0 || !String::from_utf8_lossy(&st.stdout).trim().is_empty() {
                return Err(CiOpsError::new(
                    "dirty_worktree",
                    "refusing to remove slot worktree with uncommitted changes",
                ));
            }
            let rm_args = vec![
                "worktree".to_owned(),
                "remove".to_owned(),
                wt.to_string_lossy().into_owned(),
            ];
            let rm_opts = ProcessOptions {
                cwd: Some(&self.repo_root),
                env: Some(&env),
                clear_env: true,
                stdin: None,
                timeout: Duration::from_secs(30),
                cancel_grace: Duration::ZERO,
                max_output_bytes: 64 * 1024,
            };
            let rm = run_with_deadline("git", &rm_args, &rm_opts, None)?;
            if rm.status != 0 {
                return Err(CiOpsError::new(
                    "cleanup_failed",
                    "git worktree remove failed during slot cleanup",
                ));
            }
            wt_removed = true;
            notes.push("worktree_removed");
        }

        if let Some(cd) = credential_dir
            && cd.exists()
        {
            fs::remove_dir_all(cd).map_err(|_| {
                CiOpsError::new(
                    "cleanup_failed",
                    "failed to remove ephemeral credential dir",
                )
            })?;
            creds_wiped = true;
            notes.push("credentials_wiped");
        }

        Ok(CleanupReceipt {
            builder_pubkey: String::new(),
            revoked: false,
            worktree_removed: wt_removed,
            credentials_wiped: creds_wiped,
            detail: notes.join(","),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseoutWorkItem {
    pub task_id: String,
    pub handoff_operation_id: String,
    pub project: String,
    pub repository: String,
    pub pr_number: u32,
    pub revision: i64,
    pub artifact_head: String,
    pub signed_review_envelope: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_worktree: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_agent_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_binding: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_authorization_operation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum IntegratorOutcome {
    Replayed {
        attempt: u32,
        previous_action: String,
        merge_commit: Option<String>,
    },
    ClosedOut {
        task_id: String,
        handoff_operation_id: String,
        closeout_operation_id: String,
        artifact_head: String,
        merge_commit: String,
        landing_relation: String,
        ontology_published: bool,
        unlocked_dependents: Vec<String>,
        builder_revoked: bool,
        worktree_cleaned: bool,
    },
    AcceptanceInvalidated {
        task_id: String,
        handoff_operation_id: String,
        invalidation_operation_id: String,
        accepted_head: String,
        observed_head: String,
        requeue_reason: String,
    },
    Resumed {
        task_id: String,
        handoff_operation_id: String,
        resume_operation_id: String,
        requeue_reason: String,
    },
    Retired {
        task_id: String,
        handoff_operation_id: String,
        retire_operation_id: String,
        builder_revoked: bool,
        worktree_cleaned: bool,
    },
    ReleaseNotesMerged {
        pr_number: u32,
        merge_commit: String,
        ontology_published: bool,
    },
    BlockedOnCi {
        pr_number: u32,
        head: String,
        state: CiCheckState,
        failed_checks: Vec<String>,
    },
}

pub struct IntegratorTickParams<'a> {
    pub config: &'a ResolvedDetachedIntegratorConfig,
    pub grants: &'a [(String, String, Vec<String>)],
    pub integrator_pubkey: &'a str,
    pub item: &'a CloseoutWorkItem,
    pub store: &'a mut dyn IntegratorStateStore,
    pub server: &'a mut dyn IntegratorServerClient,
    pub merger: &'a mut dyn IntegratorMergeClient,
    pub ontology: &'a mut dyn IntegratorOntologyClient,
    pub cleanup: &'a mut dyn IntegratorCleanupClient,
    pub now_secs: u64,
}

fn verify_approved_review_envelope(
    envelope: &[u8],
    reviewer_hex: &str,
    item: &CloseoutWorkItem,
    expected_ticket: &str,
) -> CiResult<String> {
    let verified = verify_review_record(envelope, reviewer_hex).map_err(|e| {
        CiOpsError::new(
            "invalid_signature",
            format!("signed review receipt rejected: {e}"),
        )
    })?;
    let rec = verified.record();
    if rec.verdict != Verdict::Approved || rec.blocking > 0 {
        return Err(CiOpsError::new(
            "review_not_approved",
            "review receipt is not an approved verdict with zero blocking findings",
        ));
    }
    let pr_i32 = i32::try_from(item.pr_number)
        .map_err(|_| CiOpsError::new("invalid_input", "PR number overflows i32"))?;
    let rev_i32 = i32::try_from(item.revision)
        .map_err(|_| CiOpsError::new("invalid_input", "revision overflows i32"))?;
    if rec.project != item.project
        || rec.repository != item.repository
        || rec.pr != pr_i32
        || rec.revision != rev_i32
        || rec.request_id != item.handoff_operation_id
        || rec.ticket != expected_ticket
        || rec.head != item.artifact_head
    {
        return Err(CiOpsError::new(
            "stale_review",
            "signed review receipt does not match exact project/repo/pr/revision/handoff/ticket/head",
        ));
    }
    Ok(verified.record_sha256().to_owned())
}

fn verify_dependents_unlocked(
    server: &dyn IntegratorServerClient,
    task_id: &str,
) -> CiResult<Vec<String>> {
    let deps = server.inspect_dependents(task_id)?;
    let mut unlocked = Vec::new();
    for dep in deps {
        let id = dep["id"]
            .as_str()
            .or_else(|| dep["task_id"].as_str())
            .unwrap_or("")
            .to_owned();
        if id.is_empty() {
            continue;
        }
        let blocked = dep["blocked"].as_bool().unwrap_or(false);
        let status = dep["status"].as_str().unwrap_or("");
        if blocked || status == "blocked" {
            return Err(CiOpsError::new(
                "downstream_still_blocked",
                format!("dependent ticket '{id}' remains blocked after closeout"),
            ));
        }
        unlocked.push(id);
    }
    Ok(unlocked)
}

/// Execute one deterministic, crash-safe Detached-Review Integrator tick.
pub fn run_detached_integrator_tick(
    params: IntegratorTickParams<'_>,
) -> CiResult<IntegratorOutcome> {
    validate_integrator_grant_boundary(params.grants)?;
    let integrator_bytes =
        decode_canonical_bip340_pubkey(params.integrator_pubkey).map_err(|_| {
            CiOpsError::new(
                "invalid_pubkey",
                "integrator_pubkey must be canonical lowercase 64-hex or npub1",
            )
        })?;
    let integrator_hex = hex::encode(integrator_bytes);
    let item = params.item;
    if !is_sha1_hex(&item.artifact_head) {
        return Err(CiOpsError::new(
            "invalid_commit",
            "artifact_head must be a full 40-hex commit SHA",
        ));
    }

    // Flow 4: Accepted releases/vX.Y.Z.md PR integration item (Check::PrReview).
    if let Some(ref rel_path) = item.release_notes_path {
        if !rel_path.starts_with("releases/v") || !rel_path.ends_with(".md") {
            return Err(CiOpsError::new(
                "invalid_input",
                "release_notes_path must match releases/v*.md",
            ));
        }
        let release_agent = item
            .release_agent_pubkey
            .as_deref()
            .ok_or_else(|| CiOpsError::new("missing_pubkey", "release_agent_pubkey required"))?;
        let reviewer = item
            .reviewer_pubkey
            .as_deref()
            .ok_or_else(|| CiOpsError::new("missing_pubkey", "reviewer_pubkey required"))?;
        let (_ra, rev_bytes, _int) =
            verify_three_party_separation(release_agent, reviewer, params.integrator_pubkey)?;
        let rev_hex = hex::encode(rev_bytes);
        verify_approved_review_envelope(
            &item.signed_review_envelope,
            &rev_hex,
            item,
            &item.task_id,
        )?;
        let pr_status = params.merger.inspect_pr_head_and_checks(item.pr_number)?;
        if pr_status.head != item.artifact_head {
            return Err(CiOpsError::new(
                "stale_pr_head",
                "release-notes PR head does not match reviewed artifact_head",
            ));
        }
        if pr_status.required_checks.is_empty() || pr_status.state != CiCheckState::Passed {
            return Ok(IntegratorOutcome::BlockedOnCi {
                pr_number: item.pr_number,
                head: pr_status.head,
                state: pr_status.state,
                failed_checks: pr_status.failed_checks,
            });
        }
        let merge_commit = params.merger.merge_head_conditional(
            item.pr_number,
            &item.artifact_head,
            &params.config.merge_strategy,
        )?;
        let _rel = params.merger.verify_merge_on_base(
            &item.artifact_head,
            &merge_commit,
            &params.config.base_branch,
        )?;
        let ont_published = if params.config.publish_ontology_on_merge {
            let _ = params.ontology.publish_post_merge(&merge_commit)?;
            true
        } else {
            false
        };
        return Ok(IntegratorOutcome::ReleaseNotesMerged {
            pr_number: item.pr_number,
            merge_commit,
            ontology_published: ont_published,
        });
    }

    let key = IntegratorKey {
        task_id: item.task_id.clone(),
        handoff_operation_id: item.handoff_operation_id.clone(),
        artifact_head: item.artifact_head.clone(),
        revision: item.revision,
    };

    let (attempt, mut steps) = match params.store.reserve(&key, params.now_secs)? {
        IntegratorReservation::AlreadyCompleted {
            attempt,
            action,
            merge_commit,
        } => {
            return Ok(IntegratorOutcome::Replayed {
                attempt,
                previous_action: action,
                merge_commit,
            });
        }
        IntegratorReservation::InFlight { attempt } => {
            return Err(CiOpsError::new(
                "in_flight",
                format!("integration attempt {attempt} is already in flight"),
            ));
        }
        IntegratorReservation::RetryCapExceeded {
            attempts_used,
            max_retries,
        } => {
            return Err(CiOpsError::new(
                "retry_cap_exceeded",
                format!(
                    "task {} exceeded retry cap ({attempts_used}/{max_retries})",
                    item.task_id
                ),
            ));
        }
        IntegratorReservation::Reserved { attempt, steps } => (attempt, steps),
    };
    let _ = attempt;

    let current = match params.server.inspect_detached_review(&item.task_id) {
        Ok(c) => c,
        Err(err) => {
            let _ = params
                .store
                .record_failure(&key, &err.code, params.now_secs);
            return Err(err);
        }
    };

    if current["protocol"] != "detached-review-v1" || current["supported"] != true {
        let _ = params
            .store
            .record_failure(&key, "unsupported_protocol", params.now_secs);
        return Err(CiOpsError::new(
            "unsupported_protocol",
            "expected supported detached-review-v1 handoff",
        ));
    }
    if current["handoff_operation_id"] != item.handoff_operation_id
        || current["revision"] != item.revision
    {
        let _ = params
            .store
            .record_failure(&key, "stale_handoff", params.now_secs);
        return Err(CiOpsError::new(
            "stale_handoff",
            "detached review handoff_operation_id or revision no longer matches work item",
        ));
    }

    let state = current["state"].as_str().unwrap_or("");

    // Flow 3: Held detached-review resume (when next_owner == integrator).
    if state == "held" {
        let next_owner = current["next_owner"].as_str().unwrap_or("");
        let next_bytes = decode_canonical_bip340_pubkey(next_owner).map_err(|_| {
            let _ = params
                .store
                .record_failure(&key, "invalid_pubkey", params.now_secs);
            CiOpsError::new("invalid_pubkey", "hold next_owner is not a valid pubkey")
        })?;
        if next_bytes != integrator_bytes {
            let _ = params
                .store
                .record_failure(&key, "not_hold_owner", params.now_secs);
            return Err(CiOpsError::new(
                "not_hold_owner",
                "integrator does not match held detached review next_owner",
            ));
        }
        let resume_op = format!(
            "int-res-{}",
            &sha256_hex(
                format!(
                    "{}:{}:{integrator_hex}",
                    item.task_id, item.handoff_operation_id
                )
                .as_bytes()
            )[..24]
        );
        let body = json!({
            "handoff_operation_id": item.handoff_operation_id,
            "operation_id": resume_op,
            "evidence": format!("Detached-Review Integrator resumed hold {}", item.handoff_operation_id),
        });
        params.server.resume(&item.task_id, &body)?;
        let receipt = params.server.inspect_receipt(&item.task_id, &resume_op)?;
        if receipt["state"] != "requeued" || receipt["requeue_reason"] != "resumed" {
            let _ = params
                .store
                .record_failure(&key, "receipt_mismatch", params.now_secs);
            return Err(CiOpsError::new(
                "receipt_mismatch",
                "resume receipt did not confirm requeued/resumed state",
            ));
        }
        params.store.complete(
            &key,
            "resumed",
            None,
            "Resumed held detached review",
            params.now_secs,
        )?;
        return Ok(IntegratorOutcome::Resumed {
            task_id: item.task_id.clone(),
            handoff_operation_id: item.handoff_operation_id.clone(),
            resume_operation_id: resume_op,
            requeue_reason: "resumed".to_owned(),
        });
    }

    // All remaining flows require accepted (or completed-for-resume) + strict 3-party separation.
    let owner = current["owner"].as_str().unwrap_or("");
    let reviewer = current["reviewer"].as_str().unwrap_or("");
    let (owner_bytes, reviewer_bytes, _) =
        verify_three_party_separation(owner, reviewer, params.integrator_pubkey).inspect_err(
            |err| {
                let _ = params
                    .store
                    .record_failure(&key, &err.code, params.now_secs);
            },
        )?;
    let owner_hex = hex::encode(owner_bytes);
    let reviewer_hex = hex::encode(reviewer_bytes);

    if current["artifact_head"] != item.artifact_head {
        let _ = params
            .store
            .record_failure(&key, "stale_artifact_head", params.now_secs);
        return Err(CiOpsError::new(
            "stale_artifact_head",
            "detached review artifact_head does not match work item",
        ));
    }

    // Flow 3b: Governed terminal retirement (retire).
    if let (Some(binding), Some(auth_op)) = (
        item.retire_binding.as_ref(),
        item.retire_authorization_operation_id.as_deref(),
    ) {
        if state != "accepted" {
            let _ = params
                .store
                .record_failure(&key, "invalid_state", params.now_secs);
            return Err(CiOpsError::new(
                "invalid_state",
                "governed retire requires accepted detached review state",
            ));
        }
        let retire_op = format!(
            "int-ret-{}",
            &sha256_hex(
                format!("{}:{}:{auth_op}", item.task_id, item.handoff_operation_id).as_bytes()
            )[..24]
        );
        let mut body = binding.clone();
        body["operation_id"] = json!(retire_op);
        body["authorization_operation_id"] = json!(auth_op);
        params.server.retire(&item.task_id, &body)?;
        let receipt = params.server.inspect_receipt(&item.task_id, &retire_op)?;
        if receipt["state"] != "retired" || receipt["authorization"]["operation_id"] != auth_op {
            let _ = params
                .store
                .record_failure(&key, "receipt_mismatch", params.now_secs);
            return Err(CiOpsError::new(
                "receipt_mismatch",
                "retire receipt failed verification",
            ));
        }
        let mut builder_revoked = steps.revocation_recorded;
        if params.config.revoke_builder_on_closeout && !builder_revoked {
            let _ = params.cleanup.revoke_builder_signer(&owner_hex)?;
            builder_revoked = true;
            steps.revocation_recorded = true;
            params.store.save_steps(&key, &steps, params.now_secs)?;
        }
        let mut worktree_cleaned = steps.cleanup_recorded;
        if !worktree_cleaned {
            let _ = params.cleanup.cleanup_slot_worktree_and_credentials(
                item.slot_worktree.as_deref(),
                item.credential_dir.as_deref(),
            )?;
            worktree_cleaned = true;
            steps.cleanup_recorded = true;
            params.store.save_steps(&key, &steps, params.now_secs)?;
        }
        params.store.complete(
            &key,
            "retired",
            None,
            "Retired accepted detached handoff",
            params.now_secs,
        )?;
        return Ok(IntegratorOutcome::Retired {
            task_id: item.task_id.clone(),
            handoff_operation_id: item.handoff_operation_id.clone(),
            retire_operation_id: retire_op,
            builder_revoked,
            worktree_cleaned,
        });
    }

    // Flow 1 & 2: Accepted detached-review closeout (or post-accepted head-change invalidation).
    if !matches!(state, "accepted" | "completed") {
        let _ = params
            .store
            .record_failure(&key, "invalid_state", params.now_secs);
        return Err(CiOpsError::new(
            "invalid_state",
            format!("expected accepted detached review state, got '{state}'"),
        ));
    }

    // Verify cryptographic signed independent ReviewRecord receipt.
    verify_approved_review_envelope(
        &item.signed_review_envelope,
        &reviewer_hex,
        item,
        &item.task_id,
    )
    .inspect_err(|err| {
        let _ = params
            .store
            .record_failure(&key, &err.code, params.now_secs);
    })?;

    if state == "accepted" {
        let effective = params.server.inspect_effective_revision(&item.task_id)?;
        if effective["revision"] != item.revision
            || effective["task"]["id"] != item.task_id
            || effective.get("completion").is_none_or(|c| !c.is_null())
        {
            let _ = params
                .store
                .record_failure(&key, "stale_revision", params.now_secs);
            return Err(CiOpsError::new(
                "stale_revision",
                "effective work revision changed or task is already completed",
            ));
        }
    }

    // Check PR head & required CI status (skip merge if durable ledger already recorded merge_commit).
    let (merge_commit, landing_relation) = if let Some(ref existing_merge) = steps.merged_commit {
        let rel = params.merger.verify_merge_on_base(
            &item.artifact_head,
            existing_merge,
            &params.config.base_branch,
        )?;
        (existing_merge.clone(), rel)
    } else {
        let pr_status = params.merger.inspect_pr_head_and_checks(item.pr_number)?;
        if pr_status.head != item.artifact_head {
            // Post-accepted head change (e.g., rebase or ontology edit):
            // NEVER call retire; call invalidate_acceptance_and_requeue keeping task_open = 1!
            let inv_op = format!(
                "int-inv-{}",
                &sha256_hex(
                    format!(
                        "{}:{}:{}:{}",
                        item.task_id, item.handoff_operation_id, item.artifact_head, pr_status.head
                    )
                    .as_bytes()
                )[..24]
            );
            let inv_body = json!({
                "handoff_operation_id": item.handoff_operation_id,
                "operation_id": inv_op,
                "artifact_head": item.artifact_head,
                "observed_head": pr_status.head,
                "evidence": format!(
                    "PR #{} head moved from {} to {} after acceptance; requeuing for fresh review",
                    item.pr_number, item.artifact_head, pr_status.head
                ),
            });
            params
                .server
                .invalidate_acceptance(&item.task_id, &inv_body)?;
            let receipt = params.server.inspect_receipt(&item.task_id, &inv_op)?;
            if receipt["state"] != "requeued"
                || receipt["requeue_reason"] != "acceptance_invalidated"
                || !receipt["reviewer"].is_string()
            {
                let _ = params
                    .store
                    .record_failure(&key, "receipt_mismatch", params.now_secs);
                return Err(CiOpsError::new(
                    "receipt_mismatch",
                    "invalidate-acceptance receipt failed verification",
                ));
            }
            params.store.complete(
                &key,
                "acceptance_invalidated",
                None,
                "Invalidated acceptance after PR head moved",
                params.now_secs,
            )?;
            return Ok(IntegratorOutcome::AcceptanceInvalidated {
                task_id: item.task_id.clone(),
                handoff_operation_id: item.handoff_operation_id.clone(),
                invalidation_operation_id: inv_op,
                accepted_head: item.artifact_head.clone(),
                observed_head: pr_status.head,
                requeue_reason: "acceptance_invalidated".to_owned(),
            });
        }
        if pr_status.required_checks.is_empty() || pr_status.state != CiCheckState::Passed {
            // Release reservation without consuming a retry on transient CI wait.
            let _ = params.store.release_in_flight(&key, params.now_secs);
            return Ok(IntegratorOutcome::BlockedOnCi {
                pr_number: item.pr_number,
                head: pr_status.head,
                state: pr_status.state,
                failed_checks: pr_status.failed_checks,
            });
        }
        let merged = params.merger.merge_head_conditional(
            item.pr_number,
            &item.artifact_head,
            &params.config.merge_strategy,
        )?;
        // Persist merge_commit immediately so a crash after merge never re-merges.
        steps.merged_commit = Some(merged.clone());
        params.store.save_steps(&key, &steps, params.now_secs)?;
        let rel = params.merger.verify_merge_on_base(
            &item.artifact_head,
            &merged,
            &params.config.base_branch,
        )?;
        (merged, rel)
    };

    // Post-merge Dev ontology batch publication.
    let mut ont_published = steps.ontology_published;
    if params.config.publish_ontology_on_merge && !ont_published {
        let _ = params.ontology.publish_post_merge(&merge_commit)?;
        ont_published = true;
        steps.ontology_published = true;
        params.store.save_steps(&key, &steps, params.now_secs)?;
    }

    // Idempotent closeout with deterministic operation_id and signed receipt readback.
    let closeout_op = steps.closeout_operation_id.clone().unwrap_or_else(|| {
        format!(
            "int-cls-{}",
            &sha256_hex(
                format!(
                    "{}:{}:{}:{}:{}",
                    item.task_id,
                    item.handoff_operation_id,
                    item.revision,
                    item.artifact_head,
                    merge_commit
                )
                .as_bytes()
            )[..24]
        )
    });
    if steps.closeout_operation_id.is_none() {
        steps.closeout_operation_id = Some(closeout_op.clone());
        params.store.save_steps(&key, &steps, params.now_secs)?;
    }
    let closeout_evidence = format!(
        "Detached-Review Integrator verified {} at {} ({landing_relation}) on {}",
        item.artifact_head, merge_commit, params.config.base_branch
    );
    if state != "completed" {
        let closeout_body = json!({
            "handoff_operation_id": item.handoff_operation_id,
            "operation_id": closeout_op,
            "artifact_head": item.artifact_head,
            "merge_commit": merge_commit,
            "evidence": closeout_evidence,
        });
        params.server.closeout(&item.task_id, &closeout_body)?;
    }
    let receipt = params.server.inspect_receipt(&item.task_id, &closeout_op)?;
    if receipt["task_id"] != item.task_id
        || receipt["handoff_operation_id"] != item.handoff_operation_id
        || receipt["revision"] != item.revision
        || receipt["artifact_head"] != item.artifact_head
        || receipt["merge_commit"] != merge_commit
        || receipt["state"] != "completed"
    {
        let _ = params
            .store
            .record_failure(&key, "receipt_mismatch", params.now_secs);
        return Err(CiOpsError::new(
            "receipt_mismatch",
            "closeout receipt failed exact field verification",
        ));
    }

    // Verify downstream dependent ticket unlocks.
    let unlocked = verify_dependents_unlocked(params.server, &item.task_id)?;

    // Revoke builder signer and clean up slot worktree/credentials.
    let mut builder_revoked = steps.revocation_recorded;
    if params.config.revoke_builder_on_closeout && !builder_revoked {
        let _ = params.cleanup.revoke_builder_signer(&owner_hex)?;
        builder_revoked = true;
        steps.revocation_recorded = true;
        params.store.save_steps(&key, &steps, params.now_secs)?;
    }
    let mut worktree_cleaned = steps.cleanup_recorded;
    if !worktree_cleaned {
        let _ = params.cleanup.cleanup_slot_worktree_and_credentials(
            item.slot_worktree.as_deref(),
            item.credential_dir.as_deref(),
        )?;
        worktree_cleaned = true;
        steps.cleanup_recorded = true;
        params.store.save_steps(&key, &steps, params.now_secs)?;
    }

    params.store.complete(
        &key,
        "closed_out",
        Some(merge_commit.clone()),
        &closeout_evidence,
        params.now_secs,
    )?;

    Ok(IntegratorOutcome::ClosedOut {
        task_id: item.task_id.clone(),
        handoff_operation_id: item.handoff_operation_id.clone(),
        closeout_operation_id: closeout_op,
        artifact_head: item.artifact_head.clone(),
        merge_commit,
        landing_relation,
        ontology_published: ont_published,
        unlocked_dependents: unlocked,
        builder_revoked,
        worktree_cleaned,
    })
}
