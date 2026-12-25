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

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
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
    pub pre_merge_base_tip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_commit: Option<String>,
    #[serde(default)]
    pub merge_recorded: bool,
    #[serde(default)]
    pub ontology_published: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closeout_operation_id: Option<String>,
    #[serde(default)]
    pub closed_out: bool,
    #[serde(default)]
    pub disposition_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition_operation_id: Option<String>,
    #[serde(default)]
    pub revocation_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_handoff_operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_handoff: Option<RevocationHandoff>,
    #[serde(default)]
    pub revocation_recorded: bool,
    #[serde(default)]
    pub cleaned_up: bool,
    #[serde(default)]
    pub cleanup_recorded: bool,
}

/// Structured revocation handoff emitted for the builder's original issuer
/// (`AAF-05` Fleet Orchestrator) under strict issuer-custody (`B1` Option A).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationHandoff {
    pub builder_pubkey: String,
    pub task_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closeout_merge_commit: Option<String>,
    pub handoff_operation_id: String,
}

/// Merge broker confirmation used to verify squash merges onto a moved base (`B3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeBrokerStatus {
    pub merged: bool,
    pub head_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit: Option<String>,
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
        revocation_handoff: Option<RevocationHandoff>,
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
    fn complete_with_handoff(
        &mut self,
        key: &IntegratorKey,
        action: &str,
        merge_commit: Option<String>,
        _revocation_handoff: Option<RevocationHandoff>,
        summary: &str,
        now_secs: u64,
    ) -> CiResult<()> {
        self.complete(key, action, merge_commit, summary, now_secs)
    }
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
    fn fetch_base(&mut self, _base_branch: &str) -> CiResult<()> {
        Ok(())
    }
    fn fetch_commit(&mut self, _base_branch: &str, _commit: &str) -> CiResult<()> {
        Ok(())
    }
    fn resolve_base_tip(&self, _base_branch: &str) -> CiResult<Option<String>> {
        Ok(None)
    }
    fn inspect_pr_head_and_checks(&self, pr_number: u32) -> CiResult<CiStatusReport>;
    fn inspect_pr_changed_files(&self, _pr_number: u32) -> CiResult<Vec<String>> {
        Err(CiOpsError::new(
            "changed_files_unavailable",
            "merge client does not implement PR changed-file inspection",
        ))
    }
    fn inspect_merge_status(&self, _pr_number: u32) -> CiResult<Option<MergeBrokerStatus>> {
        Ok(None)
    }
    fn merge_head_conditional(
        &mut self,
        pr_number: u32,
        match_head_commit: &str,
        strategy: &str,
    ) -> CiResult<String>;
    fn merge_head_conditional_with_status(
        &mut self,
        pr_number: u32,
        match_head_commit: &str,
        strategy: &str,
    ) -> CiResult<(String, Option<MergeBrokerStatus>)> {
        let mc = self.merge_head_conditional(pr_number, match_head_commit, strategy)?;
        Ok((mc, None))
    }
    fn verify_merge_on_base(
        &self,
        artifact_head: &str,
        merge_commit: &str,
        base_branch: &str,
    ) -> CiResult<String>;
    fn verify_merge_on_base_with_broker(
        &self,
        artifact_head: &str,
        merge_commit: &str,
        base_branch: &str,
        _broker: Option<&MergeBrokerStatus>,
        _pre_merge_base_tip: Option<&str>,
    ) -> CiResult<String> {
        self.verify_merge_on_base(artifact_head, merge_commit, base_branch)
    }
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

/// Validate that `base_branch` carries an explicit remote prefix (e.g. `origin/main`
/// or `refs/remotes/origin/main`), rejecting bare branch names like `"main"` before merge (`R10`).
pub fn validate_remote_base_branch(base_branch: &str) -> CiResult<(&str, &str)> {
    if !is_valid_git_ref(base_branch) {
        return Err(CiOpsError::new(
            "invalid_config",
            "base_branch must be a safe git ref",
        ));
    }
    let pair = if let Some(rest) = base_branch.strip_prefix("refs/remotes/") {
        rest.split_once('/')
    } else {
        base_branch.split_once('/')
    };
    let Some((remote, branch)) = pair else {
        return Err(CiOpsError::new(
            "invalid_config",
            "base_branch must include an explicit remote prefix (e.g. 'origin/main')",
        ));
    };
    if remote.is_empty() || branch.is_empty() {
        return Err(CiOpsError::new(
            "invalid_config",
            "base_branch remote and branch segments must be non-empty",
        ));
    }
    Ok((remote, branch))
}

impl LocalReadOnlyGitVerifier {
    fn git_raw(&self, args: &[&str], stdin: Option<&[u8]>, max_bytes: usize) -> CiResult<Vec<u8>> {
        let mut env = BTreeMap::new();
        // R12: preserve SSH_AUTH_SOCK so agent-only SSH fetches succeed.
        for key in ["PATH", "HOME", "USER", "LANG", "SSH_AUTH_SOCK"] {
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
            stdin,
            timeout: Duration::from_secs(30),
            cancel_grace: Duration::ZERO,
            max_output_bytes: max_bytes,
        };
        let out = run_with_deadline("git", &owned, &opts, None)?;
        if out.timed_out || out.cancelled || out.status != 0 {
            return Err(CiOpsError::new(
                "landing_verification_failed",
                format!("git {} failed during landing verification", args.join(" ")),
            ));
        }
        Ok(out.stdout)
    }

    fn git(&self, args: &[&str]) -> CiResult<String> {
        let bytes = self.git_raw(args, None, 64 * 1024)?;
        Ok(String::from_utf8_lossy(&bytes).trim().to_owned())
    }

    pub fn resolve_base_tip(&self, base_branch: &str) -> CiResult<String> {
        self.git(&[
            "rev-parse",
            "--verify",
            &format!("{base_branch}^{{commit}}"),
        ])
    }

    pub fn fetch_base(&self, base_branch: &str) -> CiResult<()> {
        let (remote, branch) = validate_remote_base_branch(base_branch)?;
        let refspec = format!("refs/heads/{branch}:refs/remotes/{remote}/{branch}");
        self.git(&["fetch", "--no-tags", "--", remote, &refspec])?;
        Ok(())
    }

    /// Ensure exact `commit` exists in the local Git object database, fetching it
    /// from the base branch's remote if absent (`N1`). Fails closed if unavailable.
    pub fn fetch_commit(&self, base_branch: &str, commit: &str) -> CiResult<()> {
        if !is_sha1_hex(commit) {
            return Err(CiOpsError::new(
                "invalid_commit",
                "commit must be a full 40-hex SHA",
            ));
        }
        if self
            .git(&["cat-file", "-e", &format!("{commit}^{{commit}}")])
            .is_ok()
        {
            return Ok(());
        }
        let (remote, _branch) = validate_remote_base_branch(base_branch)?;
        self.git(&["fetch", "--no-tags", "--", remote, commit])?;
        self.git(&["cat-file", "-e", &format!("{commit}^{{commit}}")])?;
        Ok(())
    }

    pub fn verify_landing(
        &self,
        artifact_head: &str,
        merge_commit: &str,
        base_branch: &str,
    ) -> CiResult<String> {
        self.verify_landing_with_broker_and_pre_base(
            artifact_head,
            merge_commit,
            base_branch,
            None,
            None,
        )
    }

    pub fn verify_landing_with_broker(
        &self,
        artifact_head: &str,
        merge_commit: &str,
        base_branch: &str,
        broker: Option<&MergeBrokerStatus>,
    ) -> CiResult<String> {
        self.verify_landing_with_broker_and_pre_base(
            artifact_head,
            merge_commit,
            base_branch,
            broker,
            None,
        )
    }

    pub fn verify_landing_with_broker_and_pre_base(
        &self,
        artifact_head: &str,
        merge_commit: &str,
        base_branch: &str,
        broker: Option<&MergeBrokerStatus>,
        _pre_merge_base_tip: Option<&str>,
    ) -> CiResult<String> {
        if !is_sha1_hex(artifact_head) || !is_sha1_hex(merge_commit) {
            return Err(CiOpsError::new(
                "invalid_commit",
                "artifact_head and merge_commit must be full 40-hex SHAs",
            ));
        }
        let base_tip = self.resolve_base_tip(base_branch)?;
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
        // N1: Ensure artifact_head is available locally so every landing check can inspect it.
        self.fetch_commit(base_branch, artifact_head)?;
        let art_tree = self.git(&[
            "rev-parse",
            "--verify",
            &format!("{artifact_head}^{{tree}}"),
        ])?;
        let mrg_tree = self.git(&["rev-parse", "--verify", &format!("{merge_commit}^{{tree}}")])?;
        let parents_line = self.git(&["rev-list", "--parents", "-n", "1", merge_commit])?;
        let parents: Vec<&str> = parents_line.split_whitespace().skip(1).collect();

        // S2 / S3: For 2-parent merge commits, verify exact tree equivalence with
        // `git -c merge.renames=true -c merge.directoryRenames=false merge-tree --write-tree <p1> <artifact_head>`
        // BEFORE any `is_ancestor` fast path so a tampered 2-parent merge commit (with
        // dedented code or extra files) is ALWAYS rejected!
        if parents.len() == 2 && parents[1] == artifact_head {
            let merged_tree = self.git(&[
                "-c",
                "merge.renames=true",
                "-c",
                "merge.directoryRenames=false",
                "merge-tree",
                "--write-tree",
                parents[0],
                artifact_head,
            ])?;
            if merged_tree != mrg_tree {
                return Err(CiOpsError::new(
                    "landing_verification_failed",
                    "tampered 2-parent merge commit tree does not match clean merge-tree output",
                ));
            }
            return Ok("merge parent".to_owned());
        }

        // Exact tree equality (squash merge onto unmoved base / exact fast-forward).
        // N4: Do not blindly accept arbitrary descendant commits on top of artifact_head
        // without broker confirmation + deterministic `merge-tree --write-tree` verification.
        if art_tree == mrg_tree {
            return Ok("identical tree".to_owned());
        }
        // N1 / S3: For a moved-base squash commit (or non-matching merge), require exact
        // broker confirmation AND exact tree equivalence via deterministic `merge-tree`.
        if let Some(status) = broker
            && status.merged
            && status.head_sha == artifact_head
            && status.merge_commit.as_deref() == Some(merge_commit)
        {
            if parents.is_empty() {
                return Err(CiOpsError::new(
                    "landing_verification_failed",
                    "root commit without first parent cannot be verified as a squash merge",
                ));
            }
            let first_parent = parents[0];
            let merged_tree = self.git(&[
                "-c",
                "merge.renames=true",
                "-c",
                "merge.directoryRenames=false",
                "merge-tree",
                "--write-tree",
                first_parent,
                artifact_head,
            ])?;
            if merged_tree != mrg_tree {
                return Err(CiOpsError::new(
                    "landing_verification_failed",
                    "git merge-tree --write-tree does not match landed merge_commit tree",
                ));
            }
            return Ok("verified squash merge".to_owned());
        }
        Err(CiOpsError::new(
            "landing_verification_failed",
            "artifact_head is neither an ancestor of, tree-identical to, nor merge-tree-verified squash merge at merge_commit",
        ))
    }
}

pub type RevokeFn = Box<dyn FnMut(&str) -> CiResult<Value>>;

const SLOT_MARKER_FILES: &[&str] = &["identity.json", "receipt.json", ".tix-slot-marker"];

/// Validate an explicit `cleanup_root` (`B9`, `R9`, `R15`):
/// non-empty, real non-symlink directory, not `/`, and neither equal to nor an
/// ancestor of `repo_root` or `$HOME`.
pub fn validate_cleanup_root(cleanup_root: Option<&Path>, repo_root: &Path) -> CiResult<PathBuf> {
    let root = cleanup_root.ok_or_else(|| {
        CiOpsError::new(
            "cleanup_refused",
            "explicit --cleanup-root is required before removing slot_worktree or credential_dir",
        )
    })?;
    if root.as_os_str().is_empty() {
        return Err(CiOpsError::new(
            "cleanup_refused",
            "cleanup_root must not be empty",
        ));
    }
    let root_meta = fs::symlink_metadata(root).map_err(|_| {
        CiOpsError::new(
            "cleanup_refused",
            "cleanup_root does not exist or cannot be inspected",
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(CiOpsError::new(
            "cleanup_refused",
            "cleanup_root must be a real directory, not a symlink",
        ));
    }
    let root_canon = root
        .canonicalize()
        .map_err(|_| CiOpsError::new("cleanup_refused", "cannot canonicalize cleanup_root"))?;
    if root_canon == Path::new("/") {
        return Err(CiOpsError::new(
            "cleanup_refused",
            "cleanup_root must not be '/'",
        ));
    }
    if let Ok(repo_canon) = repo_root.canonicalize()
        && (root_canon == repo_canon || repo_canon.starts_with(&root_canon))
    {
        return Err(CiOpsError::new(
            "cleanup_refused",
            "cleanup_root must not equal or be an ancestor of repo_root",
        ));
    }
    if let Ok(home_str) = std::env::var("HOME")
        && !home_str.is_empty()
        && let Ok(home_canon) = PathBuf::from(home_str).canonicalize()
        && (root_canon == home_canon || home_canon.starts_with(&root_canon))
    {
        return Err(CiOpsError::new(
            "cleanup_refused",
            "cleanup_root must not equal or be an ancestor of $HOME",
        ));
    }
    Ok(root_canon)
}

fn validate_contained_target(
    target: &Path,
    cleanup_root: Option<&Path>,
    repo_root: &Path,
    label: &str,
) -> CiResult<Option<(PathBuf, fs::Metadata)>> {
    let meta = match fs::symlink_metadata(target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(CiOpsError::new(
                "cleanup_refused",
                format!("cannot inspect {label} metadata"),
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CiOpsError::new(
            "cleanup_refused",
            format!("{label} must be a real directory, not a symlink"),
        ));
    }
    let root_canon = validate_cleanup_root(cleanup_root, repo_root)?;
    let canon = target
        .canonicalize()
        .map_err(|_| CiOpsError::new("cleanup_refused", format!("cannot canonicalize {label}")))?;
    if canon == root_canon || !canon.starts_with(&root_canon) {
        return Err(CiOpsError::new(
            "cleanup_refused",
            format!("{label} must be strictly contained inside cleanup_root"),
        ));
    }
    Ok(Some((canon, meta)))
}

/// Strictly validate and remove an ephemeral slot credential directory (`B9`, `R9`).
/// Requires an explicit `cleanup_root` (not `/`, not equal to or an ancestor of
/// `repo_root` or `$HOME`), rejects symlinks, verifies current-user ownership and
/// `0700` mode, enforces strict canonical containment inside `cleanup_root`, and
/// requires a known slot marker file directly inside the directory before calling
/// `remove_dir_all`.
pub fn remove_ephemeral_credential_dir(
    cd: &Path,
    cleanup_root: Option<&Path>,
    repo_root: &Path,
) -> CiResult<bool> {
    let Some((cd_canon, cd_meta)) =
        validate_contained_target(cd, cleanup_root, repo_root, "credential_dir")?
    else {
        return Ok(false);
    };
    #[cfg(unix)]
    {
        let current_uid = unsafe { libc::geteuid() };
        if cd_meta.uid() != current_uid {
            return Err(CiOpsError::new(
                "cleanup_refused",
                "credential_dir must be owned by the current user",
            ));
        }
        if cd_meta.mode() & 0o7777 != 0o700 {
            return Err(CiOpsError::new(
                "cleanup_refused",
                "credential_dir must have mode 0700",
            ));
        }
    }
    let has_marker = SLOT_MARKER_FILES.iter().any(|name| {
        let p = cd_canon.join(name);
        fs::symlink_metadata(&p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
    });
    if !has_marker {
        return Err(CiOpsError::new(
            "cleanup_refused",
            "credential_dir is missing required slot marker file (identity.json, receipt.json, or .tix-slot-marker)",
        ));
    }
    fs::remove_dir_all(&cd_canon).map_err(|_| {
        CiOpsError::new(
            "cleanup_failed",
            "failed to remove ephemeral credential dir",
        )
    })?;
    Ok(true)
}

/// Real local slot worktree & ephemeral credential directory cleanup helper.
/// Refuses to remove dirty worktrees (preserving uncommitted changes) and
/// enforces strict containment on `credential_dir` cleanup (`B9`).
pub struct LocalSlotCleanupClient {
    pub repo_root: PathBuf,
    pub cleanup_root: Option<PathBuf>,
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
            && let Some((wt_canon, _wt_meta)) = validate_contained_target(
                wt,
                self.cleanup_root.as_deref(),
                &self.repo_root,
                "slot_worktree",
            )?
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
                cwd: Some(&wt_canon),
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
                wt_canon.to_string_lossy().into_owned(),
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
            && remove_ephemeral_credential_dir(cd, self.cleanup_root.as_deref(), &self.repo_root)?
        {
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revocation_handoff: Option<RevocationHandoff>,
    },
    ClosedOut {
        task_id: String,
        handoff_operation_id: String,
        closeout_operation_id: String,
        artifact_head: String,
        merge_commit: String,
        landing_relation: String,
        ontology_published: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ontology_publish_error: Option<String>,
        unlocked_dependents: Vec<String>,
        builder_revoked: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revocation_handoff: Option<RevocationHandoff>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revocation_handoff: Option<RevocationHandoff>,
        worktree_cleaned: bool,
    },
    ReleaseNotesMerged {
        pr_number: u32,
        merge_commit: String,
        ontology_published: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ontology_publish_error: Option<String>,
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
    /// When `false` (default, B1 Option A), emit a durable `RevocationHandoff`
    /// for the builder's original issuer instead of calling `tix subagent revoke`.
    /// When `true` (`--execute-revoke`), invoke direct revocation under the issuer identity.
    pub execute_direct_revoke: bool,
    /// Trusted reviewer pubkey sourced from `--enrollment` (mandatory for release-notes flow, B5).
    pub trusted_reviewer_pubkey: Option<&'a str>,
    /// Optional trusted release-agent pubkey sourced from `--enrollment` (B5).
    pub trusted_release_agent_pubkey: Option<&'a str>,
    /// Optional cancellation callback wired to `SignalCancelGuard` (S3).
    pub cancelled: Option<&'a mut dyn FnMut() -> bool>,
}

/// Strict validator matching `^releases/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\.md$` (`B5`).
/// Rejects path traversal (`..`), empty segments, absolute paths, and extra directories.
pub fn is_valid_release_notes_path(path: &str) -> bool {
    if path.contains("..") || path.contains('\\') {
        return false;
    }
    let Some(rest) = path.strip_prefix("releases/v") else {
        return false;
    };
    let Some(ver) = rest.strip_suffix(".md") else {
        return false;
    };
    if ver.contains('/') {
        return false;
    }
    let (core, pre) = match ver.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (ver, None),
    };
    let mut parts = core.split('.');
    let Some(maj) = parts.next() else {
        return false;
    };
    let Some(min) = parts.next() else {
        return false;
    };
    let Some(pat) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !is_digits(maj) || !is_digits(min) || !is_digits(pat) {
        return false;
    }
    if let Some(p) = pre
        && (p.is_empty()
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return false;
    }
    true
}

fn check_cancelled(cancelled: &mut Option<&mut dyn FnMut() -> bool>, stage: &str) -> CiResult<()> {
    if let Some(cb) = cancelled.as_mut()
        && cb()
    {
        return Err(CiOpsError::new(
            "cancelled",
            format!("integrator tick cancelled before {stage}"),
        ));
    }
    Ok(())
}

/// Reusable delivery-prep bridge invoking AAF-02's `run_approved_delivery_prep` (`S5`).
#[allow(clippy::too_many_arguments)]
pub fn prepare_approved_delivery_for_integrator(
    ctx: &crate::review_fix::ReviewFixContext,
    item: &crate::review_fix::ReviewFixWorkItem,
    verdict_sha: &str,
    attempt: u32,
    key: &crate::review_fix::RetryAttemptKey,
    wt_mgr: &dyn crate::review_fix::WorktreeManager,
    ontology: &dyn crate::review_fix::OntologyReconciler,
    verifier: &dyn crate::review_fix::VerificationRunner,
    broker: &dyn crate::review_fix::PrBrokerClient,
    handoff: &dyn crate::review_fix::ReviewHandoffClient,
    retries: &dyn crate::review_fix::RetryStateStore,
    cancelled: &mut dyn FnMut() -> bool,
) -> CiResult<crate::review_fix::ReviewFixOutcome> {
    crate::review_fix::run_approved_delivery_prep(
        ctx,
        item,
        verdict_sha,
        attempt,
        key,
        wt_mgr,
        ontology,
        verifier,
        broker,
        handoff,
        retries,
        cancelled,
    )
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
    let rows = server.inspect_dependents(task_id)?;
    let mut candidates = std::collections::BTreeSet::new();
    for row in rows {
        // Real `POST /graph/dependencies` row schema (`B7`, `N3`):
        // fail closeout ONLY when a `depends_on` edge whose `producer.id == task_id`
        // remains `blocking == true`.
        if let Some(kind) = row.get("kind").and_then(Value::as_str) {
            if kind != "depends_on" {
                continue;
            }
            let producer_id = row
                .get("producer")
                .and_then(|p| p.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if producer_id != task_id {
                continue;
            }
            let consumer_id = row
                .get("consumer")
                .and_then(|c| c.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if consumer_id.is_empty() {
                continue;
            }
            if row
                .get("blocking")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                return Err(CiOpsError::new(
                    "downstream_still_blocked",
                    format!(
                        "dependent ticket '{consumer_id}' remains blocked by completed task '{task_id}'"
                    ),
                ));
            }
            candidates.insert(consumer_id);
        } else {
            return Err(CiOpsError::new(
                "invalid_graph_response",
                "dependency row missing POST /graph/dependencies 'kind' field",
            ));
        }
    }
    // N3: Because real `POST /graph/dependencies` downstream depth=1 only returns
    // edges whose producer is `task_id`, query each candidate's real `dependency_blocked`
    // flag via `inspect_task_status` so dependents still blocked by another open task
    // are excluded from `unlocked_dependents` (fail closed on errors or missing field).
    let mut unlocked = Vec::new();
    for dep_id in candidates {
        let status = server.inspect_task_status(&dep_id)?;
        let dep_blocked = status
            .get("dependency_blocked")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                CiOpsError::new(
                    "invalid_status_response",
                    format!(
                        "task status for '{dep_id}' missing boolean 'dependency_blocked' field"
                    ),
                )
            })?;
        if !dep_blocked {
            unlocked.push(dep_id);
        }
    }
    Ok(unlocked)
}

#[allow(clippy::too_many_arguments)]
fn handle_builder_revocation(
    config: &ResolvedDetachedIntegratorConfig,
    execute_direct_revoke: bool,
    owner_hex: &str,
    task_id: &str,
    handoff_op: &str,
    merge_commit: Option<&str>,
    key: &IntegratorKey,
    steps: &mut IntegratorStepState,
    store: &mut dyn IntegratorStateStore,
    cleanup: &mut dyn IntegratorCleanupClient,
    now_secs: u64,
) -> CiResult<(bool, Option<RevocationHandoff>)> {
    if !config.revoke_builder_on_closeout {
        return Ok((false, None));
    }
    if execute_direct_revoke {
        let mut revoked = steps.revocation_recorded;
        if !revoked {
            let _ = cleanup.revoke_builder_signer(owner_hex)?;
            revoked = true;
            steps.revocation_recorded = true;
            store.save_steps(key, steps, now_secs)?;
        }
        return Ok((revoked, None));
    }
    // B1 Option A / R8: keep strict issuer custody; persist durable revocation_requested
    // checkpoint WITH full RevocationHandoff payload for AAF-05 original issuer.
    let handoff = steps.revocation_handoff.clone().unwrap_or_else(|| {
        let handoff_id = steps
            .revocation_handoff_operation_id
            .clone()
            .unwrap_or_else(|| {
                format!(
                    "rev-hnd-{}",
                    &sha256_hex(format!("{task_id}:{handoff_op}:{owner_hex}").as_bytes())[..24]
                )
            });
        RevocationHandoff {
            builder_pubkey: owner_hex.to_owned(),
            task_id: task_id.to_owned(),
            closeout_merge_commit: merge_commit.map(str::to_owned),
            handoff_operation_id: handoff_id,
        }
    });
    if !steps.revocation_requested
        || steps.revocation_handoff_operation_id.is_none()
        || steps.revocation_handoff.is_none()
    {
        steps.revocation_requested = true;
        steps.revocation_handoff_operation_id = Some(handoff.handoff_operation_id.clone());
        steps.revocation_handoff = Some(handoff.clone());
        store.save_steps(key, steps, now_secs)?;
    }
    Ok((false, Some(handoff)))
}

fn check_ontology_published(ont_val: &Value) -> bool {
    ont_val.get("reason").and_then(Value::as_str) == Some("published")
}

/// Execute one deterministic, crash-safe Detached-Review Integrator tick.
pub fn run_detached_integrator_tick(
    mut params: IntegratorTickParams<'_>,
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
    // R10 / N5: Require an explicit remote-prefixed base_branch (reject bare "main"
    // AND 40-hex SHAs, which never advance) BEFORE reserving or merging.
    let _ = validate_remote_base_branch(&params.config.base_branch)?;

    let key = IntegratorKey {
        task_id: item.task_id.clone(),
        handoff_operation_id: item.handoff_operation_id.clone(),
        artifact_head: item.artifact_head.clone(),
        revision: item.revision,
    };

    // Flow 4: Hardened releases/vX.Y.Z.md PR integration item (Check::PrReview, B5).
    if let Some(ref rel_path) = item.release_notes_path {
        if !is_valid_release_notes_path(rel_path) {
            return Err(CiOpsError::new(
                "invalid_release_notes_path",
                "release_notes_path must strictly match ^releases/v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?\\.md$",
            ));
        }
        // B5: reviewer pubkey MUST come from trusted --enrollment, NEVER from the work item alone.
        let trusted_reviewer = params.trusted_reviewer_pubkey.ok_or_else(|| {
            CiOpsError::new(
                "missing_enrollment_reviewer",
                "release-notes merge requires trusted reviewer pubkey from --enrollment",
            )
        })?;
        let trusted_rev_bytes = decode_canonical_bip340_pubkey(trusted_reviewer).map_err(|_| {
            CiOpsError::new(
                "invalid_pubkey",
                "trusted enrollment reviewer pubkey invalid",
            )
        })?;
        if let Some(ref item_rev) = item.reviewer_pubkey {
            let item_rev_bytes = decode_canonical_bip340_pubkey(item_rev).map_err(|_| {
                CiOpsError::new("invalid_pubkey", "work item reviewer_pubkey invalid")
            })?;
            if item_rev_bytes != trusted_rev_bytes {
                return Err(CiOpsError::new(
                    "reviewer_enrollment_mismatch",
                    "work item reviewer_pubkey does not match trusted enrollment reviewer",
                ));
            }
        }
        let release_agent = item
            .release_agent_pubkey
            .as_deref()
            .or(params.trusted_release_agent_pubkey)
            .ok_or_else(|| CiOpsError::new("missing_pubkey", "release_agent_pubkey required"))?;
        if let Some(trusted_ra) = params.trusted_release_agent_pubkey {
            let ra_bytes = decode_canonical_bip340_pubkey(release_agent)
                .map_err(|_| CiOpsError::new("invalid_pubkey", "release_agent_pubkey invalid"))?;
            let trusted_ra_bytes = decode_canonical_bip340_pubkey(trusted_ra).map_err(|_| {
                CiOpsError::new("invalid_pubkey", "trusted release_agent pubkey invalid")
            })?;
            if ra_bytes != trusted_ra_bytes {
                return Err(CiOpsError::new(
                    "release_agent_enrollment_mismatch",
                    "release_agent_pubkey does not match trusted enrollment",
                ));
            }
        }
        let (_ra, rev_bytes, _int) = verify_three_party_separation(
            release_agent,
            trusted_reviewer,
            params.integrator_pubkey,
        )?;
        let rev_hex = hex::encode(rev_bytes);

        let (attempt, mut steps) = match params.store.reserve(&key, params.now_secs)? {
            IntegratorReservation::AlreadyCompleted {
                attempt,
                action,
                merge_commit,
                revocation_handoff,
            } => {
                return Ok(IntegratorOutcome::Replayed {
                    attempt,
                    previous_action: action,
                    merge_commit,
                    revocation_handoff,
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

        let mut released = false;
        let res: CiResult<IntegratorOutcome> = (|| {
            verify_approved_review_envelope(
                &item.signed_review_envelope,
                &rev_hex,
                item,
                &item.task_id,
            )?;
            // B5: Verify EVERY changed file in the PR strictly matches the release-notes regex.
            let changed_files = params.merger.inspect_pr_changed_files(item.pr_number)?;
            if changed_files.is_empty() {
                return Err(CiOpsError::new(
                    "invalid_release_notes_pr",
                    "release-notes PR reports no changed files",
                ));
            }
            if !changed_files.iter().any(|f| f == rel_path) {
                return Err(CiOpsError::new(
                    "invalid_release_notes_pr",
                    "release-notes PR changed files do not contain declared release_notes_path",
                ));
            }
            for path in &changed_files {
                if !is_valid_release_notes_path(path) {
                    return Err(CiOpsError::new(
                        "invalid_release_notes_pr",
                        format!("release-notes PR contains non-release-notes file '{path}'"),
                    ));
                }
            }
            let merge_commit = if let Some(ref existing) = steps.merged_commit {
                params.merger.fetch_base(&params.config.base_branch)?;
                params
                    .merger
                    .fetch_commit(&params.config.base_branch, &item.artifact_head)?;
                let broker_status = params.merger.inspect_merge_status(item.pr_number)?;
                let _ = params.merger.verify_merge_on_base_with_broker(
                    &item.artifact_head,
                    existing,
                    &params.config.base_branch,
                    broker_status.as_ref(),
                    steps.pre_merge_base_tip.as_deref(),
                )?;
                existing.clone()
            } else {
                params.merger.fetch_base(&params.config.base_branch)?;
                if steps.pre_merge_base_tip.is_none()
                    && let Some(tip) = params.merger.resolve_base_tip(&params.config.base_branch)?
                {
                    steps.pre_merge_base_tip = Some(tip);
                    params.store.save_steps(&key, &steps, params.now_secs)?;
                }
                // R2: Check merge status BEFORE calling merge so a lost response never resends HTTP 405.
                if let Some(existing_status) = params.merger.inspect_merge_status(item.pr_number)?
                    && existing_status.merged
                    && existing_status.head_sha == item.artifact_head
                    && let Some(ref mc) = existing_status.merge_commit
                {
                    steps.merged_commit = Some(mc.clone());
                    steps.merge_recorded = true;
                    params.store.save_steps(&key, &steps, params.now_secs)?;
                    params
                        .merger
                        .fetch_commit(&params.config.base_branch, &item.artifact_head)?;
                    let _ = params.merger.verify_merge_on_base_with_broker(
                        &item.artifact_head,
                        mc,
                        &params.config.base_branch,
                        Some(&existing_status),
                        steps.pre_merge_base_tip.as_deref(),
                    )?;
                    mc.clone()
                } else {
                    let pr_status = params.merger.inspect_pr_head_and_checks(item.pr_number)?;
                    if pr_status.head != item.artifact_head {
                        return Err(CiOpsError::new(
                            "stale_pr_head",
                            "release-notes PR head does not match reviewed artifact_head",
                        ));
                    }
                    if pr_status.required_checks.is_empty()
                        || pr_status.state != CiCheckState::Passed
                    {
                        let _ = params.store.release_in_flight(&key, params.now_secs);
                        released = true;
                        return Ok(IntegratorOutcome::BlockedOnCi {
                            pr_number: item.pr_number,
                            head: pr_status.head,
                            state: pr_status.state,
                            failed_checks: pr_status.failed_checks,
                        });
                    }
                    // N2: Release reservation before returning unsupported_merge_strategy so
                    // retries are not burned on a configuration error.
                    if params.config.merge_strategy == "rebase" {
                        let _ = params.store.release_in_flight(&key, params.now_secs);
                        released = true;
                        return Err(CiOpsError::new(
                            "unsupported_merge_strategy",
                            "merge_strategy 'rebase' is not supported for automated landing verification; use 'squash' or 'merge'",
                        ));
                    }
                    // S1: Fetch artifact_head AFTER confirming PR head has not moved.
                    params
                        .merger
                        .fetch_commit(&params.config.base_branch, &item.artifact_head)?;
                    check_cancelled(&mut params.cancelled, "release-notes merge")?;
                    let (merged, broker_status) =
                        params.merger.merge_head_conditional_with_status(
                            item.pr_number,
                            &item.artifact_head,
                            &params.config.merge_strategy,
                        )?;
                    steps.merged_commit = Some(merged.clone());
                    steps.merge_recorded = true;
                    params.store.save_steps(&key, &steps, params.now_secs)?;
                    params.merger.fetch_base(&params.config.base_branch)?;
                    let _ = params.merger.verify_merge_on_base_with_broker(
                        &item.artifact_head,
                        &merged,
                        &params.config.base_branch,
                        broker_status.as_ref(),
                        steps.pre_merge_base_tip.as_deref(),
                    )?;
                    merged
                }
            };
            // R1: Ontology publish errors on release-notes flow are recorded non-fatally.
            let mut ont_published = steps.ontology_published;
            let mut ont_error: Option<String> = None;
            if params.config.publish_ontology_on_merge && !ont_published {
                match params.ontology.publish_post_merge(&merge_commit) {
                    Ok(ont_val) => {
                        if check_ontology_published(&ont_val) {
                            ont_published = true;
                            steps.ontology_published = true;
                            params.store.save_steps(&key, &steps, params.now_secs)?;
                        }
                    }
                    Err(err) => {
                        ont_error = Some(err.to_string());
                    }
                }
            }
            params.store.complete(
                &key,
                "release_notes_merged",
                Some(merge_commit.clone()),
                &format!("Merged release notes PR #{} ({rel_path})", item.pr_number),
                params.now_secs,
            )?;
            Ok(IntegratorOutcome::ReleaseNotesMerged {
                pr_number: item.pr_number,
                merge_commit,
                ontology_published: ont_published,
                ontology_publish_error: ont_error,
            })
        })();
        if let Err(ref err) = res
            && !released
        {
            let _ = params
                .store
                .record_failure(&key, &err.code, params.now_secs);
        }
        return res;
    }

    let (attempt, mut steps) = match params.store.reserve(&key, params.now_secs)? {
        IntegratorReservation::AlreadyCompleted {
            attempt,
            action,
            merge_commit,
            revocation_handoff,
        } => {
            return Ok(IntegratorOutcome::Replayed {
                attempt,
                previous_action: action,
                merge_commit,
                revocation_handoff,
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

    // S4: Wrap entire post-reserve execution so EVERY error calls `record_failure`
    // and never leaves the ledger stranded `in_flight`.
    let mut released_for_ci = false;
    let body_res: CiResult<IntegratorOutcome> = (|| {
        let current = params.server.inspect_detached_review(&item.task_id)?;

        if current["protocol"] != "detached-review-v1" || current["supported"] != true {
            return Err(CiOpsError::new(
                "unsupported_protocol",
                "expected supported detached-review-v1 handoff",
            ));
        }
        if current["handoff_operation_id"] != item.handoff_operation_id
            || current["revision"] != item.revision
        {
            return Err(CiOpsError::new(
                "stale_handoff",
                "detached review handoff_operation_id or revision no longer matches work item",
            ));
        }

        let state = current["state"].as_str().unwrap_or("");

        // Flow 3: Held detached-review resume (when next_owner == integrator).
        if state == "held"
            || (steps
                .disposition_operation_id
                .as_deref()
                .is_some_and(|op| op.starts_with("int-res-"))
                && state == "requeued")
        {
            let resume_op = steps.disposition_operation_id.clone().unwrap_or_else(|| {
                format!(
                    "int-res-{}",
                    &sha256_hex(
                        format!(
                            "{}:{}:{integrator_hex}",
                            item.task_id, item.handoff_operation_id
                        )
                        .as_bytes()
                    )[..24]
                )
            });
            if !steps.disposition_applied {
                if state == "held" {
                    let next_owner = current["next_owner"].as_str().unwrap_or("");
                    let next_bytes = decode_canonical_bip340_pubkey(next_owner).map_err(|_| {
                        CiOpsError::new("invalid_pubkey", "hold next_owner is not a valid pubkey")
                    })?;
                    if next_bytes != integrator_bytes {
                        return Err(CiOpsError::new(
                            "not_hold_owner",
                            "integrator does not match held detached review next_owner",
                        ));
                    }
                    check_cancelled(&mut params.cancelled, "resume")?;
                    steps.disposition_operation_id = Some(resume_op.clone());
                    params.store.save_steps(&key, &steps, params.now_secs)?;
                    let body = json!({
                        "handoff_operation_id": item.handoff_operation_id,
                        "operation_id": resume_op,
                        "evidence": format!("Detached-Review Integrator resumed hold {}", item.handoff_operation_id),
                    });
                    params.server.resume(&item.task_id, &body)?;
                }
                let receipt = params.server.inspect_receipt(&item.task_id, &resume_op)?;
                if receipt["state"] != "requeued" || receipt["requeue_reason"] != "resumed" {
                    return Err(CiOpsError::new(
                        "receipt_mismatch",
                        "resume receipt did not confirm requeued/resumed state",
                    ));
                }
                steps.disposition_applied = true;
                params.store.save_steps(&key, &steps, params.now_secs)?;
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

        // All remaining flows require strict canonical 3-party separation.
        let owner = current["owner"].as_str().unwrap_or("");
        let reviewer = current["reviewer"].as_str().unwrap_or("");
        let (owner_bytes, reviewer_bytes, _) =
            verify_three_party_separation(owner, reviewer, params.integrator_pubkey)?;
        let owner_hex = hex::encode(owner_bytes);
        let reviewer_hex = hex::encode(reviewer_bytes);

        if current["artifact_head"] != item.artifact_head {
            return Err(CiOpsError::new(
                "stale_artifact_head",
                "detached review artifact_head does not match work item",
            ));
        }

        // Flow 3b: Governed terminal retirement (retire) with granular checkpoints (B8).
        if let (Some(binding), Some(auth_op)) = (
            item.retire_binding.as_ref(),
            item.retire_authorization_operation_id.as_deref(),
        ) {
            let retire_op = steps.disposition_operation_id.clone().unwrap_or_else(|| {
                format!(
                    "int-ret-{}",
                    &sha256_hex(
                        format!("{}:{}:{auth_op}", item.task_id, item.handoff_operation_id)
                            .as_bytes()
                    )[..24]
                )
            });
            if !steps.disposition_applied {
                if state != "retired" {
                    if state != "accepted" {
                        return Err(CiOpsError::new(
                            "invalid_state",
                            "governed retire requires accepted detached review state",
                        ));
                    }
                    check_cancelled(&mut params.cancelled, "retire")?;
                    steps.disposition_operation_id = Some(retire_op.clone());
                    params.store.save_steps(&key, &steps, params.now_secs)?;
                    let mut body = binding.clone();
                    body["operation_id"] = json!(retire_op);
                    body["authorization_operation_id"] = json!(auth_op);
                    params.server.retire(&item.task_id, &body)?;
                }
                let receipt = params.server.inspect_receipt(&item.task_id, &retire_op)?;
                if receipt["state"] != "retired"
                    || receipt["authorization"]["operation_id"] != auth_op
                {
                    return Err(CiOpsError::new(
                        "receipt_mismatch",
                        "retire receipt failed verification",
                    ));
                }
                steps.disposition_applied = true;
                steps.disposition_operation_id = Some(retire_op.clone());
                params.store.save_steps(&key, &steps, params.now_secs)?;
            }
            let (builder_revoked, revocation_handoff) = handle_builder_revocation(
                params.config,
                params.execute_direct_revoke,
                &owner_hex,
                &item.task_id,
                &item.handoff_operation_id,
                None,
                &key,
                &mut steps,
                params.store,
                params.cleanup,
                params.now_secs,
            )?;
            let mut worktree_cleaned = steps.cleaned_up || steps.cleanup_recorded;
            if !worktree_cleaned {
                let _ = params.cleanup.cleanup_slot_worktree_and_credentials(
                    item.slot_worktree.as_deref(),
                    item.credential_dir.as_deref(),
                )?;
                worktree_cleaned = true;
                steps.cleaned_up = true;
                steps.cleanup_recorded = true;
                params.store.save_steps(&key, &steps, params.now_secs)?;
            }
            params.store.complete_with_handoff(
                &key,
                "retired",
                None,
                revocation_handoff.clone(),
                "Retired accepted detached handoff",
                params.now_secs,
            )?;
            return Ok(IntegratorOutcome::Retired {
                task_id: item.task_id.clone(),
                handoff_operation_id: item.handoff_operation_id.clone(),
                retire_operation_id: retire_op,
                builder_revoked,
                revocation_handoff,
                worktree_cleaned,
            });
        }

        // B8 recovery for invalidate-acceptance if server already transitioned to `requeued`.
        if state == "requeued"
            && (steps.disposition_applied
                || steps
                    .disposition_operation_id
                    .as_deref()
                    .is_some_and(|op| op.starts_with("int-inv-")))
        {
            let inv_op = steps
                .disposition_operation_id
                .clone()
                .ok_or_else(|| CiOpsError::new("receipt_mismatch", "missing invalidation op id"))?;
            let receipt = params.server.inspect_receipt(&item.task_id, &inv_op)?;
            if receipt["state"] != "requeued"
                || receipt["requeue_reason"] != "acceptance_invalidated"
                || !receipt["reviewer"].is_string()
            {
                return Err(CiOpsError::new(
                    "receipt_mismatch",
                    "invalidate-acceptance receipt failed verification",
                ));
            }
            let observed_head = receipt["observed_head"]
                .as_str()
                .unwrap_or(&item.artifact_head)
                .to_owned();
            steps.disposition_applied = true;
            params.store.save_steps(&key, &steps, params.now_secs)?;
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
                observed_head,
                requeue_reason: "acceptance_invalidated".to_owned(),
            });
        }

        // Flow 1 & 2: Accepted detached-review closeout (or post-accepted head-change invalidation).
        if !matches!(state, "accepted" | "completed") {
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
        )?;

        if state == "accepted" && !steps.closed_out {
            let effective = params.server.inspect_effective_revision(&item.task_id)?;
            if effective["revision"] != item.revision
                || effective["task"]["id"] != item.task_id
                || effective.get("completion").is_none_or(|c| !c.is_null())
            {
                return Err(CiOpsError::new(
                    "stale_revision",
                    "effective work revision changed or task is already completed",
                ));
            }
        }

        // Check PR head & required CI status; fetch before merge and before verify_landing (B2, B3, R2, R3).
        let (merge_commit, landing_relation) = if let Some(ref existing_merge) = steps.merged_commit
        {
            params.merger.fetch_base(&params.config.base_branch)?;
            params
                .merger
                .fetch_commit(&params.config.base_branch, &item.artifact_head)?;
            let broker_status = params.merger.inspect_merge_status(item.pr_number)?;
            let rel = params.merger.verify_merge_on_base_with_broker(
                &item.artifact_head,
                existing_merge,
                &params.config.base_branch,
                broker_status.as_ref(),
                steps.pre_merge_base_tip.as_deref(),
            )?;
            if !steps.merge_recorded {
                steps.merge_recorded = true;
                params.store.save_steps(&key, &steps, params.now_secs)?;
            }
            (existing_merge.clone(), rel)
        } else {
            params.merger.fetch_base(&params.config.base_branch)?;
            if steps.pre_merge_base_tip.is_none()
                && let Some(tip) = params.merger.resolve_base_tip(&params.config.base_branch)?
            {
                steps.pre_merge_base_tip = Some(tip);
                params.store.save_steps(&key, &steps, params.now_secs)?;
            }
            // R2: Check broker merge status BEFORE sending merge so a lost response never resends HTTP 405.
            if let Some(existing_status) = params.merger.inspect_merge_status(item.pr_number)?
                && existing_status.merged
                && existing_status.head_sha == item.artifact_head
                && let Some(ref mc) = existing_status.merge_commit
            {
                steps.merged_commit = Some(mc.clone());
                steps.merge_recorded = true;
                params.store.save_steps(&key, &steps, params.now_secs)?;
                params
                    .merger
                    .fetch_commit(&params.config.base_branch, &item.artifact_head)?;
                let rel = params.merger.verify_merge_on_base_with_broker(
                    &item.artifact_head,
                    mc,
                    &params.config.base_branch,
                    Some(&existing_status),
                    steps.pre_merge_base_tip.as_deref(),
                )?;
                (mc.clone(), rel)
            } else {
                let pr_status = params.merger.inspect_pr_head_and_checks(item.pr_number)?;
                if pr_status.head != item.artifact_head {
                    // Post-accepted head change: NEVER call retire; call invalidate_acceptance_and_requeue.
                    let inv_op = format!(
                        "int-inv-{}",
                        &sha256_hex(
                            format!(
                                "{}:{}:{}:{}",
                                item.task_id,
                                item.handoff_operation_id,
                                item.artifact_head,
                                pr_status.head
                            )
                            .as_bytes()
                        )[..24]
                    );
                    if !steps.disposition_applied {
                        check_cancelled(&mut params.cancelled, "invalidate-acceptance")?;
                        steps.disposition_operation_id = Some(inv_op.clone());
                        params.store.save_steps(&key, &steps, params.now_secs)?;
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
                            return Err(CiOpsError::new(
                                "receipt_mismatch",
                                "invalidate-acceptance receipt failed verification",
                            ));
                        }
                        steps.disposition_applied = true;
                        params.store.save_steps(&key, &steps, params.now_secs)?;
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
                    let _ = params.store.release_in_flight(&key, params.now_secs);
                    released_for_ci = true;
                    return Ok(IntegratorOutcome::BlockedOnCi {
                        pr_number: item.pr_number,
                        head: pr_status.head,
                        state: pr_status.state,
                        failed_checks: pr_status.failed_checks,
                    });
                }
                // N2: Release reservation before returning unsupported_merge_strategy so
                // retries are not burned on a configuration error.
                if params.config.merge_strategy == "rebase" {
                    let _ = params.store.release_in_flight(&key, params.now_secs);
                    released_for_ci = true;
                    return Err(CiOpsError::new(
                        "unsupported_merge_strategy",
                        "merge_strategy 'rebase' is not supported for automated landing verification; use 'squash' or 'merge'",
                    ));
                }
                // S1: Fetch artifact_head AFTER confirming PR head has not moved so a
                // force-pushed/pruned PR head cleanly triggers invalidate_acceptance!
                params
                    .merger
                    .fetch_commit(&params.config.base_branch, &item.artifact_head)?;
                check_cancelled(&mut params.cancelled, "PR merge")?;
                let (merged, broker_status) = params.merger.merge_head_conditional_with_status(
                    item.pr_number,
                    &item.artifact_head,
                    &params.config.merge_strategy,
                )?;
                // Persist merge_commit immediately so a crash after merge never re-merges (S3).
                steps.merged_commit = Some(merged.clone());
                steps.merge_recorded = true;
                params.store.save_steps(&key, &steps, params.now_secs)?;
                // B2: fetch updated origin/<base> before verify_landing!
                params.merger.fetch_base(&params.config.base_branch)?;
                let rel = params.merger.verify_merge_on_base_with_broker(
                    &item.artifact_head,
                    &merged,
                    &params.config.base_branch,
                    broker_status.as_ref(),
                    steps.pre_merge_base_tip.as_deref(),
                )?;
                (merged, rel)
            }
        };

        // S2: Run idempotent closeout + signed receipt readback BEFORE optional ontology
        // publication so another PR landing on origin/main cannot block ticket closeout!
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
        if !steps.closed_out {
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
                return Err(CiOpsError::new(
                    "receipt_mismatch",
                    "closeout receipt failed exact field verification",
                ));
            }
            steps.closed_out = true;
            params.store.save_steps(&key, &steps, params.now_secs)?;
        }

        // R1: Emit RevocationHandoff (or explicit direct revoke) and run strictly
        // contained cleanup BEFORE optional ontology publication and informational
        // downstream unlock query so nothing blocks handoff or credential cleanup!
        let (builder_revoked, revocation_handoff) = handle_builder_revocation(
            params.config,
            params.execute_direct_revoke,
            &owner_hex,
            &item.task_id,
            &item.handoff_operation_id,
            Some(&merge_commit),
            &key,
            &mut steps,
            params.store,
            params.cleanup,
            params.now_secs,
        )?;

        // B9 / R9: Strictly contained slot worktree & credential cleanup.
        let mut worktree_cleaned = steps.cleaned_up || steps.cleanup_recorded;
        if !worktree_cleaned {
            let _ = params.cleanup.cleanup_slot_worktree_and_credentials(
                item.slot_worktree.as_deref(),
                item.credential_dir.as_deref(),
            )?;
            worktree_cleaned = true;
            steps.cleaned_up = true;
            steps.cleanup_recorded = true;
            params.store.save_steps(&key, &steps, params.now_secs)?;
        }

        // Verify downstream dependent ticket unlocks via POST /graph/dependencies (B7, N3)
        // AFTER handoff and cleanup so transport errors never strand revocation/cleanup.
        let unlocked = match verify_dependents_unlocked(params.server, &item.task_id) {
            Ok(list) => list,
            Err(err) if err.code == "downstream_still_blocked" => return Err(err),
            Err(_) => Vec::new(),
        };

        // S1 & S2 & R1: Optional post-merge ontology batch publication runs AFTER
        // closeout, revocation handoff, and cleanup. Any failure (e.g. `main_moved`)
        // is recorded non-fatally in `ontology_publish_error` and never blocks completion.
        let mut ont_published = steps.ontology_published;
        let mut ont_error: Option<String> = None;
        if params.config.publish_ontology_on_merge && !ont_published {
            match params.ontology.publish_post_merge(&merge_commit) {
                Ok(ont_val) => {
                    if check_ontology_published(&ont_val) {
                        ont_published = true;
                        steps.ontology_published = true;
                        params.store.save_steps(&key, &steps, params.now_secs)?;
                    }
                }
                Err(err) => {
                    ont_error = Some(err.to_string());
                }
            }
        }

        params.store.complete_with_handoff(
            &key,
            "closed_out",
            Some(merge_commit.clone()),
            revocation_handoff.clone(),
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
            ontology_publish_error: ont_error,
            unlocked_dependents: unlocked,
            builder_revoked,
            revocation_handoff,
            worktree_cleaned,
        })
    })();

    if let Err(ref err) = body_res
        && !released_for_ci
    {
        let _ = params
            .store
            .record_failure(&key, &err.code, params.now_secs);
    }
    body_res
}
