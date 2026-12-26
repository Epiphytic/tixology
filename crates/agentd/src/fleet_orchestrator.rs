//! Host-side Fleet Orchestrator ledger, enrollment validation, AAF-01 Section
//! 3.6 / 3.1 grant-ceiling checks, idempotent reconciliation against signed Tix
//! state, graceful drain, revocation handoff ingestion, fallback tracking,
//! worktree hygiene, and sanitized telemetry export (`AAF-05`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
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
    detached_integrator::StoredRevocationHandoff,
    files::{private_file, uid, valid_id},
    review_fix::{GrantAction, TreeGrant, TreeKind},
};

pub const MIN_BUILDER_SLOTS: usize = 1;
pub const MAX_BUILDER_SLOTS: usize = 64;
pub const DEFAULT_MAX_RECOVERY_ATTEMPTS: u32 = 3;
pub const MAX_RECOVERY_ATTEMPTS: u32 = 16;
pub const MAX_FALLBACK_EVENTS: usize = 64;
pub const DEFAULT_DWELL_SLA_SECS: u64 = 1800;

const LOCK_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(15);
const LEDGER_FILE: &str = "fleet-orchestrator-ledger.json";
const LOCK_FILE: &str = "fleet-orchestrator-ledger.lock";
const PENDING_FILE: &str = ".fleet-orchestrator-ledger.json.pending";
const MAX_LEDGER_BYTES: usize = 4 * 1024 * 1024;
const MAX_ID_BYTES: usize = 128;

fn real_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn current_hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buf is a valid writable buffer of size buf.len().
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return "unknown".into();
    }
    let len = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

pub fn pid_is_definitely_dead(pid: u32) -> bool {
    let Ok(pid_i32) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid_i32 <= 0 {
        return true;
    }
    // SAFETY: signal 0 performs existence/permission check only.
    let rc = unsafe { libc::kill(pid_i32, 0) };
    if rc == 0 {
        return false;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_fleet_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn has_token_prefix_with_min_len(haystack: &str, prefix: &str, min_tail: usize) -> bool {
    let bytes = haystack.as_bytes();
    let plen = prefix.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(prefix) {
        let idx = start + rel;
        let left_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        if left_ok {
            let count = bytes[idx + plen..]
                .iter()
                .take_while(|b| is_ident_byte(**b))
                .count();
            if count >= min_tail {
                return true;
            }
        }
        start = idx + plen;
    }
    false
}

fn has_aws_key_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    for prefix in ["AKIA", "ASIA"] {
        let mut start = 0;
        while let Some(rel) = text[start..].find(prefix) {
            let idx = start + rel;
            let left_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
            let end = idx + 20;
            if left_ok && end <= bytes.len() {
                let tail = &bytes[idx + 4..end];
                let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
                if right_ok
                    && tail
                        .iter()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                {
                    return true;
                }
            }
            start = idx + 4;
        }
    }
    false
}

fn has_bare_64_hex_secret(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let right_ok = i == bytes.len() || !bytes[i].is_ascii_alphanumeric();
            if left_ok && right_ok && i - start == 64 {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

pub fn sanitize_telemetry_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let lower = cleaned.to_ascii_lowercase();
    let has_labeled_hex = ["secret=", "secret:", "token=", "token:", "key=", "key:"]
        .iter()
        .any(|label| {
            lower.find(label).is_some_and(|pos| {
                let after = lower[pos + label.len()..].trim_start();
                after.bytes().take_while(|b| b.is_ascii_hexdigit()).count() >= 32
            })
        });
    let is_secret = lower.contains("-----begin ")
        || lower.contains("bearer ")
        || lower.contains("tixology_lease_token")
        || lower.contains("lease_token")
        || cleaned.contains("/Users/")
        || cleaned.contains("/home/")
        || has_token_prefix_with_min_len(&lower, "nsec1", 4)
        || has_token_prefix_with_min_len(&lower, "sk-", 16)
        || ["ghp_", "gho_", "ghs_", "ghr_", "ghu_", "github_pat_"]
            .iter()
            .any(|p| has_token_prefix_with_min_len(&lower, p, 4))
        || has_aws_key_id(&cleaned)
        || has_bare_64_hex_secret(&lower)
        || has_labeled_hex;
    if is_secret {
        "[REDACTED]".to_owned()
    } else {
        cleaned.chars().take(max_chars).collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DelegableTreeGrant {
    pub tree: TreeKind,
    pub branch: String,
    pub actions: Vec<GrantAction>,
    #[serde(default)]
    pub delegable: bool,
}

impl From<&TreeGrant> for DelegableTreeGrant {
    fn from(g: &TreeGrant) -> Self {
        Self {
            tree: g.tree,
            branch: g.branch.clone(),
            actions: g.actions.clone(),
            delegable: false,
        }
    }
}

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

pub fn validate_fleet_orchestrator_grants(grants: &[DelegableTreeGrant]) -> Result<()> {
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
                g.delegable,
            )
        })
        .collect();
    tixology_identity::validate_fleet_orchestrator_grants_canonical(&tuples)
        .map_err(|(_code, msg)| msg.into())
}

pub fn validate_builder_slot_grants(grants: &[DelegableTreeGrant]) -> Result<()> {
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
                g.delegable,
            )
        })
        .collect();
    tixology_identity::validate_builder_slot_grants_canonical(&tuples)
        .map_err(|(_code, msg)| msg.into())
}

pub fn valid_github_repository(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !name.contains('/')
        && !owner.is_empty()
        && !name.is_empty()
        && owner.len() <= 64
        && name.len() <= 100
        && !owner.contains("..")
        && !name.contains("..")
        && !owner.starts_with('.')
        && !name.starts_with('.')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FleetOrchestratorEnrollment {
    pub id: String,
    pub project: String,
    /// GitHub repository slug (`owner/repo`). When absent, falls back to `project`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    pub audience: String,
    pub orchestrator_npub: String,
    /// Map of slot name (e.g. `slot-1`) -> dedicated BIP-340 npub.
    pub builder_slot_npubs: BTreeMap<String, String>,
    /// Map of peer fleet role -> dedicated BIP-340 npub. Must include
    /// `reviewer`, `review_fixer`, `detached_integrator`, and `release_agent`.
    pub peer_role_npubs: BTreeMap<String, String>,
    pub max_recovery_attempts: u32,
    #[serde(default)]
    pub fallback_presets: Vec<String>,
    #[serde(default = "default_dwell_sla")]
    pub dwell_sla_secs: u64,
    #[serde(default = "default_base_branch")]
    pub base_branch: String,
}

fn default_dwell_sla() -> u64 {
    DEFAULT_DWELL_SLA_SECS
}

fn default_base_branch() -> String {
    "origin/main".into()
}

impl FleetOrchestratorEnrollment {
    pub fn validate(&self) -> Result<()> {
        if !valid_id(&self.id)
            || !valid_id(&self.project)
            || self
                .repository
                .as_deref()
                .is_some_and(|r| !valid_github_repository(r))
            || !valid_id(&self.audience)
            || !(MIN_BUILDER_SLOTS..=MAX_BUILDER_SLOTS).contains(&self.builder_slot_npubs.len())
            || !(1..=MAX_RECOVERY_ATTEMPTS).contains(&self.max_recovery_attempts)
            || self.fallback_presets.len() > 16
            || !valid_git_base_branch(&self.base_branch)
        {
            return Err("invalid fleet-orchestrator enrollment metadata or bounds".into());
        }
        let orch_hex = principal(&self.orchestrator_npub)?;
        let mut slot_hexes = Vec::with_capacity(self.builder_slot_npubs.len());
        for (slot, npub) in &self.builder_slot_npubs {
            if !valid_id(slot) {
                return Err(format!("invalid builder slot id '{slot}'").into());
            }
            slot_hexes.push((slot.clone(), principal(npub)?));
        }
        let mut peer_hexes = Vec::with_capacity(self.peer_role_npubs.len());
        for (role, npub) in &self.peer_role_npubs {
            if !valid_id(role) {
                return Err(format!("invalid peer role id '{role}'").into());
            }
            peer_hexes.push((role.clone(), principal(npub)?));
        }
        let slot_refs: Vec<(&str, &str)> = slot_hexes
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let peer_refs: Vec<(&str, &str)> = peer_hexes
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        tixology_identity::validate_fleet_signer_separation_canonical(
            &orch_hex, &slot_refs, &peer_refs,
        )
        .map_err(|(_code, msg)| msg.into())
    }

    pub fn orchestrator_pubkey(&self) -> Result<String> {
        principal(&self.orchestrator_npub)
    }

    pub fn builder_pubkeys(&self) -> Result<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        for npub in self.builder_slot_npubs.values() {
            out.insert(principal(npub)?);
        }
        Ok(out)
    }

    pub fn peer_pubkey(&self, role: &str) -> Result<Option<String>> {
        self.peer_role_npubs
            .get(role)
            .map(|n| principal(n))
            .transpose()
    }

    pub fn repository_slug(&self) -> &str {
        self.repository.as_deref().unwrap_or(&self.project)
    }

    pub fn all_enrolled_pubkeys(&self) -> Result<BTreeSet<String>> {
        let mut all = BTreeSet::new();
        all.insert(self.orchestrator_pubkey()?);
        all.extend(self.builder_pubkeys()?);
        for npub in self.peer_role_npubs.values() {
            all.insert(principal(npub)?);
        }
        Ok(all)
    }
}

fn valid_git_base_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 128
        && !branch.starts_with('/')
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("@{")
        && !branch.ends_with('/')
        && !branch.ends_with('.')
        && !branch.ends_with(".lock")
        && branch != "HEAD"
        && branch != "@"
        && !branch.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotState {
    Provisioned,
    Idle,
    Active,
    Draining,
    Quarantined,
    Revoking,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SlotRecord {
    pub slot_id: String,
    pub role: String,
    pub signer_pubkey: String,
    pub signer_npub: String,
    #[serde(default)]
    pub grant_ids: Vec<String>,
    pub state: SlotState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default)]
    pub fallback_index: usize,
    #[serde(default)]
    pub recovery_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<u64>,
    #[serde(default)]
    pub started_at: u64,
    #[serde(default)]
    pub last_heartbeat_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<String>,
    #[serde(default)]
    pub needs_worktree_reset: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationState {
    Pending,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRevocation {
    pub builder_pubkey: String,
    pub task_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closeout_merge_commit: Option<String>,
    pub handoff_operation_id: String,
    pub state: RevocationState,
    pub requested_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchRecord {
    pub key: String,
    pub task_id: String,
    pub role: String,
    pub effective_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requeue_reason: Option<String>,
    pub slot_id: String,
    pub dispatched_at: u64,
}

impl DispatchRecord {
    pub fn compute_key(
        task_id: &str,
        role: &str,
        effective_revision: i64,
        requeue_reason: Option<&str>,
    ) -> String {
        let mut h = Sha256::new();
        h.update(b"tixology/agentd/fleet-dispatch/v1\0");
        h.update(task_id.as_bytes());
        h.update(b"\0");
        h.update(role.as_bytes());
        h.update(b"\0");
        h.update(effective_revision.to_be_bytes());
        h.update(b"\0");
        h.update(requeue_reason.unwrap_or("").as_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseNotesIntegrationItem {
    pub task_id: String,
    pub tag: String,
    pub pr_number: u32,
    pub head_sha: String,
    pub review_receipt_id: String,
    pub dispatched_at: u64,
    #[serde(default)]
    pub completed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackEvent {
    #[serde(default)]
    pub seq: u64,
    pub recorded_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueueMetrics {
    pub ready: u64,
    pub claimed: u64,
    pub requeued_builder: u64,
    pub requeued_review_fix: u64,
    pub awaiting_review: u64,
    pub accepted: u64,
    pub held: u64,
    pub pending_revocations: u64,
    pub pending_release_notes: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FleetDrainState {
    #[default]
    Active,
    Draining {
        requested_at: u64,
        deadline: u64,
        reason: String,
    },
    Drained {
        completed_at: u64,
        reason: String,
    },
}

impl FleetDrainState {
    pub fn admits_new_work(&self) -> bool {
        matches!(self, Self::Active)
    }

    pub fn is_deadline_exceeded(&self, now: u64) -> bool {
        matches!(self, Self::Draining { deadline, .. } if now >= *deadline)
    }
}

/// Signed task state item supplied to `reconcile_against_signed_state`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct SignedTaskSnapshot {
    pub task_id: String,
    pub status: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub reviewer: Option<String>,
    #[serde(default)]
    pub generation: Option<String>,
    #[serde(default)]
    pub requeue_reason: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<u64>,
    #[serde(default)]
    pub effective_revision: Option<i64>,
    #[serde(default)]
    pub state_since: Option<u64>,
    #[serde(default)]
    pub dwell_secs: Option<u64>,
    #[serde(default)]
    pub uncertain_write: bool,
    #[serde(default)]
    pub worker_crashed: bool,
    #[serde(default)]
    pub is_release_notes_pr: bool,
    #[serde(default)]
    pub pr_review_accepted: bool,
    #[serde(default)]
    pub pr_number: Option<u32>,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub phase_release_ready: bool,
}

pub const DEFAULT_SNAPSHOT_MAX_AGE_SECS: u64 = 300;
pub const SNAPSHOT_FUTURE_SKEW_SECS: u64 = 300;

/// BIP-340 signed envelope around `SignedFleetSnapshot` required by both CLI
/// `reconcile`/`tick`/`serve` and daemon IPC `Request::FleetReconcile` (**V2-8**, **V2-9**).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSnapshotEnvelope {
    pub snapshot: Value,
    pub signer_pubkey: String,
    pub signed_at: u64,
    pub signature: String,
}

impl SignedSnapshotEnvelope {
    /// Verify signer identity, `signed_at` freshness window, BIP-340 Schnorr
    /// signature over the canonical JSON snapshot bytes, and decode into
    /// `SignedFleetSnapshot`.
    pub fn verify_and_decode(
        &self,
        trusted_signer: &str,
        now: u64,
        max_age_secs: u64,
    ) -> Result<SignedFleetSnapshot> {
        let trusted_hex = if trusted_signer.starts_with("npub1") {
            principal(trusted_signer)?
        } else if lower_hex(&trusted_signer.to_ascii_lowercase(), 64) {
            trusted_signer.to_ascii_lowercase()
        } else {
            return Err("invalid trusted_signer public key".into());
        };
        if self.signer_pubkey.to_ascii_lowercase() != trusted_hex {
            return Err("snapshot signer_pubkey does not match trusted_signer".into());
        }
        // V2-9: Enforce bounded freshness window on `signed_at`.
        if self.signed_at > now.saturating_add(SNAPSHOT_FUTURE_SKEW_SECS) {
            return Err("snapshot signed_at is too far in the future".into());
        }
        if now.saturating_sub(self.signed_at) > max_age_secs {
            return Err(format!(
                "snapshot is stale (signed_at={} older than max_age_secs={max_age_secs})",
                self.signed_at
            )
            .into());
        }
        let canon_snap = serde_json::to_vec(&self.snapshot)?;
        let mut h = Sha256::new();
        h.update(b"tixology/fleet-snapshot/v1\0");
        h.update(self.signed_at.to_be_bytes());
        h.update(&canon_snap);
        let digest: [u8; 32] = h.finalize().into();
        tixology_identity::verify_bip340_prehash(&trusted_hex, &digest, &self.signature)
            .map_err(|_| "snapshot BIP-340 signature verification failed")?;
        serde_json::from_value(self.snapshot.clone())
            .map_err(|_| "signed snapshot payload does not match SignedFleetSnapshot".into())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct SignedFleetSnapshot {
    #[serde(default)]
    pub tasks: Vec<SignedTaskSnapshot>,
    #[serde(default)]
    pub revocation_handoffs: Vec<StoredRevocationHandoff>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct ReconcileOutcome {
    pub reconcile_epoch: u64,
    pub changed: bool,
    pub slots_released: Vec<String>,
    pub slots_quarantined: Vec<String>,
    pub worktrees_needing_reset: Vec<String>,
    pub revocations_pending: Vec<String>,
    pub drain_finished: bool,
    #[serde(default)]
    pub drain_deadline_exceeded: bool,
    pub fallback_events_added: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LedgerDocument {
    version: u64,
    reconcile_epoch: u64,
    drain: FleetDrainState,
    slots: BTreeMap<String, SlotRecord>,
    revocations: BTreeMap<String, PendingRevocation>,
    dispatches: BTreeMap<String, DispatchRecord>,
    release_notes_items: BTreeMap<String, ReleaseNotesIntegrationItem>,
    fallback_events: Vec<FallbackEvent>,
    #[serde(default)]
    next_event_seq: u64,
    queue_metrics: QueueMetrics,
    last_observed_at: u64,
}

impl Default for LedgerDocument {
    fn default() -> Self {
        Self {
            version: 1,
            reconcile_epoch: 0,
            drain: FleetDrainState::Active,
            slots: BTreeMap::new(),
            revocations: BTreeMap::new(),
            dispatches: BTreeMap::new(),
            release_notes_items: BTreeMap::new(),
            fallback_events: Vec::new(),
            next_event_seq: 0,
            queue_metrics: QueueMetrics::default(),
            last_observed_at: 0,
        }
    }
}

pub struct FleetOrchestratorLedger {
    dir: PathBuf,
    doc: LedgerDocument,
    _lock: File,
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        let meta = fs::symlink_metadata(dir)?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return Err("fleet orchestrator state dir must be a real directory".into());
        }
        if meta.uid() != uid() || (meta.permissions().mode() & 0o077) != 0 {
            return Err("fleet orchestrator state dir must be owned by user with mode 0700".into());
        }
    } else {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn acquire_flock_bounded(lock_path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(lock_path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || meta.uid() != uid()
        || (meta.permissions().mode() & 0o077) != 0
    {
        return Err("fleet orchestrator lock file has unsafe ownership or mode".into());
    }
    let start = std::time::Instant::now();
    loop {
        // SAFETY: file.as_raw_fd() is an open valid file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(file);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) && err.raw_os_error() != Some(libc::EAGAIN)
        {
            return Err(err.into());
        }
        if start.elapsed() >= LOCK_WAIT_TIMEOUT {
            return Err("timed out waiting for fleet orchestrator ledger lock".into());
        }
        std::thread::sleep(LOCK_POLL_INTERVAL);
    }
}

impl FleetOrchestratorLedger {
    pub fn open(dir: &Path) -> Result<Self> {
        ensure_private_dir(dir)?;
        let lock = acquire_flock_bounded(&dir.join(LOCK_FILE))?;
        let path = dir.join(LEDGER_FILE);
        let doc = if path.exists() {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)?;
            private_file(&file.metadata()?)?;
            let mut bytes = Vec::new();
            file.take((MAX_LEDGER_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_LEDGER_BYTES {
                return Err("fleet orchestrator ledger exceeds size limit".into());
            }
            serde_json::from_slice(&bytes)?
        } else {
            LedgerDocument::default()
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            doc,
            _lock: lock,
        })
    }

    fn persist(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.doc)?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err("fleet orchestrator ledger exceeds size limit".into());
        }
        let pending = self.dir.join(PENDING_FILE);
        let target = self.dir.join(LEDGER_FILE);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&pending)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&pending, &target)?;
        if let Ok(dir_f) = File::open(&self.dir) {
            let _ = dir_f.sync_all();
        }
        Ok(())
    }

    fn push_fallback_event(
        &mut self,
        now: u64,
        slot_id: Option<&str>,
        task_id: Option<&str>,
        kind: &str,
        detail: &str,
    ) {
        self.doc.next_event_seq = self.doc.next_event_seq.saturating_add(1);
        let seq = self.doc.next_event_seq;
        self.doc.fallback_events.push(FallbackEvent {
            seq,
            recorded_at: now,
            slot_id: slot_id.map(|s| sanitize_telemetry_text(s, 64)),
            task_id: task_id.map(|s| sanitize_telemetry_text(s, 128)),
            kind: sanitize_telemetry_text(kind, 64),
            detail: sanitize_telemetry_text(detail, 256),
        });
        if self.doc.fallback_events.len() > MAX_FALLBACK_EVENTS {
            let excess = self.doc.fallback_events.len() - MAX_FALLBACK_EVENTS;
            self.doc.fallback_events.drain(0..excess);
        }
    }

    pub fn drain_state(&self) -> &FleetDrainState {
        &self.doc.drain
    }

    pub fn reconcile_epoch(&self) -> u64 {
        self.doc.reconcile_epoch
    }

    pub fn slots(&self) -> &BTreeMap<String, SlotRecord> {
        &self.doc.slots
    }

    pub fn fallback_events(&self) -> &[FallbackEvent] {
        &self.doc.fallback_events
    }

    /// Monotonic sequence number of the newest `escalate_agent_doctor` event
    /// (V2-B3: never saturates at the 64-event ring buffer cap).
    pub fn latest_escalation_seq(&self) -> u64 {
        self.doc
            .fallback_events
            .iter()
            .filter(|e| e.kind == "escalate_agent_doctor")
            .map(|e| e.seq)
            .max()
            .unwrap_or(0)
    }

    pub fn revocations(&self) -> &BTreeMap<String, PendingRevocation> {
        &self.doc.revocations
    }

    pub fn dispatches(&self) -> &BTreeMap<String, DispatchRecord> {
        &self.doc.dispatches
    }

    pub fn release_notes_items(&self) -> &BTreeMap<String, ReleaseNotesIntegrationItem> {
        &self.doc.release_notes_items
    }

    pub fn provision_slot(&mut self, spec: SlotProvision<'_>, now: u64) -> Result<()> {
        let SlotProvision {
            slot_id,
            role,
            signer_npub,
            grant_ids,
            worktree_path,
            preset,
        } = spec;
        if !valid_fleet_id(slot_id) || !valid_fleet_id(role) {
            return Err("invalid slot_id or role".into());
        }
        let signer_pubkey = principal(signer_npub)?;
        if let Some(existing) = self.doc.slots.get(slot_id) {
            if existing.signer_pubkey != signer_pubkey {
                return Err("slot already provisioned with a different signer".into());
            }
            return Ok(());
        }
        let record = SlotRecord {
            slot_id: slot_id.to_owned(),
            role: role.to_owned(),
            signer_pubkey,
            signer_npub: signer_npub.to_owned(),
            grant_ids,
            state: SlotState::Idle,
            worktree_path,
            task_id: None,
            claim_id: None,
            generation: None,
            claim_revision: None,
            operation_id: None,
            preset,
            fallback_index: 0,
            recovery_attempts: 0,
            lease_expires_at: None,
            started_at: now,
            last_heartbeat_at: now,
            owner_pid: None,
            owner_host: None,
            quarantine_reason: None,
            needs_worktree_reset: false,
        };
        self.doc.slots.insert(slot_id.to_owned(), record);
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()
    }

    pub fn assign_slot(
        &mut self,
        slot_id: &str,
        assignment: SlotAssignment<'_>,
        now: u64,
    ) -> Result<bool> {
        let SlotAssignment {
            task_id,
            claim_id,
            generation,
            claim_revision,
            requeue_reason,
            operation_id,
            lease_expires_at,
            owner_pid,
        } = assignment;
        if !self.doc.drain.admits_new_work() {
            return Err("fleet orchestrator is draining; new assignments are refused".into());
        }
        if !valid_fleet_id(task_id) || !valid_fleet_id(operation_id) || claim_revision <= 0 {
            return Err("invalid slot assignment metadata".into());
        }
        let slot = self
            .doc
            .slots
            .get_mut(slot_id)
            .ok_or("unknown fleet slot")?;
        let dispatch_key =
            DispatchRecord::compute_key(task_id, &slot.role, claim_revision, requeue_reason);
        if self.doc.dispatches.contains_key(&dispatch_key) {
            return Ok(false);
        }
        if !matches!(slot.state, SlotState::Idle | SlotState::Provisioned) {
            return Err(format!("slot '{slot_id}' is not idle").into());
        }
        // V2-11: Never assign a new ticket to a slot whose worktree still needs reset.
        if slot.needs_worktree_reset {
            return Err(format!(
                "slot '{slot_id}' requires worktree reset before accepting a new assignment"
            )
            .into());
        }
        let role = slot.role.clone();
        slot.state = SlotState::Active;
        slot.task_id = Some(task_id.to_owned());
        slot.claim_id = Some(claim_id.to_owned());
        slot.generation = Some(generation.to_owned());
        slot.claim_revision = Some(claim_revision);
        slot.operation_id = Some(operation_id.to_owned());
        slot.lease_expires_at = Some(lease_expires_at);
        slot.started_at = now;
        slot.last_heartbeat_at = now;
        slot.owner_pid = owner_pid;
        slot.owner_host = Some(current_hostname());
        slot.quarantine_reason = None;
        slot.needs_worktree_reset = false;
        self.doc.dispatches.insert(
            dispatch_key.clone(),
            DispatchRecord {
                key: dispatch_key,
                task_id: task_id.to_owned(),
                role,
                effective_revision: claim_revision,
                requeue_reason: requeue_reason.map(str::to_owned),
                slot_id: slot_id.to_owned(),
                dispatched_at: now,
            },
        );
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()?;
        Ok(true)
    }

    pub fn heartbeat_slot(
        &mut self,
        slot_id: &str,
        lease_expires_at: Option<u64>,
        now: u64,
    ) -> Result<()> {
        let slot = self
            .doc
            .slots
            .get_mut(slot_id)
            .ok_or("unknown fleet slot")?;
        slot.last_heartbeat_at = slot.last_heartbeat_at.max(now);
        if let Some(exp) = lease_expires_at {
            slot.lease_expires_at = Some(exp);
        }
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()
    }

    pub fn release_slot(&mut self, slot_id: &str, reset_worktree: bool, now: u64) -> Result<()> {
        let slot = self
            .doc
            .slots
            .get_mut(slot_id)
            .ok_or("unknown fleet slot")?;
        if matches!(slot.state, SlotState::Revoked | SlotState::Revoking) {
            return Err("cannot release a revoked or revoking slot back to idle".into());
        }
        if let Some(pid) = slot.owner_pid
            && !pid_is_definitely_dead(pid)
        {
            return Err(format!(
                "refusing to release slot '{slot_id}' while PID {pid} is still alive"
            )
            .into());
        }
        slot.state = SlotState::Idle;
        slot.task_id = None;
        slot.claim_id = None;
        slot.generation = None;
        slot.claim_revision = None;
        slot.operation_id = None;
        slot.lease_expires_at = None;
        slot.owner_pid = None;
        slot.owner_host = None;
        slot.last_heartbeat_at = now;
        slot.quarantine_reason = None;
        slot.needs_worktree_reset = reset_worktree;
        if let FleetDrainState::Draining { reason, .. } = &self.doc.drain
            && !self
                .doc
                .slots
                .values()
                .any(|s| s.state == SlotState::Active)
        {
            self.doc.drain = FleetDrainState::Drained {
                completed_at: now,
                reason: reason.clone(),
            };
        }
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()
    }

    pub fn mark_worktree_reset_done(&mut self, slot_id: &str, now: u64) -> Result<()> {
        let (prior_task, prior_role, prior_rev, was_quarantined) = {
            let slot = self
                .doc
                .slots
                .get_mut(slot_id)
                .ok_or("unknown fleet slot")?;
            if let Some(pid) = slot.owner_pid
                && !pid_is_definitely_dead(pid)
            {
                return Err(format!(
                    "refusing to mark worktree reset done while PID {pid} is still alive"
                )
                .into());
            }
            slot.needs_worktree_reset = false;
            let was_q = slot.state == SlotState::Quarantined;
            let info = (
                slot.task_id.clone(),
                slot.role.clone(),
                slot.claim_revision,
                was_q,
            );
            if was_q {
                // S2: Cleanly return quarantined slot to Idle once reset finishes,
                // keeping `recovery_attempts` and `fallback_index` so retries advance
                // toward fallback presets and escalation.
                slot.state = SlotState::Idle;
                slot.task_id = None;
                slot.claim_id = None;
                slot.generation = None;
                slot.claim_revision = None;
                slot.operation_id = None;
                slot.lease_expires_at = None;
                slot.owner_pid = None;
                slot.owner_host = None;
                slot.quarantine_reason = None;
                slot.last_heartbeat_at = now;
            }
            info
        };
        if was_quarantined && let (Some(task_id), Some(rev)) = (prior_task, prior_rev) {
            // Clear the prior dispatch key for this quarantined attempt so
            // replacement re-dispatch at the same revision is allowed.
            self.doc.dispatches.retain(|_, rec| {
                !(rec.slot_id == slot_id
                    && rec.task_id == task_id
                    && rec.role == prior_role
                    && rec.effective_revision == rev)
            });
        }
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()
    }

    pub fn quarantine_slot(&mut self, slot_id: &str, reason: &str, now: u64) -> Result<()> {
        let sanitized = sanitize_telemetry_text(reason, 256);
        let task_id = {
            let slot = self
                .doc
                .slots
                .get_mut(slot_id)
                .ok_or("unknown fleet slot")?;
            slot.state = SlotState::Quarantined;
            slot.quarantine_reason = Some(sanitized.clone());
            slot.recovery_attempts = slot.recovery_attempts.saturating_add(1);
            // B6: retain owner_pid until process death is confirmed via ESRCH.
            if slot.owner_pid.is_some_and(pid_is_definitely_dead) {
                slot.owner_pid = None;
            }
            slot.needs_worktree_reset = true;
            slot.task_id.clone()
        };
        self.push_fallback_event(
            now,
            Some(slot_id),
            task_id.as_deref(),
            "quarantine",
            &sanitized,
        );
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()
    }

    /// Idempotently enqueue an AAF-03 `StoredRevocationHandoff`.
    pub fn enqueue_revocation_handoff(
        &mut self,
        handoff: StoredRevocationHandoff,
        now: u64,
    ) -> Result<bool> {
        if !valid_fleet_id(&handoff.handoff_operation_id)
            || !valid_fleet_id(&handoff.task_id)
            || !lower_hex(&handoff.builder_pubkey, 64)
        {
            return Err("invalid revocation handoff payload".into());
        }
        if self
            .doc
            .revocations
            .contains_key(&handoff.handoff_operation_id)
        {
            return Ok(false);
        }
        self.doc.revocations.insert(
            handoff.handoff_operation_id.clone(),
            PendingRevocation {
                builder_pubkey: handoff.builder_pubkey,
                task_id: handoff.task_id,
                closeout_merge_commit: handoff.closeout_merge_commit,
                handoff_operation_id: handoff.handoff_operation_id,
                state: RevocationState::Pending,
                requested_at: now,
                revoked_at: None,
            },
        );
        self.doc.queue_metrics.pending_revocations = self
            .doc
            .revocations
            .values()
            .filter(|r| r.state == RevocationState::Pending)
            .count() as u64;
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()?;
        Ok(true)
    }

    /// Idempotently mark a pending revocation handoff completed and update any
    /// matching slot record to `Revoked`.
    pub fn mark_revocation_completed(
        &mut self,
        handoff_operation_id: &str,
        now: u64,
    ) -> Result<bool> {
        let builder_pubkey = {
            let entry = self
                .doc
                .revocations
                .get_mut(handoff_operation_id)
                .ok_or("unknown revocation handoff operation_id")?;
            if entry.state == RevocationState::Revoked {
                return Ok(false);
            }
            entry.state = RevocationState::Revoked;
            entry.revoked_at = Some(now);
            entry.builder_pubkey.clone()
        };
        for slot in self.doc.slots.values_mut() {
            if slot.signer_pubkey == builder_pubkey && slot.state != SlotState::Revoked {
                slot.state = SlotState::Revoked;
                slot.needs_worktree_reset = true;
            }
        }
        self.doc.queue_metrics.pending_revocations = self
            .doc
            .revocations
            .values()
            .filter(|r| r.state == RevocationState::Pending)
            .count() as u64;
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()?;
        Ok(true)
    }

    pub fn enqueue_release_notes_integration(
        &mut self,
        item: ReleaseNotesIntegrationItem,
        now: u64,
    ) -> Result<bool> {
        if !valid_fleet_id(&item.task_id) || !lower_hex(&item.head_sha, 40) || item.pr_number == 0 {
            return Err("invalid release-notes integration item".into());
        }
        let key = format!("{}:{}:{}", item.task_id, item.pr_number, item.head_sha);
        if self.doc.release_notes_items.contains_key(&key) {
            return Ok(false);
        }
        self.doc.release_notes_items.insert(key, item);
        self.doc.queue_metrics.pending_release_notes = self
            .doc
            .release_notes_items
            .values()
            .filter(|i| !i.completed)
            .count() as u64;
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()?;
        Ok(true)
    }

    pub fn request_drain(&mut self, reason: &str, timeout_secs: u64, now: u64) -> Result<()> {
        let sanitized = sanitize_telemetry_text(reason, 256);
        let active_count = self
            .doc
            .slots
            .values()
            .filter(|s| s.state == SlotState::Active)
            .count();
        self.doc.drain = if active_count == 0 {
            FleetDrainState::Drained {
                completed_at: now,
                reason: sanitized,
            }
        } else {
            FleetDrainState::Draining {
                requested_at: now,
                deadline: now.saturating_add(timeout_secs.max(1)),
                reason: sanitized,
            }
        };
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()
    }

    pub fn resume(&mut self, now: u64) -> Result<()> {
        self.doc.drain = FleetDrainState::Active;
        self.doc.last_observed_at = self.doc.last_observed_at.max(now);
        self.persist()
    }

    /// Reconcile local slot state, revocations, queue metrics, and drain state
    /// against signed Tix server state. Idempotent on repeated identical calls:
    /// `reconcile_epoch` increments only when durable state actually changes.
    pub fn reconcile_against_signed_state(
        &mut self,
        snapshot: &SignedFleetSnapshot,
        fallback_presets: &[String],
        max_recovery_attempts: u32,
        now: u64,
    ) -> Result<ReconcileOutcome> {
        let mut changed = false;
        let mut slots_released = Vec::new();
        let mut slots_quarantined = Vec::new();
        let mut fallback_events_added = 0usize;
        let mut new_events: Vec<(Option<String>, Option<String>, &'static str, String)> =
            Vec::new();
        let local_host = current_hostname();

        for handoff in &snapshot.revocation_handoffs {
            if valid_fleet_id(&handoff.handoff_operation_id)
                && valid_fleet_id(&handoff.task_id)
                && lower_hex(&handoff.builder_pubkey, 64)
                && !self
                    .doc
                    .revocations
                    .contains_key(&handoff.handoff_operation_id)
            {
                self.doc.revocations.insert(
                    handoff.handoff_operation_id.clone(),
                    PendingRevocation {
                        builder_pubkey: handoff.builder_pubkey.clone(),
                        task_id: handoff.task_id.clone(),
                        closeout_merge_commit: handoff.closeout_merge_commit.clone(),
                        handoff_operation_id: handoff.handoff_operation_id.clone(),
                        state: RevocationState::Pending,
                        requested_at: now,
                        revoked_at: None,
                    },
                );
                changed = true;
            }
        }

        let by_id: BTreeMap<&str, &SignedTaskSnapshot> = snapshot
            .tasks
            .iter()
            .map(|t| (t.task_id.as_str(), t))
            .collect();

        let active_ids: Vec<String> = self
            .doc
            .slots
            .iter()
            .filter(|(_, s)| s.state == SlotState::Active)
            .map(|(id, _)| id.clone())
            .collect();

        for slot_id in active_ids {
            let slot = self.doc.slots.get_mut(&slot_id).expect("slot exists");
            let task_id_opt = slot.task_id.clone();
            let Some(task_id) = task_id_opt else {
                slot.state = SlotState::Idle;
                slot.needs_worktree_reset = true;
                slots_released.push(slot_id);
                changed = true;
                continue;
            };
            let local_dead = slot.owner_host.as_deref() == Some(local_host.as_str())
                && slot.owner_pid.is_some_and(pid_is_definitely_dead);
            let server_task = by_id.get(task_id.as_str()).copied();

            if let Some(st) = server_task {
                let claim_matches = st.status == "claimed"
                    && st.owner.as_deref() == Some(slot.signer_pubkey.as_str())
                    && match (slot.generation.as_deref(), st.generation.as_deref()) {
                        (Some(a), Some(b)) => a == b,
                        _ => true,
                    };
                if !claim_matches {
                    let pid_alive = slot.owner_host.as_deref() == Some(local_host.as_str())
                        && slot.owner_pid.is_some_and(|p| !pid_is_definitely_dead(p));
                    if pid_alive {
                        // B6: server claim moved on, but local PID is still alive;
                        // quarantine and preserve PID until worker exits/is fenced.
                        slot.state = SlotState::Quarantined;
                        slot.quarantine_reason = Some(
                            "server claim no longer matches while local worker PID is still alive"
                                .into(),
                        );
                        slot.needs_worktree_reset = true;
                        new_events.push((
                            Some(slot_id.clone()),
                            Some(task_id),
                            "quarantine_live_pid",
                            "server claim changed while local worker PID is still alive".into(),
                        ));
                        slots_quarantined.push(slot_id);
                    } else {
                        slot.state = SlotState::Idle;
                        slot.task_id = None;
                        slot.claim_id = None;
                        slot.generation = None;
                        slot.claim_revision = None;
                        slot.operation_id = None;
                        slot.lease_expires_at = None;
                        slot.owner_pid = None;
                        slot.owner_host = None;
                        slot.needs_worktree_reset = true;
                        slot.last_heartbeat_at = now;
                        slots_released.push(slot_id);
                    }
                    changed = true;
                    continue;
                }
                let lease_expired = st
                    .lease_expires_at
                    .or(slot.lease_expires_at)
                    .is_some_and(|exp| now >= exp);
                if local_dead || lease_expired {
                    let reason = if local_dead {
                        "local worker PID exited while claim active"
                    } else {
                        "worker lease expired during reconciliation"
                    };
                    slot.state = SlotState::Quarantined;
                    slot.quarantine_reason = Some(reason.to_owned());
                    slot.recovery_attempts = slot.recovery_attempts.saturating_add(1);
                    // B6: keep owner_pid until process death is confirmed via ESRCH.
                    if local_dead || slot.owner_pid.is_some_and(pid_is_definitely_dead) {
                        slot.owner_pid = None;
                    }
                    slot.needs_worktree_reset = true;
                    let (kind, detail) = if slot.recovery_attempts <= max_recovery_attempts {
                        if let Some(next_preset) = fallback_presets.get(slot.fallback_index + 1) {
                            slot.fallback_index += 1;
                            slot.preset = Some(next_preset.clone());
                            (
                                "switch_fallback_preset",
                                format!("{reason}; switched to fallback preset '{next_preset}'"),
                            )
                        } else {
                            (
                                "quarantine_and_redispatch",
                                format!("{reason}; queued for replacement slot"),
                            )
                        }
                    } else {
                        (
                            "escalate_agent_doctor",
                            format!(
                                "{reason}; recovery attempts exhausted ({})",
                                slot.recovery_attempts
                            ),
                        )
                    };
                    new_events.push((Some(slot_id.clone()), Some(task_id), kind, detail));
                    slots_quarantined.push(slot_id);
                    changed = true;
                }
            } else if local_dead {
                let reason = "local worker PID exited and task absent from snapshot";
                slot.state = SlotState::Quarantined;
                slot.quarantine_reason = Some(reason.to_owned());
                slot.recovery_attempts = slot.recovery_attempts.saturating_add(1);
                slot.owner_pid = None;
                slot.needs_worktree_reset = true;
                new_events.push((
                    Some(slot_id.clone()),
                    Some(task_id),
                    "quarantine_and_redispatch",
                    reason.to_owned(),
                ));
                slots_quarantined.push(slot_id);
                changed = true;
            }
        }

        for (slot_id, task_id, kind, detail) in new_events {
            self.push_fallback_event(now, slot_id.as_deref(), task_id.as_deref(), kind, &detail);
            fallback_events_added += 1;
        }

        let mut metrics = QueueMetrics::default();
        for task in &snapshot.tasks {
            match task.status.as_str() {
                "ready" => metrics.ready += 1,
                "claimed" => metrics.claimed += 1,
                "awaiting-review" | "awaiting_review" => metrics.awaiting_review += 1,
                "accepted" => metrics.accepted += 1,
                "held" => metrics.held += 1,
                "requeued" => match task.requeue_reason.as_deref() {
                    Some("resumed") => metrics.requeued_builder += 1,
                    Some("changes_requested" | "acceptance_invalidated") => {
                        metrics.requeued_review_fix += 1
                    }
                    None if task.reviewer.is_some() => metrics.requeued_review_fix += 1,
                    _ => metrics.requeued_builder += 1,
                },
                _ => {}
            }
        }
        let revocations_pending: Vec<String> = self
            .doc
            .revocations
            .values()
            .filter(|r| r.state == RevocationState::Pending)
            .map(|r| r.builder_pubkey.clone())
            .collect();
        metrics.pending_revocations = revocations_pending.len() as u64;
        metrics.pending_release_notes = self
            .doc
            .release_notes_items
            .values()
            .filter(|i| !i.completed)
            .count() as u64;
        if self.doc.queue_metrics != metrics {
            self.doc.queue_metrics = metrics;
            changed = true;
        }

        let mut drain_finished = false;
        let mut drain_deadline_exceeded = false;
        let remaining_active = self
            .doc
            .slots
            .values()
            .filter(|s| s.state == SlotState::Active)
            .count();
        if let FleetDrainState::Draining { reason, .. } = &self.doc.drain {
            if remaining_active == 0 {
                self.doc.drain = FleetDrainState::Drained {
                    completed_at: now,
                    reason: reason.clone(),
                };
                drain_finished = true;
                changed = true;
            } else if self.doc.drain.is_deadline_exceeded(now) {
                // S4: Enforce drain deadline by surfacing escalation event.
                drain_deadline_exceeded = true;
                let already_recorded = self
                    .doc
                    .fallback_events
                    .last()
                    .is_some_and(|e| e.kind == "drain_deadline_exceeded");
                if !already_recorded {
                    let detail = format!(
                        "drain deadline exceeded with {remaining_active} active slot(s); escalation required"
                    );
                    self.push_fallback_event(now, None, None, "drain_deadline_exceeded", &detail);
                    fallback_events_added += 1;
                    changed = true;
                }
            }
        }

        let worktrees_needing_reset: Vec<String> = self
            .doc
            .slots
            .values()
            .filter(|s| s.needs_worktree_reset)
            .map(|s| s.slot_id.clone())
            .collect();

        if changed {
            self.doc.reconcile_epoch = self.doc.reconcile_epoch.saturating_add(1);
            self.doc.last_observed_at = self.doc.last_observed_at.max(now);
            self.persist()?;
        }

        Ok(ReconcileOutcome {
            reconcile_epoch: self.doc.reconcile_epoch,
            changed,
            slots_released,
            slots_quarantined,
            worktrees_needing_reset,
            revocations_pending,
            drain_finished,
            drain_deadline_exceeded,
            fallback_events_added,
        })
    }

    /// Emit strictly allowlisted, secret-free JSON matching the schema consumed
    /// by both CLI and `dashboard-web` WASM `project_fleet_status`.
    pub fn sanitized_status(&self, now: u64) -> Value {
        let now_ts = now.max(real_now_secs().min(now.max(self.doc.last_observed_at)));
        let mut counts = BTreeMap::<&'static str, u64>::new();
        for key in [
            "provisioned",
            "idle",
            "active",
            "draining",
            "quarantined",
            "revoking",
            "revoked",
        ] {
            counts.insert(key, 0);
        }
        let slots: Vec<Value> = self
            .doc
            .slots
            .values()
            .map(|s| {
                let state_str = match s.state {
                    SlotState::Provisioned => "provisioned",
                    SlotState::Idle => "idle",
                    SlotState::Active => "active",
                    SlotState::Draining => "draining",
                    SlotState::Quarantined => "quarantined",
                    SlotState::Revoking => "revoking",
                    SlotState::Revoked => "revoked",
                };
                *counts.entry(state_str).or_insert(0) += 1;
                json!({
                    "slot_id": sanitize_telemetry_text(&s.slot_id, 64),
                    "role": sanitize_telemetry_text(&s.role, 64),
                    "state": state_str,
                    "task_id": s.task_id.as_deref().map(|v| sanitize_telemetry_text(v, 128)),
                    "preset": s.preset.as_deref().map(|v| sanitize_telemetry_text(v, 64)),
                    "recovery_attempts": s.recovery_attempts,
                    "started_at": s.started_at,
                    "last_heartbeat_at": s.last_heartbeat_at,
                    "lease_expires_at": s.lease_expires_at,
                    "quarantine_reason": s.quarantine_reason.as_deref().map(|v| sanitize_telemetry_text(v, 256)),
                    "needs_worktree_reset": s.needs_worktree_reset,
                })
            })
            .collect();
        let fallback_events: Vec<Value> = self
            .doc
            .fallback_events
            .iter()
            .map(|e| {
                json!({
                    "recorded_at": e.recorded_at,
                    "slot_id": e.slot_id.as_deref().map(|v| sanitize_telemetry_text(v, 64)),
                    "task_id": e.task_id.as_deref().map(|v| sanitize_telemetry_text(v, 128)),
                    "kind": sanitize_telemetry_text(&e.kind, 64),
                    "detail": sanitize_telemetry_text(&e.detail, 256),
                })
            })
            .collect();
        json!({
            "version": 1,
            "observed_at": now_ts,
            "reconcile_epoch": self.doc.reconcile_epoch,
            "drain": self.doc.drain,
            "slot_counts": counts,
            "slots": slots,
            "queue_metrics": self.doc.queue_metrics,
            "fallback_events": fallback_events,
        })
    }
}

/// Validates safe containment and performs deterministic worktree resets to
/// `origin/main` (or the configured `base_branch`).
pub struct WorktreeHygieneController;

impl WorktreeHygieneController {
    pub fn validate_slot_worktree_path(
        pool_root: &Path,
        repo_root: &Path,
        worktree_path: &Path,
    ) -> Result<PathBuf> {
        if !worktree_path.is_absolute()
            || worktree_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("worktree path must be absolute and contain no '..'".into());
        }
        let canon_pool = fs::canonicalize(pool_root)?;
        let canon_repo = fs::canonicalize(repo_root)?;
        // Resolve symlinks on existing ancestors (e.g. macOS /var -> /private/var)
        // while still rejecting a symlink at the leaf worktree_path itself.
        if worktree_path.exists() {
            let meta = fs::symlink_metadata(worktree_path)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("worktree path must be a real directory (not a symlink)".into());
            }
        }
        let normalized_wt = if worktree_path.exists() {
            fs::canonicalize(worktree_path)?
        } else {
            let mut ancestor = worktree_path;
            let mut tail = Vec::new();
            while !ancestor.exists() {
                let name = ancestor
                    .file_name()
                    .ok_or("worktree path has no existing ancestor")?;
                tail.push(name.to_os_string());
                ancestor = ancestor
                    .parent()
                    .ok_or("worktree path has no existing ancestor")?;
            }
            let mut resolved = fs::canonicalize(ancestor)?;
            for part in tail.into_iter().rev() {
                resolved.push(part);
            }
            resolved
        };
        if canon_pool == Path::new("/") || canon_repo == Path::new("/") {
            return Err("pool_root and repo_root must not be filesystem root".into());
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
            && let Ok(canon_home) = fs::canonicalize(&home)
            && (normalized_wt == canon_home || canon_home.starts_with(&normalized_wt))
        {
            return Err("worktree path must not equal or contain $HOME".into());
        }
        if normalized_wt == canon_repo
            || canon_repo.starts_with(&normalized_wt)
            || normalized_wt == canon_pool
            || canon_pool.starts_with(&normalized_wt)
        {
            return Err("worktree path must sit strictly inside pool_root".into());
        }
        if !normalized_wt.starts_with(&canon_pool) {
            return Err("worktree path escapes pool_root".into());
        }
        Ok(normalized_wt)
    }

    pub fn reset_slot_worktree(
        repo_root: &Path,
        pool_root: &Path,
        _slot_id: &str,
        worktree_path: &Path,
        base_branch: &str,
        active_pid: Option<u32>,
    ) -> Result<String> {
        if let Some(pid) = active_pid
            && !pid_is_definitely_dead(pid)
        {
            return Err(
                format!("refusing worktree reset while worker PID {pid} is still alive").into(),
            );
        }
        if !valid_git_base_branch(base_branch) {
            return Err("invalid base_branch for worktree reset".into());
        }
        let wt = Self::validate_slot_worktree_path(pool_root, repo_root, worktree_path)?;

        let run_git = |cwd: &Path, args: &[&str]| -> Result<String> {
            let out = Command::new("git")
                .current_dir(cwd)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()?;
            if !out.status.success() {
                return Err(format!(
                    "git {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                )
                .into());
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        };

        // Resolve base commit (fetch if remote prefix exists and remote is configured).
        if let Some((remote, branch)) = base_branch.split_once('/') {
            let remotes = run_git(repo_root, &["remote"])?;
            if remotes.lines().any(|r| r.trim() == remote) {
                let refspec = format!("{branch}:refs/remotes/{remote}/{branch}");
                run_git(repo_root, &["fetch", "--quiet", remote, &refspec])?;
            }
        }
        let base_sha = run_git(
            repo_root,
            &[
                "rev-parse",
                "--verify",
                &format!("{base_branch}^{{commit}}"),
            ],
        )?;
        if !lower_hex(&base_sha, 40) {
            return Err("base_branch did not resolve to a 40-hex commit SHA".into());
        }

        if !wt.exists() {
            if let Some(parent) = wt.parent() {
                fs::create_dir_all(parent)?;
            }
            let wt_str = wt.to_str().ok_or("worktree path not valid UTF-8")?;
            run_git(
                repo_root,
                &["worktree", "add", "--detach", wt_str, &base_sha],
            )?;
        } else {
            // B7: Verify BOTH rev-parse --show-toplevel == canonical(wt) AND wt is
            // explicitly listed as a linked worktree in `git worktree list --porcelain`
            // (never the main repo checkout!).
            let canon_repo = fs::canonicalize(repo_root)?;
            let toplevel = run_git(&wt, &["rev-parse", "--show-toplevel"])?;
            let canon_top = fs::canonicalize(Path::new(&toplevel))?;
            if canon_top != wt {
                return Err(format!(
                    "refusing worktree reset: git toplevel '{}' does not equal slot path '{}'",
                    canon_top.display(),
                    wt.display()
                )
                .into());
            }
            if canon_top == canon_repo {
                return Err("refusing worktree reset on the main repository checkout".into());
            }
            let wt_list = run_git(repo_root, &["worktree", "list", "--porcelain"])?;
            let listed_linked = wt_list
                .lines()
                .filter_map(|line| line.strip_prefix("worktree "))
                .skip(1) // First entry is always the main repository working tree.
                .filter_map(|p| fs::canonicalize(Path::new(p)).ok())
                .any(|p| p == wt);
            if !listed_linked {
                return Err(format!(
                    "refusing worktree reset: '{}' is not listed as a linked git worktree",
                    wt.display()
                )
                .into());
            }
            // B6: Refuse wiping dirty or unpushed worktrees without explicit backup first.
            let dirty = run_git(&wt, &["status", "--porcelain", "--untracked-files=all"])?;
            if !dirty.is_empty() {
                return Err(
                    "refusing worktree reset: worktree has uncommitted or untracked changes; save/back up first"
                        .into(),
                );
            }
            // V2-4: Check unpushed commits against ALL remote tracking refs
            // (so e.g. a pushed `origin/work/t-1` satisfies pushed!), fetching
            // the slot's current work branch from `origin` first so commits
            // pushed through the broker are visible in local remote refs.
            let remotes = run_git(&wt, &["remote"])?;
            let unpushed_out = if !remotes.trim().is_empty() {
                if remotes.lines().any(|r| r.trim() == "origin")
                    && let Ok(cur_branch) = run_git(&wt, &["rev-parse", "--abbrev-ref", "HEAD"])
                    && cur_branch != "HEAD"
                    && !cur_branch.starts_with('-')
                    && !cur_branch.is_empty()
                {
                    let refspec =
                        format!("refs/heads/{cur_branch}:refs/remotes/origin/{cur_branch}");
                    let _ = Command::new("git")
                        .current_dir(&wt)
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .env("GIT_CONFIG_GLOBAL", "/dev/null")
                        .env("GIT_TERMINAL_PROMPT", "0")
                        .args(["fetch", "--no-tags", "origin", &refspec])
                        .output();
                }
                run_git(
                    &wt,
                    &[
                        "rev-list",
                        "--count",
                        "HEAD",
                        "--not",
                        "--remotes",
                        &base_sha,
                    ],
                )?
            } else {
                run_git(&wt, &["rev-list", "--count", &format!("{base_sha}..HEAD")])?
            };
            if unpushed_out.trim().parse::<u64>().unwrap_or(1) > 0 {
                return Err(
                    "refusing worktree reset: worktree has unpushed commits not present on any remote ref; save/push first"
                        .into(),
                );
            }
            run_git(&wt, &["checkout", "--detach", "--force", &base_sha])?;
            run_git(&wt, &["reset", "--hard", &base_sha])?;
            run_git(&wt, &["clean", "-fdx"])?;
        }

        let head = run_git(&wt, &["rev-parse", "--verify", "HEAD"])?;
        let status = run_git(&wt, &["status", "--porcelain", "--untracked-files=all"])?;
        if head != base_sha || !status.is_empty() {
            return Err("worktree reset verification failed".into());
        }
        Ok(base_sha)
    }

    /// Save uncommitted diff and untracked files from a dirty worktree into a
    /// private `0700` backup directory before resetting.
    pub fn backup_worktree(worktree_path: &Path, backup_dir: &Path) -> Result<Option<PathBuf>> {
        if !worktree_path.exists() {
            return Ok(None);
        }
        let run_git = |args: &[&str]| -> Result<Vec<u8>> {
            let out = Command::new("git")
                .current_dir(worktree_path)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()?;
            if !out.status.success() {
                return Err(format!(
                    "git {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                )
                .into());
            }
            Ok(out.stdout)
        };
        let status = run_git(&["status", "--porcelain", "--untracked-files=all"])?;
        if status.is_empty() {
            return Ok(None);
        }
        ensure_private_dir(backup_dir)?;
        let ts = real_now_secs();
        let dest = backup_dir.join(format!("backup-{ts}-{}", std::process::id()));
        fs::create_dir_all(&dest)?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;
        fs::write(dest.join("status.txt"), &status)?;
        let diff = run_git(&["diff", "HEAD"])?;
        fs::write(dest.join("worktree.diff"), &diff)?;
        Ok(Some(dest))
    }
}

/// Parameters for `FleetOrchestratorLedger::provision_slot`.
#[derive(Clone, Debug)]
pub struct SlotProvision<'a> {
    pub slot_id: &'a str,
    pub role: &'a str,
    pub signer_npub: &'a str,
    pub grant_ids: Vec<String>,
    pub worktree_path: Option<String>,
    pub preset: Option<String>,
}

/// Parameters for `FleetOrchestratorLedger::assign_slot`.
#[derive(Clone, Copy, Debug)]
pub struct SlotAssignment<'a> {
    pub task_id: &'a str,
    pub claim_id: &'a str,
    pub generation: &'a str,
    pub claim_revision: i64,
    pub requeue_reason: Option<&'a str>,
    pub operation_id: &'a str,
    pub lease_expires_at: u64,
    pub owner_pid: Option<u32>,
}
