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

const SECRET_MARKERS: [&str; 6] = [
    "nsec1",
    "ghp_",
    "github_pat_",
    "sk-",
    "Bearer ",
    "-----BEGIN ",
];

fn real_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn current_hostname() -> String {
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

pub fn sanitize_telemetry_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let lower = cleaned.to_ascii_lowercase();
    let has_marker = SECRET_MARKERS
        .iter()
        .any(|m| lower.contains(&m.to_ascii_lowercase()));
    let has_labeled_hex = ["secret=", "secret:", "token=", "token:", "key=", "key:"]
        .iter()
        .any(|label| {
            lower.find(label).is_some_and(|pos| {
                let after = lower[pos + label.len()..].trim_start();
                after.bytes().take_while(|b| b.is_ascii_hexdigit()).count() >= 32
            })
        });
    if has_marker || has_labeled_hex {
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

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FleetOrchestratorEnrollment {
    pub id: String,
    pub project: String,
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
        && !branch
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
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
}

/// Signed task state item supplied to `reconcile_against_signed_state`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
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
    if !meta.file_type().is_file() || meta.uid() != uid() || (meta.permissions().mode() & 0o077) != 0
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
        if err.raw_os_error() != Some(libc::EWOULDBLOCK)
            && err.raw_os_error() != Some(libc::EAGAIN)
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
        self.doc.fallback_events.push(FallbackEvent {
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

    pub fn revocations(&self) -> &BTreeMap<String, PendingRevocation> {
        &self.doc.revocations
    }

    pub fn dispatches(&self) -> &BTreeMap<String, DispatchRecord> {
        &self.doc.dispatches
    }

    pub fn release_notes_items(&self) -> &BTreeMap<String, ReleaseNotesIntegrationItem> {
        &self.doc.release_notes_items
    }

    pub fn provision_slot(
        &mut self,
        slot_id: &str,
        role: &str,
        signer_npub: &str,
        grant_ids: Vec<String>,
        worktree_path: Option<String>,
        preset: Option<String>,
        now: u64,
    ) -> Result<()> {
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

    #[allow(clippy::too_many_arguments)]
    pub fn assign_slot(
        &mut self,
        slot_id: &str,
        task_id: &str,
        claim_id: &str,
        generation: &str,
        claim_revision: i64,
        requeue_reason: Option<&str>,
        operation_id: &str,
        lease_expires_at: u64,
        owner_pid: Option<u32>,
        now: u64,
    ) -> Result<bool> {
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
        let slot = self
            .doc
            .slots
            .get_mut(slot_id)
            .ok_or("unknown fleet slot")?;
        slot.needs_worktree_reset = false;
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
            slot.owner_pid = None;
            slot.needs_worktree_reset = true;
            slot.task_id.clone()
        };
        self.push_fallback_event(now, Some(slot_id), task_id.as_deref(), "quarantine", &sanitized);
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
        if self.doc.revocations.contains_key(&handoff.handoff_operation_id) {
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
    pub fn mark_revocation_completed(&mut self, handoff_operation_id: &str, now: u64) -> Result<bool> {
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
        if !valid_fleet_id(&item.task_id)
            || !lower_hex(&item.head_sha, 40)
            || item.pr_number == 0
        {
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
                    slot.owner_pid = None;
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
        let remaining_active = self
            .doc
            .slots
            .values()
            .filter(|s| s.state == SlotState::Active)
            .count();
        if let FleetDrainState::Draining { reason, .. } = &self.doc.drain
            && remaining_active == 0
        {
            self.doc.drain = FleetDrainState::Drained {
                completed_at: now,
                reason: reason.clone(),
            };
            drain_finished = true;
            changed = true;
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
            return Err(format!("refusing worktree reset while worker PID {pid} is still alive").into());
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
        let base_sha = run_git(repo_root, &["rev-parse", "--verify", &format!("{base_branch}^{{commit}}")])?;
        if !lower_hex(&base_sha, 40) {
            return Err("base_branch did not resolve to a 40-hex commit SHA".into());
        }

        if !wt.exists() {
            if let Some(parent) = wt.parent() {
                fs::create_dir_all(parent)?;
            }
            let wt_str = wt.to_str().ok_or("worktree path not valid UTF-8")?;
            run_git(repo_root, &["worktree", "add", "--detach", wt_str, &base_sha])?;
        } else {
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
}
