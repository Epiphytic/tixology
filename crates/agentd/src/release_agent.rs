//! Host-side enrollment validation, AAF-01 Section 3.5 grant-ceiling checks,
//! and durable crash-safe retry/step-checkpoint ledger with immutable release
//! commitment guards for the Isolated Release Agent (`AAF-04`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    ci_listener::{MAX_CAPACITY, principal},
    files::{private_file, uid, valid_id},
    review_fix::{GrantAction, TreeGrant, TreeKind},
};

pub const MIN_MAX_RETRIES: u32 = 1;
pub const MAX_MAX_RETRIES: u32 = 16;
pub const DEFAULT_ABANDONED_TTL_SECS: u64 = 15 * 60;
pub const OFFICIAL_PRODUCTION_REPOSITORY: &str = "epiphytic/tixology";
pub const OFFICIAL_PRODUCTION_REPOSITORY_ID: i64 = 1_481_722_192;
const LOCK_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(15);
const LEDGER_FILE: &str = "release-agent-ledger.json";
const LOCK_FILE: &str = "release-agent-ledger.lock";
const PENDING_FILE: &str = ".release-agent-ledger.json.pending";
const MAX_LEDGER_BYTES: usize = 2 * 1024 * 1024;
const MAX_RELEASE_ID_BYTES: usize = 128;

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

fn pid_is_definitely_dead(pid: u32) -> bool {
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

fn valid_release_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=MAX_RELEASE_ID_BYTES).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && !id.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b':'))
}

fn valid_release_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let mut parts = rest.split('.');
    let (Some(maj), Some(min), Some(pat), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [maj, min, pat].iter().all(|s| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && !(s.len() > 1 && s.starts_with('0'))
    })
}

fn valid_secret_ref(value: &str) -> bool {
    if value.len() > 256 {
        return false;
    }
    let Some(rest) = value.strip_prefix("secret://") else {
        return false;
    };
    !rest.is_empty()
        && rest.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

fn valid_egress_origin(origin: &str) -> bool {
    if origin.is_empty()
        || origin.len() > 256
        || origin.chars().any(|c| c.is_control() || c.is_whitespace())
        || origin.contains('?')
        || origin.contains('#')
        || origin.contains('@')
    {
        return false;
    }
    if let Some(rest) = origin.strip_prefix("https://") {
        !rest.is_empty() && !rest.contains('/')
    } else if let Some(rest) = origin.strip_prefix("http://") {
        let host = if let Some(br) = rest.strip_prefix('[') {
            br.split_once(']').map(|(h, _)| h).unwrap_or("")
        } else {
            rest.split(':').next().unwrap_or("")
        };
        !rest.contains('/') && matches!(host, "127.0.0.1" | "::1" | "localhost")
    } else {
        false
    }
}

fn placement_matches_isolation(placement: &str, mode: &str) -> bool {
    matches!(
        (placement, mode),
        ("local" | "gcp", "dedicated-host")
            | ("devcontainer", "devcontainer-egress-fence")
            | ("localvm", "localvm-isolated")
            | ("kubernetes", "kubernetes-network-policy")
    )
}

fn valid_repo_name(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !name.contains('/')
        && !owner.is_empty()
        && !name.is_empty()
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && (name.as_bytes()[0].is_ascii_alphanumeric() || name.as_bytes()[0] == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Verify that grants strictly obey the AAF-01 Section 3.5 Isolated Release
/// Agent ceiling via `tixology_identity::validate_release_agent_grants_canonical`.
pub fn validate_release_agent_grants(grants: &[TreeGrant]) -> Result<()> {
    let action_name = |a: GrantAction| match a {
        GrantAction::Read => "read",
        GrantAction::Claim => "claim",
        GrantAction::Suggest => "suggest",
        GrantAction::Write => "write",
        GrantAction::Approve => "approve",
        GrantAction::SecretsManage => "secrets_manage",
        GrantAction::Append => "append",
    };
    let tree_name = |t: TreeKind| match t {
        TreeKind::Task => "task",
        TreeKind::Spec => "spec",
        TreeKind::History => "history",
    };
    let action_vecs: Vec<Vec<&'static str>> = grants
        .iter()
        .map(|g| g.actions.iter().copied().map(action_name).collect())
        .collect();
    let tuples: Vec<(&'static str, &str, &[&'static str])> = grants
        .iter()
        .zip(action_vecs.iter())
        .map(|(g, actions)| (tree_name(g.tree), g.branch.as_str(), actions.as_slice()))
        .collect();
    tixology_identity::validate_release_agent_grants_canonical(&tuples)
        .map_err(|(_code, msg)| msg.into())
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAgentEnrollment {
    pub id: String,
    pub project: String,
    pub audience: String,
    pub release_agent_npub: String,
    /// Optional dedicated placement-attestation provisioner npub (distinct from
    /// release-agent and all peer fleet roles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioner_npub: Option<String>,
    /// Map of peer fleet role name -> npub. Must include at least
    /// `builder`, `reviewer`, `review_fixer`, and `detached_integrator`.
    pub other_role_npubs: BTreeMap<String, String>,
    pub placement: String,
    pub network_isolation_mode: String,
    pub signer_ref: String,
    pub tag_key_ref: String,
    pub release_mode: String,
    pub repository: String,
    pub repository_id: i64,
    pub egress_allowlist: Vec<String>,
    pub capacity: usize,
    pub max_retries: u32,
    #[serde(default)]
    pub allow_production_deploy: bool,
}

impl ReleaseAgentEnrollment {
    pub fn validate(&self) -> Result<()> {
        if !valid_id(&self.id)
            || !valid_id(&self.project)
            || !valid_id(&self.audience)
            || !(1..=MAX_CAPACITY).contains(&self.capacity)
            || !(MIN_MAX_RETRIES..=MAX_MAX_RETRIES).contains(&self.max_retries)
        {
            return Err("invalid release-agent enrollment metadata or bounds".into());
        }
        if self.allow_production_deploy {
            return Err(
                "release-agent enrollment must not enable production deployment outside GitHub Releases"
                    .into(),
            );
        }
        if !placement_matches_isolation(&self.placement, &self.network_isolation_mode) {
            return Err(
                "release-agent placement and network_isolation_mode are incompatible".into(),
            );
        }
        if !valid_secret_ref(&self.signer_ref)
            || !valid_secret_ref(&self.tag_key_ref)
            || self.signer_ref == self.tag_key_ref
        {
            return Err(
                "release-agent signer_ref and tag_key_ref must be distinct valid secret:// refs"
                    .into(),
            );
        }
        if !valid_repo_name(&self.repository) || self.repository_id <= 0 {
            return Err("invalid release-agent repository or repository_id".into());
        }
        match self.release_mode.as_str() {
            "production" => {
                if !self
                    .repository
                    .eq_ignore_ascii_case(OFFICIAL_PRODUCTION_REPOSITORY)
                    || self.repository_id != OFFICIAL_PRODUCTION_REPOSITORY_ID
                {
                    return Err(
                        "production release_mode only allows epiphytic/tixology (id 1481722192)"
                            .into(),
                    );
                }
            }
            "shadow" => {
                if self
                    .repository
                    .eq_ignore_ascii_case(OFFICIAL_PRODUCTION_REPOSITORY)
                    || self.repository_id == OFFICIAL_PRODUCTION_REPOSITORY_ID
                {
                    return Err(
                        "shadow release_mode forbids epiphytic/tixology (id 1481722192)".into(),
                    );
                }
            }
            _ => return Err("release_mode must be shadow or production".into()),
        }
        if self.egress_allowlist.is_empty() || self.egress_allowlist.len() > 16 {
            return Err("release-agent egress_allowlist must contain 1..=16 origins".into());
        }
        let mut seen_origins = BTreeSet::new();
        for origin in &self.egress_allowlist {
            if !valid_egress_origin(origin) || !seen_origins.insert(origin.to_ascii_lowercase()) {
                return Err(format!("invalid or duplicate release egress origin: {origin}").into());
            }
        }
        for required_role in ["builder", "reviewer", "review_fixer", "detached_integrator"] {
            if !self.other_role_npubs.contains_key(required_role) {
                return Err(format!(
                    "release-agent enrollment missing required peer role npub: {required_role}"
                )
                .into());
            }
        }
        let release_pk = principal(&self.release_agent_npub)?;
        for (role, npub) in &self.other_role_npubs {
            if role.trim().is_empty() {
                return Err("peer role name must not be empty".into());
            }
            let peer_pk = principal(npub)?;
            if peer_pk == release_pk {
                return Err(format!(
                    "release-agent signer npub must differ from peer role '{role}'"
                )
                .into());
            }
        }
        if let Some(prov_npub) = &self.provisioner_npub {
            let prov_pk = principal(prov_npub)?;
            if prov_pk == release_pk {
                return Err(
                    "release-agent provisioner_npub must differ from release_agent_npub".into(),
                );
            }
            for (role, npub) in &self.other_role_npubs {
                if principal(npub)? == prov_pk {
                    return Err(format!(
                        "release-agent provisioner_npub must differ from peer role '{role}'"
                    )
                    .into());
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAttemptKey {
    pub tag: String,
    pub commit: String,
    pub release_ticket_id: String,
    pub revision: i64,
}

impl ReleaseAttemptKey {
    pub fn validate(&self) -> Result<()> {
        if !valid_release_tag(&self.tag)
            || !lower_hex(&self.commit, 40)
            || !valid_release_id(&self.release_ticket_id)
            || self.revision <= 0
        {
            return Err("invalid release-agent attempt key".into());
        }
        Ok(())
    }

    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"tixology/agentd/release-agent-attempt/v1\0");
        h.update(self.tag.as_bytes());
        h.update(b"\0");
        h.update(self.commit.as_bytes());
        h.update(b"\0");
        h.update(self.release_ticket_id.as_bytes());
        h.update(b"\0");
        h.update(self.revision.to_be_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseStepCheckpoints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_review_request_id: Option<String>,
    /// Legacy v1 field retained read-only for backward-compatible deserialization.
    #[serde(default, rename = "pr_review_accepted", skip_serializing)]
    pub _legacy_pr_review_accepted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit: Option<String>,
    #[serde(default)]
    pub workflow_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement_sha256: Option<String>,
    #[serde(default)]
    pub asset_digests: BTreeMap<String, String>,
    #[serde(default)]
    pub published: bool,
    #[serde(default)]
    pub provenance_verified: bool,
    #[serde(default)]
    pub local_cli_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cli_tix_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cli_tixology_version: Option<String>,
    #[serde(default)]
    pub evidence_recorded: bool,
    #[serde(default)]
    pub closed_out: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TagCommitment {
    pub commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement_sha256: Option<String>,
    #[serde(default)]
    pub asset_digests: BTreeMap<String, String>,
}

impl TagCommitment {
    fn has_commit_lock(&self) -> bool {
        self.tag_sha.is_some()
            || self.release_id.is_some()
            || self.statement_sha256.is_some()
            || !self.asset_digests.is_empty()
    }

    fn has_immutable_fields(&self) -> bool {
        self.work_kind.is_some() || self.has_commit_lock()
    }

    fn seed_checkpoints(&self, cp: &mut ReleaseStepCheckpoints) {
        if cp.work_kind.is_none() {
            cp.work_kind = self.work_kind.clone();
        }
        if cp.tag_sha.is_none() {
            cp.tag_sha = self.tag_sha.clone();
        }
        if cp.release_id.is_none() {
            cp.release_id = self.release_id;
        }
        if cp.statement_sha256.is_none() {
            cp.statement_sha256 = self.statement_sha256.clone();
        }
        for (k, v) in &self.asset_digests {
            cp.asset_digests
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }
    }

    fn verify_matches(&self, commit: &str, next: &ReleaseStepCheckpoints) -> Result<()> {
        // V4-1: Only lock `commit` once an actual release artifact/tag/statement commitment exists.
        if self.has_commit_lock() && !self.commit.is_empty() && self.commit != commit {
            return Err(format!(
                "immutable release violation: tag already committed to commit {}, got {commit}",
                self.commit
            )
            .into());
        }
        let prior = ReleaseStepCheckpoints {
            work_kind: self.work_kind.clone(),
            tag_sha: self.tag_sha.clone(),
            release_id: self.release_id,
            statement_sha256: self.statement_sha256.clone(),
            asset_digests: self.asset_digests.clone(),
            ..ReleaseStepCheckpoints::default()
        };
        verify_immutable_release_commitment(&prior, next)
    }

    fn merge_from(&mut self, commit: &str, cp: &ReleaseStepCheckpoints) -> Result<()> {
        self.verify_matches(commit, cp)?;
        // V4-1: Never bind PrepareReleaseNotesPr as a permanent TagCommitment work_kind or commit.
        if let Some(kind) = &cp.work_kind
            && kind != "prepare_release_notes_pr"
            && self.work_kind.is_none()
        {
            self.work_kind = Some(kind.clone());
        }
        let cp_has_artifact = cp.tag_sha.is_some()
            || cp.release_id.is_some()
            || cp.statement_sha256.is_some()
            || !cp.asset_digests.is_empty();
        if cp_has_artifact && !self.has_commit_lock() {
            self.commit = commit.to_owned();
        }
        if self.tag_sha.is_none() {
            self.tag_sha = cp.tag_sha.clone();
        }
        if self.release_id.is_none() {
            self.release_id = cp.release_id;
        }
        if self.statement_sha256.is_none() {
            self.statement_sha256 = cp.statement_sha256.clone();
        }
        for (k, v) in &cp.asset_digests {
            self.asset_digests
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }
        Ok(())
    }
}

/// Refuse any update that mutates an already-recorded `tag_sha`,
/// `release_id`, `statement_sha256`, or any entry in `asset_digests` on retry.
pub fn verify_immutable_release_commitment(
    prior: &ReleaseStepCheckpoints,
    next: &ReleaseStepCheckpoints,
) -> Result<()> {
    if let (Some(prev_kind), Some(new_kind)) = (&prior.work_kind, &next.work_kind)
        && prev_kind != new_kind
    {
        return Err(format!(
            "work_kind_mismatch: tag already bound to work_kind '{prev_kind}', got '{new_kind}'"
        )
        .into());
    }
    if prior.work_kind.is_some() && next.work_kind.is_none() {
        return Err("work_kind_mismatch: work_kind was cleared across retry".into());
    }
    if let (Some(prev_tag), Some(new_tag)) = (&prior.tag_sha, &next.tag_sha)
        && prev_tag != new_tag
    {
        return Err("immutable release violation: tag_sha changed across retry".into());
    }
    if prior.tag_sha.is_some() && next.tag_sha.is_none() {
        return Err("immutable release violation: tag_sha was cleared across retry".into());
    }
    if let (Some(prev_rid), Some(new_rid)) = (prior.release_id, next.release_id)
        && prev_rid != new_rid
    {
        return Err("immutable release violation: release_id changed across retry".into());
    }
    if prior.release_id.is_some() && next.release_id.is_none() {
        return Err("immutable release violation: release_id was cleared across retry".into());
    }
    if let (Some(prev_stmt), Some(new_stmt)) = (&prior.statement_sha256, &next.statement_sha256)
        && prev_stmt != new_stmt
    {
        return Err("immutable release violation: statement_sha256 changed across retry".into());
    }
    if prior.statement_sha256.is_some() && next.statement_sha256.is_none() {
        return Err(
            "immutable release violation: statement_sha256 was cleared across retry".into(),
        );
    }
    for (asset, prev_digest) in &prior.asset_digests {
        match next.asset_digests.get(asset) {
            Some(new_digest) if new_digest == prev_digest => {}
            _ => {
                return Err(format!(
                    "immutable release violation: asset digest for '{asset}' changed or disappeared across retry"
                )
                .into());
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedReleaseOutcome {
    pub action: String,
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement_sha256: Option<String>,
    pub summary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    InFlight,
    Completed,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAttemptRecord {
    pub key: ReleaseAttemptKey,
    pub attempt: u32,
    pub state: AttemptState,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_host: Option<String>,
    #[serde(default)]
    pub checkpoints: ReleaseStepCheckpoints,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<RecordedReleaseOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseReservation {
    Reserved {
        attempt: u32,
        checkpoints: ReleaseStepCheckpoints,
    },
    AlreadyCompleted {
        attempt: u32,
        outcome: RecordedReleaseOutcome,
    },
    InFlight {
        attempt: u32,
    },
    RetryCapExceeded {
        tag: String,
        attempts_used: u32,
        max_retries: u32,
    },
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LedgerState {
    version: u32,
    tag_attempts: BTreeMap<String, u32>,
    #[serde(default)]
    tag_commitments: BTreeMap<String, TagCommitment>,
    records: BTreeMap<String, ReleaseAttemptRecord>,
}

fn effective_tag_commitment(state: &LedgerState, tag: &str) -> Option<TagCommitment> {
    if let Some(c) = state.tag_commitments.get(tag) {
        return Some(c.clone());
    }
    // Backfill view for legacy ledgers written before `tag_commitments` existed.
    let mut derived: Option<TagCommitment> = None;
    for rec in state.records.values() {
        if rec.key.tag != tag {
            continue;
        }
        let cp = &rec.checkpoints;
        if cp.work_kind.is_none()
            && cp.tag_sha.is_none()
            && cp.release_id.is_none()
            && cp.statement_sha256.is_none()
            && cp.asset_digests.is_empty()
        {
            continue;
        }
        let entry = derived.get_or_insert_with(|| TagCommitment {
            commit: rec.key.commit.clone(),
            ..TagCommitment::default()
        });
        let _ = entry.merge_from(&rec.key.commit, cp);
    }
    derived
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseLedgerSummary {
    pub version: u32,
    pub max_retries: u32,
    pub tracked_tags: usize,
    pub total_records: usize,
    pub in_flight: usize,
    pub completed: usize,
    pub failed: usize,
}

/// Durable, single-host, crash-safe retry and step-checkpoint ledger for the
/// Isolated Release Agent stored inside a private `0700` directory.
pub struct ReleaseLedger {
    dir: PathBuf,
    max_retries: u32,
}

impl ReleaseLedger {
    pub fn open(dir: &Path, max_retries: u32) -> Result<Self> {
        if !(MIN_MAX_RETRIES..=MAX_MAX_RETRIES).contains(&max_retries) {
            return Err("max_retries must be within 1..=16".into());
        }
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o7777 != 0o700 {
            return Err("release-agent ledger directory must be an owned 0700 directory".into());
        }
        let canonical = dir.canonicalize()?;
        let state_path = canonical.join(LEDGER_FILE);
        if let Ok(state_meta) = fs::symlink_metadata(&state_path) {
            private_file(&state_meta)?;
        }
        Ok(Self {
            dir: canonical,
            max_retries,
        })
    }

    fn with_lock<T>(&self, f: impl FnOnce(&mut LedgerState) -> Result<(T, bool)>) -> Result<T> {
        let lock_path = self.dir.join(LOCK_FILE);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lock_path)?;
        private_file(&lock.metadata()?)?;
        let deadline = std::time::Instant::now() + LOCK_WAIT_TIMEOUT;
        loop {
            // SAFETY: lock is a valid open file descriptor owned by this scope.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            let would_block = err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN);
            if !would_block || std::time::Instant::now() >= deadline {
                return Err(format!("could not acquire release-agent ledger lock: {err}").into());
            }
            std::thread::sleep(LOCK_POLL_INTERVAL);
        }
        let mut state = self.load_locked()?;
        let (out, dirty) = f(&mut state)?;
        if dirty {
            self.save_locked(&state)?;
        }
        Ok(out)
    }

    fn load_locked(&self) -> Result<LedgerState> {
        let path = self.dir.join(LEDGER_FILE);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(LedgerState {
                    version: 1,
                    tag_attempts: BTreeMap::new(),
                    tag_commitments: BTreeMap::new(),
                    records: BTreeMap::new(),
                });
            }
            Err(e) => return Err(e.into()),
        };
        private_file(&meta)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;
        private_file(&file.metadata()?)?;
        let mut bytes = Vec::new();
        file.take((MAX_LEDGER_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err("release-agent ledger exceeds size limit".into());
        }
        let state: LedgerState = serde_json::from_slice(&bytes)?;
        if state.version != 1 {
            return Err("unsupported release-agent ledger version".into());
        }
        Ok(state)
    }

    fn save_locked(&self, state: &LedgerState) -> Result<()> {
        let bytes = serde_json::to_vec(state)?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err("release-agent ledger exceeds size limit".into());
        }
        let path = self.dir.join(LEDGER_FILE);
        let mut tmp = tempfile::Builder::new()
            .prefix(PENDING_FILE)
            .permissions(fs::Permissions::from_mode(0o600))
            .tempfile_in(&self.dir)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path)?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    pub fn reserve(&self, key: &ReleaseAttemptKey, now_secs: u64) -> Result<ReleaseReservation> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            let tag_commitment = effective_tag_commitment(state, &key.tag);
            if let Some(commitment) = &tag_commitment
                && commitment.has_commit_lock()
                && !commitment.commit.is_empty()
                && commitment.commit != key.commit
            {
                return Err(format!(
                    "immutable release violation: tag '{}' already committed to commit {}, got {}",
                    key.tag, commitment.commit, key.commit
                )
                .into());
            }
            if let Some(existing) = state.records.get(&digest) {
                return match existing.state {
                    AttemptState::Completed => Ok((
                        ReleaseReservation::AlreadyCompleted {
                            attempt: existing.attempt,
                            outcome: existing
                                .outcome
                                .clone()
                                .ok_or("completed attempt missing outcome")?,
                        },
                        false,
                    )),
                    AttemptState::InFlight => Ok((
                        ReleaseReservation::InFlight {
                            attempt: existing.attempt,
                        },
                        false,
                    )),
                    AttemptState::Failed => {
                        let used = *state.tag_attempts.get(&key.tag).unwrap_or(&0);
                        if used >= self.max_retries {
                            return Ok((
                                ReleaseReservation::RetryCapExceeded {
                                    tag: key.tag.clone(),
                                    attempts_used: used,
                                    max_retries: self.max_retries,
                                },
                                false,
                            ));
                        }
                        let next_attempt = used + 1;
                        state.tag_attempts.insert(key.tag.clone(), next_attempt);
                        let mut checkpoints = existing.checkpoints.clone();
                        if let Some(commitment) = &tag_commitment {
                            commitment.seed_checkpoints(&mut checkpoints);
                            commitment.verify_matches(&key.commit, &checkpoints)?;
                        }
                        state.records.insert(
                            digest,
                            ReleaseAttemptRecord {
                                key: key.clone(),
                                attempt: next_attempt,
                                state: AttemptState::InFlight,
                                updated_at: now_secs,
                                started_at: Some(real_now_secs()),
                                owner_pid: Some(std::process::id()),
                                owner_host: Some(current_hostname()),
                                checkpoints: checkpoints.clone(),
                                outcome: None,
                                failure_code: None,
                            },
                        );
                        Ok((
                            ReleaseReservation::Reserved {
                                attempt: next_attempt,
                                checkpoints,
                            },
                            true,
                        ))
                    }
                };
            }
            let used = *state.tag_attempts.get(&key.tag).unwrap_or(&0);
            if used >= self.max_retries {
                return Ok((
                    ReleaseReservation::RetryCapExceeded {
                        tag: key.tag.clone(),
                        attempts_used: used,
                        max_retries: self.max_retries,
                    },
                    false,
                ));
            }
            let next_attempt = used + 1;
            state.tag_attempts.insert(key.tag.clone(), next_attempt);
            let mut checkpoints = ReleaseStepCheckpoints::default();
            if let Some(commitment) = &tag_commitment {
                commitment.seed_checkpoints(&mut checkpoints);
            }
            state.records.insert(
                digest,
                ReleaseAttemptRecord {
                    key: key.clone(),
                    attempt: next_attempt,
                    state: AttemptState::InFlight,
                    updated_at: now_secs,
                    started_at: Some(real_now_secs()),
                    owner_pid: Some(std::process::id()),
                    owner_host: Some(current_hostname()),
                    checkpoints: checkpoints.clone(),
                    outcome: None,
                    failure_code: None,
                },
            );
            Ok((
                ReleaseReservation::Reserved {
                    attempt: next_attempt,
                    checkpoints,
                },
                true,
            ))
        })
    }

    /// Release an `InFlight` reservation WITHOUT incrementing `tag_attempts`
    /// while preserving any checkpoints already recorded (e.g. `AwaitingPrReview`).
    pub fn release_waiting_pr_review(
        &self,
        key: &ReleaseAttemptKey,
        checkpoints: ReleaseStepCheckpoints,
        now_secs: u64,
    ) -> Result<()> {
        self.release_waiting(key, checkpoints, "awaiting_pr_review", now_secs)
    }

    /// Release an `InFlight` reservation WITHOUT incrementing `tag_attempts`,
    /// preserving recorded checkpoints (used for `awaiting_pr_review` and
    /// `waiting_for_workflow`).
    pub fn release_waiting(
        &self,
        key: &ReleaseAttemptKey,
        checkpoints: ReleaseStepCheckpoints,
        reason_code: &str,
        now_secs: u64,
    ) -> Result<()> {
        key.validate()?;
        if !valid_id(reason_code) {
            return Err("invalid waiting reason code".into());
        }
        let digest = key.digest();
        self.with_lock(|state| {
            let mut commitment = effective_tag_commitment(state, &key.tag).unwrap_or_default();
            if commitment.has_immutable_fields() {
                commitment.verify_matches(&key.commit, &checkpoints)?;
            }
            let record = state
                .records
                .get_mut(&digest)
                .ok_or("unknown release-agent attempt")?;
            if record.state != AttemptState::InFlight {
                return Err("cannot release non-in-flight release-agent attempt".into());
            }
            verify_immutable_release_commitment(&record.checkpoints, &checkpoints)?;
            commitment.merge_from(&key.commit, &checkpoints)?;
            if commitment.has_immutable_fields() {
                state.tag_commitments.insert(key.tag.clone(), commitment);
            }
            record.checkpoints = checkpoints;
            record.state = AttemptState::Failed;
            record.updated_at = now_secs;
            record.failure_code = Some(reason_code.to_owned());
            if let Some(used) = state.tag_attempts.get_mut(&key.tag) {
                if *used <= 1 {
                    state.tag_attempts.remove(&key.tag);
                } else {
                    *used -= 1;
                }
            }
            Ok(((), true))
        })
    }

    pub fn update_checkpoints(
        &self,
        key: &ReleaseAttemptKey,
        checkpoints: ReleaseStepCheckpoints,
        now_secs: u64,
    ) -> Result<()> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            let mut commitment = effective_tag_commitment(state, &key.tag).unwrap_or_default();
            if commitment.has_immutable_fields() {
                commitment.verify_matches(&key.commit, &checkpoints)?;
            }
            let record = state
                .records
                .get_mut(&digest)
                .ok_or("unknown release-agent attempt")?;
            verify_immutable_release_commitment(&record.checkpoints, &checkpoints)?;
            commitment.merge_from(&key.commit, &checkpoints)?;
            if commitment.has_immutable_fields() {
                state.tag_commitments.insert(key.tag.clone(), commitment);
            }
            record.checkpoints = checkpoints;
            record.updated_at = now_secs;
            Ok(((), true))
        })
    }

    pub fn tag_commitment(&self, tag: &str) -> Result<Option<TagCommitment>> {
        self.with_lock(|state| Ok((effective_tag_commitment(state, tag), false)))
    }

    pub fn complete(
        &self,
        key: &ReleaseAttemptKey,
        outcome: RecordedReleaseOutcome,
        now_secs: u64,
    ) -> Result<()> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            let mut commitment = effective_tag_commitment(state, &key.tag).unwrap_or_default();
            let record = state
                .records
                .get_mut(&digest)
                .ok_or("unknown release-agent attempt")?;
            if let (Some(prev_tag), Some(new_tag)) = (&record.checkpoints.tag_sha, &outcome.tag_sha)
                && prev_tag != new_tag
            {
                return Err(
                    "immutable release violation: outcome tag_sha differs from checkpoint".into(),
                );
            }
            if let (Some(prev_tag), Some(new_tag)) = (&commitment.tag_sha, &outcome.tag_sha)
                && prev_tag != new_tag
            {
                return Err(
                    "immutable release violation: outcome tag_sha differs from tag commitment"
                        .into(),
                );
            }
            if let (Some(prev_rid), Some(new_rid)) = (commitment.release_id, outcome.release_id)
                && prev_rid != new_rid
            {
                return Err(
                    "immutable release violation: outcome release_id differs from tag commitment"
                        .into(),
                );
            }
            if let (Some(prev_stmt), Some(new_stmt)) = (
                &record.checkpoints.statement_sha256,
                &outcome.statement_sha256,
            ) && prev_stmt != new_stmt
            {
                return Err(
                    "immutable release violation: outcome statement_sha256 differs from checkpoint"
                        .into(),
                );
            }
            if let (Some(prev_stmt), Some(new_stmt)) = (
                &commitment.statement_sha256,
                &outcome.statement_sha256,
            ) && prev_stmt != new_stmt
            {
                return Err(
                    "immutable release violation: outcome statement_sha256 differs from tag commitment"
                        .into(),
                );
            }
            commitment.merge_from(&key.commit, &record.checkpoints)?;
            if commitment.commit.is_empty() {
                commitment.commit = key.commit.clone();
            }
            if commitment.tag_sha.is_none() {
                commitment.tag_sha = outcome.tag_sha.clone();
            }
            if commitment.release_id.is_none() {
                commitment.release_id = outcome.release_id;
            }
            if commitment.statement_sha256.is_none() {
                commitment.statement_sha256 = outcome.statement_sha256.clone();
            }
            if commitment.has_immutable_fields() {
                state.tag_commitments.insert(key.tag.clone(), commitment);
            }
            record.state = AttemptState::Completed;
            record.updated_at = now_secs;
            record.outcome = Some(outcome);
            record.failure_code = None;
            Ok(((), true))
        })
    }

    pub fn record_failure(
        &self,
        key: &ReleaseAttemptKey,
        failure_code: &str,
        now_secs: u64,
    ) -> Result<()> {
        key.validate()?;
        if !valid_id(failure_code) {
            return Err("invalid failure code".into());
        }
        let digest = key.digest();
        self.with_lock(|state| {
            let record = state
                .records
                .get_mut(&digest)
                .ok_or("unknown release-agent attempt")?;
            if record.state == AttemptState::Completed {
                return Err("cannot record failure on completed attempt".into());
            }
            record.state = AttemptState::Failed;
            record.updated_at = now_secs;
            record.failure_code = Some(failure_code.to_owned());
            Ok(((), true))
        })
    }

    pub fn recover_abandoned(&self, now_secs: u64) -> Result<usize> {
        self.recover_abandoned_with_ttl(now_secs, DEFAULT_ABANDONED_TTL_SECS)
    }

    pub fn recover_abandoned_with_ttl(&self, now_secs: u64, ttl_secs: u64) -> Result<usize> {
        self.recover_abandoned_with_options(now_secs, ttl_secs, false)
    }

    pub fn recover_abandoned_with_options(
        &self,
        now_secs: u64,
        ttl_secs: u64,
        force_stale: bool,
    ) -> Result<usize> {
        let host = current_hostname();
        self.with_lock(|state| {
            let mut recovered = 0usize;
            for record in state.records.values_mut() {
                if record.state != AttemptState::InFlight {
                    continue;
                }
                let started = record.started_at.unwrap_or(record.updated_at);
                let expired = now_secs.saturating_sub(started) >= ttl_secs;
                let should_reclaim = match (record.owner_host.as_deref(), record.owner_pid) {
                    (Some(owner_host), Some(pid)) if owner_host == host => {
                        pid_is_definitely_dead(pid) || (force_stale && expired)
                    }
                    _ => expired,
                };
                if should_reclaim {
                    record.state = AttemptState::Failed;
                    record.updated_at = now_secs;
                    record.failure_code = Some("abandoned_after_crash".to_owned());
                    recovered += 1;
                }
            }
            Ok((recovered, recovered > 0))
        })
    }

    pub fn checkpoints_for(
        &self,
        key: &ReleaseAttemptKey,
    ) -> Result<Option<ReleaseStepCheckpoints>> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            Ok((
                state.records.get(&digest).map(|r| r.checkpoints.clone()),
                false,
            ))
        })
    }

    pub fn summary(&self) -> Result<ReleaseLedgerSummary> {
        self.with_lock(|state| {
            let mut in_flight = 0usize;
            let mut completed = 0usize;
            let mut failed = 0usize;
            for record in state.records.values() {
                match record.state {
                    AttemptState::InFlight => in_flight += 1,
                    AttemptState::Completed => completed += 1,
                    AttemptState::Failed => failed += 1,
                }
            }
            Ok((
                ReleaseLedgerSummary {
                    version: state.version,
                    max_retries: self.max_retries,
                    tracked_tags: state.tag_attempts.len(),
                    total_records: state.records.len(),
                    in_flight,
                    completed,
                    failed,
                },
                false,
            ))
        })
    }
}
