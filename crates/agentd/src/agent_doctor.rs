//! Host-side Agent Doctor runtime, read-first RCP-08 collectors, safe
//! fleet-locked orphan worktree pruning with bounded `--no-optional-locks` git
//! subprocesses, and private persistent `AgentDoctorLedger` (`AAF-06`).
//!
//! Pure types, exhaustive redactor, exact structured binary classifier, scoped
//! external attribution, and deterministic proposal generation are re-exported
//! from `tixology_agent_host::doctor` (single source of truth).

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use tixology_agent_host::doctor::{
    BACKOFF_SECS, ClassifiedFinding as DoctorClassifiedFinding, DEFAULT_DEDUP_COOLDOWN_SECS,
    DEFAULT_DWELL_SLA_SECS, DEFAULT_HOURLY_INTERVAL_SECS, DEFAULT_MIN_ORPHAN_AGE_SECS,
    DEFAULT_RECONCILE_GRACE_SECS, DoctorInput as DoctorDiagnosisInput,
    DoctorReport as DoctorDiagnosisReport, ExternalFailureReason as DoctorExternalReason,
    FailureClass as DoctorFailureClass, HarnessBugProposalDraft as DoctorBugProposalDraft,
    HarnessBugReason as DoctorHarnessBugReason, JournalObservation as DoctorJournalObs,
    LeaseObservation as DoctorLeaseObs, QueueHealthObservation as DoctorQueueObs,
    SafeRecoveryAction as DoctorRecoveryAction, SymptomSignal as DoctorSymptomSignal,
    TriggerKind as DoctorTriggerKind, WorktreeObservation as DoctorWorktreeObs,
    backoff_for_attempt, classify_symptom as classify_doctor_symptom,
    compute_error_signature as compute_doctor_error_signature,
    compute_error_signature_scoped as compute_doctor_error_signature_scoped,
    contains_secret_or_private_path, diagnose as diagnose_doctor_input, idempotency_key_for_epoch,
    normalize_symptom_for_signature, redact_text, sanitize_structured_id, sanitize_worktree_label,
};

use crate::{
    Result,
    ci_listener::principal,
    files::{uid, valid_id},
    fleet_orchestrator::{
        FleetOrchestratorLedger, SlotState, current_hostname, pid_is_definitely_dead,
    },
    review_fix::{GrantAction, TreeGrant, TreeKind},
};

pub const MAX_RECENT_RUNS: usize = 64;
pub const MAX_ADVISORIES: usize = 64;
pub const MAX_PRUNED_WORKTREES: usize = 64;
pub const MAX_FILED_FINDINGS: usize = 256;

const LEDGER_FILE: &str = "agent-doctor-ledger.json";
const LOCK_FILE: &str = "agent-doctor-ledger.lock";
const PENDING_FILE: &str = ".agent-doctor-ledger.json.pending";
const MAX_LEDGER_BYTES: usize = 4 * 1024 * 1024;
const LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(15);
const GIT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_GIT_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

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

// ---------------------------------------------------------------------------
// Bounded git subprocess runner (S7: timeout + process-group kill +
// `--no-optional-locks` on read-only git calls).
// ---------------------------------------------------------------------------

fn kill_process_group(pgid: u32) {
    if let Ok(pid) = libc::pid_t::try_from(pgid)
        && pid > 0
    {
        // SAFETY: pgid was started with process_group(0) by this function.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

fn spawn_capped_reader<R: Read + Send + 'static>(mut reader: R) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = MAX_GIT_OUTPUT_BYTES.saturating_sub(buf.len());
                    if room == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
        }
        buf
    })
}

fn run_git_bounded<S: AsRef<OsStr>>(args: &[S], timeout: Duration) -> Result<Output> {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn()?;
    let pgid = child.id();
    let stdout_handle = child.stdout.take().map(spawn_capped_reader);
    let stderr_handle = child.stderr.take().map(spawn_capped_reader);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                kill_process_group(pgid);
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err("git subprocess timed out".into());
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    };
    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

// ---------------------------------------------------------------------------
// Read-only collectors (RCP-08 journal, fleet ledger, worktrees, local root)
// ---------------------------------------------------------------------------

/// Read-only inspection of an RCP-08 `tixology-agent-journal` SQLite database.
/// Never modifies or checkpoints the journal. Note: `JournalInspection` does
/// not currently expose a retention-gap counter; callers observe integrity or
/// limit violations via the returned `Result::Err`.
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

fn owner_matches_local_host(owner_host: Option<&str>, local_host: &str) -> bool {
    match owner_host {
        Some(h) if !h.is_empty() && h != "unknown" => h == local_host,
        // Without a known host we cannot safely assume the PID is local.
        _ => false,
    }
}

/// Extract referenced worktree paths from EVERY slot in the fleet ledger
/// regardless of state (`Provisioned`, `Idle`, `Active`, `Draining`,
/// `Quarantined`, `Revoking`, `Revoked`) so an idle or quarantined slot's
/// worktree is NEVER treated as an orphan (B4).
pub fn referenced_worktrees_from_ledger(ledger: &FleetOrchestratorLedger) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for slot in ledger.slots().values() {
        if let Some(ref wt) = slot.worktree_path {
            set.insert(wt.clone());
            if let Ok(canon) = Path::new(wt).canonicalize() {
                set.insert(canon.to_string_lossy().into_owned());
            }
        }
    }
    set
}

fn collect_fleet_ledger_observations(
    ledger: &FleetOrchestratorLedger,
    now: u64,
) -> (
    Vec<DoctorLeaseObs>,
    BTreeSet<String>,
    Vec<DoctorSymptomSignal>,
) {
    let local_host = current_hostname();
    let mut leases = Vec::new();
    let referenced_worktrees = referenced_worktrees_from_ledger(ledger);
    for slot in ledger.slots().values() {
        let is_live_slot = matches!(
            slot.state,
            SlotState::Active | SlotState::Draining | SlotState::Quarantined
        );
        if let Some(ref task_id) = slot.task_id {
            let local_owner = owner_matches_local_host(slot.owner_host.as_deref(), &local_host);
            let (pid_alive, definite_dead) = match (local_owner, slot.owner_pid) {
                (true, Some(pid)) => {
                    let dead = pid_is_definitely_dead(pid);
                    (!dead, dead)
                }
                // Remote host or unknown PID host: do NOT probe locally (S4).
                (false, Some(_)) => (true, false),
                (_, None) => (false, false),
            };
            let dwell_secs = now.saturating_sub(slot.last_heartbeat_at.max(slot.started_at));
            leases.push(DoctorLeaseObs {
                task_id: task_id.clone(),
                slot_id: Some(slot.slot_id.clone()),
                claim_generation: slot.generation.clone(),
                lease_expires_at: slot.lease_expires_at,
                owner_host: slot.owner_host.clone(),
                owner_pid_alive: pid_alive,
                dwell_secs,
                reconcile_grace_secs: None,
                uncertain_write: false,
                human_blocked: false,
                worker_exited_without_receipt: is_live_slot && definite_dead,
                receipt_ids: vec![],
                exit_code: None,
            });
        }
    }
    // B3: Consume `escalate_agent_doctor` fallback events emitted by the
    // Fleet Orchestrator so stuck slots deterministically wake Agent Doctor.
    let mut symptoms = Vec::new();
    for ev in ledger.fallback_events() {
        if ev.kind == "escalate_agent_doctor" {
            symptoms.push(DoctorSymptomSignal {
                component: "fleet_orchestrator".into(),
                code: "escalate_agent_doctor".into(),
                message: ev.detail.clone(),
                task_id: ev.task_id.clone(),
                ..Default::default()
            });
        }
    }
    (leases, referenced_worktrees, symptoms)
}

/// Read-only inspection of a `FleetOrchestratorLedger` returning lease
/// observations and EVERY slot-referenced worktree path without mutating
/// the fleet ledger.
pub fn inspect_fleet_ledger_readonly(
    fleet_dir: &Path,
    now: u64,
) -> Result<(Vec<DoctorLeaseObs>, BTreeSet<String>)> {
    let ledger = FleetOrchestratorLedger::open(fleet_dir)?;
    let (leases, refs, _) = collect_fleet_ledger_observations(&ledger, now);
    Ok((leases, refs))
}

/// Read-only inspection of a `FleetOrchestratorLedger` including
/// `escalate_agent_doctor` fallback event signals.
pub fn inspect_fleet_ledger_with_signals(
    fleet_dir: &Path,
    now: u64,
) -> Result<(
    Vec<DoctorLeaseObs>,
    BTreeSet<String>,
    Vec<DoctorSymptomSignal>,
)> {
    let ledger = FleetOrchestratorLedger::open(fleet_dir)?;
    Ok(collect_fleet_ledger_observations(&ledger, now))
}

/// Collect real host observations from a daemon root directory (`<root>/fleet`,
/// daemon health flag, optional journal) so `tix-agentd doctor-tick` never
/// reports a healthy host as broken on empty stdin (B1, B3).
pub fn collect_local_observations(
    root: &Path,
    now: u64,
    daemon_healthy: bool,
    hourly_due: bool,
) -> DoctorDiagnosisInput {
    let mut input = DoctorDiagnosisInput {
        observed_at: now,
        hourly_due,
        orchestrator_daemon_healthy: daemon_healthy,
        // Healthy defaults unless an actual probe reports failure.
        session_valid: true,
        credentials_valid: true,
        keychain_unlocked: true,
        ..Default::default()
    };
    let fleet_dir = root.join("fleet");
    if fleet_dir.exists()
        && let Ok((leases, _refs, signals)) = inspect_fleet_ledger_with_signals(&fleet_dir, now)
    {
        input.leases.extend(leases);
        input.symptoms.extend(signals);
    }
    input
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

/// Inspect a worktree for uncommitted changes, untracked files, AND gitignored
/// files (like `.env`) using bounded git with `--no-optional-locks` (B4, S7).
/// Returns `(is_dirty, has_ignored_files)`. Fail-closed on error.
fn worktree_status_flags(wt_path: &Path) -> (bool, bool) {
    let Ok(out) = run_git_bounded(
        &[
            OsStr::new("--no-optional-locks"),
            OsStr::new("-C"),
            wt_path.as_os_str(),
            OsStr::new("status"),
            OsStr::new("--porcelain"),
            OsStr::new("--untracked-files=all"),
            OsStr::new("--ignored"),
        ],
        GIT_TIMEOUT,
    ) else {
        return (true, true);
    };
    if !out.status.success() {
        return (true, true);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut is_dirty = false;
    let mut has_ignored = false;
    for line in text.lines() {
        if line.starts_with("!!") {
            has_ignored = true;
        } else if !line.is_empty() {
            is_dirty = true;
        }
    }
    (is_dirty, has_ignored)
}

fn unpushed_commit_count(wt_path: &Path) -> u64 {
    let Ok(out) = run_git_bounded(
        &[
            OsStr::new("--no-optional-locks"),
            OsStr::new("-C"),
            wt_path.as_os_str(),
            OsStr::new("rev-list"),
            OsStr::new("--count"),
            OsStr::new("HEAD"),
            OsStr::new("--not"),
            OsStr::new("--remotes"),
        ],
        GIT_TIMEOUT,
    ) else {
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

fn worktree_age_secs(wt_path: &Path, now: u64) -> u64 {
    let Ok(meta) = fs::symlink_metadata(wt_path) else {
        return 0;
    };
    let ts = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs())
        });
    match ts {
        Some(mtime) => now.saturating_sub(mtime),
        None => 0,
    }
}

/// Read-only scan of linked Git worktrees under `pool_root` using bounded
/// `--no-optional-locks` git commands and real filesystem age metadata.
pub fn inspect_worktrees_readonly(
    repo_root: &Path,
    pool_root: &Path,
    referenced_worktrees: &BTreeSet<String>,
) -> Result<Vec<DoctorWorktreeObs>> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    inspect_worktrees_readonly_at(repo_root, pool_root, referenced_worktrees, now)
}

pub fn inspect_worktrees_readonly_at(
    repo_root: &Path,
    pool_root: &Path,
    referenced_worktrees: &BTreeSet<String>,
    now: u64,
) -> Result<Vec<DoctorWorktreeObs>> {
    let canonical_pool = pool_root.canonicalize()?;
    let canonical_repo = repo_root.canonicalize()?;
    let out = run_git_bounded(
        &[
            OsStr::new("--no-optional-locks"),
            OsStr::new("-C"),
            canonical_repo.as_os_str(),
            OsStr::new("worktree"),
            OsStr::new("list"),
            OsStr::new("--porcelain"),
        ],
        GIT_TIMEOUT,
    )?;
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
        let canon_str = canon_wt.to_string_lossy().into_owned();
        let bound =
            referenced_worktrees.contains(&wt_str) || referenced_worktrees.contains(&canon_str);
        let (is_dirty, has_ignored_files) = worktree_status_flags(&canon_wt);
        let unpushed_commits = unpushed_commit_count(&canon_wt);
        let age_secs = worktree_age_secs(&canon_wt, now);
        result.push(DoctorWorktreeObs {
            path: canon_str,
            branch,
            is_registered_worktree: true,
            bound_to_live_slot: bound,
            owner_pid_alive: false,
            is_dirty,
            has_ignored_files,
            unpushed_commits,
            age_secs,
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

fn validate_pool_and_repo(repo_root: &Path, pool_root: &Path) -> Result<(PathBuf, PathBuf)> {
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
    Ok((canonical_repo, canonical_pool))
}

#[allow(clippy::too_many_arguments)]
fn safe_prune_with_held_ledger(
    repo_root: &Path,
    pool_root: &Path,
    candidate_path: &Path,
    ledger: &FleetOrchestratorLedger,
    owner_pid: Option<u32>,
    owner_host: Option<&str>,
    min_orphan_age_secs: u64,
    now: u64,
) -> Result<SafePruneOutcome> {
    if min_orphan_age_secs == 0 {
        return Err("refusing to prune worktree with zero minimum orphan age".into());
    }
    let local_host = current_hostname();
    if let Some(host) = owner_host
        && !host.is_empty()
        && host != "unknown"
        && host != local_host
    {
        return Err("refusing to prune worktree owned by a remote host".into());
    }
    if let Some(pid) = owner_pid
        && !pid_is_definitely_dead(pid)
    {
        return Err("refusing to prune worktree with live owner PID".into());
    }
    let (canonical_repo, canonical_pool) = validate_pool_and_repo(repo_root, pool_root)?;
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

    // B4: Exclude EVERY worktree referenced by ANY slot in the locked ledger
    // (Active, Draining, Quarantined, Idle, Provisioned, Revoking, Revoked).
    let referenced = referenced_worktrees_from_ledger(ledger);
    if referenced.contains(&target_str) || referenced.contains(&cand_str) {
        return Err("refusing to prune worktree referenced by a fleet ledger slot".into());
    }

    // B4: Enforce positive minimum orphan age.
    let age = worktree_age_secs(&canonical_target, now);
    if age < min_orphan_age_secs {
        return Err(format!(
            "refusing to prune worktree younger than minimum orphan age ({age}s < {min_orphan_age_secs}s)"
        )
        .into());
    }

    let list_out = run_git_bounded(
        &[
            OsStr::new("--no-optional-locks"),
            OsStr::new("-C"),
            canonical_repo.as_os_str(),
            OsStr::new("worktree"),
            OsStr::new("list"),
            OsStr::new("--porcelain"),
        ],
        GIT_TIMEOUT,
    )?;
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
    let (is_dirty, has_ignored_files) = worktree_status_flags(&canonical_target);
    if is_dirty {
        return Err("refusing to prune dirty worktree".into());
    }
    if has_ignored_files {
        return Err("refusing to prune worktree containing gitignored files".into());
    }
    if unpushed_commit_count(&canonical_target) > 0 {
        return Err("refusing to prune worktree with unpushed commits".into());
    }
    let rm_out = run_git_bounded(
        &[
            OsStr::new("-C"),
            canonical_repo.as_os_str(),
            OsStr::new("worktree"),
            OsStr::new("remove"),
            canonical_target.as_os_str(),
        ],
        GIT_TIMEOUT,
    )?;
    if !rm_out.status.success() {
        return Err(format!(
            "git worktree remove failed: {}",
            String::from_utf8_lossy(&rm_out.stderr).trim()
        )
        .into());
    }
    Ok(SafePruneOutcome::Removed)
}

/// Safely and idempotently remove an orphaned linked Git worktree strictly
/// contained inside `pool_root` while holding the `FleetOrchestratorLedger`
/// exclusive flock for the ENTIRE check-and-prune operation (B4, S4, S7).
#[allow(clippy::too_many_arguments)]
pub fn safe_prune_orphan_worktree(
    fleet_dir: &Path,
    repo_root: &Path,
    pool_root: &Path,
    candidate_path: &Path,
    owner_pid: Option<u32>,
    owner_host: Option<&str>,
    min_orphan_age_secs: u64,
    now: u64,
) -> Result<SafePruneOutcome> {
    if !fleet_dir.join("fleet-orchestrator-ledger.json").exists() {
        return Err("refusing to prune worktree: fleet ledger is missing".into());
    }
    let fleet_ledger = FleetOrchestratorLedger::open(fleet_dir)?;
    safe_prune_with_held_ledger(
        repo_root,
        pool_root,
        candidate_path,
        &fleet_ledger,
        owner_pid,
        owner_host,
        min_orphan_age_secs,
        now,
    )
}

/// Safely inspect and prune all eligible clean orphaned worktrees while holding
/// the `FleetOrchestratorLedger` exclusive flock across the entire pass (B4).
pub fn safe_prune_all_orphans_locked(
    fleet_dir: &Path,
    repo_root: &Path,
    pool_root: &Path,
    min_orphan_age_secs: u64,
    now: u64,
) -> Result<Vec<(String, Result<SafePruneOutcome>)>> {
    if !fleet_dir.join("fleet-orchestrator-ledger.json").exists() {
        return Err("refusing to prune worktrees: fleet ledger is missing".into());
    }
    let fleet_ledger = FleetOrchestratorLedger::open(fleet_dir)?;
    let referenced = referenced_worktrees_from_ledger(&fleet_ledger);
    let scanned = inspect_worktrees_readonly_at(repo_root, pool_root, &referenced, now)?;
    let mut results = Vec::new();
    for wt in scanned {
        if wt.bound_to_live_slot || !wt.is_registered_worktree {
            continue;
        }
        let outcome = safe_prune_with_held_ledger(
            repo_root,
            pool_root,
            Path::new(&wt.path),
            &fleet_ledger,
            None,
            None,
            min_orphan_age_secs,
            now,
        );
        results.push((wt.path, outcome));
    }
    Ok(results)
}

// ---------------------------------------------------------------------------
// Private persistent ledger (`0700` dir, `0600` file, bounded flock)
// ---------------------------------------------------------------------------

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
    #[serde(default)]
    pub recurrence_epoch: u64,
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
    let deadline = Instant::now() + LOCK_WAIT_TIMEOUT;
    loop {
        // SAFETY: file is an open descriptor owned by this scope.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) || Instant::now() >= deadline {
            return Err(format!("failed to acquire agent-doctor ledger lock: {err}").into());
        }
        thread::sleep(LOCK_POLL_INTERVAL);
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

    /// Return `(idempotency_key, recurrence_epoch)` for filing a finding.
    /// First-time findings use epoch `0`; recurrences filed after cooldown
    /// expiry advance the epoch so closed tickets do not silently swallow the
    /// recurrence (S5).
    pub fn next_idempotency_key(&self, error_signature: &str, now: u64) -> (String, u64) {
        let epoch = match self.state.filed_findings.get(error_signature) {
            None => 0,
            Some(rec) if now >= rec.cooldown_until => rec.recurrence_epoch.saturating_add(1),
            Some(rec) => rec.recurrence_epoch,
        };
        (idempotency_key_for_epoch(error_signature, epoch), epoch)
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
            summary: redact_text(&report.summary, 256),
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
                        &format!(
                            "{} backoff={backoff_secs}s: {message}",
                            DoctorFailureClass::ExternalFailure(*reason).reason_code()
                        ),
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
            message: redact_text(message, 256),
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
        let epoch = self
            .state
            .filed_findings
            .get(error_signature)
            .map_or(0, |r| r.recurrence_epoch);
        self.record_filed_finding_with_epoch(
            error_signature,
            idempotency_key,
            finding_id,
            proposal_mode,
            title,
            component,
            reason_code,
            now,
            cooldown_secs,
            epoch,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_filed_finding_with_epoch(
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
        recurrence_epoch: u64,
    ) -> Result<()> {
        if let Some(existing) = self.state.filed_findings.get_mut(error_signature) {
            existing.last_seen_at = now;
            existing.cooldown_until = now.saturating_add(cooldown_secs);
            existing.occurrences = existing.occurrences.saturating_add(1);
            existing.idempotency_key = sanitize_structured_id(idempotency_key, 128);
            existing.finding_id = sanitize_structured_id(finding_id, 128);
            existing.proposal_mode = sanitize_structured_id(proposal_mode, 32);
            existing.reason_code = sanitize_structured_id(reason_code, 64);
            existing.recurrence_epoch = recurrence_epoch;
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
                    title: redact_text(title, 256),
                    component: sanitize_structured_id(component, 64),
                    reason_code: sanitize_structured_id(reason_code, 64),
                    first_seen_at: now,
                    last_seen_at: now,
                    cooldown_until: now.saturating_add(cooldown_secs),
                    occurrences: 1,
                    dedup_hits: 0,
                    recurrence_epoch,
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
                    "title": redact_text(&f.title, 256),
                    "component": f.component,
                    "reason_code": f.reason_code,
                    "first_seen_at": f.first_seen_at,
                    "last_seen_at": f.last_seen_at,
                    "cooldown_until": f.cooldown_until,
                    "occurrences": f.occurrences,
                    "dedup_hits": f.dedup_hits,
                    "recurrence_epoch": f.recurrence_epoch,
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
                    "summary": redact_text(&r.summary, 256),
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
                    "message": redact_text(&a.message, 256),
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

/// Run a complete read-first diagnostic tick for `root` (collecting fleet
/// observations, honoring backoff, recording advisories, and persisting the
/// ledger). Used by both the daemon IPC handler and offline fallback when the
/// daemon itself is down (B1, B3).
pub fn run_doctor_tick_for_root(
    root: &Path,
    mut input: DoctorDiagnosisInput,
    now: u64,
    daemon_reachable: bool,
) -> Result<Value> {
    let doctor_dir = root.join("doctor");
    let mut ledger = AgentDoctorLedger::open(&doctor_dir)?;
    if input.observed_at == 0 {
        input.observed_at = now;
    }
    if !daemon_reachable {
        input.orchestrator_daemon_healthy = false;
    }
    let fleet_dir = root.join("fleet");
    if fleet_dir.exists()
        && let Ok((leases, _refs, signals)) = inspect_fleet_ledger_with_signals(&fleet_dir, now)
    {
        if input.leases.is_empty() {
            input.leases = leases;
        }
        for sig in signals {
            if !input
                .symptoms
                .iter()
                .any(|s| s.code == sig.code && s.task_id == sig.task_id)
            {
                input.symptoms.push(sig);
            }
        }
    }
    input.consecutive_external_failures = ledger.consecutive_external_failures();
    let report = diagnose_doctor_input(&input);
    let backoff_suppressed = ledger.backoff_until().is_some_and(|u| u > now)
        && report.external_count > 0
        && report.harness_bug_count == 0;
    if !backoff_suppressed {
        ledger.record_diagnosis(&report, now)?;
    }
    let status = ledger.sanitized_status(now);
    Ok(json!({
        "report": report,
        "status": status,
        "daemon_reachable": daemon_reachable,
        "backoff_suppressed": backoff_suppressed,
    }))
}
