//! Host-side Agent Doctor runtime, read-first RCP-08 collectors, safe
//! fleet-locked orphan worktree pruning with truly bounded non-blocking git
//! subprocesses (`poll()` + process-group `SIGKILL` — V2-S5), and private
//! persistent `AgentDoctorLedger` (`AAF-06`).
//!
//! Pure types, exhaustive redactor, exact structured binary classifier, scoped
//! external attribution, and normalized-template proposal generation are
//! re-exported from `tixology_agent_host::doctor` (single source of truth).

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
pub const ESCALATION_EVENT_TTL_SECS: u64 = 86_400;

const LEDGER_FILE: &str = "agent-doctor-ledger.json";
const LOCK_FILE: &str = "agent-doctor-ledger.lock";
const PENDING_FILE: &str = ".agent-doctor-ledger.json.pending";
const DOCTOR_CONFIG_FILE: &str = "doctor-config.json";
const MAX_LEDGER_BYTES: usize = 4 * 1024 * 1024;
const LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(15);
const GIT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_GIT_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_IPC_FINDINGS: usize = 16;
const MAX_IPC_ACTIONS: usize = 16;
const MAX_IPC_PROPOSALS: usize = 8;

/// Optional private `0600` runtime config stored at `<daemon-root>/doctor-config.json`
/// enabling autonomous timer/wakeup probes, filing, and safe pruning (V2-B3, V2-B4).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorRuntimeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub auto_cleanup_credentials: bool,
    #[serde(default)]
    pub auto_file_harness_bugs: bool,
    #[serde(default)]
    pub safe_worktree_prune: bool,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub parent_task: Option<String>,
    #[serde(default)]
    pub doctor_key_file: Option<PathBuf>,
    #[serde(default)]
    pub central_config_path: Option<PathBuf>,
    #[serde(default)]
    pub repo_root: Option<PathBuf>,
    #[serde(default)]
    pub pool_root: Option<PathBuf>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    #[serde(default)]
    pub session_probe_file: Option<PathBuf>,
    #[serde(default)]
    pub credentials_probe_file: Option<PathBuf>,
    #[serde(default)]
    pub keychain_lock_marker: Option<PathBuf>,
    #[serde(default)]
    pub tix_bin: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

impl Default for DoctorRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: Default::default(),
            auto_cleanup_credentials: true,
            auto_file_harness_bugs: Default::default(),
            safe_worktree_prune: Default::default(),
            origin: Default::default(),
            project: Default::default(),
            parent_task: Default::default(),
            doctor_key_file: Default::default(),
            central_config_path: Default::default(),
            repo_root: Default::default(),
            pool_root: Default::default(),
            allow_loopback_http: Default::default(),
            session_probe_file: Default::default(),
            credentials_probe_file: Default::default(),
            keychain_lock_marker: Default::default(),
            tix_bin: Default::default(),
        }
    }
}

pub fn load_doctor_runtime_config(root: &Path) -> Option<DoctorRuntimeConfig> {
    let path = root.join(DOCTOR_CONFIG_FILE);
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != uid()
        || meta.mode() & 0o077 != 0
        || meta.len() > 64 * 1024
    {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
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
// Truly bounded subprocess runner (V2-S5): non-blocking pipes + poll() +
// process-group SIGKILL; NEVER calls blocking join() on a pipe reader after
// exit or timeout, so grandchildren holding stdout/stderr cannot hang us.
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

fn set_nonblocking(fd: libc::c_int) {
    // SAFETY: fd is a valid open pipe descriptor owned by this function.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

fn drain_nonblocking(fd: libc::c_int, buf: &mut Vec<u8>, truncated: &mut bool) -> bool {
    let mut chunk = [0u8; 8192];
    loop {
        // SAFETY: fd is a valid non-blocking pipe descriptor.
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n > 0 {
            let n = n as usize;
            let room = MAX_GIT_OUTPUT_BYTES.saturating_sub(buf.len());
            if n > room {
                *truncated = true;
            }
            if room > 0 {
                buf.extend_from_slice(&chunk[..n.min(room)]);
            }
        } else if n == 0 {
            return true; // EOF
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return false;
            }
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return true;
        }
    }
}

/// Run an arbitrary command with a strict wall-clock deadline and non-blocking
/// pipe draining so grandchild processes inheriting stdout/stderr never bypass
/// the timeout (V2-S5).
pub fn run_command_bounded<S: AsRef<OsStr>>(
    program: &str,
    args: &[S],
    timeout: Duration,
) -> Result<Output> {
    let (out, _truncated) = run_command_bounded_checked(program, args, timeout)?;
    Ok(out)
}

/// Same as [`run_command_bounded`], also returning `true` when stdout or stderr
/// hit `MAX_GIT_OUTPUT_BYTES` (V4-S3).
pub fn run_command_bounded_checked<S: AsRef<OsStr>>(
    program: &str,
    args: &[S],
    timeout: Duration,
) -> Result<(Output, bool)> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn()?;
    let pgid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    if let Some(ref s) = stdout_pipe {
        set_nonblocking(s.as_raw_fd());
    }
    if let Some(ref s) = stderr_pipe {
        set_nonblocking(s.as_raw_fd());
    }
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut truncated = false;
    let mut stdout_eof = stdout_pipe.is_none();
    let mut stderr_eof = stderr_pipe.is_none();

    let deadline = Instant::now() + timeout;
    let mut exit_status = None;
    loop {
        if let Some(ref s) = stdout_pipe
            && !stdout_eof
        {
            stdout_eof = drain_nonblocking(s.as_raw_fd(), &mut stdout_buf, &mut truncated);
        }
        if let Some(ref s) = stderr_pipe
            && !stderr_eof
        {
            stderr_eof = drain_nonblocking(s.as_raw_fd(), &mut stderr_buf, &mut truncated);
        }
        if exit_status.is_none()
            && let Some(st) = child.try_wait()?
        {
            exit_status = Some(st);
        }
        if let Some(st) = exit_status
            && stdout_eof
            && stderr_eof
        {
            return Ok((
                Output {
                    status: st,
                    stdout: stdout_buf,
                    stderr: stderr_buf,
                },
                truncated,
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            kill_process_group(pgid);
            let _ = child.kill();
            let _ = child.wait();
            drop(stdout_pipe);
            drop(stderr_pipe);
            // If the direct child already exited and only a detached grandchild
            // held the pipe open, return timeout cleanly without blocking.
            if let Some(st) = exit_status {
                // Only treat as success if pipes actually reached EOF; otherwise
                // a grandchild kept running past deadline.
                let _ = st;
            }
            return Err(format!("{program} subprocess timed out").into());
        }
        let wait_ms = (deadline - now).as_millis().clamp(1, 50) as libc::c_int;
        let mut fds = Vec::with_capacity(2);
        if let Some(ref s) = stdout_pipe
            && !stdout_eof
        {
            fds.push(libc::pollfd {
                fd: s.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        if let Some(ref s) = stderr_pipe
            && !stderr_eof
        {
            fds.push(libc::pollfd {
                fd: s.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        if !fds.is_empty() {
            // SAFETY: fds contains valid open descriptors for the duration of poll().
            unsafe {
                libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait_ms);
            }
        } else {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn run_git_bounded<S: AsRef<OsStr>>(args: &[S], timeout: Duration) -> Result<Output> {
    run_command_bounded("git", args, timeout)
}

// ---------------------------------------------------------------------------
// Read-only collectors (RCP-08 journal, fleet ledger, worktrees, probes)
// ---------------------------------------------------------------------------

/// Read-only inspection of an RCP-08 `tixology-agent-journal` SQLite database.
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
        _ => false,
    }
}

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
    observed_dead_at: &mut BTreeMap<String, u64>,
) -> (
    Vec<DoctorLeaseObs>,
    BTreeSet<String>,
    Vec<DoctorSymptomSignal>,
) {
    let local_host = current_hostname();
    let mut leases = Vec::new();
    let referenced_worktrees = referenced_worktrees_from_ledger(ledger);
    let mut active_tasks = BTreeSet::new();
    let mut active_dead_slots = BTreeSet::new();

    for slot in ledger.slots().values() {
        let is_live_slot = matches!(
            slot.state,
            SlotState::Active | SlotState::Draining | SlotState::Quarantined
        );
        if let Some(ref task_id) = slot.task_id {
            if is_live_slot {
                active_tasks.insert(task_id.clone());
            }
            let local_owner = owner_matches_local_host(slot.owner_host.as_deref(), &local_host);
            let (pid_alive, definite_dead) = match (local_owner, slot.owner_pid) {
                (true, Some(pid)) => {
                    let dead = pid_is_definitely_dead(pid);
                    (!dead, dead)
                }
                (false, Some(_)) => (true, false),
                (_, None) => (false, false),
            };
            // V2-S4: Record the FIRST time we observed this slot's PID dead so
            // the reconciliation grace runs from worker exit, not last heartbeat.
            let exited_at = if is_live_slot && definite_dead {
                active_dead_slots.insert(slot.slot_id.clone());
                Some(*observed_dead_at.entry(slot.slot_id.clone()).or_insert(now))
            } else {
                None
            };
            let dwell_secs = now.saturating_sub(slot.last_heartbeat_at.max(slot.started_at));
            // V3-B3: Do NOT populate `receipt_ids` from `claim_id`/`operation_id`
            // (every assigned slot has those, which broke lost-ticket detection
            // and mislabeled claim/op IDs as handoff receipts).
            let receipt_ids = Vec::new();
            leases.push(DoctorLeaseObs {
                task_id: task_id.clone(),
                slot_id: Some(slot.slot_id.clone()),
                claim_generation: slot.generation.clone(),
                lease_expires_at: slot.lease_expires_at,
                owner_host: slot.owner_host.clone(),
                owner_pid_alive: pid_alive,
                dwell_secs,
                exited_at,
                reconcile_grace_secs: None,
                uncertain_write: false,
                human_blocked: false,
                worker_exited_without_receipt: is_live_slot && definite_dead,
                receipt_ids,
                exit_code: None,
            });
        }
    }
    observed_dead_at.retain(|slot_id, _| active_dead_slots.contains(slot_id));

    // V2-B4: Ignore stale (> ESCALATION_EVENT_TTL_SECS) or resolved
    // `escalate_agent_doctor` events so a 30-day-old event cannot permanently
    // keep a healthy host unhealthy.
    let mut symptoms = Vec::new();
    for ev in ledger.fallback_events() {
        if ev.kind != "escalate_agent_doctor" {
            continue;
        }
        if now.saturating_sub(ev.recorded_at) > ESCALATION_EVENT_TTL_SECS {
            continue;
        }
        if let Some(ref tid) = ev.task_id
            && !active_tasks.contains(tid)
        {
            continue;
        }
        symptoms.push(DoctorSymptomSignal {
            component: "fleet_orchestrator".into(),
            code: "escalate_agent_doctor".into(),
            message: ev.detail.clone(),
            task_id: ev.task_id.clone(),
            ..Default::default()
        });
    }
    (leases, referenced_worktrees, symptoms)
}

pub fn inspect_fleet_ledger_readonly(
    fleet_dir: &Path,
    now: u64,
) -> Result<(Vec<DoctorLeaseObs>, BTreeSet<String>)> {
    let ledger = FleetOrchestratorLedger::open(fleet_dir)?;
    let mut dead_map = BTreeMap::new();
    let (leases, refs, _) = collect_fleet_ledger_observations(&ledger, now, &mut dead_map);
    Ok((leases, refs))
}

pub fn inspect_fleet_ledger_with_signals(
    fleet_dir: &Path,
    now: u64,
) -> Result<(
    Vec<DoctorLeaseObs>,
    BTreeSet<String>,
    Vec<DoctorSymptomSignal>,
)> {
    let ledger = FleetOrchestratorLedger::open(fleet_dir)?;
    let mut dead_map = BTreeMap::new();
    Ok(collect_fleet_ledger_observations(
        &ledger,
        now,
        &mut dead_map,
    ))
}

fn check_probe_file(path: &Path, now: u64) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    if bytes.is_empty() {
        return false;
    }
    if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
        if val.get("valid").and_then(Value::as_bool) == Some(false) {
            return false;
        }
        if let Some(exp) = val.get("expires_at").and_then(Value::as_u64)
            && exp <= now
        {
            return false;
        }
    }
    true
}

/// Collect real host observations from a daemon root directory (`<root>/fleet`,
/// optional `<root>/doctor-config.json` probes, daemon health flag). Reports
/// corrupt fleet ledgers as `fleet_ledger_corrupt` instead of silently healthy
/// (V2-B4).
pub fn collect_local_observations(
    root: &Path,
    now: u64,
    daemon_healthy: bool,
    hourly_due: bool,
) -> DoctorDiagnosisInput {
    let mut dead_map = BTreeMap::new();
    collect_local_observations_with_state(
        root,
        now,
        daemon_healthy,
        hourly_due,
        &mut dead_map,
        true,
    )
}

fn collect_local_observations_with_state(
    root: &Path,
    now: u64,
    daemon_healthy: bool,
    hourly_due: bool,
    observed_dead_at: &mut BTreeMap<String, u64>,
    scan_worktrees: bool,
) -> DoctorDiagnosisInput {
    let mut input = DoctorDiagnosisInput {
        observed_at: now,
        hourly_due,
        orchestrator_daemon_healthy: daemon_healthy,
        session_valid: true,
        credentials_valid: true,
        keychain_unlocked: true,
        ..Default::default()
    };

    let runtime_cfg = load_doctor_runtime_config(root);
    if let Some(ref cfg) = runtime_cfg {
        if let Some(ref sf) = cfg.session_probe_file {
            input.session_valid = check_probe_file(sf, now);
        }
        if let Some(ref cf) = cfg.credentials_probe_file {
            input.credentials_valid = check_probe_file(cf, now);
        }
        if let Some(ref kl) = cfg.keychain_lock_marker
            && kl.exists()
        {
            input.keychain_unlocked = false;
        }
    }

    let fleet_dir = root.join("fleet");
    let mut referenced_worktrees = BTreeSet::new();
    if fleet_dir.exists() {
        match FleetOrchestratorLedger::open(&fleet_dir) {
            Ok(ledger) => {
                let (leases, refs, signals) =
                    collect_fleet_ledger_observations(&ledger, now, observed_dead_at);
                input.leases.extend(leases);
                referenced_worktrees.extend(refs);
                input.symptoms.extend(signals);
            }
            Err(_) => {
                // V2-B4: Corrupt or unreadable fleet ledger MUST NOT silently
                // report `healthy: true`.
                input.symptoms.push(DoctorSymptomSignal {
                    component: "fleet_orchestrator".into(),
                    code: "fleet_ledger_corrupt".into(),
                    message: "Fleet Orchestrator ledger is corrupt or unreadable.".into(),
                    ..Default::default()
                });
            }
        }
    }

    if scan_worktrees
        && let Some(ref cfg) = runtime_cfg
        && let (Some(repo), Some(pool)) = (cfg.repo_root.as_deref(), cfg.pool_root.as_deref())
        && let Ok(wts) = inspect_worktrees_readonly_at(repo, pool, &referenced_worktrees, now)
    {
        input.worktrees.extend(wts);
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
/// files (like `.env`) using truly bounded git with `--no-optional-locks`.
/// Returns `(is_dirty, has_ignored_files)`. Fail-closed on error or truncation (V4-S3).
fn worktree_status_flags(wt_path: &Path) -> (bool, bool) {
    let Ok((out, truncated)) = run_command_bounded_checked(
        "git",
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
    if !out.status.success() || truncated {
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

/// V2-S1 / V3-S2 / V4-S3: Refuse pruning worktrees that contain ANY
/// `skip-worktree` (`S`), `assume-unchanged` (`h`), combined (`s`), or other
/// lowercase tag entry in `git ls-files -v`, OR when output is truncated at
/// `MAX_GIT_OUTPUT_BYTES`.
pub fn ls_files_v_is_unsafe(stdout: &[u8], truncated: bool) -> bool {
    if truncated {
        return true;
    }
    String::from_utf8_lossy(stdout).lines().any(|line| {
        let mut chars = line.chars();
        matches!(
            (chars.next(), chars.next()),
            (Some(tag), Some(' ')) if tag == 'S' || tag.is_ascii_lowercase()
        )
    })
}

fn has_hidden_index_flags(wt_path: &Path) -> bool {
    let Ok((out, truncated)) = run_command_bounded_checked(
        "git",
        &[
            OsStr::new("--no-optional-locks"),
            OsStr::new("-C"),
            wt_path.as_os_str(),
            OsStr::new("ls-files"),
            OsStr::new("-v"),
        ],
        GIT_TIMEOUT,
    ) else {
        return true; // fail closed
    };
    if !out.status.success() {
        return true;
    }
    ls_files_v_is_unsafe(&out.stdout, truncated)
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

/// V2-S1: Check whether any live local process has its cwd inside `target`.
fn any_live_process_cwd_in_worktree(target: &Path) -> bool {
    let Ok(canon) = target.canonicalize() else {
        return true;
    };
    let canon_str = canon.to_string_lossy();
    // Bounded lsof listing process cwds only (fast; does not walk target/).
    let Ok(out) = run_command_bounded(
        "lsof",
        &["-n", "-P", "-F", "n", "-d", "cwd"],
        Duration::from_secs(5),
    ) else {
        // On systems without lsof, fall back to Linux /proc/*/cwd if available.
        let Ok(entries) = fs::read_dir("/proc") else {
            return true; // fail closed when neither lsof nor /proc is available
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(cwd) = fs::read_link(entry.path().join("cwd"))
                && cwd.starts_with(&canon)
            {
                return true;
            }
        }
        return false;
    };
    // V3-S2: Fail closed when `lsof` exits non-zero (never assume no live process).
    if !out.status.success() {
        return true;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(p) = line.strip_prefix('n')
            && (p == canon_str.as_ref() || Path::new(p).starts_with(&canon))
        {
            return true;
        }
    }
    false
}

fn mtime_secs(path: &Path) -> Option<u64> {
    fs::symlink_metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// V2-S1: Compute age from the **newest** mtime across the worktree root,
/// immediate entries, and linked `.git` metadata (`HEAD`, `index`, `logs/HEAD`)
/// so a freshly committed or pushed worktree is never considered old.
fn worktree_age_secs(wt_path: &Path, now: u64) -> u64 {
    let mut newest = mtime_secs(wt_path).unwrap_or(0);
    if let Ok(entries) = fs::read_dir(wt_path) {
        for entry in entries.take(64).flatten() {
            if let Some(m) = mtime_secs(&entry.path()) {
                newest = newest.max(m);
            }
        }
    }
    let dot_git = wt_path.join(".git");
    if let Some(m) = mtime_secs(&dot_git) {
        newest = newest.max(m);
    }
    // Linked worktrees store a `.git` file containing `gitdir: <path>`.
    if let Ok(meta) = fs::symlink_metadata(&dot_git)
        && meta.is_file()
        && let Ok(text) = fs::read_to_string(&dot_git)
        && let Some(raw_gitdir) = text.lines().find_map(|l| l.strip_prefix("gitdir: "))
    {
        let gitdir = Path::new(raw_gitdir.trim());
        for rel in ["HEAD", "index", "logs/HEAD", "FETCH_HEAD", "COMMIT_EDITMSG"] {
            if let Some(m) = mtime_secs(&gitdir.join(rel)) {
                newest = newest.max(m);
            }
        }
    }
    if newest == 0 {
        0
    } else {
        now.saturating_sub(newest)
    }
}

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
        let (dirty, has_ignored_files) = worktree_status_flags(&canon_wt);
        let hidden_dirty = has_hidden_index_flags(&canon_wt);
        let unpushed_commits = unpushed_commit_count(&canon_wt);
        let age_secs = worktree_age_secs(&canon_wt, now);
        let owner_pid_alive = any_live_process_cwd_in_worktree(&canon_wt);
        result.push(DoctorWorktreeObs {
            path: canon_str,
            branch,
            is_registered_worktree: true,
            bound_to_live_slot: bound,
            owner_pid_alive,
            is_dirty: dirty || hidden_dirty,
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

    let referenced = referenced_worktrees_from_ledger(ledger);
    if referenced.contains(&target_str) || referenced.contains(&cand_str) {
        return Err("refusing to prune worktree referenced by a fleet ledger slot".into());
    }

    // V2-S1: Check if any live local process has its cwd inside the worktree.
    if any_live_process_cwd_in_worktree(&canonical_target) {
        return Err("refusing to prune worktree with live process running inside it".into());
    }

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
    if has_hidden_index_flags(&canonical_target) {
        return Err(
            "refusing to prune worktree with skip-worktree or assume-unchanged entries".into(),
        );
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_status: Option<String>,
    pub proposal_mode: String,
    pub title: String,
    pub component: String,
    pub reason_code: String,
    /// V4-S5: Sanitized/redacted reproduction telemetry (run ID, claim
    /// generation, workflow version, exit code) stored privately on-host
    /// without destabilizing the idempotency-keyed proposal body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_note: Option<String>,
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
    observed_dead_at: BTreeMap<String, u64>,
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

    pub fn filed_record(&self, error_signature: &str) -> Option<&FiledFindingRecord> {
        self.state.filed_findings.get(error_signature)
    }

    pub fn should_file_finding(&self, error_signature: &str, now: u64) -> bool {
        match self.state.filed_findings.get(error_signature) {
            None => true,
            Some(rec) => now >= rec.cooldown_until,
        }
    }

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

    /// V6-B2: Update the just-recorded run entry and `last_healthy` after the
    /// lock-free worktree scan finishes, WITHOUT incrementing
    /// `consecutive_external_failures`, altering `backoff_until`, adding
    /// duplicate advisories, or appending a duplicate run entry.
    pub fn merge_worktree_scan_into_last_run(
        &mut self,
        wt_report: &DoctorDiagnosisReport,
        backoff_suppressed: bool,
    ) -> Result<()> {
        if wt_report.healthy {
            return Ok(());
        }
        self.state.last_healthy = Some(false);
        if !backoff_suppressed && let Some(last) = self.state.recent_runs.last_mut() {
            last.healthy = false;
            last.harness_bug_count = last.harness_bug_count.max(wt_report.harness_bug_count);
            for t in &wt_report.triggers {
                if !last.triggers.contains(t) {
                    last.triggers.push(*t);
                }
            }
            last.summary = redact_text(&wt_report.summary, 256);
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
    pub fn record_filed_finding_full(
        &mut self,
        error_signature: &str,
        idempotency_key: &str,
        finding_id: &str,
        proposal_id: Option<&str>,
        server_status: Option<&str>,
        proposal_mode: &str,
        title: &str,
        component: &str,
        reason_code: &str,
        now: u64,
        cooldown_secs: u64,
        recurrence_epoch: u64,
    ) -> Result<()> {
        self.record_filed_finding_with_evidence(
            error_signature,
            idempotency_key,
            finding_id,
            proposal_id,
            server_status,
            proposal_mode,
            title,
            component,
            reason_code,
            None,
            now,
            cooldown_secs,
            recurrence_epoch,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_filed_finding_with_evidence(
        &mut self,
        error_signature: &str,
        idempotency_key: &str,
        finding_id: &str,
        proposal_id: Option<&str>,
        server_status: Option<&str>,
        proposal_mode: &str,
        title: &str,
        component: &str,
        reason_code: &str,
        evidence_note: Option<&str>,
        now: u64,
        cooldown_secs: u64,
        recurrence_epoch: u64,
    ) -> Result<()> {
        // Server-issued `proposal_id` / `finding_id` are 64-hex SHA-256 digests,
        // not secrets; preserve exact hex IDs so `GET /proposals/{id}` succeeds.
        let safe_server_id = |raw: &str, max_len: usize| -> String {
            if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
                raw.to_ascii_lowercase()
            } else {
                sanitize_structured_id(raw, max_len)
            }
        };
        let safe_proposal_id = proposal_id.map(|p| safe_server_id(p, 128));
        let safe_status = server_status.map(|s| sanitize_structured_id(s, 32));
        let safe_evidence = evidence_note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| redact_text(s, 512));
        if let Some(existing) = self.state.filed_findings.get_mut(error_signature) {
            existing.last_seen_at = now;
            existing.cooldown_until = now.saturating_add(cooldown_secs);
            existing.occurrences = existing.occurrences.saturating_add(1);
            existing.idempotency_key = sanitize_structured_id(idempotency_key, 128);
            existing.finding_id = safe_server_id(finding_id, 128);
            if safe_proposal_id.is_some() {
                existing.proposal_id = safe_proposal_id;
            }
            if safe_status.is_some() {
                existing.server_status = safe_status;
            }
            if safe_evidence.is_some() {
                existing.evidence_note = safe_evidence;
            }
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
                    finding_id: safe_server_id(finding_id, 128),
                    proposal_id: safe_proposal_id,
                    server_status: safe_status,
                    proposal_mode: sanitize_structured_id(proposal_mode, 32),
                    title: redact_text(title, 256),
                    component: sanitize_structured_id(component, 64),
                    reason_code: sanitize_structured_id(reason_code, 64),
                    evidence_note: safe_evidence,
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
        self.record_filed_finding_full(
            error_signature,
            idempotency_key,
            finding_id,
            None,
            None,
            proposal_mode,
            title,
            component,
            reason_code,
            now,
            cooldown_secs,
            recurrence_epoch,
        )
    }

    pub fn refresh_cooldown(
        &mut self,
        error_signature: &str,
        now: u64,
        cooldown_secs: u64,
        server_status: Option<&str>,
    ) -> Result<()> {
        if let Some(existing) = self.state.filed_findings.get_mut(error_signature) {
            existing.last_seen_at = now;
            existing.cooldown_until = now.saturating_add(cooldown_secs);
            existing.occurrences = existing.occurrences.saturating_add(1);
            existing.dedup_hits = existing.dedup_hits.saturating_add(1);
            if let Some(st) = server_status {
                existing.server_status = Some(sanitize_structured_id(st, 32));
            }
            self.persist()?;
        }
        Ok(())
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
                    "proposal_id": f.proposal_id,
                    "server_status": f.server_status,
                    "proposal_mode": f.proposal_mode,
                    "title": redact_text(&f.title, 256),
                    "component": f.component,
                    "reason_code": f.reason_code,
                    "evidence_note": f.evidence_note.as_deref().map(|e| redact_text(e, 512)),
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
        findings.truncate(16);

        let recent_runs: Vec<Value> = self
            .state
            .recent_runs
            .iter()
            .rev()
            .take(8)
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
            .take(8)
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

/// Produce a strictly size-bounded IPC projection of `DoctorDiagnosisReport` so
/// 50+ escalations or 60+ leases NEVER exceed `MAX_REPLY` (V2-B4).
fn bounded_report_json(report: &DoctorDiagnosisReport) -> Value {
    let total_findings = report.findings.len();
    let total_actions = report.actions.len();
    let total_proposals = report.bug_proposals.len();
    let truncated = total_findings > MAX_IPC_FINDINGS
        || total_actions > MAX_IPC_ACTIONS
        || total_proposals > MAX_IPC_PROPOSALS;
    let findings: Vec<&DoctorClassifiedFinding> =
        report.findings.iter().take(MAX_IPC_FINDINGS).collect();
    let actions: Vec<&DoctorRecoveryAction> = report.actions.iter().take(MAX_IPC_ACTIONS).collect();
    let bug_proposals: Vec<&DoctorBugProposalDraft> = report
        .bug_proposals
        .iter()
        .take(MAX_IPC_PROPOSALS)
        .collect();
    json!({
        "observed_at": report.observed_at,
        "healthy": report.healthy,
        "triggers": report.triggers,
        "findings": findings,
        "total_findings_count": total_findings,
        "external_count": report.external_count,
        "harness_bug_count": report.harness_bug_count,
        "backoff_secs": report.backoff_secs,
        "actions": actions,
        "total_actions_count": total_actions,
        "bug_proposals": bug_proposals,
        "total_proposals_count": total_proposals,
        "truncated": truncated,
        "summary": report.summary,
    })
}

/// Run a complete read-first diagnostic tick for `root` (collecting fleet
/// observations with `observed_dead_at` tracking, reporting corrupt ledgers,
/// filtering stale escalations, honoring backoff, and returning a strictly
/// frame-bounded JSON reply — V2-B3, V2-B4, V2-S4, V3-B2).
pub fn run_doctor_tick_for_root(
    root: &Path,
    input: DoctorDiagnosisInput,
    now: u64,
    daemon_reachable: bool,
) -> Result<Value> {
    run_doctor_tick_for_root_with_options(root, input, now, daemon_reachable, true)
}

pub fn run_doctor_tick_for_root_with_options(
    root: &Path,
    input: DoctorDiagnosisInput,
    now: u64,
    daemon_reachable: bool,
    scan_worktrees: bool,
) -> Result<Value> {
    let (val, _report) =
        run_doctor_tick_returning_full(root, input, now, daemon_reachable, scan_worktrees)?;
    Ok(val)
}

/// Same as [`run_doctor_tick_for_root_with_options`], also returning the full
/// **untruncated** [`DoctorDiagnosisReport`] so filing sees ALL proposals (V4-B1).
pub fn run_doctor_tick_returning_full(
    root: &Path,
    mut input: DoctorDiagnosisInput,
    now: u64,
    daemon_reachable: bool,
    scan_worktrees: bool,
) -> Result<(Value, DoctorDiagnosisReport)> {
    let doctor_dir = root.join("doctor");
    let mut ledger = AgentDoctorLedger::open(&doctor_dir)?;
    if input.observed_at == 0 {
        input.observed_at = now;
    }
    if !daemon_reachable {
        input.orchestrator_daemon_healthy = false;
    }
    let collected = collect_local_observations_with_state(
        root,
        now,
        input.orchestrator_daemon_healthy,
        input.hourly_due,
        &mut ledger.state.observed_dead_at,
        scan_worktrees,
    );
    if input.leases.is_empty() {
        input.leases = collected.leases;
    }
    if input.worktrees.is_empty() {
        input.worktrees = collected.worktrees;
    }
    input.session_valid = input.session_valid && collected.session_valid;
    input.credentials_valid = input.credentials_valid && collected.credentials_valid;
    input.keychain_unlocked = input.keychain_unlocked && collected.keychain_unlocked;
    for sig in collected.symptoms {
        if !input
            .symptoms
            .iter()
            .any(|s| s.code == sig.code && s.task_id == sig.task_id)
        {
            input.symptoms.push(sig);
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
    Ok((
        json!({
            "report": bounded_report_json(&report),
            "status": status,
            "daemon_reachable": daemon_reachable,
            "backoff_suppressed": backoff_suppressed,
        }),
        report,
    ))
}

/// Collect the **full** untruncated proposal list for `root` (including
/// read-only worktree orphan scanning outside the 3 s IPC deadline — V4-B1, V4-B2).
/// Never modifies the ledger, so it never contends with or blocks concurrent ticks.
pub fn collect_full_proposals_with_worktrees(
    root: &Path,
    now: u64,
    daemon_healthy: bool,
    hourly_due: bool,
    explicit_input: Option<&DoctorDiagnosisInput>,
) -> (Vec<DoctorBugProposalDraft>, DoctorDiagnosisReport) {
    let mut input = explicit_input
        .cloned()
        .unwrap_or_else(|| DoctorDiagnosisInput {
            observed_at: now,
            hourly_due,
            orchestrator_daemon_healthy: daemon_healthy,
            ..Default::default()
        });
    if input.observed_at == 0 {
        input.observed_at = now;
    }
    if !daemon_healthy {
        input.orchestrator_daemon_healthy = false;
    }
    let mut dead_map = AgentDoctorLedger::open(&root.join("doctor"))
        .map(|l| l.state.observed_dead_at.clone())
        .unwrap_or_default();
    let collected = collect_local_observations_with_state(
        root,
        now,
        input.orchestrator_daemon_healthy,
        input.hourly_due,
        &mut dead_map,
        true,
    );
    if input.leases.is_empty() {
        input.leases = collected.leases;
    }
    if input.worktrees.is_empty() {
        input.worktrees = collected.worktrees;
    }
    input.session_valid = input.session_valid && collected.session_valid;
    input.credentials_valid = input.credentials_valid && collected.credentials_valid;
    input.keychain_unlocked = input.keychain_unlocked && collected.keychain_unlocked;
    for sig in collected.symptoms {
        if !input
            .symptoms
            .iter()
            .any(|s| s.code == sig.code && s.task_id == sig.task_id)
        {
            input.symptoms.push(sig);
        }
    }
    let report = diagnose_doctor_input(&input);
    let proposals = report.bug_proposals.clone();
    (proposals, report)
}

/// Merge orphan-worktree findings into a bounded IPC `report` JSON object (V4-B2).
pub fn merge_worktree_findings_into_report(
    report_json: &mut Value,
    wt_report: &DoctorDiagnosisReport,
) {
    if wt_report.healthy {
        return;
    }
    let Some(obj) = report_json.as_object_mut() else {
        return;
    };
    obj.insert("healthy".into(), json!(false));
    let mut merged_findings = obj
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut seen: BTreeSet<String> = merged_findings
        .iter()
        .filter_map(|v| v["error_signature"].as_str().map(str::to_owned))
        .collect();
    let mut added_count = 0usize;
    let mut added_bugs = 0usize;
    for f in &wt_report.findings {
        if seen.insert(f.error_signature.clone()) {
            added_count += 1;
            if f.classification.is_harness_bug() {
                added_bugs += 1;
            }
            if merged_findings.len() < MAX_IPC_FINDINGS
                && let Ok(v) = serde_json::to_value(f)
            {
                merged_findings.push(v);
            }
        }
    }
    let prev_total = obj
        .get("total_findings_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    obj.insert("findings".into(), Value::Array(merged_findings));
    obj.insert(
        "total_findings_count".into(),
        json!(prev_total + added_count),
    );
    let prev_bugs = obj
        .get("harness_bug_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let total_bugs = prev_bugs + added_bugs;
    obj.insert("harness_bug_count".into(), json!(total_bugs));
    let mut merged_props = obj
        .get("bug_proposals")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut seen_props: BTreeSet<String> = merged_props
        .iter()
        .filter_map(|v| v["error_signature"].as_str().map(str::to_owned))
        .collect();
    let mut added_props = 0usize;
    for p in &wt_report.bug_proposals {
        if seen_props.insert(p.error_signature.clone()) {
            added_props += 1;
            if merged_props.len() < MAX_IPC_PROPOSALS
                && let Ok(v) = serde_json::to_value(p)
            {
                merged_props.push(v);
            }
        }
    }
    let prev_props = obj
        .get("total_proposals_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    obj.insert("bug_proposals".into(), Value::Array(merged_props));
    obj.insert(
        "total_proposals_count".into(),
        json!(prev_props + added_props),
    );
    if added_count > 0 {
        obj.insert("summary".into(), json!(wt_report.summary));
    }
}

/// When `<root>/doctor-config.json` explicitly enables Agent Doctor filing or
/// pruning, invoke `tix pool doctor tick` with the **full untruncated**
/// `bug_proposals` list via `--proposals-file` and `--skip-due-check` (V3-B1, V4-B1).
pub fn maybe_execute_configured_filing(
    root: &Path,
    report_json: &Value,
    trigger: &str,
) -> Option<Value> {
    let observed_at = report_json["observed_at"].as_u64().unwrap_or(0);
    let proposals: Vec<DoctorBugProposalDraft> = report_json
        .get("bug_proposals")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| serde_json::from_value(v.clone()).ok())
                .collect()
        })
        .unwrap_or_default();
    maybe_execute_configured_filing_for_proposals(root, observed_at, &proposals, trigger)
}

pub fn sweep_expired_agent_credentials(tix_bin: &Path, timeout: Duration) -> Value {
    let Some(program) = tix_bin.to_str() else {
        return json!({"ok": false, "error": "invalid tix executable path"});
    };
    match run_command_bounded_checked(program, &["credentials", "gc"], timeout) {
        Ok((out, _)) if !out.status.success() => json!({
            "ok": false,
            "exit_code": out.status.code(),
            "error": "credential cleanup command failed",
        }),
        Ok((out, _)) => {
            let counts = serde_json::from_slice::<Value>(&out.stdout).ok();
            let Some(removed) = counts.as_ref().and_then(|v| v["removed"].as_u64()) else {
                return json!({"ok": false, "error": "invalid credential cleanup report"});
            };
            let legacy_pending = counts.as_ref().and_then(|v| v["legacy_pending"].as_u64());
            json!({"ok": true, "removed": removed, "legacy_pending": legacy_pending})
        }
        Err(_) => {
            json!({"ok": false, "error": "credential cleanup command could not run or timed out"})
        }
    }
}

pub fn maybe_execute_configured_filing_for_proposals(
    root: &Path,
    observed_at: u64,
    proposals: &[DoctorBugProposalDraft],
    trigger: &str,
) -> Option<Value> {
    let cfg = load_doctor_runtime_config(root)?;
    if !cfg.enabled
        || (!cfg.auto_cleanup_credentials
            && !cfg.auto_file_harness_bugs
            && !cfg.safe_worktree_prune)
    {
        return None;
    }
    let tix_bin = cfg
        .tix_bin
        .clone()
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|e| e.parent().map(|d| d.join("tix")))
                .filter(|p| p.is_file())
        })
        .unwrap_or_else(|| PathBuf::from("tix"));
    let cleanup_status = cfg
        .auto_cleanup_credentials
        .then(|| sweep_expired_agent_credentials(&tix_bin, Duration::from_secs(10)));
    let attach_cleanup = |mut report: Value| {
        if let Some(cleanup) = &cleanup_status {
            report["credential_cleanup"] = cleanup.clone();
        }
        Some(report)
    };
    if (proposals.is_empty() || !cfg.auto_file_harness_bugs) && !cfg.safe_worktree_prune {
        return attach_cleanup(
            json!({ "ok": true, "filed": [], "deduplicated": [], "skipped": "no_proposals" }),
        );
    }
    let (Some(origin), Some(project), Some(parent_task), Some(key_file)) = (
        cfg.origin.as_deref(),
        cfg.project.as_deref(),
        cfg.parent_task.as_deref(),
        cfg.doctor_key_file.as_deref(),
    ) else {
        return attach_cleanup(json!({
            "ok": false,
            "error": "doctor-config.json missing origin, project, parent_task, or doctor_key_file",
        }));
    };
    let doctor_dir = root.join("doctor");
    let _ = ensure_private_dir(&doctor_dir);
    let Ok(mut tmp_props) = tempfile::NamedTempFile::new_in(&doctor_dir) else {
        return attach_cleanup(
            json!({ "ok": false, "error": "failed to create temp proposals file" }),
        );
    };
    let Ok(prop_bytes) = serde_json::to_vec(proposals) else {
        return attach_cleanup(json!({ "ok": false, "error": "failed to encode proposals JSON" }));
    };
    if tmp_props.write_all(&prop_bytes).is_err() || tmp_props.flush().is_err() {
        return attach_cleanup(
            json!({ "ok": false, "error": "failed to write temp proposals file" }),
        );
    }
    let _ = fs::set_permissions(tmp_props.path(), fs::Permissions::from_mode(0o600));

    let Ok(mut tmp_input) = tempfile::NamedTempFile::new_in(&doctor_dir) else {
        return attach_cleanup(json!({ "ok": false, "error": "failed to create temp input file" }));
    };
    let empty_input = DoctorDiagnosisInput {
        observed_at,
        ..Default::default()
    };
    if let Ok(ib) = serde_json::to_vec(&empty_input) {
        let _ = tmp_input.write_all(&ib);
        let _ = tmp_input.flush();
    }
    let _ = fs::set_permissions(tmp_input.path(), fs::Permissions::from_mode(0o600));

    let mut cmd = Command::new(tix_bin);
    cmd.args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&doctor_dir)
        .args(["--input"])
        .arg(tmp_input.path())
        .args(["--proposals-file"])
        .arg(tmp_props.path())
        .arg("--skip-due-check")
        .args([
            "--origin",
            origin,
            "--project",
            project,
            "--parent-task",
            parent_task,
            "--doctor-key-file",
        ])
        .arg(key_file)
        .args(["--trigger", trigger]);
    if let Some(ref c) = cfg.central_config_path {
        cmd.args(["--config"]).arg(c).arg("--no-overlay");
    }
    if cfg.allow_loopback_http {
        cmd.arg("--allow-loopback-http");
    }
    if cfg.safe_worktree_prune
        && let (Some(repo), Some(pool)) = (cfg.repo_root.as_deref(), cfg.pool_root.as_deref())
    {
        cmd.args(["--fleet-state-dir"])
            .arg(root.join("fleet"))
            .args(["--repo-root"])
            .arg(repo)
            .args(["--pool-root"])
            .arg(pool)
            .arg("--safe-prune");
    }
    match cmd.stdin(Stdio::null()).output() {
        Ok(out) => {
            let parsed = serde_json::from_slice::<Value>(&out.stdout).ok();
            let ok = out.status.success();
            if !ok {
                let err_text = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                eprintln!(
                    "tix-agentd: agent-doctor filing failed ({}): {err_text}",
                    out.status
                );
                return attach_cleanup(json!({
                    "ok": false,
                    "exit_code": out.status.code(),
                    "error": redact_text(&err_text, 256),
                    "result": parsed,
                }));
            }
            attach_cleanup(json!({
                "ok": true,
                "result": parsed,
            }))
        }
        Err(e) => {
            eprintln!("tix-agentd: failed to launch tix pool doctor tick: {e}");
            attach_cleanup(json!({
                "ok": false,
                "error": redact_text(&e.to_string(), 256),
            }))
        }
    }
}
