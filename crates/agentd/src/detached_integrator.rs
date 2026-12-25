//! Host-side enrollment validation, AAF-01 Section 3.4 grant-ceiling checks,
//! and durable crash-safe retry/step-checkpoint ledger for the Detached-Review
//! Integrator agent (`AAF-03`).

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
const LOCK_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(15);
const LEDGER_FILE: &str = "detached-integrator-ledger.json";
const LOCK_FILE: &str = "detached-integrator-ledger.lock";
const PENDING_FILE: &str = ".detached-integrator-ledger.json.pending";
const MAX_LEDGER_BYTES: usize = 2 * 1024 * 1024;
const MAX_INTEGRATOR_ID_BYTES: usize = 128;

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

fn hex_digest(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_integrator_id(id: &str) -> bool {
    (1..=MAX_INTEGRATOR_ID_BYTES).contains(&id.len())
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Verify that grants strictly obey the AAF-01 Section 3.4 Detached-Review
/// Integrator ceiling via `tixology_identity::validate_detached_integrator_grants_canonical`.
pub fn validate_detached_integrator_grants(grants: &[TreeGrant]) -> Result<()> {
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
    tixology_identity::validate_detached_integrator_grants_canonical(&tuples)
        .map_err(|(_code, msg)| msg.into())
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedIntegratorEnrollment {
    pub id: String,
    pub project: String,
    pub audience: String,
    pub integrator_npub: String,
    pub builder_npub: String,
    pub reviewer_npub: String,
    pub capacity: usize,
    pub max_retries: u32,
}

impl DetachedIntegratorEnrollment {
    pub fn validate(&self) -> Result<()> {
        if !valid_id(&self.id)
            || !valid_id(&self.project)
            || !valid_id(&self.audience)
            || !(1..=MAX_CAPACITY).contains(&self.capacity)
            || !(MIN_MAX_RETRIES..=MAX_MAX_RETRIES).contains(&self.max_retries)
        {
            return Err("invalid detached-integrator enrollment metadata or bounds".into());
        }
        let principals = [
            principal(&self.integrator_npub)?,
            principal(&self.builder_npub)?,
            principal(&self.reviewer_npub)?,
        ];
        let unique: BTreeSet<&str> = principals.iter().map(String::as_str).collect();
        if unique.len() != principals.len() {
            return Err(
                "detached-integrator, builder, and reviewer signer npubs must be pairwise disjoint"
                    .into(),
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntegratorAttemptKey {
    pub task_id: String,
    pub handoff_operation_id: String,
    pub artifact_head: String,
    pub revision: i64,
}

impl IntegratorAttemptKey {
    pub fn validate(&self) -> Result<()> {
        if !valid_integrator_id(&self.task_id)
            || !valid_integrator_id(&self.handoff_operation_id)
            || !hex_digest(&self.artifact_head, 40)
            || self.revision <= 0
        {
            return Err("invalid detached-integrator attempt key".into());
        }
        Ok(())
    }

    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"tixology/agentd/detached-integrator-attempt/v1\0");
        h.update(self.task_id.as_bytes());
        h.update(b"\0");
        h.update(self.handoff_operation_id.as_bytes());
        h.update(b"\0");
        h.update(self.artifact_head.as_bytes());
        h.update(b"\0");
        h.update(self.revision.to_be_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoredRevocationHandoff {
    pub builder_pubkey: String,
    pub task_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closeout_merge_commit: Option<String>,
    pub handoff_operation_id: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StepCheckpoints {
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
    pub revocation_handoff: Option<StoredRevocationHandoff>,
    #[serde(default)]
    pub revocation_recorded: bool,
    #[serde(default)]
    pub cleaned_up: bool,
    #[serde(default)]
    pub cleanup_recorded: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedIntegratorOutcome {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_handoff: Option<StoredRevocationHandoff>,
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
pub struct IntegratorAttemptRecord {
    pub key: IntegratorAttemptKey,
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
    pub checkpoints: StepCheckpoints,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<RecordedIntegratorOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegratorReservation {
    Reserved {
        attempt: u32,
        checkpoints: StepCheckpoints,
    },
    AlreadyCompleted {
        attempt: u32,
        outcome: RecordedIntegratorOutcome,
    },
    InFlight {
        attempt: u32,
    },
    RetryCapExceeded {
        task_id: String,
        attempts_used: u32,
        max_retries: u32,
    },
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LedgerState {
    version: u32,
    task_attempts: BTreeMap<String, u32>,
    records: BTreeMap<String, IntegratorAttemptRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntegratorLedgerSummary {
    pub version: u32,
    pub max_retries: u32,
    pub tracked_tasks: usize,
    pub total_records: usize,
    pub in_flight: usize,
    pub completed: usize,
    pub failed: usize,
    #[serde(default)]
    pub revocation_handoffs: Vec<StoredRevocationHandoff>,
}

/// Durable, single-host, crash-safe retry and step-checkpoint ledger for the
/// Detached-Review Integrator stored inside a private `0700` directory.
pub struct IntegratorLedger {
    dir: PathBuf,
    max_retries: u32,
}

impl IntegratorLedger {
    pub fn open(dir: &Path, max_retries: u32) -> Result<Self> {
        if !(MIN_MAX_RETRIES..=MAX_MAX_RETRIES).contains(&max_retries) {
            return Err("max_retries must be within 1..=16".into());
        }
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o7777 != 0o700 {
            return Err(
                "detached-integrator ledger directory must be an owned 0700 directory".into(),
            );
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
                return Err(
                    format!("could not acquire detached-integrator ledger lock: {err}").into(),
                );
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
                    task_attempts: BTreeMap::new(),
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
            return Err("detached-integrator ledger exceeds size limit".into());
        }
        let state: LedgerState = serde_json::from_slice(&bytes)?;
        if state.version != 1 {
            return Err("unsupported detached-integrator ledger version".into());
        }
        Ok(state)
    }

    fn save_locked(&self, state: &LedgerState) -> Result<()> {
        let bytes = serde_json::to_vec(state)?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err("detached-integrator ledger exceeds size limit".into());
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

    pub fn reserve(
        &self,
        key: &IntegratorAttemptKey,
        now_secs: u64,
    ) -> Result<IntegratorReservation> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            if let Some(existing) = state.records.get(&digest) {
                return match existing.state {
                    AttemptState::Completed => Ok((
                        IntegratorReservation::AlreadyCompleted {
                            attempt: existing.attempt,
                            outcome: existing
                                .outcome
                                .clone()
                                .ok_or("completed attempt missing outcome")?,
                        },
                        false,
                    )),
                    AttemptState::InFlight => Ok((
                        IntegratorReservation::InFlight {
                            attempt: existing.attempt,
                        },
                        false,
                    )),
                    AttemptState::Failed => {
                        let used = *state.task_attempts.get(&key.task_id).unwrap_or(&0);
                        if used >= self.max_retries {
                            return Ok((
                                IntegratorReservation::RetryCapExceeded {
                                    task_id: key.task_id.clone(),
                                    attempts_used: used,
                                    max_retries: self.max_retries,
                                },
                                false,
                            ));
                        }
                        let next_attempt = used + 1;
                        state
                            .task_attempts
                            .insert(key.task_id.clone(), next_attempt);
                        let checkpoints = existing.checkpoints.clone();
                        state.records.insert(
                            digest,
                            IntegratorAttemptRecord {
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
                            IntegratorReservation::Reserved {
                                attempt: next_attempt,
                                checkpoints,
                            },
                            true,
                        ))
                    }
                };
            }
            let used = *state.task_attempts.get(&key.task_id).unwrap_or(&0);
            if used >= self.max_retries {
                return Ok((
                    IntegratorReservation::RetryCapExceeded {
                        task_id: key.task_id.clone(),
                        attempts_used: used,
                        max_retries: self.max_retries,
                    },
                    false,
                ));
            }
            let next_attempt = used + 1;
            state
                .task_attempts
                .insert(key.task_id.clone(), next_attempt);
            let checkpoints = StepCheckpoints::default();
            state.records.insert(
                digest,
                IntegratorAttemptRecord {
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
                IntegratorReservation::Reserved {
                    attempt: next_attempt,
                    checkpoints,
                },
                true,
            ))
        })
    }

    /// Release an `InFlight` reservation WITHOUT incrementing `task_attempts`
    /// (used for transient `BlockedOnCi` polls).
    pub fn release_in_flight(&self, key: &IntegratorAttemptKey, _now_secs: u64) -> Result<()> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            let Some(record) = state.records.get(&digest) else {
                return Ok(((), false));
            };
            if record.state != AttemptState::InFlight {
                return Err("cannot release non-in-flight detached-integrator attempt".into());
            }
            state.records.remove(&digest);
            if let Some(used) = state.task_attempts.get_mut(&key.task_id) {
                if *used <= 1 {
                    state.task_attempts.remove(&key.task_id);
                } else {
                    *used -= 1;
                }
            }
            Ok(((), true))
        })
    }

    pub fn update_checkpoints(
        &self,
        key: &IntegratorAttemptKey,
        checkpoints: StepCheckpoints,
        now_secs: u64,
    ) -> Result<()> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            let record = state
                .records
                .get_mut(&digest)
                .ok_or("unknown detached-integrator attempt")?;
            record.checkpoints = checkpoints;
            record.updated_at = now_secs;
            Ok(((), true))
        })
    }

    pub fn complete(
        &self,
        key: &IntegratorAttemptKey,
        outcome: RecordedIntegratorOutcome,
        now_secs: u64,
    ) -> Result<()> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            let record = state
                .records
                .get_mut(&digest)
                .ok_or("unknown detached-integrator attempt")?;
            record.state = AttemptState::Completed;
            record.updated_at = now_secs;
            record.outcome = Some(outcome);
            record.failure_code = None;
            Ok(((), true))
        })
    }

    pub fn record_failure(
        &self,
        key: &IntegratorAttemptKey,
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
                .ok_or("unknown detached-integrator attempt")?;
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
        let host = current_hostname();
        self.with_lock(|state| {
            let mut recovered = 0usize;
            for record in state.records.values_mut() {
                if record.state != AttemptState::InFlight {
                    continue;
                }
                let should_reclaim = match (record.owner_host.as_deref(), record.owner_pid) {
                    (Some(owner_host), Some(pid)) if owner_host == host => {
                        pid_is_definitely_dead(pid)
                    }
                    _ => {
                        let started = record.started_at.unwrap_or(record.updated_at);
                        now_secs.saturating_sub(started) >= ttl_secs
                    }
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

    pub fn checkpoints_for(&self, key: &IntegratorAttemptKey) -> Result<Option<StepCheckpoints>> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            Ok((
                state.records.get(&digest).map(|r| r.checkpoints.clone()),
                false,
            ))
        })
    }

    pub fn summary(&self) -> Result<IntegratorLedgerSummary> {
        self.with_lock(|state| {
            let mut in_flight = 0usize;
            let mut completed = 0usize;
            let mut failed = 0usize;
            let mut revocation_handoffs = Vec::new();
            for record in state.records.values() {
                match record.state {
                    AttemptState::InFlight => in_flight += 1,
                    AttemptState::Completed => completed += 1,
                    AttemptState::Failed => failed += 1,
                }
                if let Some(ref h) = record.checkpoints.revocation_handoff {
                    revocation_handoffs.push(h.clone());
                } else if let Some(h) = record
                    .outcome
                    .as_ref()
                    .and_then(|o| o.revocation_handoff.as_ref())
                {
                    revocation_handoffs.push(h.clone());
                }
            }
            Ok((
                IntegratorLedgerSummary {
                    version: state.version,
                    max_retries: self.max_retries,
                    tracked_tasks: state.task_attempts.len(),
                    total_records: state.records.len(),
                    in_flight,
                    completed,
                    failed,
                    revocation_handoffs,
                },
                false,
            ))
        })
    }
}
