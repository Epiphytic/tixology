//! Host-side enrollment validation, AAF-01 Section 3.3 grant-ceiling checks,
//! and durable crash-safe retry/idempotency ledger for the Review-Fix listener.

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
};

pub const MIN_MAX_RETRIES: u32 = 1;
pub const MAX_MAX_RETRIES: u32 = 16;
pub const DEFAULT_ABANDONED_TTL_SECS: u64 = 15 * 60;
const LOCK_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(15);
const LEDGER_FILE: &str = "review-fix-ledger.json";
const LOCK_FILE: &str = "review-fix-ledger.lock";
const PENDING_FILE: &str = ".review-fix-ledger.json.pending";
const MAX_LEDGER_BYTES: usize = 2 * 1024 * 1024;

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
const MAX_REVIEW_FIX_ID_BYTES: usize = 128;

fn hex_digest(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_review_fix_id(id: &str) -> bool {
    (1..=MAX_REVIEW_FIX_ID_BYTES).contains(&id.len())
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeKind {
    Task,
    Spec,
    History,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantAction {
    Read,
    Claim,
    Suggest,
    Write,
    Approve,
    SecretsManage,
    Append,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TreeGrant {
    pub tree: TreeKind,
    pub branch: String,
    pub actions: Vec<GrantAction>,
}

/// Verify that a set of grants strictly obeys the AAF-01 Section 3.3 ceiling
/// via the canonical validator in `tixology_identity`:
/// - `/task/<phase>/`: `READ` and `CLAIM` only (no bare `/task/` or `/task//`)
/// - `/spec/repository/`: `READ` and optional `SUGGEST` only
/// - `/history/repository/`: `READ` only (never `SUGGEST` or any mutation)
pub fn validate_review_fix_grants(grants: &[TreeGrant]) -> Result<()> {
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
    tixology_identity::validate_review_fix_grants_canonical(&tuples)
        .map_err(|(_code, msg)| msg.into())
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewFixEnrollment {
    pub id: String,
    pub project: String,
    pub audience: String,
    pub fixer_npub: String,
    pub reviewer_npub: String,
    pub issuer_npub: String,
    pub integrator_npub: String,
    pub capacity: usize,
    pub max_retries: u32,
}

impl ReviewFixEnrollment {
    pub fn validate(&self) -> Result<()> {
        if !valid_id(&self.id)
            || !valid_id(&self.project)
            || !valid_id(&self.audience)
            || !(1..=MAX_CAPACITY).contains(&self.capacity)
            || !(MIN_MAX_RETRIES..=MAX_MAX_RETRIES).contains(&self.max_retries)
        {
            return Err("invalid review-fix enrollment metadata or bounds".into());
        }
        let principals = [
            principal(&self.fixer_npub)?,
            principal(&self.reviewer_npub)?,
            principal(&self.issuer_npub)?,
            principal(&self.integrator_npub)?,
        ];
        let unique: BTreeSet<&str> = principals.iter().map(String::as_str).collect();
        if unique.len() != principals.len() {
            return Err(
                "review-fix, reviewer, issuer, and integrator signer npubs must be pairwise disjoint"
                    .into(),
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptKey {
    pub task_id: String,
    pub handoff_operation_id: String,
    pub artifact_head: String,
    pub verdict_sha256: String,
}

impl AttemptKey {
    pub fn validate(&self) -> Result<()> {
        if !valid_review_fix_id(&self.task_id)
            || !valid_review_fix_id(&self.handoff_operation_id)
            || !hex_digest(&self.artifact_head, 40)
            || !hex_digest(&self.verdict_sha256, 64)
        {
            return Err("invalid review-fix attempt key".into());
        }
        Ok(())
    }

    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"tixology/agentd/review-fix-attempt/v1\0");
        h.update(self.task_id.as_bytes());
        h.update(b"\0");
        h.update(self.handoff_operation_id.as_bytes());
        h.update(b"\0");
        h.update(self.artifact_head.as_bytes());
        h.update(b"\0");
        h.update(self.verdict_sha256.as_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedOutcome {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resulting_head: Option<String>,
    pub summary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    InFlight,
    Completed,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptBucket {
    #[default]
    Fix,
    ApproveDelivery,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRecord {
    pub key: AttemptKey,
    pub attempt: u32,
    #[serde(default)]
    pub bucket: AttemptBucket,
    pub state: AttemptState,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed_head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<RecordedOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reservation {
    Reserved {
        attempt: u32,
    },
    AlreadyCompleted {
        attempt: u32,
        outcome: RecordedOutcome,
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
    #[serde(default)]
    delivery_attempts: BTreeMap<String, u32>,
    records: BTreeMap<String, AttemptRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerSummary {
    pub version: u32,
    pub max_retries: u32,
    pub tracked_tasks: usize,
    pub total_records: usize,
    pub in_flight: usize,
    pub completed: usize,
    pub failed: usize,
}

/// Durable, single-host, crash-safe retry and replay-idempotency ledger stored
/// inside a private `0700` directory with `0600` regular state files.
pub struct RetryLedger {
    dir: PathBuf,
    max_retries: u32,
}

impl RetryLedger {
    pub fn open(dir: &Path, max_retries: u32) -> Result<Self> {
        if !(MIN_MAX_RETRIES..=MAX_MAX_RETRIES).contains(&max_retries) {
            return Err("max_retries must be within 1..=16".into());
        }
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o7777 != 0o700 {
            return Err("review-fix ledger directory must be an owned 0700 directory".into());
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
                return Err(format!("could not acquire review-fix ledger lock: {err}").into());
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
                    delivery_attempts: BTreeMap::new(),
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
            return Err("review-fix ledger exceeds size limit".into());
        }
        let state: LedgerState = serde_json::from_slice(&bytes)?;
        if state.version != 1 {
            return Err("unsupported review-fix ledger version".into());
        }
        Ok(state)
    }

    fn save_locked(&self, state: &LedgerState) -> Result<()> {
        let bytes = serde_json::to_vec(state)?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err("review-fix ledger exceeds size limit".into());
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

    pub fn reserve(&self, key: &AttemptKey, now_secs: u64) -> Result<Reservation> {
        self.reserve_in_bucket(key, AttemptBucket::Fix, now_secs)
    }

    pub fn reserve_in_bucket(
        &self,
        key: &AttemptKey,
        bucket: AttemptBucket,
        now_secs: u64,
    ) -> Result<Reservation> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            let counters = match bucket {
                AttemptBucket::Fix => &mut state.task_attempts,
                AttemptBucket::ApproveDelivery => &mut state.delivery_attempts,
            };
            if let Some(existing) = state.records.get(&digest) {
                return match existing.state {
                    AttemptState::Completed => Ok((
                        Reservation::AlreadyCompleted {
                            attempt: existing.attempt,
                            outcome: existing
                                .outcome
                                .clone()
                                .ok_or("completed attempt missing outcome")?,
                        },
                        false,
                    )),
                    AttemptState::InFlight => Ok((
                        Reservation::InFlight {
                            attempt: existing.attempt,
                        },
                        false,
                    )),
                    AttemptState::Failed => {
                        let used = *counters.get(&key.task_id).unwrap_or(&0);
                        if used >= self.max_retries {
                            return Ok((
                                Reservation::RetryCapExceeded {
                                    task_id: key.task_id.clone(),
                                    attempts_used: used,
                                    max_retries: self.max_retries,
                                },
                                false,
                            ));
                        }
                        let next_attempt = used + 1;
                        counters.insert(key.task_id.clone(), next_attempt);
                        let prev_pushed = existing.pushed_head.clone();
                        state.records.insert(
                            digest,
                            AttemptRecord {
                                key: key.clone(),
                                attempt: next_attempt,
                                bucket,
                                state: AttemptState::InFlight,
                                updated_at: now_secs,
                                started_at: Some(real_now_secs()),
                                owner_pid: Some(std::process::id()),
                                owner_host: Some(current_hostname()),
                                pushed_head: prev_pushed,
                                outcome: None,
                                failure_code: None,
                            },
                        );
                        Ok((
                            Reservation::Reserved {
                                attempt: next_attempt,
                            },
                            true,
                        ))
                    }
                };
            }
            let used = *counters.get(&key.task_id).unwrap_or(&0);
            if used >= self.max_retries {
                return Ok((
                    Reservation::RetryCapExceeded {
                        task_id: key.task_id.clone(),
                        attempts_used: used,
                        max_retries: self.max_retries,
                    },
                    false,
                ));
            }
            let next_attempt = used + 1;
            counters.insert(key.task_id.clone(), next_attempt);
            state.records.insert(
                digest,
                AttemptRecord {
                    key: key.clone(),
                    attempt: next_attempt,
                    bucket,
                    state: AttemptState::InFlight,
                    updated_at: now_secs,
                    started_at: Some(real_now_secs()),
                    owner_pid: Some(std::process::id()),
                    owner_host: Some(current_hostname()),
                    pushed_head: None,
                    outcome: None,
                    failure_code: None,
                },
            );
            Ok((
                Reservation::Reserved {
                    attempt: next_attempt,
                },
                true,
            ))
        })
    }

    /// Release an `InFlight` reservation WITHOUT incrementing the retry count
    /// (used for transient `BlockedOnCi` polls).
    pub fn release_in_flight(&self, key: &AttemptKey, _now_secs: u64) -> Result<()> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            let Some(record) = state.records.get(&digest) else {
                return Ok(((), false));
            };
            if record.state != AttemptState::InFlight {
                return Err("cannot release non-in-flight review-fix attempt".into());
            }
            let bucket = record.bucket;
            state.records.remove(&digest);
            let counters = match bucket {
                AttemptBucket::Fix => &mut state.task_attempts,
                AttemptBucket::ApproveDelivery => &mut state.delivery_attempts,
            };
            if let Some(used) = counters.get_mut(&key.task_id) {
                if *used <= 1 {
                    counters.remove(&key.task_id);
                } else {
                    *used -= 1;
                }
            }
            Ok(((), true))
        })
    }

    pub fn attempts_used_in_bucket(&self, task_id: &str, bucket: AttemptBucket) -> Result<u32> {
        self.with_lock(|state| {
            let used = match bucket {
                AttemptBucket::Fix => *state.task_attempts.get(task_id).unwrap_or(&0),
                AttemptBucket::ApproveDelivery => {
                    *state.delivery_attempts.get(task_id).unwrap_or(&0)
                }
            };
            Ok((used, false))
        })
    }

    pub fn complete(
        &self,
        key: &AttemptKey,
        outcome: RecordedOutcome,
        now_secs: u64,
    ) -> Result<()> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            let record = state
                .records
                .get_mut(&digest)
                .ok_or("unknown review-fix attempt")?;
            record.state = AttemptState::Completed;
            record.updated_at = now_secs;
            record.outcome = Some(outcome);
            record.failure_code = None;
            Ok(((), true))
        })
    }

    pub fn record_failure(
        &self,
        key: &AttemptKey,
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
                .ok_or("unknown review-fix attempt")?;
            if record.state == AttemptState::Completed {
                return Err("cannot record failure on completed review-fix attempt".into());
            }
            record.state = AttemptState::Failed;
            record.updated_at = now_secs;
            record.failure_code = Some(failure_code.to_owned());
            Ok(((), true))
        })
    }

    /// Record a broker-confirmed pushed commit SHA on an attempt so retries
    /// after a post-push failure (e.g. PR upsert 503) resume without re-pushing.
    pub fn record_pushed_head(
        &self,
        key: &AttemptKey,
        pushed_head: &str,
        now_secs: u64,
    ) -> Result<()> {
        key.validate()?;
        if !hex_digest(pushed_head, 40) {
            return Err("invalid pushed_head SHA".into());
        }
        let digest = key.digest();
        self.with_lock(|state| {
            let record = state
                .records
                .get_mut(&digest)
                .ok_or("unknown review-fix attempt")?;
            record.pushed_head = Some(pushed_head.to_owned());
            record.updated_at = now_secs;
            Ok(((), true))
        })
    }

    pub fn pushed_head(&self, key: &AttemptKey) -> Result<Option<String>> {
        key.validate()?;
        let digest = key.digest();
        self.with_lock(|state| {
            Ok((
                state
                    .records
                    .get(&digest)
                    .and_then(|r| r.pushed_head.clone()),
                false,
            ))
        })
    }

    /// Mark orphaned `InFlight` attempts as `Failed` after a crash WITHOUT
    /// resetting `task_attempts`, so crashes can never bypass `max_retries`.
    /// For entries owned by a local PID on this host, ONLY reclaims when the
    /// PID is dead (`ESRCH`) — never reclaims a live local tick regardless of TTL.
    /// TTL expiry is used only when the owner host differs or PID is unknown.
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

    pub fn summary(&self) -> Result<LedgerSummary> {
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
                LedgerSummary {
                    version: state.version,
                    max_retries: self.max_retries,
                    tracked_tasks: state.task_attempts.len(),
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
