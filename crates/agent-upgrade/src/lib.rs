//! Offline executable replacement for a stopped, supervisor-managed daemon.
//!
//! Mutations require stopped-daemon, recovery, and exclusive executable
//! locks. Read-only inspection can share the executable lock with a running
//! daemon. The caller runs the format probe in isolation and calls `verify`
//! only after its independent health check passes.

#![cfg(unix)]

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::{Builder, TempPath};

pub const RECOVERY_FORMAT: u32 = 1;

const JOURNAL_VERSION: u32 = 1;
const STAGE_PREFIX: &str = ".tix-agentd-stage-";
const STATE_LIMIT: u64 = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Staged,
    Swapped,
    Verified,
    RollingBack,
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub phase: Phase,
    pub prior_sha256: String,
    pub candidate_sha256: String,
    pub prior_format: Option<u32>,
    pub candidate_format: u32,
    pub format_floor: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    status: Status,
    stage: Option<String>,
    retired_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Point {
    StageRecorded,
    CandidateRenamed,
    PriorRenamed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PriorCheck {
    Probe,
    RollbackRequired,
    Skip,
}

pub struct Upgrade {
    daemon: PathBuf,
    directory: PathBuf,
    state_dir: PathBuf,
    uid: u32,
}

impl Upgrade {
    /// Open the transaction for an absolute daemon executable path.
    pub fn new(daemon: &Path) -> io::Result<Self> {
        let directory = daemon
            .parent()
            .filter(|_| daemon.is_absolute() && daemon.file_name() == Some("tix-agentd".as_ref()))
            .ok_or_else(|| invalid("expected an absolute tix-agentd executable path"))?;
        // SAFETY: geteuid takes no arguments and has no memory preconditions.
        let uid = unsafe { libc::geteuid() };
        let upgrade = Self {
            daemon: daemon.to_owned(),
            directory: directory.to_owned(),
            state_dir: directory.join(".tix-agentd-upgrade"),
            uid,
        };
        upgrade.check_target()?;
        Ok(upgrade)
    }

    /// Record and install a staged executable with the operator's SHA-256.
    /// The format probe receives the verified candidate and a private copy of
    /// the trusted prior executable. A retry can resume a durable stage.
    pub fn install(
        &self,
        candidate: &Path,
        sha256: &str,
        format_floor: u32,
        probe: impl FnMut(&Path) -> io::Result<u32>,
    ) -> io::Result<()> {
        self.install_with(
            candidate,
            sha256,
            format_floor,
            PriorCheck::Probe,
            probe,
            |_| Ok(()),
        )
    }

    /// Stage a fresh supervised update only when the prior binary can
    /// read the effective recovery format. Interrupted attempts require
    /// explicit reconciliation rather than another supervised launch.
    pub fn install_supervised(
        &self,
        candidate: &Path,
        sha256: &str,
        format_floor: u32,
        probe: impl FnMut(&Path) -> io::Result<u32>,
    ) -> io::Result<()> {
        self.install_with(
            candidate,
            sha256,
            format_floor,
            PriorCheck::RollbackRequired,
            probe,
            |_| Ok(()),
        )
    }

    /// Install an operator-verified candidate without executing the prior binary.
    /// Retain the prior bytes for diagnosis and record that rollback is unavailable.
    pub fn install_without_rollback(
        &self,
        candidate: &Path,
        sha256: &str,
        format_floor: u32,
        probe: impl FnMut(&Path) -> io::Result<u32>,
    ) -> io::Result<()> {
        self.install_with(
            candidate,
            sha256,
            format_floor,
            PriorCheck::Skip,
            probe,
            |_| Ok(()),
        )
    }

    fn install_with(
        &self,
        candidate: &Path,
        sha256: &str,
        format_floor: u32,
        prior_check: PriorCheck,
        mut probe: impl FnMut(&Path) -> io::Result<u32>,
        mut fault: impl FnMut(Point) -> io::Result<()>,
    ) -> io::Result<()> {
        let expected = sha256.to_ascii_lowercase();
        if !valid_digest(&expected) || !candidate.is_absolute() {
            return Err(invalid("expected an absolute candidate path and SHA-256"));
        }
        let mut floor = format_floor.max(RECOVERY_FORMAT);
        let live = self.live_digest()?;
        let mut retired_sha256 = None;
        if let Some(mut state) = self.load()? {
            floor = floor.max(state.status.format_floor);
            if prior_check == PriorCheck::RollbackRequired
                && (matches!(
                    state.status.phase,
                    Phase::Staged | Phase::Swapped | Phase::RollingBack
                ) || expected == live)
            {
                return Err(invalid(
                    "supervised update requires a fresh candidate and resolved state",
                ));
            }
            let retire_backup = match state.status.phase {
                Phase::Staged | Phase::Swapped | Phase::Verified
                    if expected == state.status.candidate_sha256 =>
                {
                    if state.status.prior_format.is_some() != (prior_check == PriorCheck::Probe) {
                        return Err(invalid(
                            "repeat the rollback option used to stage this upgrade",
                        ));
                    }
                    self.advance_floor(&mut state, floor)?;
                    require_format(state.status.candidate_format, floor)?;
                    return self.finish_swap(&mut state, &live, &mut fault);
                }
                Phase::Verified if live == state.status.candidate_sha256 => {
                    state.status.prior_format.is_some()
                }
                Phase::RolledBack if live == state.status.prior_sha256 => false,
                Phase::Staged | Phase::Swapped
                    if prior_check == PriorCheck::Skip
                        && state.status.prior_format.is_none()
                        && live == state.status.candidate_sha256 =>
                {
                    if state.status.phase == Phase::Staged {
                        self.require_consumed_stage(&state)?;
                    }
                    false
                }
                _ => return Err(invalid("resolve the existing upgrade before installing")),
            };
            self.advance_floor(&mut state, floor)?;
            self.clean_retired(&mut state)?;
            if retire_backup {
                retired_sha256 = Some(state.status.prior_sha256);
            }
        }
        if expected == live {
            return Err(invalid("candidate matches the installed executable"));
        }

        let source = open_file(candidate)?;
        if !source.metadata()?.is_file() {
            return Err(invalid("candidate must be a regular file"));
        }
        let staged = private_copy(source, &self.directory)?;
        self.check_digest(&staged, &expected, true)?;
        let candidate_format = probe(&staged)?;
        require_format(candidate_format, floor)?;
        self.check_digest(&staged, &expected, true)?;

        let prior = private_copy(self.executable(&self.daemon, false)?, &self.directory)?;
        self.check_digest(&prior, &live, true)?;
        let prior_format = match prior_check {
            PriorCheck::Probe | PriorCheck::RollbackRequired => {
                let format = probe(&prior)?;
                let prior_floor = if prior_check == PriorCheck::RollbackRequired {
                    floor
                } else {
                    RECOVERY_FORMAT
                };
                require_format(format, prior_floor)?;
                Some(format)
            }
            PriorCheck::Skip => None,
        };
        self.check_digest(&prior, &live, true)?;
        self.check_digest(&staged, &expected, true)?;
        self.check_live(&live)?;
        self.keep_backup(prior, &live)?;

        let mut state = State {
            version: JOURNAL_VERSION,
            status: Status {
                phase: Phase::Staged,
                prior_sha256: live.clone(),
                candidate_sha256: expected,
                prior_format,
                candidate_format,
                format_floor: floor,
            },
            stage: Some(keep_stage(staged, &self.directory)?),
            retired_sha256,
        };
        self.save(&state)?;
        fault(Point::StageRecorded)?;
        self.finish_swap(&mut state, &live, &mut fault)
    }

    /// Return the last durable transaction phase under the offline locks.
    pub fn status(&self) -> io::Result<Option<Status>> {
        self.inspect_status()
    }

    /// Read only the durable transaction phase and digests. The caller holds
    /// shared recovery and executable locks against swap mutations. The daemon
    /// may hold its lifetime lock and continue running during this read.
    pub fn inspect_status(&self) -> io::Result<Option<Status>> {
        Ok(self.load()?.map(|state| state.status))
    }

    /// Record a successful health check of the installed candidate.
    pub fn verify(&self) -> io::Result<()> {
        let mut state = self.load_required()?;
        let live = self.live_digest()?;
        if live != state.status.candidate_sha256 {
            return Err(invalid("installed executable does not match candidate"));
        }
        require_format(state.status.candidate_format, state.status.format_floor)?;
        self.finish_swap(&mut state, &live, &mut |_| Ok(()))?;
        state.status.phase = Phase::Verified;
        self.save(&state)
    }

    /// Restore the digest-checked backup if it supports the retained format.
    pub fn rollback(&self, format_floor: u32) -> io::Result<()> {
        self.rollback_with(format_floor, |_| Ok(()))
    }

    fn rollback_with(
        &self,
        format_floor: u32,
        mut fault: impl FnMut(Point) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut state = self.load_required()?;
        let live = self.live_digest()?;
        if live != state.status.prior_sha256 && live != state.status.candidate_sha256 {
            return Err(invalid("installed executable does not match upgrade state"));
        }
        self.advance_floor(&mut state, format_floor)?;
        let prior_format = state
            .status
            .prior_format
            .ok_or_else(|| invalid("rollback is unavailable for an unverified prior executable"))?;
        require_format(prior_format, state.status.format_floor)?;
        let backup = self.backup(&state.status.prior_sha256);
        self.check_digest(&backup, &state.status.prior_sha256, true)?;

        if live == state.status.prior_sha256 {
            match state.status.phase {
                Phase::Staged => {
                    self.remove_stage(&state, &state.status.candidate_sha256)?;
                }
                Phase::RollingBack => {
                    self.require_consumed_stage(&state)?;
                }
                Phase::RolledBack => return self.clean_retired(&mut state),
                _ => return Err(invalid("prior executable appeared outside rollback")),
            }
        } else {
            match state.status.phase {
                Phase::Staged => self.require_consumed_stage(&state)?,
                Phase::Swapped | Phase::Verified | Phase::RollingBack => {}
                Phase::RolledBack => return Err(invalid("candidate appeared after rollback")),
            }
            if state.status.phase != Phase::RollingBack {
                let staged = private_copy(self.executable(&backup, true)?, &self.directory)?;
                self.check_digest(&staged, &state.status.prior_sha256, true)?;
                state.stage = Some(keep_stage(staged, &self.directory)?);
                state.status.phase = Phase::RollingBack;
                self.save(&state)?;
            }
            let stage = self.stage(&state)?;
            self.replace(&stage, &state.status.prior_sha256, &live)?;
            fault(Point::PriorRenamed)?;
        }
        sync_dir(&self.directory)?;
        state.stage = None;
        state.status.phase = Phase::RolledBack;
        self.save(&state)?;
        self.clean_retired(&mut state)
    }

    fn finish_swap(
        &self,
        state: &mut State,
        live: &str,
        fault: &mut impl FnMut(Point) -> io::Result<()>,
    ) -> io::Result<()> {
        self.check_digest(
            &self.backup(&state.status.prior_sha256),
            &state.status.prior_sha256,
            true,
        )?;
        match state.status.phase {
            Phase::Staged => {
                if live == state.status.prior_sha256 {
                    let stage = self.stage(state)?;
                    self.replace(&stage, &state.status.candidate_sha256, live)?;
                    fault(Point::CandidateRenamed)?;
                } else if live == state.status.candidate_sha256 {
                    self.require_consumed_stage(state)?;
                } else {
                    return Err(invalid("installed executable does not match upgrade state"));
                }
                sync_dir(&self.directory)?;
                state.stage = None;
                state.status.phase = Phase::Swapped;
                self.save(state)?;
            }
            Phase::Swapped | Phase::Verified if live == state.status.candidate_sha256 => {}
            _ => {
                return Err(invalid(
                    "installed executable does not match an active upgrade",
                ));
            }
        }
        self.clean_retired(state)
    }

    fn replace(&self, stage: &Path, expected: &str, live: &str) -> io::Result<()> {
        self.check_digest(stage, expected, true)?;
        self.check_live(live)?;
        fs::rename(stage, &self.daemon)
    }

    fn advance_floor(&self, state: &mut State, floor: u32) -> io::Result<()> {
        if floor > state.status.format_floor {
            state.status.format_floor = floor;
            self.save(state)?;
        }
        Ok(())
    }

    fn clean_retired(&self, state: &mut State) -> io::Result<()> {
        if let Some(digest) = state.retired_sha256.as_deref() {
            self.remove_checked(&self.backup(digest), digest)?;
            sync_dir(&self.state_dir)?;
            state.retired_sha256 = None;
            self.save(state)?;
        }
        Ok(())
    }

    fn stage(&self, state: &State) -> io::Result<PathBuf> {
        Ok(self.directory.join(
            state
                .stage
                .as_ref()
                .ok_or_else(|| invalid("missing stage identifier"))?,
        ))
    }

    fn require_consumed_stage(&self, state: &State) -> io::Result<()> {
        match fs::symlink_metadata(self.stage(state)?) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
            Ok(_) => Err(invalid("unexpected file at consumed stage path")),
        }
    }

    fn remove_stage(&self, state: &State, digest: &str) -> io::Result<()> {
        self.remove_checked(&self.stage(state)?, digest)
    }

    fn remove_checked(&self, path: &Path, digest: &str) -> io::Result<()> {
        match self.check_digest(path, digest, true) {
            Ok(()) => fs::remove_file(path),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn backup(&self, digest: &str) -> PathBuf {
        self.state_dir.join(format!("backup-{digest}"))
    }

    fn keep_backup(&self, prior: TempPath, digest: &str) -> io::Result<()> {
        self.check_state_dir()?;
        let path = self.backup(digest);
        match prior.persist_noclobber(&path) {
            Ok(()) => sync_dir(&self.state_dir),
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {
                self.check_digest(&path, digest, true)
            }
            Err(err) => Err(err.error),
        }
    }

    fn check_target(&self) -> io::Result<()> {
        let metadata = fs::symlink_metadata(&self.directory)?;
        check_directory(&metadata, self.uid, true)?;
        for ancestor in self.directory.ancestors().skip(1) {
            check_directory(&fs::symlink_metadata(ancestor)?, self.uid, false)?;
        }
        if fs::canonicalize(&self.directory)?.as_os_str() != self.directory.as_os_str() {
            return Err(invalid(
                "daemon directory must be an exact, non-symlink path",
            ));
        }
        self.executable(&self.daemon, false)?;
        Ok(())
    }

    fn check_state_dir(&self) -> io::Result<()> {
        match DirBuilder::new().mode(0o700).create(&self.state_dir) {
            Ok(()) => sync_dir(&self.directory)?,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        self.validate_state_dir()
    }

    fn validate_state_dir(&self) -> io::Result<()> {
        let metadata = fs::symlink_metadata(&self.state_dir)?;
        check_directory(&metadata, self.uid, true)?;
        if metadata.mode() & 0o7777 != 0o700 {
            return Err(invalid("upgrade state directory must have mode 0700"));
        }
        Ok(())
    }

    fn executable(&self, path: &Path, private: bool) -> io::Result<File> {
        let file = open_file(path)?;
        let metadata = file.metadata()?;
        let mode = metadata.mode() & 0o7777;
        if metadata.uid() != self.uid
            || !metadata.is_file()
            || metadata.nlink() != 1
            || mode & 0o500 != 0o500
            || mode & 0o7022 != 0
            || (private && mode != 0o500)
        {
            return Err(invalid("unsafe executable ownership, type, links or mode"));
        }
        Ok(file)
    }

    fn live_digest(&self) -> io::Result<String> {
        self.check_target()?;
        sha256(self.executable(&self.daemon, false)?)
    }

    fn check_live(&self, expected: &str) -> io::Result<()> {
        self.check_target()?;
        self.check_digest(&self.daemon, expected, false)
    }

    fn check_digest(&self, path: &Path, expected: &str, private: bool) -> io::Result<()> {
        if sha256(self.executable(path, private)?)? != expected {
            return Err(invalid("executable SHA-256 mismatch"));
        }
        Ok(())
    }

    fn load_required(&self) -> io::Result<State> {
        self.load()?.ok_or_else(|| invalid("no recorded upgrade"))
    }

    fn load(&self) -> io::Result<Option<State>> {
        self.check_target()?;
        match self.validate_state_dir() {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        }
        let file = match open_file(&self.state_dir.join("state.json")) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != self.uid
            || metadata.nlink() != 1
            || metadata.mode() & 0o7777 != 0o600
            || metadata.len() > STATE_LIMIT
        {
            return Err(invalid("unsafe upgrade state file"));
        }
        let state: State = serde_json::from_reader(file.take(STATE_LIMIT))?;
        state.validate()?;
        Ok(Some(state))
    }

    fn save(&self, state: &State) -> io::Result<()> {
        state.validate()?;
        self.validate_state_dir()?;
        let mut temp = Builder::new()
            .prefix(".state-")
            .tempfile_in(&self.state_dir)?;
        serde_json::to_writer(temp.as_file_mut(), state)?;
        temp.as_file().sync_all()?;
        temp.persist(self.state_dir.join("state.json"))
            .map_err(|err| err.error)?;
        sync_dir(&self.state_dir)
    }
}

impl State {
    fn validate(&self) -> io::Result<()> {
        let staged = matches!(self.status.phase, Phase::Staged | Phase::RollingBack);
        if self.version != JOURNAL_VERSION
            || !valid_digest(&self.status.prior_sha256)
            || !valid_digest(&self.status.candidate_sha256)
            || self.status.prior_sha256 == self.status.candidate_sha256
            || self
                .status
                .prior_format
                .is_some_and(|format| format < RECOVERY_FORMAT)
            || (self.status.prior_format.is_none()
                && matches!(self.status.phase, Phase::RollingBack | Phase::RolledBack))
            || self.status.candidate_format < RECOVERY_FORMAT
            || self.status.format_floor < RECOVERY_FORMAT
            || staged != self.stage.is_some()
            || self.stage.as_deref().is_some_and(|name| !valid_stage(name))
            || self
                .retired_sha256
                .as_deref()
                .is_some_and(|digest| !valid_digest(digest) || digest == self.status.prior_sha256)
        {
            return Err(invalid("invalid or unknown upgrade state"));
        }
        Ok(())
    }
}

fn valid_stage(name: &str) -> bool {
    name.strip_prefix(STAGE_PREFIX).is_some_and(|suffix| {
        suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn require_format(format: u32, floor: u32) -> io::Result<()> {
    if format < floor {
        return Err(invalid(format!(
            "executable recovery format {format} is below required format {floor}"
        )));
    }
    Ok(())
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn check_directory(metadata: &Metadata, uid: u32, require_owner: bool) -> io::Result<()> {
    if !metadata.is_dir()
        || (metadata.uid() != uid && (require_owner || metadata.uid() != 0))
        || metadata.mode() & 0o7022 != 0
    {
        return Err(invalid("unsafe daemon directory ownership, type or mode"));
    }
    Ok(())
}

fn open_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn sync_dir(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?
        .sync_all()
}

fn private_copy(mut from: File, directory: &Path) -> io::Result<TempPath> {
    let mut temp = Builder::new()
        .prefix(STAGE_PREFIX)
        .rand_bytes(16)
        .tempfile_in(directory)?;
    io::copy(&mut from, temp.as_file_mut())?;
    temp.as_file()
        .set_permissions(Permissions::from_mode(0o500))?;
    temp.as_file().sync_all()?;
    Ok(temp.into_temp_path())
}

fn keep_stage(path: TempPath, directory: &Path) -> io::Result<String> {
    sync_dir(directory)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| valid_stage(name))
        .ok_or_else(|| invalid("unexpected stage name"))?
        .to_owned();
    path.keep().map_err(|err| err.error)?;
    Ok(name)
}

fn sha256(mut file: File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests;
