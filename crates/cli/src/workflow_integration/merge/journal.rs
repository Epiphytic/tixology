use super::{super::github::DefiniteRejection, Intent, Output};
use crate::{failure, input_error, recovery_budget, trace_store};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const MAX_JOURNAL: u64 = 64 * 1024;
const MAX_REJECTIONS: usize = 8;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RejectedAttempt {
    operation_key: String,
    rejection: DefiniteRejection,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    version: u8,
    pub(super) intent: Intent,
    pub(super) started_second: i64,
    pub(super) rejection: Option<DefiniteRejection>,
    prior_rejections: Vec<RejectedAttempt>,
    pub(super) acknowledged_sha: Option<String>,
    pub(super) verified_body: Option<String>,
}

impl State {
    pub(super) fn new(
        intent: Intent,
        started_second: i64,
        prior_rejections: Vec<RejectedAttempt>,
    ) -> Self {
        Self {
            version: 1,
            intent,
            started_second,
            rejection: None,
            prior_rejections,
            acknowledged_sha: None,
            verified_body: None,
        }
    }

    pub(super) fn review_retry(
        &self,
        intent: &Intent,
        previous: Option<&str>,
    ) -> Output<Vec<RejectedAttempt>> {
        let mut prior_intent = intent.clone();
        prior_intent
            .operation_key
            .clone_from(&self.intent.operation_key);
        let rejection = self
            .rejection
            .filter(|_| {
                previous == Some(self.intent.operation_key.as_str()) && self.intent == prior_intent
            })
            .ok_or_else(|| {
                failure("conditional merge intent conflicts with the existing PR journal")
            })?;
        if self.prior_rejections.len() >= MAX_REJECTIONS
            || self
                .prior_rejections
                .iter()
                .any(|prior| prior.operation_key == intent.operation_key)
        {
            return Err(failure(
                "conditional merge retry limit reached or operation key already used",
            ));
        }
        let mut prior = self.prior_rejections.clone();
        prior.push(RejectedAttempt {
            operation_key: self.intent.operation_key.clone(),
            rejection,
        });
        Ok(prior)
    }
}

pub(super) struct Journal {
    directory: PathBuf,
    path: PathBuf,
    _lock: File,
}

impl Journal {
    pub(super) fn open(repository: &str, pr: &str) -> Output<Self> {
        let home = trace_store::state_home()
            .ok_or_else(|| input_error("conditional merge requires an absolute state home"))?;
        let directory = home.join("tixology/github-merge");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .map_err(failure)?;
        let metadata = fs::symlink_metadata(&directory).map_err(failure)?;
        if !metadata.is_dir() || metadata.uid() != uid() || metadata.mode() & 0o077 != 0 {
            return Err(input_error(
                "conditional merge requires an owned private journal directory",
            ));
        }
        for part in [repository, pr] {
            crate::workflow_integration::github::Decimal::parse(part).map_err(input_error)?;
        }
        let stem = format!("{repository}-{pr}");
        let path = directory.join(format!("{stem}.json"));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(directory.join(format!("{stem}.lock")))
            .map_err(failure)?;
        check_file(&lock)?;
        recovery_budget::lock_file(
            &lock,
            recovery_budget::duration(),
            "conditional_merge",
            "conditional merge journal is locked by another supervisor",
        )?;
        Ok(Self {
            directory,
            path,
            _lock: lock,
        })
    }

    pub(super) fn read(&self) -> Output<Option<State>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failure(error)),
        };
        check_file(&file)?;
        let mut bytes = Vec::new();
        file.take(MAX_JOURNAL + 1)
            .read_to_end(&mut bytes)
            .map_err(failure)?;
        if bytes.len() as u64 > MAX_JOURNAL {
            return Err(input_error(
                "conditional merge journal exceeds its size limit",
            ));
        }
        let state: State = serde_json::from_slice(&bytes).map_err(|_| {
            failure("invalid conditional merge journal; preserve it for reconciliation")
        })?;
        if state.version != 1 || state.started_second <= 0 {
            return Err(failure("unsupported conditional merge journal"));
        }
        Ok(Some(state))
    }

    pub(super) fn write(&self, state: &State, first: bool) -> Output<()> {
        let bytes = serde_json::to_vec(state).map_err(failure)?;
        if bytes.len() as u64 > MAX_JOURNAL {
            return Err(input_error(
                "conditional merge journal exceeds its size limit",
            ));
        }
        let mut pending = tempfile::NamedTempFile::new_in(&self.directory).map_err(failure)?;
        use std::io::Write;
        pending.write_all(&bytes).map_err(failure)?;
        pending.as_file().sync_all().map_err(failure)?;
        if first {
            pending
                .persist_noclobber(&self.path)
                .map_err(|error| failure(error.error))?;
        } else {
            pending
                .persist(&self.path)
                .map_err(|error| failure(error.error))?;
        }
        sync_directory(&self.directory)?;
        // Seal newly created directory entries before permitting the remote write.
        if first && let Some(parent) = self.directory.parent() {
            sync_directory(parent)?;
            if let Some(home) = parent.parent() {
                sync_directory(home)?;
            }
        }
        Ok(())
    }
}

fn uid() -> u32 {
    // geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn check_file(file: &File) -> Output<()> {
    let metadata = file.metadata().map_err(failure)?;
    if !metadata.is_file()
        || metadata.uid() != uid()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(input_error(
            "conditional merge requires owned private regular journal files",
        ));
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Output<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(failure)
}
