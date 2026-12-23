use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::checks::Record;
use crate::policy::{Policy, identifier, open_regular};
use crate::transport::{nonblocking, stop, would_block};
use crate::{Result, invalid};

use super::Options;

const MAX_DEFINITION_BYTES: u64 = 64 * 1024;
const MAX_PROTOCOL_BYTES: usize = 4 * 1024;

pub(super) struct Prepared {
    pub(super) executable: PathBuf,
    pub(super) definition: PathBuf,
    pub(super) state: PathBuf,
    pub(super) recover: bool,
    pub(super) choices: BTreeSet<String>,
    pub(super) timeout: Duration,
    pub(super) poll: Duration,
    pub(super) cleanup: Duration,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Succeeded,
    Failed,
    Unknown,
}

pub(super) enum Fence {
    Live,
    Cancel,
    Lost,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    choice: String,
    #[serde(default)]
    definition_sha256: Option<String>,
}

#[derive(Deserialize)]
struct Definition {
    commands: BTreeMap<String, DefinitionCommand>,
    timeout_seconds: u64,
}

#[derive(Deserialize)]
struct DefinitionCommand {
    #[serde(default)]
    argv: Vec<String>,
    choices: BTreeMap<String, Vec<String>>,
}

pub(super) struct DefinitionBinding {
    pub(super) timeout_seconds: u64,
    pub(super) choices: BTreeSet<String>,
}

impl Prepared {
    pub(super) fn load(policy: &Policy, options: &Options) -> Result<Self> {
        // SAFETY: geteuid takes no arguments and has no memory preconditions.
        let uid = unsafe { libc::geteuid() };
        if !cfg!(target_os = "linux") || uid == 0 {
            return Err(invalid(
                "managed execution requires a non-root Linux account",
            ));
        }
        trusted_path(&options.executor, 0)?;
        let executable = fs::symlink_metadata(&options.executor)?;
        if options.executor.file_name() != Some("tix-agent-exec".as_ref())
            || !executable.is_file()
            || executable.uid() != 0
            || executable.nlink() != 1
            || executable.mode() & 0o7022 != 0
            || executable.mode() & 0o111 == 0
        {
            return Err(invalid("unsafe executor executable"));
        }

        trusted_path(&options.definition, 0)?;
        let definition = open_regular(&options.definition)?;
        let metadata = definition.metadata()?;
        if metadata.uid() != 0
            || metadata.nlink() != 1
            || !matches!(metadata.mode() & 0o7777, 0o600 | 0o644)
        {
            return Err(invalid("unsafe executor definition"));
        }
        let mut bytes = Vec::new();
        definition
            .take(MAX_DEFINITION_BYTES + 1)
            .read_to_end(&mut bytes)?;
        let binding = definition_binding(policy, &bytes)?;

        trusted_path(&options.state, uid)?;
        let state = fs::symlink_metadata(&options.state)?;
        if !state.is_dir() || state.uid() != uid || state.mode() & 0o7777 != 0o700 {
            return Err(invalid("executor state must be a private directory"));
        }
        Ok(Self {
            executable: options.executor.clone(),
            definition: options.definition.clone(),
            state: options.state.clone(),
            recover: options.recover,
            choices: binding.choices,
            timeout: Duration::from_secs(binding.timeout_seconds + 90),
            poll: Duration::from_secs(1),
            cleanup: Duration::from_secs(30),
        })
    }

    pub(super) fn lock_admission(&self) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.state.join("bridge-admission.lock"))?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != crate::policy::uid()
            || metadata.nlink() != 1
            || metadata.mode() & 0o7777 != 0o600
        {
            return Err(invalid("unsafe executor admission lock"));
        }
        file.try_lock()
            .map_err(|_| invalid("executor is busy; retry the same operation"))?;
        Ok(file)
    }

    pub(super) fn check_journal(&self, policy: &Policy, record: &Record) -> Result<()> {
        if journal_metadata(&self.state, &record.operation)?.is_some() {
            return Err(invalid(
                "legacy executor journal requires offline reconciliation",
            ));
        }
        match journal_metadata(&self.state, &scoped_operation(policy, record))? {
            Some(_) if !self.recover => {
                Err(invalid("executor journal already exists; use recovery"))
            }
            Some(metadata)
                if !metadata.is_file()
                    || metadata.uid() != crate::policy::uid()
                    || metadata.nlink() != 1
                    || metadata.mode() & 0o7777 != 0o600 =>
            {
                Err(invalid("unsafe executor recovery journal"))
            }
            None if self.recover => Err(invalid("executor recovery journal is missing")),
            _ => Ok(()),
        }
    }

    pub(super) fn allows_choice(&self, policy: &Policy, payload: &str) -> bool {
        payload.trim_start().starts_with('{')
            && serde_json::from_str::<Choice>(payload).is_ok_and(|choice| {
                let pinned = policy.executor_definition_sha256.as_deref();
                self.choices.contains(&choice.choice)
                    && if policy.isolated_build {
                        pinned.is_some() && choice.definition_sha256.as_deref() == pinned
                    } else {
                        choice.definition_sha256.is_none()
                    }
            })
    }

    pub(super) fn run(
        &self,
        policy: &Policy,
        record: &Record,
        fence: impl FnMut() -> Fence,
    ) -> Option<Outcome> {
        let mut request = json!({
            "command": record.command,
            "operation": scoped_operation(policy, record),
            "digest": record.digest,
            "payload": record.payload,
        })
        .to_string()
        .into_bytes();
        request.push(b'\n');

        let mut command = Command::new(&self.executable);
        command
            .arg("--definition")
            .arg(&self.definition)
            .arg("--state")
            .arg(&self.state)
            .current_dir(&self.state)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        if self.recover {
            command.arg("--recover");
        }
        let Ok(mut child) = command.spawn() else {
            return None;
        };
        match self.monitor(&mut child, &request, fence) {
            Ok(outcome) => outcome,
            Err(_) => {
                stop(&mut child);
                None
            }
        }
    }

    fn monitor(
        &self,
        child: &mut Child,
        mut request: &[u8],
        mut fence: impl FnMut() -> Fence,
    ) -> Result<Option<Outcome>> {
        let mut stdin = child.stdin.take();
        let mut stdout = child.stdout.take().expect("piped executor stdout");
        if let Some(pipe) = &stdin {
            nonblocking(pipe)?;
        }
        nonblocking(&stdout)?;
        let mut protocol = Protocol::default();
        let mut eof = false;
        let started = Instant::now();
        let deadline = started + self.timeout;
        let mut next_poll = started + self.poll;
        let mut cancel_deadline = None;
        let mut forced_unknown = false;
        let mut buffer = [0; 2048];
        loop {
            if let Some(pipe) = &mut stdin
                && !request.is_empty()
            {
                match pipe.write(request) {
                    Ok(count) => request = &request[count..],
                    Err(error) if would_block(&error) => {}
                    Err(_) => protocol.invalid = true,
                }
            }
            if !eof {
                match stdout.read(&mut buffer) {
                    Ok(0) => {
                        eof = true;
                        protocol.invalid |=
                            protocol.outcome.is_none() || !protocol.pending.is_empty();
                    }
                    Ok(count) => protocol.consume(&buffer[..count], self.recover),
                    Err(error) if would_block(&error) => {}
                    Err(_) => protocol.invalid = true,
                }
            }
            let now = Instant::now();
            if eof && let Some(status) = child.try_wait()? {
                return Ok(
                    if status.success()
                        && !forced_unknown
                        && !protocol.invalid
                        && protocol.pending.is_empty()
                        && request.is_empty()
                        && now < deadline
                    {
                        protocol.outcome
                    } else {
                        None
                    },
                );
            }
            if cancel_deadline.is_some_and(|limit| now >= limit) {
                return Err(invalid("executor did not stop within the cleanup limit"));
            }
            if cancel_deadline.is_none() {
                let observation = if protocol.invalid || now >= deadline {
                    Fence::Lost
                } else if !self.recover && now >= next_poll {
                    let observed = fence();
                    next_poll = Instant::now() + self.poll;
                    observed
                } else {
                    Fence::Live
                };
                match observation {
                    Fence::Live => {}
                    Fence::Cancel | Fence::Lost => {
                        forced_unknown = matches!(observation, Fence::Lost);
                        // Keeping this pipe open is the executor's continue signal.
                        stdin = None;
                        cancel_deadline = Some(Instant::now() + self.cleanup);
                    }
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn journal_metadata(state: &Path, operation: &str) -> Result<Option<fs::Metadata>> {
    let filename = format!("tix-exec-{:x}.json", Sha256::digest(operation.as_bytes()));
    match fs::symlink_metadata(state.join(filename)) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn scoped_operation(policy: &Policy, record: &Record) -> String {
    let scope = json!([
        "tixology/executor-operation/v1",
        policy.origin,
        policy.project,
        policy.task,
        record.grant,
        record.issuer,
        record.target,
        record.audience,
        record.command,
        record.generation,
        record.operation,
        record.expires_at,
        record.digest,
    ]);
    format!("{:x}", Sha256::digest(scope.to_string()))
}

fn trusted_path(path: &Path, owner: u32) -> Result<()> {
    if !path.is_absolute() || path.canonicalize()?.as_os_str() != path.as_os_str() {
        return Err(invalid(
            "executor paths must be absolute and contain no symlinks",
        ));
    }
    for ancestor in path.parent().into_iter().flat_map(Path::ancestors) {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir()
            || (metadata.uid() != 0 && metadata.uid() != owner)
            || metadata.mode() & 0o022 != 0
        {
            return Err(invalid("unsafe executor path ancestry"));
        }
    }
    Ok(())
}

pub(super) fn definition_binding(policy: &Policy, bytes: &[u8]) -> Result<DefinitionBinding> {
    let expected = policy
        .executor_definition_sha256
        .as_deref()
        .ok_or_else(|| invalid("execute requires the policy's executor definition digest"))?;
    if bytes.len() as u64 > MAX_DEFINITION_BYTES
        || format!("{:x}", Sha256::digest(bytes)) != expected
    {
        return Err(invalid("executor definition differs from the policy"));
    }
    let mut definition: Definition =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid executor definition JSON"))?;
    let command = definition
        .commands
        .remove(&policy.command)
        .ok_or_else(|| invalid("executor definition does not contain the pinned command"))?;
    if policy.isolated_build
        && !matches!(
            command
                .argv
                .iter()
                .take(2)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice(),
            [
                "/usr/bin/cargo" | "/usr/local/cargo/bin/cargo",
                "build" | "check" | "test"
            ]
        )
    {
        return Err(invalid(
            "isolated build requires an approved Cargo build entrypoint",
        ));
    }
    if !(1..=32).contains(&command.choices.len())
        || !command.choices.keys().all(|choice| identifier(choice, 64))
    {
        return Err(invalid(
            "executor definition has invalid pinned command choices",
        ));
    }
    if !(1..=300).contains(&definition.timeout_seconds) {
        return Err(invalid(
            "executor definition has no valid execution timeout",
        ));
    }
    Ok(DefinitionBinding {
        timeout_seconds: definition.timeout_seconds,
        choices: command.choices.into_keys().collect(),
    })
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Reserved,
    Created,
    Running,
}

#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Progress { phase: Phase },
    Result { outcome: Outcome, detail: String },
}

#[derive(Default)]
struct Protocol {
    pending: Vec<u8>,
    received: usize,
    phase: Option<Phase>,
    outcome: Option<Outcome>,
    invalid: bool,
}

impl Protocol {
    fn consume(&mut self, bytes: &[u8], recovery: bool) {
        if self.invalid {
            return;
        }
        self.received += bytes.len();
        if self.received > MAX_PROTOCOL_BYTES {
            self.invalid = true;
            return;
        }
        self.pending.extend_from_slice(bytes);
        while let Some(length) = self.pending.iter().position(|byte| *byte == b'\n') {
            let event = serde_json::from_slice::<Event>(&self.pending[..length]);
            self.pending.drain(..=length);
            match event {
                Ok(Event::Progress { phase })
                    if !recovery
                        && self.outcome.is_none()
                        && self.phase.is_none_or(|previous| phase > previous) =>
                {
                    self.phase = Some(phase);
                    let label = match phase {
                        Phase::Reserved => "reserved",
                        Phase::Created => "created",
                        Phase::Running => "running",
                    };
                    eprintln!("tix-agent-command: executor {label}");
                }
                Ok(Event::Result { outcome, detail })
                    if self.outcome.is_none()
                        && detail.len() <= 256
                        && !detail.chars().any(char::is_control) =>
                {
                    self.outcome = Some(outcome);
                }
                _ => {
                    self.invalid = true;
                    break;
                }
            }
        }
    }
}
