use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::checks::Record;
use crate::policy::{Policy, open_regular};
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
        let seconds = definition_timeout(policy, &bytes)?;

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
            timeout: Duration::from_secs(seconds + 90),
            poll: Duration::from_secs(1),
            cleanup: Duration::from_secs(30),
        })
    }

    pub(super) fn run(&self, record: &Record, fence: impl FnMut() -> Fence) -> Outcome {
        let mut request = json!({
            "command": record.command,
            "operation": record.operation,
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
            return Outcome::Unknown;
        };
        match self.monitor(&mut child, &request, fence) {
            Ok(outcome) => outcome,
            Err(_) => {
                stop(&mut child);
                Outcome::Unknown
            }
        }
    }

    fn monitor(
        &self,
        child: &mut Child,
        mut request: &[u8],
        mut fence: impl FnMut() -> Fence,
    ) -> Result<Outcome> {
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
                        protocol.outcome.unwrap_or(Outcome::Unknown)
                    } else {
                        Outcome::Unknown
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

pub(super) fn definition_timeout(policy: &Policy, bytes: &[u8]) -> Result<u64> {
    let expected = policy
        .executor_definition_sha256
        .as_deref()
        .ok_or_else(|| invalid("execute requires the policy's executor definition digest"))?;
    if bytes.len() as u64 > MAX_DEFINITION_BYTES
        || format!("{:x}", Sha256::digest(bytes)) != expected
    {
        return Err(invalid("executor definition differs from the policy"));
    }
    let definition: Value =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid executor definition JSON"))?;
    if !definition
        .get("commands")
        .and_then(Value::as_object)
        .and_then(|commands| commands.get(&policy.command))
        .is_some_and(Value::is_object)
    {
        return Err(invalid(
            "executor definition does not contain the pinned command",
        ));
    }
    definition
        .get("timeout_seconds")
        .and_then(Value::as_u64)
        .filter(|seconds| (1..=300).contains(seconds))
        .ok_or_else(|| invalid("executor definition has no valid execution timeout"))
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
