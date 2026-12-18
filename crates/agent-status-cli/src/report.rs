use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::policy::{Policy, trusted_owner, uid};
use crate::protocol::{
    Agent, MAX_AGENTS, MAX_UNSIGNED, Snapshot, State, agent_id, timestamp, version,
};
use crate::transport::local_output;
use crate::{Result, invalid, now_ms};

const MAX_DAEMON_AGENTS: usize = 500;
const LOCAL_REPLY_BYTES: usize = 64 * 1024;
const PROBE_LIMIT: Duration = Duration::from_millis(500);
const CAPTURE_LIMIT: Duration = Duration::from_secs(8);

#[derive(Deserialize)]
struct DaemonStatus {
    paused: bool,
    agents: Vec<Listener>,
}

#[derive(Deserialize)]
struct Listener {
    id: String,
}

#[derive(Deserialize)]
struct LifecycleStatus {
    agent: Option<Lifecycle>,
}

#[derive(Deserialize)]
struct Lifecycle {
    agent: String,
    desired: Desired,
    liveness: Liveness,
    observed: Option<Observation>,
    assignment: Option<Assignment>,
    lease_live: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Desired {
    Active,
    Held,
    Draining,
    Recovering,
    Retired,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Liveness {
    Fresh,
    Late,
    Uncertain,
}

#[derive(Deserialize)]
struct Observation {
    project: String,
    host: String,
    agent: String,
    state: Observed,
    progress: u64,
    issued_at: u64,
    runtime_versions: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Observed {
    Starting,
    Ready,
    Working,
    Waiting,
    Draining,
    Sleeping,
    Recovery,
}

#[derive(Deserialize)]
struct Assignment {
    runtime: String,
}

pub(crate) fn capture(policy: &Policy, directory: &Path, nonces: Vec<String>) -> Result<Snapshot> {
    let daemon = policy
        .daemon
        .as_deref()
        .ok_or_else(|| invalid("missing daemon path"))?;
    let root = policy
        .root
        .as_deref()
        .ok_or_else(|| invalid("missing daemon root"))?;
    check_local_paths(daemon, root)?;
    let deadline = Instant::now() + CAPTURE_LIMIT;
    let mut command = Command::new(daemon);
    command.current_dir(directory).arg("--version");
    let reported_version = local_output(command, 256, PROBE_LIMIT)?;
    let daemon_version = daemon_version(&reported_version)?;

    let status_call = command_at(daemon, root, directory, "status");
    let raw = local_output(status_call, LOCAL_REPLY_BYTES, PROBE_LIMIT)?;
    let mut status: DaemonStatus =
        serde_json::from_slice(&raw).map_err(|_| invalid("invalid local daemon status"))?;
    status.agents.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    if status.agents.len() > MAX_DAEMON_AGENTS
        || !status.agents.iter().all(|listener| agent_id(&listener.id))
        || status
            .agents
            .windows(2)
            .any(|pair| pair[0].id == pair[1].id)
    {
        return Err(invalid("invalid local daemon listener list"));
    }
    let truncated = status.agents.len().saturating_sub(MAX_AGENTS).try_into()?;
    let mut agents = Vec::new();
    for listener in status.agents.into_iter().take(MAX_AGENTS) {
        let mut agent = Agent {
            id: listener.id,
            state: State::Unknown,
            progress: None,
            reported_at: None,
            version: None,
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            let mut probe = command_at(daemon, root, directory, "lifecycle-status");
            probe.arg("--").arg(&agent.id);
            if let Ok(raw) = local_output(probe, LOCAL_REPLY_BYTES, PROBE_LIMIT.min(remaining))
                && let Ok(status) = serde_json::from_slice::<LifecycleStatus>(&raw)
                && let Some(lifecycle) = status.agent
                && lifecycle.agent == agent.id
            {
                project_agent(&mut agent, policy, lifecycle, now_ms()?);
            }
        }
        agents.push(agent);
    }
    let snapshot = Snapshot {
        host: policy.host.clone(),
        observed_at: now_ms()?,
        version: daemon_version,
        paused: status.paused,
        agents,
        truncated,
        nonces,
    };
    snapshot.validate()?;
    Ok(snapshot)
}

fn project_agent(agent: &mut Agent, policy: &Policy, lifecycle: Lifecycle, now: u64) {
    let observation = lifecycle.observed.filter(|report| {
        matches!(lifecycle.liveness, Liveness::Fresh)
            && report.agent == agent.id
            && report.project == policy.project
            && report.host == policy.host
            && timestamp(report.issued_at)
            && report.issued_at <= now
    });
    agent.state = match (
        &lifecycle.desired,
        observation.as_ref().map(|report| &report.state),
    ) {
        (Desired::Held, _) => State::Held,
        (Desired::Draining, _) => State::Draining,
        (Desired::Active, Some(Observed::Draining)) => State::Draining,
        (Desired::Active, Some(Observed::Working | Observed::Starting)) if lifecycle.lease_live => {
            State::Active
        }
        (Desired::Active, Some(Observed::Ready | Observed::Waiting | Observed::Sleeping)) => {
            State::Idle
        }
        _ => State::Unknown,
    };
    if let Some(report) = observation {
        agent.progress = (report.progress <= MAX_UNSIGNED).then_some(report.progress);
        agent.reported_at = Some(report.issued_at);
        let runtime = lifecycle
            .assignment
            .as_ref()
            .map(|assignment| assignment.runtime.as_str());
        let selected_version = match runtime {
            Some(runtime) if matches!(runtime, "codex" | "claude" | "sol") => {
                report.runtime_versions.get(runtime)
            }
            None if report.runtime_versions.len() == 1 => report
                .runtime_versions
                .first_key_value()
                .and_then(|(runtime, value)| {
                    matches!(runtime.as_str(), "codex" | "claude" | "sol").then_some(value)
                }),
            _ => None,
        };
        agent.version = selected_version.filter(|value| version(value)).cloned();
    }
}

fn command_at(daemon: &Path, root: &Path, directory: &Path, action: &str) -> Command {
    let mut command = Command::new(daemon);
    command
        .current_dir(directory)
        .arg("--root")
        .arg(root)
        .arg(action);
    command
}

fn daemon_version(bytes: &[u8]) -> Result<String> {
    let text = str::from_utf8(bytes).map_err(|_| invalid("invalid daemon version"))?;
    let text = text.trim();
    let token = text
        .strip_prefix("tixology-agentd ")
        .or_else(|| text.strip_prefix("tix-agentd "))
        .filter(|token| version(token))
        .ok_or_else(|| invalid("invalid daemon version"))?;
    Ok(token.to_owned())
}

fn check_local_paths(daemon: &Path, root: &Path) -> Result<()> {
    for path in [daemon, root] {
        if !path.is_absolute() || path.canonicalize()?.as_os_str() != path.as_os_str() {
            return Err(invalid(
                "daemon paths must be absolute and contain no symlinks",
            ));
        }
        for ancestor in path.parent().into_iter().flat_map(Path::ancestors) {
            let metadata = fs::symlink_metadata(ancestor)?;
            if !metadata.is_dir() || !trusted_owner(metadata.uid()) || metadata.mode() & 0o022 != 0
            {
                return Err(invalid("unsafe daemon path ancestry"));
            }
        }
    }
    let executable = fs::symlink_metadata(daemon)?;
    let directory = fs::symlink_metadata(root)?;
    if daemon.file_name() != Some("tix-agentd".as_ref())
        || !executable.is_file()
        || !trusted_owner(executable.uid())
        || executable.mode() & 0o7022 != 0
        || executable.mode() & 0o111 == 0
        || !directory.is_dir()
        || directory.uid() != uid()
        || directory.mode() & 0o7777 != 0o700
    {
        return Err(invalid("unsafe daemon executable or state directory"));
    }
    Ok(())
}
