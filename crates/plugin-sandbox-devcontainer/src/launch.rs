//! Podman worker launch validation and argv construction.
//! Mirrors `.devcontainer/tix-worker/launch.py` without hardcoded resource defaults.

use std::{
    collections::BTreeSet,
    io::Read,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

use crate::config::{DevcontainerResolvedConfig, is_valid_network_mode, validate_resource_limits};

pub const ENGINE_ENV_KEYS: &[&str] = &[
    "HOME",
    "PATH",
    "CONTAINER_CONNECTION",
    "XDG_RUNTIME_DIR",
    "TMPDIR",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerMode {
    Build,
    Codex,
    Canary,
}

pub fn validate_image_id(image: &str) -> Result<&str, PluginError> {
    if image.len() == 64
        && image
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(image)
    } else {
        Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_image_id",
            "expected a 64-character lowercase hexadecimal image ID",
        ))
    }
}

pub fn validate_delivery_policy(
    references: &[String],
    status: &str,
    mode: WorkerMode,
) -> Result<Option<String>, PluginError> {
    match mode {
        WorkerMode::Codex | WorkerMode::Canary => {
            if references == ["codex-api"] && status == "ready" {
                Ok(Some("codex-api".to_owned()))
            } else {
                Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "codex_api_required",
                    "Codex requires the codex-api reference in ready state",
                ))
            }
        }
        WorkerMode::Build => {
            if references.is_empty() && status == "not_required" {
                Ok(None)
            } else if references == ["worker-build-canary"] && status == "ready" {
                Ok(Some("worker-build-canary".to_owned()))
            } else {
                Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "unsupported_consumer_policy",
                    "unready claim or unsupported consumer policy",
                ))
            }
        }
    }
}

pub fn validate_remote_connection_spec(
    host: &str,
    image: &str,
    cloud: &str,
) -> Result<(), PluginError> {
    let valid_host = host.strip_prefix("tix-").is_some_and(|rest| {
        let bytes = rest.as_bytes();
        (2..=59).contains(&bytes.len())
            && (bytes[bytes.len() - 1].is_ascii_lowercase()
                || bytes[bytes.len() - 1].is_ascii_digit())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    });
    if cloud != "gcp" || !valid_host {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_remote_connection",
            "specify cloud 'gcp' and a valid tix-* Podman SSH connection name",
        ));
    }
    validate_image_id(image)?;
    Ok(())
}

pub fn build_container_run_argv(
    image_id: &str,
    cfg: &DevcontainerResolvedConfig,
    offline: bool,
) -> Result<Vec<String>, PluginError> {
    validate_image_id(image_id)?;
    validate_resource_limits(cfg)?;
    let mem = cfg.memory.as_deref().expect("validated above");
    let cpus = cfg.cpus.expect("validated above");
    let pids = cfg.pids_limit.expect("validated above");
    let network = if offline {
        "none"
    } else {
        match cfg.network.as_deref() {
            Some(net) if is_valid_network_mode(net) => net,
            Some(_) => {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_network",
                    "sandboxes.devcontainer.network is not an allowed isolated mode",
                ));
            }
            None => "none",
        }
    };
    let formatted_cpus = if cpus.fract() == 0.0 {
        format!("{}", cpus as u64)
    } else {
        format!("{cpus}")
    };
    Ok(vec![
        "podman".to_owned(),
        "run".to_owned(),
        format!("--network={network}"),
        "--detach".to_owned(),
        "--pull=never".to_owned(),
        "--cap-drop=all".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
        "--user=ubuntu".to_owned(),
        format!("--pids-limit={pids}"),
        format!("--memory={mem}"),
        format!("--cpus={formatted_cpus}"),
        "--entrypoint=/bin/sleep".to_owned(),
        image_id.to_owned(),
        "1800".to_owned(),
    ])
}

pub fn validate_synthetic_solution(expr: &str) -> Result<&str, PluginError> {
    if expr.len() > 32 {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_synthetic_patch",
            "synthetic patch exceeds 32 bytes",
        ));
    }
    let parts: Vec<&str> = expr.split('+').collect();
    if parts.len() == 2 {
        let left = parts[0].trim();
        let right = parts[1].trim();
        if (left == "a" && right == "b") || (left == "b" && right == "a") {
            return Ok(expr);
        }
    }
    Err(PluginError::new(
        PluginErrorKind::InvalidConfig,
        "invalid_synthetic_patch",
        "invalid synthetic patch expression",
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait PodmanBackend {
    fn start_container(
        &mut self,
        operation_id: &str,
        image_id: &str,
        argv: &[String],
    ) -> Result<String, PluginError>;
    /// Reconcile an uncertain create by looking up the deterministic container
    /// name/label associated with `operation_id`.
    fn reconcile_create(&mut self, _operation_id: &str) -> Result<Option<String>, PluginError> {
        Ok(None)
    }
    fn exec_in_container(
        &mut self,
        container_id: &str,
        command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<BackendExecOutput, PluginError>;
    fn remove_container(&mut self, container_id: &str) -> Result<(), PluginError>;
}

const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_PODMAN_TIMEOUT_SECS: u32 = 60;
const PIPE_JOIN_GRACE: Duration = Duration::from_millis(250);

/// Deterministic, DNS-safe container name derived from `operation_id`.
pub fn container_name_for_operation(operation_id: &str) -> String {
    let digest = hex::encode(
        Sha256::new()
            .chain_update(b"tixology/podman/container-name/v1\0")
            .chain_update(operation_id.as_bytes())
            .finalize(),
    );
    format!("tix-{}", &digest[..24])
}

#[derive(Debug, Default)]
struct PipeCapture {
    bytes: Mutex<Vec<u8>>,
    truncated: AtomicBool,
}

fn spawn_pipe_drainer<R: Read + Send + 'static>(
    mut reader: R,
) -> (Arc<PipeCapture>, mpsc::Receiver<()>) {
    let capture = Arc::new(PipeCapture::default());
    let writer = capture.clone();
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut buf = writer.bytes.lock().unwrap_or_else(|e| e.into_inner());
                    if buf.len() < MAX_OUTPUT_BYTES {
                        let remaining = MAX_OUTPUT_BYTES - buf.len();
                        buf.extend_from_slice(&chunk[..n.min(remaining)]);
                        if n > remaining {
                            writer.truncated.store(true, Ordering::Release);
                        }
                    } else {
                        writer.truncated.store(true, Ordering::Release);
                    }
                    // Continue draining past the cap so the child never blocks on a full pipe.
                }
                Err(_) => break,
            }
        }
        let _ = done_tx.send(());
    });
    (capture, done_rx)
}

fn collect_pipe(pipe: Option<(Arc<PipeCapture>, mpsc::Receiver<()>)>) -> (Vec<u8>, bool) {
    let Some((capture, done_rx)) = pipe else {
        return (Vec::new(), false);
    };
    let still_open = done_rx.recv_timeout(PIPE_JOIN_GRACE).is_err();
    let mut bytes = capture
        .bytes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut truncated = capture.truncated.load(Ordering::Acquire);
    if still_open {
        truncated = true;
        if bytes.is_empty() {
            bytes.shrink_to_fit();
        }
    }
    (bytes, truncated)
}

fn is_safe_podman_remove_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| !b.is_ascii_control() && !b.is_ascii_whitespace())
}

/// Real Podman CLI backend invoking `podman` directly via `std::process::Command`
/// with strict argument vectors (no shell), concurrent pipe draining, and
/// bounded timeout enforcement.
#[derive(Debug, Clone, Default)]
pub struct SystemPodmanBackend {
    connection: Option<String>,
    run_timeout_secs: Option<u32>,
}

impl SystemPodmanBackend {
    pub fn new(connection: Option<String>) -> Result<Self, PluginError> {
        if let Some(conn) = &connection
            && (conn.is_empty()
                || conn.starts_with('-')
                || !conn
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_connection_name",
                "Podman connection name contains invalid characters",
            ));
        }
        Ok(Self {
            connection,
            run_timeout_secs: None,
        })
    }

    pub fn with_run_timeout_secs(mut self, timeout_secs: u32) -> Result<Self, PluginError> {
        if timeout_secs == 0 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_timeout",
                "Podman run timeout must be greater than zero",
            ));
        }
        self.run_timeout_secs = Some(timeout_secs);
        Ok(self)
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new("podman");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(conn) = &self.connection {
            cmd.env("CONTAINER_CONNECTION", conn);
        }
        cmd
    }

    fn run_with_timeout(
        mut cmd: Command,
        timeout_seconds: u32,
        op_name: &str,
    ) -> Result<BackendExecOutput, PluginError> {
        if timeout_seconds == 0 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_timeout",
                "Podman timeout_seconds must be greater than zero",
            ));
        }
        let mut child = cmd.spawn().map_err(|err| {
            PluginError::new(
                PluginErrorKind::Io,
                "podman_spawn_failed",
                format!("failed to spawn podman for {op_name}: {err}"),
            )
        })?;
        // Drain stdout and stderr concurrently so large output never deadlocks on a full pipe.
        let stdout_rx = child.stdout.take().map(spawn_pipe_drainer);
        let stderr_rx = child.stderr.take().map(spawn_pipe_drainer);

        let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_seconds));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let code = if op_name == "exec" {
                            "exec_outcome_unknown"
                        } else {
                            "podman_timeout"
                        };
                        return Err(PluginError {
                            code: code.to_owned(),
                            kind: PluginErrorKind::Timeout,
                            retryable: op_name != "exec",
                            message: format!("podman {op_name} timed out after {timeout_seconds}s"),
                            diagnostics: Vec::new(),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PluginError::new(
                        PluginErrorKind::Io,
                        "podman_wait_failed",
                        format!("failed waiting on podman {op_name}: {err}"),
                    ));
                }
            }
        };

        // Never hang indefinitely waiting for a leftover grandchild holding stdout/stderr open,
        // and preserve bytes already read before the grace window expired.
        let (stdout, _stdout_truncated) = collect_pipe(stdout_rx);
        let (stderr, _stderr_truncated) = collect_pipe(stderr_rx);
        Ok(BackendExecOutput {
            exit_code: status.code().unwrap_or(-1),
            stdout,
            stderr,
        })
    }
}

impl PodmanBackend for SystemPodmanBackend {
    fn start_container(
        &mut self,
        operation_id: &str,
        image_id: &str,
        argv: &[String],
    ) -> Result<String, PluginError> {
        validate_image_id(image_id)?;
        if argv.first().map(String::as_str) != Some("podman")
            || argv.get(1).map(String::as_str) != Some("run")
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_podman_argv",
                "container start argv must begin with ['podman', 'run', ...]",
            ));
        }
        let det_name = container_name_for_operation(operation_id);
        let mut cmd = self.base_command();
        cmd.arg("run");
        if !argv
            .iter()
            .any(|a| a == "--name" || a.starts_with("--name="))
        {
            cmd.arg(format!("--name={det_name}"));
        }
        cmd.arg(format!("--label=tixology.operation={det_name}"));
        cmd.args(&argv[2..]);
        let run_timeout = self.run_timeout_secs.unwrap_or(DEFAULT_PODMAN_TIMEOUT_SECS);
        let output = Self::run_with_timeout(cmd, run_timeout, "run")?;
        if output.exit_code != 0 {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "podman_run_failed",
                format!(
                    "podman run exited with status {}: {}",
                    output.exit_code,
                    detail.trim()
                ),
            ));
        }
        let cid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if cid.is_empty() {
            return Err(PluginError::retryable(
                PluginErrorKind::Lifecycle,
                "empty_container_id_uncertain",
                "podman run exited 0 but returned an empty container ID; create outcome is uncertain",
            ));
        }
        Ok(cid)
    }

    fn reconcile_create(&mut self, operation_id: &str) -> Result<Option<String>, PluginError> {
        let det_name = container_name_for_operation(operation_id);
        let mut cmd = self.base_command();
        cmd.args(["inspect", "--format", "{{.Id}}", &det_name]);
        let output = Self::run_with_timeout(cmd, 15, "inspect")?;
        if output.exit_code == 0 {
            let cid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if cid.is_empty() {
                return Ok(None);
            }
            return Ok(Some(cid));
        }
        let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        if stderr.contains("no such container")
            || stderr.contains("no such object")
            || stderr.contains("not found")
        {
            Ok(None)
        } else {
            Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "podman_reconcile_failed",
                format!(
                    "podman inspect exited with status {}: {}",
                    output.exit_code,
                    stderr.trim()
                ),
            ))
        }
    }

    fn exec_in_container(
        &mut self,
        container_id: &str,
        _command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<BackendExecOutput, PluginError> {
        if container_id.is_empty()
            || container_id.starts_with('-')
            || !container_id.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_container_id",
                "container ID must be non-empty ASCII alphanumeric",
            ));
        }
        if argv.is_empty() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "empty_exec_argv",
                "exec argv must not be empty",
            ));
        }
        // Podman stops parsing flags at the container ID; passing `--` would
        // execute a literal program named `--`.
        let mut cmd = self.base_command();
        cmd.arg("exec").arg(container_id).args(argv);
        Self::run_with_timeout(cmd, timeout_seconds, "exec")
    }

    fn remove_container(&mut self, container_id: &str) -> Result<(), PluginError> {
        if !is_safe_podman_remove_id(container_id) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_container_id",
                "container ID is unsafe to pass to podman rm",
            ));
        }
        let mut cmd = self.base_command();
        cmd.args(["rm", "-f", container_id]);
        let output = Self::run_with_timeout(cmd, DEFAULT_PODMAN_TIMEOUT_SECS, "rm")?;
        if output.exit_code != 0 {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "podman_rm_failed",
                format!(
                    "podman rm exited with status {}: {}",
                    output.exit_code,
                    detail.trim()
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockPodmanBackend {
    containers: BTreeSet<String>,
    pub removed: Vec<String>,
    pub started_argvs: Vec<Vec<String>>,
    pub exec_timeouts: Vec<u32>,
    pub exec_calls: Vec<(String, String, Vec<String>)>,
}

impl MockPodmanBackend {
    pub fn active_count(&self) -> usize {
        self.containers.len()
    }
}

impl PodmanBackend for MockPodmanBackend {
    fn start_container(
        &mut self,
        operation_id: &str,
        image_id: &str,
        argv: &[String],
    ) -> Result<String, PluginError> {
        let cid = hex::encode(
            Sha256::new()
                .chain_update(operation_id.as_bytes())
                .chain_update(image_id.as_bytes())
                .finalize(),
        );
        self.started_argvs.push(argv.to_vec());
        self.containers.insert(cid.clone());
        Ok(cid)
    }

    fn exec_in_container(
        &mut self,
        container_id: &str,
        command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<BackendExecOutput, PluginError> {
        if !self.containers.contains(container_id) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "container_not_found",
                "container is not active",
            ));
        }
        self.exec_timeouts.push(timeout_seconds);
        self.exec_calls.push((
            container_id.to_owned(),
            command_id.to_owned(),
            argv.to_vec(),
        ));
        let exit_code = if argv.first().map(String::as_str) == Some("false") {
            1
        } else {
            0
        };
        Ok(BackendExecOutput {
            exit_code,
            stdout: format!("{command_id}:{}", argv.join(" ")).into_bytes(),
            stderr: Vec::new(),
        })
    }

    fn remove_container(&mut self, container_id: &str) -> Result<(), PluginError> {
        self.containers.remove(container_id);
        self.removed.push(container_id.to_owned());
        Ok(())
    }
}
