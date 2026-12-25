//! Hardened subprocess execution with process-group deadlines and concurrent
//! pipe draining so neither full pipe buffers nor pipe-holding grandchildren
//! can deadlock or hang the host.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    io::{Read, Write},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use tixology_plugin_sdk::{PluginError, PluginErrorKind};

pub const MAX_PROCESS_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const PIPE_JOIN_GRACE: Duration = Duration::from_millis(250);

/// Subprocess invocation specification with redacted `Debug` formatting so
/// environment secret values are never echoed.
#[derive(Clone, PartialEq, Eq)]
pub struct ProcessSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub clear_env: bool,
    pub cwd: Option<PathBuf>,
    pub stdin: Option<Vec<u8>>,
    pub timeout: Duration,
}

impl ProcessSpec {
    pub fn new(program: impl Into<String>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            clear_env: false,
            cwd: None,
            stdin: None,
            timeout,
        }
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn clear_env(mut self, clear: bool) -> Self {
        self.clear_env = clear;
        self
    }

    pub fn cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn stdin_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.stdin = Some(bytes);
        self
    }
}

impl fmt::Debug for ProcessSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<&str> = self.env.keys().map(String::as_str).collect();
        f.debug_struct("ProcessSpec")
            .field("program", &self.program)
            .field("args_len", &self.args.len())
            .field("env_keys", &env_keys)
            .field("clear_env", &self.clear_env)
            .field("cwd", &self.cwd)
            .field("stdin_len", &self.stdin.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

impl ProcessOutput {
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

pub trait ProcessRunner {
    fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput, PluginError>;
}

#[derive(Debug, Default)]
struct PipeCapture {
    bytes: Mutex<Vec<u8>>,
    truncated: AtomicBool,
}

fn spawn_pipe_drainer<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> (Arc<PipeCapture>, mpsc::Receiver<()>) {
    let capture = Arc::new(PipeCapture::default());
    let writer = capture.clone();
    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut buf = writer.bytes.lock().unwrap_or_else(|e| e.into_inner());
                    if buf.len() < max_bytes {
                        let remaining = max_bytes - buf.len();
                        buf.extend_from_slice(&chunk[..n.min(remaining)]);
                        if n > remaining {
                            writer.truncated.store(true, Ordering::Release);
                        }
                    } else {
                        writer.truncated.store(true, Ordering::Release);
                    }
                    // Keep draining past the cap so the child never stalls on a full pipe.
                }
                Err(_) => break,
            }
        }
        let _ = done_tx.send(());
    });
    (capture, done_rx)
}

fn kill_process_group(pgid: u32) {
    if let Ok(pid) = i32::try_from(pgid)
        && pid > 0
    {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

fn collect_pipe(
    pipe: Option<(Arc<PipeCapture>, mpsc::Receiver<()>)>,
    pgid: u32,
    pgid_killed: &mut bool,
    leader_reaped: bool,
) -> (Vec<u8>, bool) {
    let Some((capture, done_rx)) = pipe else {
        return (Vec::new(), false);
    };
    let still_open = done_rx.recv_timeout(PIPE_JOIN_GRACE).is_err();
    if still_open {
        // Only signal the process group while the group leader has not been reaped,
        // preventing accidental signals to a reused PGID.
        if !*pgid_killed && !leader_reaped {
            kill_process_group(pgid);
            *pgid_killed = true;
        }
        let _ = done_rx.recv_timeout(PIPE_JOIN_GRACE);
    }
    let bytes = capture
        .bytes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let truncated = capture.truncated.load(Ordering::Acquire);
    (bytes, truncated)
}

/// Real process runner using `process_group(0)`, concurrent stdout/stderr
/// draining, non-blocking stdin writer, and `SIGKILL` on the whole process
/// group upon deadline expiry or lingering pipe holders.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcessRunner {
    pub max_output_bytes: Option<usize>,
    pub interrupt: Option<&'static AtomicBool>,
}

impl SystemProcessRunner {
    pub fn with_max_output_bytes(max_output_bytes: usize) -> Self {
        Self {
            max_output_bytes: Some(max_output_bytes),
            interrupt: None,
        }
    }

    pub fn with_interrupt(interrupt: &'static AtomicBool) -> Self {
        Self {
            max_output_bytes: None,
            interrupt: Some(interrupt),
        }
    }

    fn is_interrupted(&self) -> bool {
        self.interrupt
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    }
}

impl ProcessRunner for SystemProcessRunner {
    fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput, PluginError> {
        if spec.program.is_empty() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "empty_program",
                "subprocess program must not be empty",
            ));
        }
        if spec.timeout.is_zero() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_timeout",
                "subprocess timeout must be greater than zero",
            ));
        }
        let max_bytes = self.max_output_bytes.unwrap_or(MAX_PROCESS_OUTPUT_BYTES);

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        if spec.clear_env {
            cmd.env_clear();
        }
        if !spec.env.is_empty() {
            cmd.envs(&spec.env);
        }
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        if spec.stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        if self.is_interrupted() {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "process_interrupted",
                "subprocess interrupted before launch",
            ));
        }

        let mut child = cmd.spawn().map_err(|err| {
            PluginError::new(
                PluginErrorKind::Io,
                "process_spawn_failed",
                format!("failed to spawn subprocess: {err}"),
            )
        })?;
        let pgid = child.id();

        let stdout_rx = child
            .stdout
            .take()
            .map(|r| spawn_pipe_drainer(r, max_bytes));
        let stderr_rx = child
            .stderr
            .take()
            .map(|r| spawn_pipe_drainer(r, max_bytes));

        if let (Some(mut stdin_pipe), Some(payload)) = (child.stdin.take(), spec.stdin.clone()) {
            thread::spawn(move || {
                let _ = stdin_pipe.write_all(&payload);
                let _ = stdin_pipe.flush();
                drop(stdin_pipe);
            });
        }

        let deadline = Instant::now() + spec.timeout;
        let mut pgid_killed = false;
        let (status, stdout, stdout_truncated, stderr, stderr_truncated) = loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let wait_rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pgid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if wait_rc == 0 {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let exited_pid = unsafe { info.si_pid() };
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                let exited_pid = info.si_pid;
                if exited_pid != 0 {
                    // Leader has exited and is still a zombie owning its PGID (un-reused).
                    // Drain pipes first and kill the group if a grandchild still holds them open,
                    // then reap the leader.
                    let (stdout, stdout_truncated) =
                        collect_pipe(stdout_rx, pgid, &mut pgid_killed, false);
                    let (stderr, stderr_truncated) =
                        collect_pipe(stderr_rx, pgid, &mut pgid_killed, false);
                    let status = child.wait().map_err(|err| {
                        PluginError::new(
                            PluginErrorKind::Io,
                            "process_wait_failed",
                            format!("failed waiting on subprocess: {err}"),
                        )
                    })?;
                    break (status, stdout, stdout_truncated, stderr, stderr_truncated);
                }
                if self.is_interrupted() {
                    kill_process_group(pgid);
                    pgid_killed = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = collect_pipe(stdout_rx, pgid, &mut pgid_killed, true);
                    let _ = collect_pipe(stderr_rx, pgid, &mut pgid_killed, true);
                    return Err(PluginError::new(
                        PluginErrorKind::Lifecycle,
                        "process_interrupted",
                        "subprocess interrupted",
                    ));
                }
                if Instant::now() >= deadline {
                    kill_process_group(pgid);
                    pgid_killed = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = collect_pipe(stdout_rx, pgid, &mut pgid_killed, true);
                    let _ = collect_pipe(stderr_rx, pgid, &mut pgid_killed, true);
                    return Err(PluginError::retryable(
                        PluginErrorKind::Timeout,
                        "process_timeout",
                        format!("subprocess timed out after {}ms", spec.timeout.as_millis()),
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            } else {
                // Fallback if waitid is unsupported or interrupted: check without signaling post-reap.
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let (stdout, stdout_truncated) =
                            collect_pipe(stdout_rx, pgid, &mut pgid_killed, true);
                        let (stderr, stderr_truncated) =
                            collect_pipe(stderr_rx, pgid, &mut pgid_killed, true);
                        break (status, stdout, stdout_truncated, stderr, stderr_truncated);
                    }
                    Ok(None) => {
                        if self.is_interrupted() {
                            kill_process_group(pgid);
                            pgid_killed = true;
                            let _ = child.kill();
                            let _ = child.wait();
                            let _ = collect_pipe(stdout_rx, pgid, &mut pgid_killed, true);
                            let _ = collect_pipe(stderr_rx, pgid, &mut pgid_killed, true);
                            return Err(PluginError::new(
                                PluginErrorKind::Lifecycle,
                                "process_interrupted",
                                "subprocess interrupted",
                            ));
                        }
                        if Instant::now() >= deadline {
                            kill_process_group(pgid);
                            pgid_killed = true;
                            let _ = child.kill();
                            let _ = child.wait();
                            let _ = collect_pipe(stdout_rx, pgid, &mut pgid_killed, true);
                            let _ = collect_pipe(stderr_rx, pgid, &mut pgid_killed, true);
                            return Err(PluginError::retryable(
                                PluginErrorKind::Timeout,
                                "process_timeout",
                                format!(
                                    "subprocess timed out after {}ms",
                                    spec.timeout.as_millis()
                                ),
                            ));
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(wait_err) => {
                        kill_process_group(pgid);
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(PluginError::new(
                            PluginErrorKind::Io,
                            "process_wait_failed",
                            format!("failed waiting on subprocess: {wait_err}"),
                        ));
                    }
                }
            }
        };
        Ok(ProcessOutput {
            exit_code: status.code().unwrap_or(-1),
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
        })
    }
}

/// Deterministic scripted process runner for unit tests.
#[derive(Default)]
pub struct FakeProcessRunner {
    responses: Mutex<VecDeque<Result<ProcessOutput, PluginError>>>,
    calls: Mutex<Vec<ProcessSpec>>,
}

impl FakeProcessRunner {
    pub fn new(responses: Vec<Result<ProcessOutput, PluginError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn push(&self, response: Result<ProcessOutput, PluginError>) {
        self.responses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(response);
    }

    pub fn calls(&self) -> Vec<ProcessSpec> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl ProcessRunner for FakeProcessRunner {
    fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput, PluginError> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(spec.clone());
        self.responses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            .unwrap_or_else(|| {
                Err(PluginError::new(
                    PluginErrorKind::Io,
                    "no_fake_response",
                    "no scripted response left in FakeProcessRunner",
                ))
            })
    }
}
