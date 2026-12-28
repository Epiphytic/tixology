//! Subprocess execution with process-group deadlines and concurrent bounded
//! pipe draining, private `0600`/`0700` `O_NOFOLLOW` filesystem helpers,
//! RFC 2104 HMAC-SHA256, and Python JSON canonicalization helpers.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
        process::CommandExt,
    },
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tempfile::NamedTempFile;

use crate::error::{CiOpsError, CiResult};

pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PRIVATE_JSON_BYTES: usize = 25 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ProcessOutput {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct ProcessOptions<'a> {
    pub cwd: Option<&'a Path>,
    pub env: Option<&'a BTreeMap<String, String>>,
    pub clear_env: bool,
    pub stdin: Option<&'a [u8]>,
    pub timeout: Duration,
    pub cancel_grace: Duration,
    pub max_output_bytes: usize,
}

impl Default for ProcessOptions<'_> {
    fn default() -> Self {
        Self {
            cwd: None,
            env: None,
            clear_env: false,
            stdin: None,
            timeout: Duration::from_secs(60),
            cancel_grace: Duration::ZERO,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

fn read_bounded_stream<R: Read + Send + 'static>(
    mut reader: R,
    limit: usize,
    acc: Arc<Mutex<(Vec<u8>, bool)>>,
    done_tx: mpsc::Sender<()>,
) {
    thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut guard) = acc.lock() {
                        if guard.0.len() < limit {
                            let take = (limit - guard.0.len()).min(n);
                            guard.0.extend_from_slice(&buf[..take]);
                            if take < n {
                                guard.1 = true;
                            }
                        } else {
                            guard.1 = true;
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = done_tx.send(());
    });
}

/// Kill the entire process group with `SIGKILL` (best-effort).
fn kill_process_group(pgid: i32) {
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

/// Send `SIGTERM` to `pgid`'s process group, wait up to `grace` for leader exit
/// without reaping it (preventing PGID reuse), then send `SIGKILL` to the group.
fn terminate_process_group(pgid: i32, grace: Duration) {
    if pgid <= 0 {
        return;
    }
    if !grace.is_zero() {
        unsafe {
            libc::kill(-pgid, libc::SIGTERM);
        }
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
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
                if exited_pid == pgid {
                    break;
                }
            } else if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    kill_process_group(pgid);
}

/// Execute `program` with `args` inside a fresh process group, draining
/// `stdout` and `stderr` concurrently on bounded threads while polling against
/// `opts.timeout` and an optional `cancelled` callback. Kills the process group
/// after leader exit as well as on timeout/cancel, and never blocks on `.join()`.
pub fn run_with_deadline(
    program: &str,
    args: &[String],
    opts: &ProcessOptions<'_>,
    mut cancelled: Option<&mut dyn FnMut() -> bool>,
) -> CiResult<ProcessOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if opts.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    if opts.clear_env {
        cmd.env_clear();
    }
    if let Some(env_map) = opts.env {
        cmd.envs(env_map);
    }
    if let Some(cwd) = opts.cwd {
        cmd.current_dir(cwd);
    }

    let mut child = cmd
        .spawn()
        .map_err(|_| CiOpsError::new("spawn_failed", "failed to spawn subprocess"))?;
    let pgid = child.id() as i32;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CiOpsError::new("pipe_error", "missing child stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| CiOpsError::new("pipe_error", "missing child stderr"))?;
    let out_acc = Arc::new(Mutex::new((Vec::new(), false)));
    let err_acc = Arc::new(Mutex::new((Vec::new(), false)));
    let (done_tx, done_rx) = mpsc::channel();
    read_bounded_stream(
        stdout,
        opts.max_output_bytes,
        Arc::clone(&out_acc),
        done_tx.clone(),
    );
    read_bounded_stream(stderr, opts.max_output_bytes, Arc::clone(&err_acc), done_tx);

    if let Some(input_bytes) = opts.stdin {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| CiOpsError::new("pipe_error", "missing child stdin"))?;
        let owned = input_bytes.to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&owned);
            let _ = stdin.flush();
        });
    }

    let deadline = Instant::now() + opts.timeout;
    let mut timed_out = false;
    let mut was_cancelled = false;
    let mut leader_reaped = false;
    let mut reaped_status = None;
    loop {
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
            if exited_pid == pgid {
                // Kill lingering grandchildren while leader PID/PGID is still un-reaped (prevents PGID reuse).
                kill_process_group(pgid);
                break;
            }
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        reaped_status = Some(status);
                        leader_reaped = true;
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        kill_process_group(pgid);
                        let _ = child.wait();
                        return Err(e.into());
                    }
                }
            }
        }
        if let Some(check) = cancelled.as_mut()
            && check()
        {
            was_cancelled = true;
            terminate_process_group(pgid, opts.cancel_grace);
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            terminate_process_group(pgid, opts.cancel_grace);
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    let drain_deadline = if timed_out || was_cancelled {
        Instant::now() + Duration::from_millis(250)
    } else {
        deadline.min(Instant::now() + Duration::from_secs(1))
    };
    let mut finished_readers = 0usize;
    while finished_readers < 2 {
        let remain = drain_deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            if !was_cancelled {
                timed_out = true;
            }
            break;
        }
        match done_rx.recv_timeout(remain) {
            Ok(()) => finished_readers += 1,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !was_cancelled {
                    timed_out = true;
                }
                break;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let exit_status = if leader_reaped {
        reaped_status.unwrap()
    } else {
        child.wait()?
    };

    let (out_bytes, out_trunc) = out_acc.lock().map(|g| g.clone()).unwrap_or_default();
    let (err_bytes, err_trunc) = err_acc.lock().map(|g| g.clone()).unwrap_or_default();

    Ok(ProcessOutput {
        status: exit_status.code().unwrap_or(-1),
        stdout: out_bytes,
        stderr: err_bytes,
        timed_out,
        cancelled: was_cancelled,
        truncated: out_trunc || err_trunc,
    })
}

pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn now_unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

pub fn ensure_private_dir(path: &Path) -> CiResult<()> {
    if !path.is_absolute() {
        return Err(CiOpsError::new(
            "insecure_path",
            "private directory path must be absolute",
        ));
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(CiOpsError::new(
            "insecure_path",
            "path is not a directory or is a symlink",
        ));
    }
    if meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(CiOpsError::new(
            "insecure_path",
            "directory must be owned by current user with 0700 permissions",
        ));
    }
    Ok(())
}

pub fn open_private_read(path: &Path, limit: usize) -> CiResult<Vec<u8>> {
    if !path.is_absolute() {
        return Err(CiOpsError::new(
            "insecure_path",
            "private file path must be absolute",
        ));
    }
    if let Some(parent) = path.parent() {
        let pmeta = fs::symlink_metadata(parent)?;
        if !pmeta.file_type().is_dir() {
            return Err(CiOpsError::new(
                "insecure_path",
                "parent path is not a directory",
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CiOpsError::new("not_found", "private file does not exist")
        } else {
            CiOpsError::new("insecure_path", "cannot safely open private file")
        }
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(CiOpsError::new(
            "insecure_path",
            "file must be a regular user-owned 0600 file",
        ));
    }
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((limit + 1) as u64);
    limited.read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(CiOpsError::new(
            "invalid_input",
            "private file exceeds maximum allowed size",
        ));
    }
    Ok(buf)
}

pub fn fsync_dir(dir: &Path) -> CiResult<()> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts.open(dir)?;
    file.sync_all()?;
    Ok(())
}

/// Atomically write bytes to a private `0600` regular file and fsync the
/// parent directory.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> CiResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| CiOpsError::new("insecure_path", "file path has no parent"))?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    let tmp_path = tmp.path().to_path_buf();
    fs::set_permissions(
        &tmp_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;
    {
        let f = tmp.as_file_mut();
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
    }
    tmp.persist(path)
        .map_err(|_| CiOpsError::new("io_error", "atomic rename failed"))?;
    fsync_dir(parent)?;
    Ok(())
}

/// Append a JSON line to a private `0600` regular file with `O_NOFOLLOW`,
/// `st_nlink == 1`, and a strict maximum file size.
pub fn append_private_line(path: &Path, line: &[u8], max_bytes: usize) -> CiResult<()> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || meta.uid() != current_uid()
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        return Err(CiOpsError::new(
            "insecure_path",
            "log file must be a private single-link regular file",
        ));
    }
    let size = meta.len() as usize;
    let mut payload = Vec::with_capacity(line.len() + 2);
    if size > 0 {
        let mut last = [0u8; 1];
        let n = unsafe {
            libc::pread(
                file.as_raw_fd(),
                last.as_mut_ptr().cast(),
                1,
                (size - 1) as libc::off_t,
            )
        };
        if n == 1 && last[0] != b'\n' {
            payload.push(b'\n');
        }
    }
    payload.extend_from_slice(line);
    if !payload.ends_with(b"\n") {
        payload.push(b'\n');
    }
    if size.saturating_add(payload.len()) > max_bytes {
        return Err(CiOpsError::new("io_error", "private log file is full"));
    }
    file.write_all(&payload)?;
    file.flush()?;
    Ok(())
}

pub struct FileLock {
    _file: File,
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Unlock before closing so a sibling thread's concurrent fork()-before-execve()
        // cannot hold the open-file-description flock across close().
        unsafe {
            libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn flock_exclusive_nonblocking(path: &Path) -> CiResult<FileLock> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(CiOpsError::new(
            "insecure_path",
            "lock file must be a private 0600 regular file",
        ));
    }
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(CiOpsError::retryable(
            "busy",
            "lock is currently held by another process",
        ));
    }
    Ok(FileLock { _file: file })
}

pub fn flock_dir_exclusive(dir: &Path) -> CiResult<FileLock> {
    ensure_private_dir(dir)?;
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts.open(dir)?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(CiOpsError::new(
            "io_error",
            "failed to acquire directory lock",
        ));
    }
    Ok(FileLock { _file: file })
}

/// Acquire an exclusive non-blocking flock on a private directory (fails immediately if busy).
pub fn flock_dir_exclusive_nonblocking(dir: &Path) -> CiResult<FileLock> {
    ensure_private_dir(dir)?;
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts.open(dir)?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(CiOpsError::retryable(
                "busy",
                "state directory is locked by another publisher",
            ));
        }
        return Err(CiOpsError::new(
            "io_error",
            "failed to acquire directory lock",
        ));
    }
    Ok(FileLock { _file: file })
}

/// SHA-256 hex digest of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// RFC 2104 HMAC-SHA256 implemented directly over `sha2::Sha256`.
pub fn hmac_sha256_bytes(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    hex::encode(hmac_sha256_bytes(key, message))
}

/// Constant-time comparison of a `sha256=<64 lowercase hex>` header signature.
pub fn verify_webhook_signature(secret: &[u8], raw_body: &[u8], header_sig: &str) -> bool {
    if secret.len() < 32 {
        return false;
    }
    let expected = format!("sha256={}", hmac_sha256_hex(secret, raw_body));
    expected.len() == header_sig.len()
        && bool::from(expected.as_bytes().ct_eq(header_sig.as_bytes()))
}

/// Parse JSON while rejecting duplicate object keys.
pub fn parse_unique_json(text: &str) -> CiResult<Value> {
    tixology_turn_policy::parse_unique_json(text).map_err(Into::into)
}

/// Canonical JSON matching Python `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
pub fn canonical_json_bytes(value: &Value) -> CiResult<Vec<u8>> {
    tixology_turn_policy::canonical_json_bytes(value).map_err(Into::into)
}

pub fn canonical_json_sha256(value: &Value) -> CiResult<String> {
    Ok(sha256_hex(&canonical_json_bytes(value)?))
}

/// Canonical JSON matching Python `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
pub fn python_compact_ascii_json(value: &Value) -> CiResult<String> {
    tixology_turn_policy::python_json_compact_ascii(value).map_err(Into::into)
}

pub fn to_sorted_json_value<T: Serialize>(value: &T) -> CiResult<Value> {
    let raw = serde_json::to_vec(value)?;
    Ok(serde_json::from_slice(&raw)?)
}

pub fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn is_sha1_hex(s: &str) -> bool {
    is_hex_len(s, 40)
}

pub fn is_sha256_hex(s: &str) -> bool {
    is_hex_len(s, 64)
}

pub fn is_safe_repo_name(s: &str) -> bool {
    let Some((owner, name)) = s.split_once('/') else {
        return false;
    };
    if name.contains('/') || owner.is_empty() || name.is_empty() {
        return false;
    }
    let owner_ok = owner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let first = name.as_bytes()[0];
    let first_ok = first.is_ascii_alphanumeric() || first == b'_';
    let rest_ok = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    owner_ok && first_ok && rest_ok
}

pub fn is_safe_ci_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=128).contains(&bytes.len())
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'/' | b'-'))
}
