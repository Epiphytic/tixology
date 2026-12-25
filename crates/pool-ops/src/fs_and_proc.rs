//! Private `0600`/`0700` `O_NOFOLLOW` single-link readers, atomic publish,
//! advisory locks, and process-group deadline runner with concurrent pipe
//! draining for `tixology-pool-ops`.

use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
        process::CommandExt,
    },
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use tixology_turn_policy::parse_unique_json;

use crate::error::{PoolOpsError, PoolResult};

pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn is_hex_lower(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_sha256_hex(s: &str) -> bool {
    is_hex_lower(s, 64)
}

pub fn is_git_sha_hex(s: &str) -> bool {
    is_hex_lower(s, 40)
}

/// Encode a JSON string with Python's default `ensure_ascii=True` escaping.
pub fn write_ensure_ascii_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) <= 0x7f => out.push(c),
            c if (c as u32) <= 0xffff => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

fn write_py_json(value: &Value, item_sep: &str, kv_sep: &str, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_ensure_ascii_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(item_sep);
                }
                write_py_json(item, item_sep, kv_sep, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push_str(item_sep);
                }
                write_ensure_ascii_string(k, out);
                out.push_str(kv_sep);
                write_py_json(v, item_sep, kv_sep, out);
            }
            out.push('}');
        }
    }
}

/// Encode JSON matching Python `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
pub fn encode_py_canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_py_json(value, ",", ":", &mut out);
    out
}

/// Encode JSON matching Python `json.dumps(value, sort_keys=True, ensure_ascii=True)` (default separators `", "` and `": "`).
pub fn encode_py_default_json(value: &Value) -> String {
    let mut out = String::new();
    write_py_json(value, ", ", ": ", &mut out);
    out
}

/// Encode JSON matching Python `held_alias_policy.encode(value)` (`json.dumps(value, sort_keys=True).encode() + b"\n"`).
pub fn encode_py_default_json_line(value: &Value) -> Vec<u8> {
    let mut s = encode_py_default_json(value);
    s.push('\n');
    s.into_bytes()
}

pub fn sha256_py_json(value: &Value) -> String {
    sha256_hex(encode_py_canonical_json(value).as_bytes())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn lexists(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Percent-encode an absolute filesystem path for a read-only immutable SQLite
/// `file:` URI, matching Python's `pathlib.Path.as_uri() + "?mode=ro&immutable=1"`.
pub fn sqlite_ro_immutable_uri(path: &Path) -> PoolResult<String> {
    if !path.is_absolute() {
        return Err(PoolOpsError::new(
            "insecure_path",
            "SQLite URI path must be absolute",
        ));
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut uri = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            uri.push(b as char);
        } else {
            uri.push('%');
            uri.push(HEX[(b >> 4) as usize] as char);
            uri.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

pub fn open_private_read(
    path: &Path,
    exact_mode: Option<u32>,
    require_single_link: bool,
    limit: Option<usize>,
) -> PoolResult<Vec<u8>> {
    if !path.is_absolute() {
        return Err(PoolOpsError::new(
            "insecure_path",
            "private file path must be absolute",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| PoolOpsError::new("insecure_path", "private file path has no parent"))?;
    let canon_parent = parent.canonicalize().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PoolOpsError::new("not_found", "private file not found")
        } else {
            PoolOpsError::new("insecure_path", "private file parent is not canonical")
        }
    })?;
    if canon_parent != parent {
        return Err(PoolOpsError::new(
            "insecure_path",
            "private file parent directory must be canonical",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PoolOpsError::new("not_found", "private file not found")
        } else {
            PoolOpsError::new("insecure_path", "cannot safely open private file")
        }
    })?;
    let meta = file.metadata()?;
    let mode = meta.mode() & 0o7777;
    if !meta.file_type().is_file() || meta.uid() != current_uid() {
        return Err(PoolOpsError::new(
            "insecure_path",
            "expected a regular file owned by current user",
        ));
    }
    if require_single_link && meta.nlink() != 1 {
        return Err(PoolOpsError::new(
            "insecure_path",
            "expected a single-link regular file",
        ));
    }
    if let Some(expected) = exact_mode {
        if mode != expected {
            return Err(PoolOpsError::new(
                "insecure_path",
                format!("unexpected file mode {mode:#o}, expected {expected:#o}"),
            ));
        }
    } else if mode & 0o7022 != 0 {
        return Err(PoolOpsError::new(
            "insecure_path",
            "unsafe file permissions",
        ));
    }
    let mut buf = Vec::new();
    if let Some(max) = limit {
        let mut limited = (&mut file).take((max + 1) as u64);
        limited.read_to_end(&mut buf)?;
        if buf.len() > max {
            return Err(PoolOpsError::new("invalid_input", "private file too large"));
        }
    } else {
        file.read_to_end(&mut buf)?;
    }
    Ok(buf)
}

pub fn read_private_json(
    path: &Path,
    exact_mode: Option<u32>,
    require_single_link: bool,
    limit: usize,
) -> PoolResult<Value> {
    let raw = open_private_read(path, exact_mode, require_single_link, Some(limit))?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| PoolOpsError::new("invalid_json", "private JSON is not valid UTF-8"))?;
    parse_unique_json(text).map_err(Into::into)
}

pub fn ensure_private_dir(path: &Path) -> PoolResult<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(PoolOpsError::new(
            "insecure_path",
            "directory must be private (0700) and owned by current user",
        ));
    }
    Ok(())
}

pub fn fsync_dir(dir: &Path) -> PoolResult<()> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let f = opts.open(dir)?;
    f.sync_all()?;
    Ok(())
}

pub fn atomic_write_private(path: &Path, bytes: &[u8], mode: u32) -> PoolResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| PoolOpsError::new("insecure_path", "file path has no parent"))?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    let tmp_path = tmp.path().to_path_buf();
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
    {
        let f = tmp.as_file_mut();
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
    }
    tmp.persist(path)
        .map_err(|_| PoolOpsError::new("io_error", "atomic rename failed"))?;
    fsync_dir(parent)?;
    Ok(())
}

/// Atomically publish `bytes` to `path` with `mode`, failing without modifying
/// `path` if it already exists (matching Python `held_alias_policy.publish`).
pub fn publish_exclusive(path: &Path, bytes: &[u8], mode: u32) -> PoolResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| PoolOpsError::new("insecure_path", "file path has no parent"))?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    let tmp_path = tmp.path().to_path_buf();
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
    {
        let f = tmp.as_file_mut();
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
    }
    let src = CString::new(tmp_path.as_os_str().as_bytes())
        .map_err(|_| PoolOpsError::new("insecure_path", "invalid temp path"))?;
    let dst = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| PoolOpsError::new("insecure_path", "invalid target path"))?;
    let rc = unsafe { libc::link(src.as_ptr(), dst.as_ptr()) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Err(PoolOpsError::new(
                "already_exists",
                "output path already exists",
            ));
        }
        return Err(err.into());
    }
    let _ = tmp.close();
    fsync_dir(parent)?;
    Ok(())
}

pub struct FileLock {
    _file: File,
}

pub fn flock_exclusive_nonblocking(path: &Path) -> PoolResult<FileLock> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || meta.uid() != current_uid()
        || meta.nlink() != 1
        || meta.mode() & 0o022 != 0
    {
        return Err(PoolOpsError::new("insecure_path", "invalid lock file"));
    }
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(PoolOpsError::new("busy", "lock held by another process"));
    }
    Ok(FileLock { _file: file })
}

/// Acquire a blocking exclusive lock (creating the lock file if missing).
pub fn flock_blocking(path: &Path) -> PoolResult<FileLock> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || meta.uid() != current_uid()
        || meta.nlink() != 1
        || meta.mode() & 0o022 != 0
    {
        return Err(PoolOpsError::new("insecure_path", "invalid lock file"));
    }
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(PoolOpsError::new("io_error", "failed to acquire lock"));
    }
    Ok(FileLock { _file: file })
}

/// Open an existing private directory with `O_DIRECTORY | O_NOFOLLOW` and take
/// a non-blocking exclusive `flock` on the directory descriptor itself
/// (matching Python's `held_alias_policy.operation_lock(slot)`).
pub fn flock_directory_nonblocking(dir: &Path) -> PoolResult<FileLock> {
    if !dir.is_absolute() {
        return Err(PoolOpsError::new(
            "insecure_path",
            "lock directory path must be absolute",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts.open(dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PoolOpsError::new("not_found", "lock directory missing")
        } else {
            PoolOpsError::new("insecure_path", "cannot safely open lock directory")
        }
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_dir() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(PoolOpsError::new("insecure_path", "invalid lock directory"));
    }
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Err(PoolOpsError::new("busy", "lock held by another process"));
        }
        return Err(err.into());
    }
    Ok(FileLock { _file: file })
}

/// Open an existing regular single-link lock file without creating it and take
/// a non-blocking exclusive flock.
pub fn open_existing_flock_nonblocking(path: &Path) -> PoolResult<FileLock> {
    if !path.is_absolute() {
        return Err(PoolOpsError::new(
            "insecure_path",
            "lock path must be absolute",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PoolOpsError::new("not_found", "lock file missing")
        } else {
            PoolOpsError::new("insecure_path", "cannot safely open lock file")
        }
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || meta.uid() != current_uid()
        || meta.nlink() != 1
        || meta.mode() & 0o022 != 0
    {
        return Err(PoolOpsError::new("insecure_path", "invalid lock file"));
    }
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(PoolOpsError::new("busy", "lock held by another process"));
    }
    Ok(FileLock { _file: file })
}

pub struct ProcessOutput {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

fn read_bounded<R: Read + Send + 'static>(
    mut reader: R,
    limit: usize,
    acc: Arc<Mutex<Vec<u8>>>,
    done_tx: mpsc::Sender<()>,
) {
    thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut guard) = acc.lock()
                        && guard.len() < limit
                    {
                        let take = (limit - guard.len()).min(n);
                        guard.extend_from_slice(&buf[..take]);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = done_tx.send(());
    });
}

fn kill_process_group(pgid: i32) {
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

pub fn run_with_deadline(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
) -> PoolResult<ProcessOutput> {
    run_with_deadline_env(program, args, cwd, None, false, None, timeout)
}

pub fn run_with_deadline_env(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    env: Option<&BTreeMap<String, String>>,
    clear_env: bool,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> PoolResult<ProcessOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    if clear_env {
        cmd.env_clear();
    }
    if let Some(vars) = env {
        cmd.envs(vars);
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| PoolOpsError::new("subprocess_failed", "failed to spawn subprocess"))?;
    if let Some(payload) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        let owned = payload.to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&owned);
            let _ = stdin.flush();
        });
    }
    let pgid = child.id() as i32;
    let out_acc = Arc::new(Mutex::new(Vec::new()));
    let err_acc = Arc::new(Mutex::new(Vec::new()));
    let (done_tx, done_rx) = mpsc::channel();
    read_bounded(
        child
            .stdout
            .take()
            .ok_or_else(|| PoolOpsError::new("io_error", "missing stdout"))?,
        8 * 1024 * 1024,
        Arc::clone(&out_acc),
        done_tx.clone(),
    );
    read_bounded(
        child
            .stderr
            .take()
            .ok_or_else(|| PoolOpsError::new("io_error", "missing stderr"))?,
        8 * 1024 * 1024,
        Arc::clone(&err_acc),
        done_tx,
    );
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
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
                kill_process_group(pgid);
                break;
            }
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                match child.try_wait() {
                    Ok(Some(s)) => {
                        reaped_status = Some(s);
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
        if Instant::now() >= deadline {
            timed_out = true;
            kill_process_group(pgid);
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let drain_deadline = if timed_out {
        Instant::now() + Duration::from_millis(250)
    } else {
        deadline.min(Instant::now() + Duration::from_secs(1))
    };
    let mut finished = 0usize;
    while finished < 2 {
        let remain = drain_deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            timed_out = true;
            break;
        }
        match done_rx.recv_timeout(remain) {
            Ok(()) => finished += 1,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                timed_out = true;
                break;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let status = if leader_reaped {
        reaped_status.unwrap()
    } else {
        child.wait()?
    };
    Ok(ProcessOutput {
        status: status.code().unwrap_or(-1),
        stdout: out_acc.lock().map(|g| g.clone()).unwrap_or_default(),
        stderr: err_acc.lock().map(|g| g.clone()).unwrap_or_default(),
        timed_out,
    })
}
