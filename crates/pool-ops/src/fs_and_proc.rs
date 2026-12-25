//! Private `0600`/`0700` `O_NOFOLLOW` single-link readers, atomic publish,
//! advisory locks, and process-group deadline runner with concurrent pipe
//! draining for `tixology-pool-ops`.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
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

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_git_sha_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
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
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| PoolOpsError::new("subprocess_failed", "failed to spawn subprocess"))?;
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
