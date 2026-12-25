//! Private `0600`/`0700` `O_NOFOLLOW` filesystem helpers, shared/exclusive
//! advisory locks, clean local Git environment, and process-group deadline
//! runner with concurrent bounded pipe draining.

use std::{
    collections::BTreeMap,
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

use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::error::{OntologyOpsError, OntologyResult};

pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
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
    env: Option<&BTreeMap<String, String>>,
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> OntologyResult<ProcessOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin.is_some() {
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
    if let Some(e) = env {
        cmd.envs(e);
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| OntologyOpsError::new("subprocess_failed", "failed to spawn subprocess"))?;
    let pgid = child.id() as i32;
    let out_acc = Arc::new(Mutex::new(Vec::new()));
    let err_acc = Arc::new(Mutex::new(Vec::new()));
    let (done_tx, done_rx) = mpsc::channel();
    read_bounded(
        child
            .stdout
            .take()
            .ok_or_else(|| OntologyOpsError::new("io_error", "missing stdout"))?,
        DEFAULT_MAX_OUTPUT_BYTES,
        Arc::clone(&out_acc),
        done_tx.clone(),
    );
    read_bounded(
        child
            .stderr
            .take()
            .ok_or_else(|| OntologyOpsError::new("io_error", "missing stderr"))?,
        DEFAULT_MAX_OUTPUT_BYTES,
        Arc::clone(&err_acc),
        done_tx,
    );
    if let Some(bytes) = stdin {
        let mut s = child
            .stdin
            .take()
            .ok_or_else(|| OntologyOpsError::new("io_error", "missing stdin"))?;
        let owned = bytes.to_vec();
        thread::spawn(move || {
            let _ = s.write_all(&owned);
            let _ = s.flush();
        });
    }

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

pub fn local_git_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("GIT_NO_REPLACE_OBJECTS".into(), "1".into());
    env.insert("GIT_GRAFT_FILE".into(), "/dev/null".into());
    env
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

pub fn ensure_private_dir(path: &Path, create: bool) -> OntologyResult<()> {
    if create && !path.exists() {
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(OntologyOpsError::new(
            "insecure_path",
            "use a private 0700 directory owned by the current user",
        ));
    }
    Ok(())
}

pub fn open_private_read(path: &Path, limit: usize) -> OntologyResult<Vec<u8>> {
    if !path.is_absolute() {
        return Err(OntologyOpsError::new(
            "insecure_path",
            "private path must be absolute",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            OntologyOpsError::new("not_found", "private file not found")
        } else {
            OntologyOpsError::new("insecure_path", "cannot safely open private file")
        }
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(OntologyOpsError::new(
            "insecure_path",
            "a private 0600 regular file is required",
        ));
    }
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((limit + 1) as u64);
    limited.read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "private file exceeds its size limit",
        ));
    }
    Ok(buf)
}

pub fn fsync_dir(dir: &Path) -> OntologyResult<()> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let f = opts.open(dir)?;
    f.sync_all()?;
    Ok(())
}

pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> OntologyResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| OntologyOpsError::new("insecure_path", "file path has no parent"))?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    let tmp_path = tmp.path().to_path_buf();
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    {
        let f = tmp.as_file_mut();
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
    }
    tmp.persist(path)
        .map_err(|_| OntologyOpsError::new("io_error", "atomic rename failed"))?;
    fsync_dir(parent)?;
    Ok(())
}

pub struct FileLock {
    _file: File,
}

pub fn try_flock(path: &Path, shared: bool) -> OntologyResult<Option<FileLock>> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(OntologyOpsError::new(
            "insecure_path",
            "lock file must be a private 0600 regular file",
        ));
    }
    let op = if shared {
        libc::LOCK_SH | libc::LOCK_NB
    } else {
        libc::LOCK_EX | libc::LOCK_NB
    };
    let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
    if rc != 0 {
        return Ok(None);
    }
    Ok(Some(FileLock { _file: file }))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_git_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
