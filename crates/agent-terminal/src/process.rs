use std::{
    collections::VecDeque,
    fs,
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{CommandSpec, Error, Observation, Result};

pub(crate) const COMMAND_LIMIT: Duration = Duration::from_secs(3);

pub(crate) fn uid() -> u32 {
    // SAFETY: This function has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}

pub(crate) fn checked_executable(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::InvalidInput(
            "terminal executable path must be absolute",
        ));
    }
    let path = path.canonicalize().map_err(|_| Error::Startup)?;
    let info = fs::metadata(&path).map_err(|_| Error::Startup)?;
    if !info.is_file()
        || (info.uid() != uid() && info.uid() != 0)
        || info.mode() & 0o7022 != 0
        || info.mode() & 0o111 == 0
    {
        return Err(Error::Startup);
    }
    Ok(path)
}

pub(crate) fn check_command(command: &CommandSpec) -> Result<()> {
    checked_executable(&command.executable)?;
    if !command.directory.is_absolute() || !command.directory.is_dir() {
        return Err(Error::InvalidInput(
            "terminal working directory must be an absolute directory",
        ));
    }
    if command.args.len() > 128
        || command.args.iter().map(|arg| arg.len()).sum::<usize>() > 32 * 1024
    {
        return Err(Error::InvalidInput(
            "terminal startup arguments exceed their limits",
        ));
    }
    Ok(())
}

pub(crate) fn environment(command: &mut Command) {
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env(
            "LANG",
            if cfg!(target_os = "linux") {
                "C.UTF-8"
            } else {
                "en_US.UTF-8"
            },
        )
        .env("TERM", "xterm-256color");
    if let Some(path) = std::env::var_os("HOME").filter(|home| Path::new(home).is_absolute()) {
        command.env("HOME", path);
    }
}

pub(crate) fn nonblocking(file: &impl AsRawFd) -> io::Result<()> {
    let fd = file.as_raw_fd();
    // SAFETY: This descriptor is live and we change only its status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn would_block(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

pub(crate) fn run(command: Command, input: &[u8], limit: usize) -> Result<Vec<u8>> {
    run_bounded(command, input, limit, Retention::Reject).map(|output| output.bytes)
}

pub(crate) fn capture(command: Command, limit: usize) -> Result<Observation> {
    run_bounded(command, &[], limit, Retention::Prefix)
}

pub(crate) fn capture_tail(command: Command, limit: usize) -> Result<Observation> {
    run_bounded(command, &[], limit, Retention::Tail)
}

enum Retention {
    Reject,
    Prefix,
    Tail,
}

fn run_bounded(
    mut command: Command,
    input: &[u8],
    limit: usize,
    retention: Retention,
) -> Result<Observation> {
    let mut child = command
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Startup)?;
    match collect(&mut child, input, limit, retention) {
        Ok(output) => Ok(output),
        Err((error, reaped)) => {
            if !reaped {
                signal_group(&child, libc::SIGKILL);
                let _ = reap(child);
            }
            Err(error)
        }
    }
}

fn collect(
    child: &mut Child,
    mut input: &[u8],
    limit: usize,
    retention: Retention,
) -> std::result::Result<Observation, (Error, bool)> {
    let unreaped = |error: io::Error| (Error::Io(error), false);
    let mut stdin = child.stdin.take();
    if let Some(pipe) = &stdin {
        nonblocking(pipe).map_err(unreaped)?;
    }
    let mut stdout = child.stdout.take().expect("piped terminal backend stdout");
    nonblocking(&stdout).map_err(unreaped)?;
    let mut output = VecDeque::new();
    let mut truncated = false;
    let mut eof = false;
    let until = Instant::now() + COMMAND_LIMIT;
    let mut bytes = [0; 8192];
    while Instant::now() < until {
        if let Some(pipe) = &mut stdin {
            if input.is_empty() {
                stdin = None;
            } else {
                match pipe.write(input) {
                    Ok(count) => input = &input[count..],
                    Err(error) if would_block(&error) => {}
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => stdin = None,
                    Err(error) => return Err(unreaped(error)),
                }
            }
        }
        if !eof {
            match stdout.read(&mut bytes) {
                Ok(0) => eof = true,
                Ok(count) => {
                    let incoming = &bytes[..count];
                    let free = limit - output.len();
                    if incoming.len() <= free {
                        output.extend(incoming);
                    } else {
                        truncated = true;
                        match retention {
                            Retention::Reject => return Err((Error::OutputLimit, false)),
                            Retention::Prefix => output.extend(&incoming[..free]),
                            Retention::Tail => {
                                let kept = incoming.len().min(limit);
                                let discard = kept.saturating_sub(free);
                                output.drain(..discard);
                                output.extend(&incoming[incoming.len() - kept..]);
                            }
                        }
                    }
                }
                Err(error) if would_block(&error) => {}
                Err(error) => return Err(unreaped(error)),
            }
        }
        if eof && let Some(status) = child.try_wait().map_err(unreaped)? {
            return if status.success() && input.is_empty() {
                Ok(Observation {
                    bytes: output.into(),
                    truncated,
                })
            } else {
                Err((Error::Ambiguous, true))
            };
        }
        thread::sleep(Duration::from_millis(2));
    }
    Err((Error::Timeout, false))
}

pub(crate) fn signal_group(child: &Child, signal: i32) {
    // SAFETY: The caller owns the unreaped process that created this group.
    unsafe { libc::killpg(child.id() as libc::pid_t, signal) };
}

pub(crate) fn reap(mut child: Child) -> Option<std::process::ExitStatus> {
    let until = Instant::now() + Duration::from_millis(300);
    while Instant::now() < until {
        if let Some(status) = child.try_wait().ok().flatten() {
            return Some(status);
        }
        thread::sleep(Duration::from_millis(5));
    }
    thread::spawn(move || {
        let _ = child.wait();
    });
    None
}

#[derive(Clone, Copy, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
pub(crate) struct Birth {
    seconds_or_ticks: u64,
    micros: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum PaneProcess {
    Starting,
    Running(Birth),
    Zombie(Birth),
    Gone,
}

struct ProcessInfo {
    birth: Birth,
    parent: u32,
    group: u32,
    session: u32,
    zombie: bool,
}

pub(crate) fn pane_process(pid: u32, server: u32) -> Result<PaneProcess> {
    let Some(info) = process_info(group_pid(pid)?)? else {
        return Ok(PaneProcess::Gone);
    };
    if info.parent != server {
        return Err(Error::IdentityMismatch);
    }
    if info.group != pid || info.session != pid {
        return Ok(PaneProcess::Starting);
    }
    Ok(if info.zombie {
        PaneProcess::Zombie(info.birth)
    } else {
        PaneProcess::Running(info.birth)
    })
}

pub(crate) fn signal_pane(
    pid: u32,
    server: u32,
    birth: Birth,
    signal: Option<i32>,
) -> Result<PaneProcess> {
    let group = group_pid(pid)?;
    let observed = pane_process(pid, server)?;
    match observed {
        PaneProcess::Gone => return Ok(observed),
        PaneProcess::Zombie(actual) if actual == birth => return Ok(observed),
        PaneProcess::Running(actual) if actual == birth => {}
        _ => return Err(Error::IdentityMismatch),
    }
    if let Some(signal) = signal {
        // SAFETY: This is the verified, same-account pane leader's own group.
        // killpg cannot compare a birth ID atomically with the numeric group ID.
        if unsafe { libc::killpg(group, signal) } != 0 {
            return if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                Ok(PaneProcess::Gone)
            } else {
                Err(Error::Ambiguous)
            };
        }
    }
    Ok(observed)
}

#[cfg(target_os = "linux")]
pub(crate) fn notify_zombie_parent(pid: u32, server: u32, birth: Birth) -> Result<()> {
    use std::os::fd::{FromRawFd, OwnedFd};

    let parent = group_pid(server)?;
    // SAFETY: pidfd_open takes a validated PID and flags zero.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, parent, 0u32) };
    if fd < 0 {
        // Older or restricted kernels may not provide pidfds. The caller
        // still requires positive termination evidence before removing state.
        return Ok(());
    }
    // SAFETY: A successful pidfd_open returns a fresh, owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    if pane_process(pid, server)? != PaneProcess::Zombie(birth) {
        return Ok(());
    }
    // Validate parentage after acquiring the handle. The same unreaped child
    // still belongs to this server, and pidfd signalling cannot reach a reused PID.
    // SAFETY: The pidfd is live and a null siginfo requests default SIGCHLD data.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGCHLD,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    Ok(())
}

pub(crate) fn pane_group_absent(pid: u32) -> Result<bool> {
    let group = group_pid(pid)?;
    // SAFETY: Signal zero only checks whether this process group exists.
    if unsafe { libc::killpg(group, 0) } == 0 {
        return Ok(false);
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => Ok(true),
        _ => Err(Error::Ambiguous),
    }
}

fn group_pid(pid: u32) -> Result<libc::pid_t> {
    libc::pid_t::try_from(pid)
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or(Error::IdentityMismatch)
}

#[cfg(target_os = "linux")]
fn process_info(pid: libc::pid_t) -> Result<Option<ProcessInfo>> {
    let path = PathBuf::from(format!("/proc/{pid}/stat"));
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::IdentityMismatch),
    };
    if file.metadata().map_err(|_| Error::IdentityMismatch)?.uid() != uid() {
        return Err(Error::IdentityMismatch);
    }
    let mut data = Vec::new();
    file.take(4097).read_to_end(&mut data).or_else(|error| {
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(0)
        } else {
            Err(Error::IdentityMismatch)
        }
    })?;
    if data.is_empty() {
        return Ok(None);
    }
    if data.len() > 4096 {
        return Err(Error::IdentityMismatch);
    }
    // Linux encloses comm in parentheses; comm itself may contain spaces or ')' characters.
    let end = data
        .iter()
        .rposition(|&byte| byte == b')')
        .ok_or(Error::IdentityMismatch)?;
    let rest = str::from_utf8(&data[end + 1..]).map_err(|_| Error::IdentityMismatch)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next().ok_or(Error::IdentityMismatch)?;
    let (parent, group, session) = {
        let mut field = || {
            fields
                .next()
                .and_then(|value| value.parse::<u32>().ok())
                .ok_or(Error::IdentityMismatch)
        };
        (field()?, field()?, field()?)
    };
    let ticks = fields
        .nth(15)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(Error::IdentityMismatch)?;
    Ok(Some(ProcessInfo {
        birth: Birth {
            seconds_or_ticks: ticks,
            micros: 0,
        },
        parent,
        group,
        session,
        zombie: matches!(state, "Z" | "X"),
    }))
}

#[cfg(target_os = "macos")]
fn process_info(pid: libc::pid_t) -> Result<Option<ProcessInfo>> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: The kernel receives writable storage of the exact requested size.
    let length = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if length != size {
        return if length <= 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            Ok(None)
        } else {
            Err(Error::IdentityMismatch)
        };
    }
    // SAFETY: The kernel reported writing the full structure.
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != pid as u32 || info.pbi_uid != uid() || info.pbi_start_tvsec == 0 {
        return Err(Error::IdentityMismatch);
    }
    // SAFETY: getsid requires only the numeric process identifier.
    let session = unsafe { libc::getsid(pid) };
    if session < 0 {
        return if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            Ok(None)
        } else {
            Err(Error::IdentityMismatch)
        };
    }
    Ok(Some(ProcessInfo {
        birth: Birth {
            seconds_or_ticks: info.pbi_start_tvsec,
            micros: info.pbi_start_tvusec,
        },
        parent: info.pbi_ppid,
        group: info.pbi_pgid,
        session: session as u32,
        zombie: info.pbi_status == libc::SZOMB,
    }))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_info(_: libc::pid_t) -> Result<Option<ProcessInfo>> {
    Err(Error::Unsupported)
}
