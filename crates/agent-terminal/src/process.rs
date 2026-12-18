use std::{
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
    run_bounded(command, input, limit, false).map(|output| output.bytes)
}

pub(crate) fn capture(command: Command, limit: usize) -> Result<Observation> {
    run_bounded(command, &[], limit, true)
}

fn run_bounded(
    mut command: Command,
    input: &[u8],
    limit: usize,
    truncate: bool,
) -> Result<Observation> {
    let mut child = command
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Startup)?;
    match collect(&mut child, input, limit, truncate) {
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
    truncate: bool,
) -> std::result::Result<Observation, (Error, bool)> {
    let unreaped = |error: io::Error| (Error::Io(error), false);
    let mut stdin = child.stdin.take();
    if let Some(pipe) = &stdin {
        nonblocking(pipe).map_err(unreaped)?;
    }
    let mut stdout = child.stdout.take().expect("piped terminal backend stdout");
    nonblocking(&stdout).map_err(unreaped)?;
    let mut output = Vec::new();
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
                    let kept = count.min(limit - output.len());
                    if kept < count {
                        if !truncate {
                            return Err((Error::OutputLimit, false));
                        }
                        truncated = true;
                    }
                    output.extend_from_slice(&bytes[..kept]);
                }
                Err(error) if would_block(&error) => {}
                Err(error) => return Err(unreaped(error)),
            }
        }
        if eof && let Some(status) = child.try_wait().map_err(unreaped)? {
            return if status.success() && input.is_empty() {
                Ok(Observation {
                    bytes: output,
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

pub(crate) fn pane_birth(pid: u32, server: u32) -> Result<Birth> {
    let pid = group_pid(pid)?;
    let (birth, parent, group, session) = process_info(pid)?;
    if parent != server || group != pid as u32 || session != pid as u32 {
        return Err(Error::IdentityMismatch);
    }
    Ok(birth)
}

pub(crate) fn signal_pane(pid: u32, server: u32, birth: Birth, signal: i32) -> Result<()> {
    let group = group_pid(pid)?;
    if pane_birth(pid, server)? != birth {
        return Err(Error::IdentityMismatch);
    }
    // SAFETY: This is the verified, same-account pane leader's own group.
    // killpg has no portable birth-ID argument. The final kernel identity
    // check is immediately before this call.
    if unsafe { libc::killpg(group, signal) } != 0
        && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    {
        return Err(Error::Ambiguous);
    }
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
fn process_info(pid: libc::pid_t) -> Result<(Birth, u32, u32, u32)> {
    let path = PathBuf::from(format!("/proc/{pid}/stat"));
    let file = fs::File::open(path).map_err(|_| Error::IdentityMismatch)?;
    if file.metadata().map_err(|_| Error::IdentityMismatch)?.uid() != uid() {
        return Err(Error::IdentityMismatch);
    }
    let mut data = Vec::new();
    file.take(4097)
        .read_to_end(&mut data)
        .map_err(|_| Error::IdentityMismatch)?;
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
    if matches!(state, "Z" | "X") {
        return Err(Error::IdentityMismatch);
    }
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
    Ok((
        Birth {
            seconds_or_ticks: ticks,
            micros: 0,
        },
        parent,
        group,
        session,
    ))
}

#[cfg(target_os = "macos")]
fn process_info(pid: libc::pid_t) -> Result<(Birth, u32, u32, u32)> {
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
        return Err(Error::IdentityMismatch);
    }
    // SAFETY: The kernel reported writing the full structure.
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != pid as u32 || info.pbi_uid != uid() || info.pbi_start_tvsec == 0 {
        return Err(Error::IdentityMismatch);
    }
    // SAFETY: getsid requires only the numeric process identifier.
    let session =
        u32::try_from(unsafe { libc::getsid(pid) }).map_err(|_| Error::IdentityMismatch)?;
    Ok((
        Birth {
            seconds_or_ticks: info.pbi_start_tvsec,
            micros: info.pbi_start_tvusec,
        },
        info.pbi_ppid,
        info.pbi_pgid,
        session,
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_info(_: libc::pid_t) -> Result<(Birth, u32, u32, u32)> {
    Err(Error::Unsupported)
}
