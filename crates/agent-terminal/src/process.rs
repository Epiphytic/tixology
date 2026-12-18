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

use crate::{CommandSpec, Error, Result};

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

pub(crate) fn cloexec(file: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: This descriptor is live and owned by the caller.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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

pub(crate) fn run(mut command: Command, input: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut child = command
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Startup)?;
    match collect(&mut child, input, limit) {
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
) -> std::result::Result<Vec<u8>, (Error, bool)> {
    let unreaped = |error: io::Error| (Error::Io(error), false);
    let mut stdin = child.stdin.take();
    if let Some(pipe) = &stdin {
        nonblocking(pipe).map_err(unreaped)?;
    }
    let mut stdout = child.stdout.take().expect("piped terminal backend stdout");
    nonblocking(&stdout).map_err(unreaped)?;
    let mut output = Vec::new();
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
                Ok(count) if output.len() + count <= limit => {
                    output.extend_from_slice(&bytes[..count])
                }
                Ok(_) => return Err((Error::OutputLimit, false)),
                Err(error) if would_block(&error) => {}
                Err(error) => return Err(unreaped(error)),
            }
        }
        if eof && let Some(status) = child.try_wait().map_err(unreaped)? {
            return if status.success() && input.is_empty() {
                Ok(output)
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
