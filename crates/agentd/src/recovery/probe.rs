use std::{
    fs::File,
    io::{self, Read},
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const DEADLINE: Duration = Duration::from_secs(3);
const MAX_OUTPUT: usize = 32;

/// Called only by the swap library, after it has checked the private copy's
/// digest. This launch gets no inherited service configuration or credentials.
pub(super) fn format(path: &Path) -> io::Result<u32> {
    let scratch = tempfile::tempdir()?;
    let mut output = tempfile::tempfile_in(scratch.path())?;
    let mut command = Command::new(path);
    command
        .arg("--recovery-format")
        .current_dir(scratch.path())
        .env_clear()
        .env("HOME", scratch.path())
        .env("TMPDIR", scratch.path())
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(Stdio::null());
    // Bound even writes from an executable that ignores the probe protocol.
    // setrlimit is async-signal-safe and has no dependency on the daemon root.
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 1024,
                rlim_max: 1024,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let deadline = Instant::now() + DEADLINE;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "format probe timed out",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    };
    if !status.success() {
        return Err(io::Error::other("format probe failed"));
    }
    parse_output(&mut output)
}

fn parse_output(output: &mut File) -> io::Result<u32> {
    use std::io::Seek;
    output.rewind()?;
    let mut data = Vec::new();
    output
        .take((MAX_OUTPUT + 1) as u64)
        .read_to_end(&mut data)?;
    let value = std::str::from_utf8(&data)
        .ok()
        .filter(|value| value.len() <= MAX_OUTPUT)
        .and_then(|value| value.strip_suffix('\n'))
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|format| *format != 0)
        .ok_or_else(|| io::Error::other("invalid recovery format probe output"))?;
    Ok(value)
}
