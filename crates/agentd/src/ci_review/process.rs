use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::Duration,
};

use sha2::{Digest, Sha256};

use super::{Approved, Error, MAX_OUTPUT, Result, uid};

const MAX_EXECUTABLE: u64 = 512 * 1024 * 1024;

/// Verify the exact bytes that will be executed, avoiding a second lookup of
/// the configured executable at spawn time.
pub(super) fn stage_binary(approved: &Approved<'_>, directory: &Path) -> Result<PathBuf> {
    let source = approved
        .native_executable
        .canonicalize()
        .map_err(|_| Error::Scope)?;
    if source != approved.native_executable {
        return Err(Error::Scope);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(source)
        .map_err(|_| Error::Scope)?;
    let metadata = file.metadata().map_err(|_| Error::Scope)?;
    if !metadata.is_file()
        || metadata.mode() & 0o111 == 0
        || metadata.mode() & 0o7022 != 0
        || (metadata.uid() != uid() && metadata.uid() != 0)
        || metadata.len() == 0
        || metadata.len() > MAX_EXECUTABLE
    {
        return Err(Error::Scope);
    }
    let staged = directory.join("claude");
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(&staged)
        .map_err(|_| Error::Process)?;
    let mut file = file.take(MAX_EXECUTABLE + 1);
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut copied = 0;
    loop {
        let count = file.read(&mut buffer).map_err(|_| Error::Process)?;
        if count == 0 {
            break;
        }
        copied += count as u64;
        hash.update(&buffer[..count]);
        output
            .write_all(&buffer[..count])
            .map_err(|_| Error::Process)?;
    }
    if copied > MAX_EXECUTABLE || format!("{:x}", hash.finalize()) != approved.executable_sha256 {
        return Err(Error::Scope);
    }
    Ok(staged)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    executable: &Path,
    work: &Path,
    model: &str,
    credential: &str,
    prompt: &str,
    status: &mut Option<ExitStatus>,
    mut still_live: impl FnMut() -> Result<()>,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let home = work.parent().ok_or(Error::Scope)?;
    let config = home.join("config");
    fs::create_dir(&config).map_err(|_| Error::Process)?;
    let mut command = Command::new(executable);
    command
        .current_dir(work)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", home)
        .env("TMPDIR", work)
        .env("CLAUDE_CONFIG_DIR", &config)
        .env("CLAUDE_CODE_OAUTH_TOKEN", credential)
        .env("DISABLE_AUTOUPDATER", "1")
        .env("DISABLE_TELEMETRY", "1")
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CEILING_DIRECTORIES", home)
        .args([
            "-p",
            "--restricted",
            "--verbose",
            "--output-format",
            "stream-json",
            "--input-format",
            "text",
            "--no-session-persistence",
            "--setting-sources",
            "",
            "--settings",
            r#"{"disableAllHooks":true,"disableClaudeAiConnectors":true,"disableRemoteControl":true,"autoMemoryEnabled":false,"syncClaudeAiSkills":false,"syncClaudeAiPlugins":false}"#,
            "--strict-mcp-config",
            "--mcp-config",
            r#"{"mcpServers":{}}"#,
            "--no-chrome",
            "--disable-slash-commands",
            "--tools",
            "",
            "--permission-mode",
            "dontAsk",
            "--max-turns",
            "1",
            "--model",
            model,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    // SAFETY: umask only sets the child-specific file creation mask.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o077);
            Ok(())
        });
    }
    still_live()?;
    let mut child = Running {
        child: Some(command.spawn().map_err(|_| Error::Process)?),
        status,
    };
    let process = child.child.as_mut().ok_or(Error::Process)?;
    let mut stdin = process.stdin.take();
    let mut stdout = process.stdout.take().ok_or(Error::Process)?;
    nonblocking(stdin.as_ref().ok_or(Error::Process)?)?;
    nonblocking(&stdout)?;
    let mut unwritten = prompt.as_bytes();
    let mut buffered = Vec::new();
    let mut consumed = 0;
    let mut bytes = [0u8; 8192];
    let mut stdout_closed = false;
    loop {
        still_live()?;
        let mut progress = false;
        if let Some(input) = &mut stdin {
            match input.write(unwritten) {
                Ok(0) => return Err(Error::Process),
                Ok(count) => {
                    unwritten = &unwritten[count..];
                    progress = true;
                    if unwritten.is_empty() {
                        stdin = None;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(Error::Process),
            }
        }
        if !stdout_closed {
            match stdout.read(&mut bytes) {
                Ok(0) => stdout_closed = true,
                Ok(count) => {
                    progress = true;
                    consumed += count;
                    if consumed > MAX_OUTPUT {
                        return Err(Error::Output);
                    }
                    buffered.extend_from_slice(&bytes[..count]);
                    if let Some(end) = buffered.iter().rposition(|b| *b == b'\n') {
                        for line in buffered[..end].split(|b| *b == b'\n') {
                            visit(line)?;
                        }
                        buffered.drain(..=end);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(Error::Process),
            }
        }
        if stdout_closed {
            let process = child.child.as_mut().ok_or(Error::Process)?;
            if let Some(status) = process.try_wait().map_err(|_| Error::Process)? {
                child.child = None;
                *child.status = Some(status);
                return if status.success() && unwritten.is_empty() && buffered.is_empty() {
                    Ok(())
                } else {
                    Err(Error::Process)
                };
            }
        }
        if !progress {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

struct Running<'a> {
    child: Option<Child>,
    status: &'a mut Option<ExitStatus>,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            // SAFETY: The owned child was started as leader of a new group and
            // has not been reaped. Signal only that process group.
            unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
            *self.status = child.wait().ok();
        }
    }
}

fn nonblocking(fd: &impl AsRawFd) -> Result<()> {
    let raw = fd.as_raw_fd();
    // SAFETY: raw identifies a currently owned pipe endpoint.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Error::Process);
    }
    Ok(())
}
