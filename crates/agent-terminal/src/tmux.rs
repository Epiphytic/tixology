use std::{
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{self, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixStream,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    CommandSpec, Error, Exit, Geometry, MAX_OUTPUT, Observation, Result, State, Status, process,
    running,
};

const FORMAT: &str = "#{session_id}|#{window_id}|#{pane_id}|#{pid}|#{session_created}|#{pane_pid}|#{pane_tty}|#{@tix-terminal-cap}|#{pane_dead}|#{pane_dead_status}|#{pane_dead_signal}|#{pane_width}|#{pane_height}|#{history_size}|#{history_limit}";
const BUFFER: &str = "tix-terminal-delivery";
const START_GRACE: Duration = Duration::from_millis(200);
const TERM_GRACE: Duration = Duration::from_millis(200);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Saved {
    schema: u8,
    executable: PathBuf,
    executable_id: Identity,
    directory: PathBuf,
    directory_id: Identity,
    socket_id: Identity,
    capability: [u8; 32],
    pane: Pane,
    #[serde(default)]
    birth: Option<process::Birth>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
struct Identity {
    device: u64,
    inode: u64,
}

impl Identity {
    fn from(info: &Metadata) -> Self {
        Self {
            device: info.dev(),
            inode: info.ino(),
        }
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Pane {
    session: String,
    window: String,
    pane: String,
    server: u32,
    created: u64,
    process: u32,
    tty: String,
}

struct Snapshot {
    pane: Pane,
    capability_hash: String,
    status: Status,
    leading_line_uncertain: bool,
}

pub(crate) struct Mux {
    saved: Saved,
    stopped: bool,
    history_uncertain: bool,
}

impl Mux {
    pub(crate) fn start(
        executable: &Path,
        root: &Path,
        spec: &CommandSpec,
        geometry: Geometry,
    ) -> Result<Self> {
        let executable = process::checked_executable(executable)?;
        let executable_id = Identity::from(&fs::metadata(&executable)?);
        let program = process::checked_executable(&spec.executable)?;
        if program.as_os_str().as_encoded_bytes().contains(&b'=')
            || spec
                .args
                .iter()
                .any(|arg| arg.as_encoded_bytes().ends_with(b";"))
            || program.as_os_str().as_encoded_bytes().ends_with(b";")
        {
            return Err(Error::InvalidInput(
                "terminal startup paths or arguments contain tmux separators",
            ));
        }
        check_directory(root)?;
        let dir = tempfile::Builder::new()
            .prefix(".pty-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(root)?;
        let directory_id = check_directory(dir.path())?;
        let socket = dir.path().join("s");
        if socket.as_os_str().len() >= 104 {
            return Err(Error::InvalidInput(
                "private socket path exceeds the platform limit",
            ));
        }
        let mut capability = [0; 32];
        getrandom::fill(&mut capability).map_err(|_| Error::Startup)?;
        let hash = capability_hash(&capability);
        let config = dir.path().join("tmux.conf");
        create_file(&dir.path().join("lock"))?;
        write!(
            create_file(&config)?,
            "set-option -gw remain-on-exit on\nset-option -gw history-limit 1000\nset-option -g status off\nset-option -s set-clipboard off\nset-option -g @tix-terminal-cap {hash}\n"
        )?;
        let mut start = client(&executable, &socket, false);
        start
            .current_dir(&spec.directory)
            .arg("-f")
            .arg(&config)
            .args([
                "new-session",
                "-P",
                "-F",
                "#{pane_id}",
                "-d",
                "-s",
                "managed",
                "-x",
            ])
            .arg(geometry.columns.to_string())
            .arg("-y")
            .arg(geometry.rows.to_string())
            .args(["--", "/usr/bin/env", "--"])
            .arg(program)
            .args(&spec.args);
        let startup = (|| {
            let reply = process::run(start, &[], 256)?;
            let raw = str::from_utf8(&reply).map_err(|_| Error::Ambiguous)?.trim();
            if !identifier(raw, '%') {
                return Err(Error::Ambiguous);
            }
            let socket_id = socket_identity(&socket)?;
            let (pane, birth) = await_pane_birth(&executable, &socket, socket_id, raw, &hash)?;
            Ok((socket_id, pane, birth))
        })();
        let (socket_id, pane, birth) = match startup {
            Ok(identity) => identity,
            Err(error) => {
                let saw_socket = socket.symlink_metadata().is_ok();
                if tidy_start(&executable, &socket, &hash)
                    && (saw_socket || !matches!(error, Error::Timeout | Error::Ambiguous))
                {
                    return Err(error);
                }
                return Err(Error::StartupUncertain(dir.keep()));
            }
        };
        Ok(Self {
            saved: Saved {
                schema: 1,
                executable,
                executable_id,
                directory: dir.keep(),
                directory_id,
                socket_id,
                capability,
                pane,
                birth,
            },
            stopped: false,
            history_uncertain: false,
        })
    }

    pub(crate) fn resume(saved: Saved) -> Result<Self> {
        let session = Self {
            saved,
            stopped: false,
            history_uncertain: true,
        };
        session.inspect()?;
        Ok(session)
    }

    pub(crate) fn checkpoint(&self) -> Result<Saved> {
        self.inspect()?;
        Ok(self.saved.clone())
    }

    pub(crate) fn inspect(&self) -> Result<Status> {
        let _guard = self.lock()?;
        self.verified()
    }

    pub(crate) fn deliver(&self, bytes: &[u8]) -> Result<()> {
        let _guard = self.lock()?;
        running(self.verified()?)?;
        let result = (|| {
            self.request(&["load-buffer", "-b", BUFFER, "-"], bytes, 256)?;
            running(self.verified()?)?;
            self.request(
                &[
                    "paste-buffer",
                    "-p",
                    "-d",
                    "-r",
                    "-t",
                    &self.saved.pane.pane,
                    "-b",
                    BUFFER,
                ],
                &[],
                256,
            )?;
            Ok(())
        })();
        if result.is_err() && self.verified().is_ok() {
            let _ = self.request(&["delete-buffer", "-b", BUFFER], &[], 256);
        }
        result
    }

    pub(crate) fn interrupt(&self) -> Result<()> {
        let _guard = self.lock()?;
        running(self.verified()?)?;
        self.request(&["send-keys", "-t", &self.saved.pane.pane, "C-c"], &[], 256)?;
        Ok(())
    }

    pub(crate) fn resize(&mut self, geometry: Geometry) -> Result<()> {
        let _guard = self.lock()?;
        running(self.verified()?)?;
        self.request(
            &[
                "resize-window",
                "-t",
                &self.saved.pane.window,
                "-x",
                &geometry.columns.to_string(),
                "-y",
                &geometry.rows.to_string(),
            ],
            &[],
            256,
        )?;
        self.history_uncertain = true;
        Ok(())
    }

    pub(crate) fn observe(&self) -> Result<Observation> {
        let _guard = self.lock()?;
        self.verified()?;
        process::capture(
            self.command(&["capture-pane", "-p", "-t", &self.saved.pane.pane])?,
            MAX_OUTPUT,
        )
    }

    pub(crate) fn screen(&mut self, lines: u32) -> Result<Observation> {
        let _guard = self.lock()?;
        let before = self.verified_snapshot()?;
        running(before.status)?;
        let output = process::capture_tail(
            self.command(&[
                "capture-pane",
                "-p",
                "-J",
                "-S",
                "-",
                "-t",
                &self.saved.pane.pane,
            ])?,
            MAX_OUTPUT,
        )?;
        let after = self.verified_snapshot()?;
        running(after.status)?;
        if before.leading_line_uncertain || after.leading_line_uncertain {
            self.history_uncertain = true;
        }
        let omit_leading = output.truncated || self.history_uncertain;
        let mut rows = crate::screen::RecentRows::new(lines, omit_leading);
        let mut lines = output.bytes.split(|&byte| byte == b'\n');
        if omit_leading {
            // The join can start in a wrapped history row, or the byte tail
            // can start inside a logical line or UTF-8 character.
            lines.next();
        }
        for line in lines {
            rows.push(line);
        }
        Ok(rows.finish())
    }

    pub(crate) fn stop(&mut self) -> Result<()> {
        if self.stopped {
            return self.finish_stop();
        }
        let _guard = self.lock()?;
        self.terminate_pane()?;
        self.request(&["kill-session", "-t", &self.saved.pane.session], &[], 256)?;
        self.stopped = true;
        self.finish_stop()
    }

    /// Signals are scoped to the authenticated same-account pane's original
    /// process group. Programs that create another group are outside that
    /// ownership scope. POSIX group signalling on Linux and macOS checks
    /// identity just before the syscall but cannot atomically compare a birth
    /// identifier with the numeric group ID.
    fn terminate_pane(&self) -> Result<()> {
        use process::PaneProcess;

        let pane = &self.saved.pane;
        let deadline = Instant::now() + process::COMMAND_LIMIT + TERM_GRACE;
        let mut next_signal = Some(libc::SIGTERM);
        let mut signal_at = Instant::now();
        #[cfg(target_os = "linux")]
        let mut notified = false;
        loop {
            if matches!(self.verified()?.state, State::Exited(_))
                && process::pane_group_absent(pane.process)?
            {
                return Ok(());
            }
            if let Some(birth) = self.saved.birth {
                let signal = next_signal.filter(|_| Instant::now() >= signal_at);
                let observed = process::signal_pane(pane.process, pane.server, birth, signal)?;
                if let PaneProcess::Running(_) = observed
                    && let Some(signal) = signal
                {
                    next_signal = (signal == libc::SIGTERM).then_some(libc::SIGKILL);
                    signal_at = Instant::now() + TERM_GRACE;
                }
                #[cfg(target_os = "linux")]
                if observed == PaneProcess::Zombie(birth) && !notified {
                    // Older libutempter-enabled tmux can lose SIGCHLD while
                    // running the utmp helper. Ask the authenticated parent to reap.
                    process::notify_zombie_parent(pane.process, pane.server, birth)?;
                    notified = true;
                }
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            thread::sleep(Duration::from_millis(15));
        }
    }

    fn finish_stop(&self) -> Result<()> {
        match check_directory(&self.saved.directory) {
            Ok(id) if id == self.saved.directory_id => {}
            Ok(_) => return Err(Error::IdentityMismatch),
            Err(Error::MissingSocket) => return Ok(()),
            Err(error) => return Err(error),
        }
        let socket = self.saved.directory.join("s");
        remove_stopped_socket(&socket, self.saved.socket_id)?;
        for file in ["tmux.conf", "lock"] {
            let path = self.saved.directory.join(file);
            match private_file(&path) {
                Ok(_) => fs::remove_file(path)?,
                Err(Error::MissingSocket) => {}
                Err(error) => return Err(error),
            }
        }
        fs::remove_dir(&self.saved.directory)?;
        Ok(())
    }

    fn request(&self, args: &[&str], input: &[u8], limit: usize) -> Result<Vec<u8>> {
        process::run(self.command(args)?, input, limit)
    }

    fn command(&self, args: &[&str]) -> Result<Command> {
        let socket = self.saved.directory.join("s");
        if socket_identity(&socket)? != self.saved.socket_id {
            return Err(Error::IdentityMismatch);
        }
        let mut command = client(&self.saved.executable, &socket, true);
        command.args(args);
        Ok(command)
    }

    fn lock(&self) -> Result<File> {
        if self.stopped {
            return Err(Error::MissingSocket);
        }
        if self.saved.schema != 1
            || check_directory(&self.saved.directory)? != self.saved.directory_id
        {
            return Err(Error::IdentityMismatch);
        }
        let executable = process::checked_executable(&self.saved.executable)
            .map_err(|_| Error::IdentityMismatch)?;
        let info = fs::metadata(&executable).map_err(|_| Error::IdentityMismatch)?;
        if self.saved.executable.as_os_str() != executable.as_os_str()
            || Identity::from(&info) != self.saved.executable_id
        {
            return Err(Error::IdentityMismatch);
        }
        let lock = private_file(&self.saved.directory.join("lock"))?;
        let deadline = Instant::now() + process::COMMAND_LIMIT;
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(lock),
                Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(std::fs::TryLockError::WouldBlock) => return Err(Error::Timeout),
            }
        }
    }

    fn verified(&self) -> Result<Status> {
        Ok(self.verified_snapshot()?.status)
    }

    fn verified_snapshot(&self) -> Result<Snapshot> {
        let pane = &self.saved.pane;
        if !identifier(&pane.pane, '%') {
            return Err(Error::IdentityMismatch);
        }
        let reply = self.request(
            &["display-message", "-p", "-t", &pane.pane, FORMAT],
            &[],
            2048,
        )?;
        let observed = parse_snapshot(&reply)?;
        if observed.pane != *pane
            || observed.capability_hash != capability_hash(&self.saved.capability)
        {
            return Err(Error::IdentityMismatch);
        }
        Ok(observed)
    }
}

fn capability_hash(capability: &[u8; 32]) -> String {
    format!("{:x}", Sha256::digest(capability))
}

fn client(executable: &Path, socket: &Path, no_start: bool) -> Command {
    let mut command = Command::new(executable);
    process::environment(&mut command);
    command.arg("-u").arg("-S").arg(socket);
    if no_start {
        command.args(["-N", "-f", "/dev/null"]);
    }
    // SAFETY: This is a child-only change to the file creation mask.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o077);
            Ok(())
        });
    }
    command
}

fn check_directory(directory: &Path) -> Result<Identity> {
    if !directory.is_absolute() {
        return Err(Error::UnsafePath);
    }
    let resolved = directory.canonicalize().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Error::MissingSocket
        } else {
            Error::UnsafePath
        }
    })?;
    if resolved.as_os_str() != directory.as_os_str() {
        return Err(Error::UnsafePath);
    }
    let info = fs::symlink_metadata(directory)?;
    if !info.is_dir() || info.uid() != process::uid() || info.mode() & 0o7777 != 0o700 {
        return Err(Error::UnsafePath);
    }
    for path in directory.ancestors().skip(1) {
        let ancestor = fs::symlink_metadata(path)?;
        if !ancestor.is_dir()
            || (ancestor.uid() != 0 && ancestor.uid() != process::uid())
            || ancestor.mode() & 0o022 != 0
        {
            return Err(Error::UnsafePath);
        }
    }
    Ok(Identity::from(&info))
}

fn socket_identity(socket: &Path) -> Result<Identity> {
    let info = fs::symlink_metadata(socket).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Error::MissingSocket
        } else {
            Error::Ambiguous
        }
    })?;
    if !info.file_type().is_socket() || info.uid() != process::uid() || info.mode() & 0o077 != 0 {
        return Err(Error::UnsafePath);
    }
    Ok(Identity::from(&info))
}

fn create_file(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}

fn private_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::MissingSocket
            } else {
                Error::UnsafePath
            }
        })?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != process::uid()
        || info.mode() & 0o7777 != 0o600
        || info.nlink() != 1
    {
        return Err(Error::UnsafePath);
    }
    Ok(file)
}

fn identifier(value: &str, prefix: char) -> bool {
    value.strip_prefix(prefix).is_some_and(|digits| {
        !digits.is_empty() && digits.len() <= 10 && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn await_pane_birth(
    executable: &Path,
    socket: &Path,
    id: Identity,
    target: &str,
    hash: &str,
) -> Result<(Pane, Option<process::Birth>)> {
    use process::PaneProcess;

    let deadline = Instant::now() + START_GRACE;
    let initial = display(executable, socket, id, target)?;
    let pane = initial.pane;
    let mut current = initial.status;
    let mut current_hash = initial.capability_hash;
    loop {
        if pane.pane != target || current_hash != hash {
            return Err(Error::IdentityMismatch);
        }
        match process::pane_process(pane.process, pane.server)? {
            PaneProcess::Running(birth) | PaneProcess::Zombie(birth) => {
                return Ok((pane, Some(birth)));
            }
            PaneProcess::Gone if matches!(current.state, State::Exited(_)) => {
                return Ok((pane, None));
            }
            PaneProcess::Starting | PaneProcess::Gone => {}
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        thread::sleep(Duration::from_millis(10));
        let later = display(executable, socket, id, target)?;
        if later.pane != pane {
            return Err(Error::IdentityMismatch);
        }
        current = later.status;
        current_hash = later.capability_hash;
    }
}

fn display(executable: &Path, socket: &Path, id: Identity, pane: &str) -> Result<Snapshot> {
    if socket_identity(socket)? != id {
        return Err(Error::IdentityMismatch);
    }
    let mut command = client(executable, socket, true);
    command.args(["display-message", "-p", "-t", pane, FORMAT]);
    parse_snapshot(&process::run(command, &[], 2048)?)
}

fn parse_snapshot(reply: &[u8]) -> Result<Snapshot> {
    let reply = str::from_utf8(reply)
        .map_err(|_| Error::Ambiguous)?
        .trim_end_matches('\n');
    let fields: Vec<_> = reply.split('|').collect();
    let [
        session,
        window,
        pane,
        server,
        created,
        pid,
        tty,
        hash,
        dead,
        code,
        signal,
        columns,
        rows,
        history,
        history_limit,
    ] = fields.as_slice()
    else {
        return Err(Error::Ambiguous);
    };
    if !identifier(session, '$')
        || !identifier(window, '@')
        || !identifier(pane, '%')
        || !tty.starts_with("/dev/")
        || hash.len() != 64
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::IdentityMismatch);
    }
    let pane = Pane {
        session: (*session).to_owned(),
        window: (*window).to_owned(),
        pane: (*pane).to_owned(),
        server: server.parse().map_err(|_| Error::Ambiguous)?,
        created: created.parse().map_err(|_| Error::Ambiguous)?,
        process: pid.parse().map_err(|_| Error::Ambiguous)?,
        tty: (*tty).to_owned(),
    };
    if pane.created == 0 || pane.server == 0 || pane.process == 0 {
        return Err(Error::IdentityMismatch);
    }
    let geometry = Geometry {
        columns: columns.parse().map_err(|_| Error::Ambiguous)?,
        rows: rows.parse().map_err(|_| Error::Ambiguous)?,
    }
    .checked()?;
    let state = match *dead {
        "0" => State::Running,
        "1" => State::Exited(if let Ok(status) = code.parse() {
            Exit::Code(status)
        } else if let Some(signal) = signal_number(signal) {
            Exit::Signal(signal)
        } else {
            Exit::Unknown
        }),
        _ => return Err(Error::Ambiguous),
    };
    let history: u32 = history.parse().map_err(|_| Error::Ambiguous)?;
    let history_limit: u32 = history_limit.parse().map_err(|_| Error::Ambiguous)?;
    // tmux reclaims the oldest tenth of a full history in a batch.
    let leading_line_uncertain =
        history >= history_limit.saturating_sub((history_limit / 10).max(1));
    Ok(Snapshot {
        pane,
        capability_hash: (*hash).to_owned(),
        status: Status { state, geometry },
        leading_line_uncertain,
    })
}

fn signal_number(signal: &str) -> Option<i32> {
    signal.parse().ok().or_else(|| {
        Some(match signal.strip_prefix("SIG").unwrap_or(signal) {
            "HUP" => libc::SIGHUP,
            "INT" => libc::SIGINT,
            "QUIT" => libc::SIGQUIT,
            "ABRT" => libc::SIGABRT,
            "KILL" => libc::SIGKILL,
            "TERM" => libc::SIGTERM,
            "PIPE" => libc::SIGPIPE,
            "SEGV" => libc::SIGSEGV,
            _ => return None,
        })
    })
}

fn tidy_start(executable: &Path, socket: &Path, hash: &str) -> bool {
    let id = match socket_identity(socket) {
        Ok(id) => id,
        Err(Error::MissingSocket) => return true,
        Err(_) => return false,
    };
    let mut show = client(executable, socket, true);
    show.args(["show-options", "-gv", "@tix-terminal-cap"]);
    if !process::run(show, &[], 256)
        .is_ok_and(|data| str::from_utf8(&data).map(str::trim) == Ok(hash))
        || !socket_identity(socket).is_ok_and(|socket| socket == id)
    {
        return false;
    }
    let mut stop = client(executable, socket, true);
    stop.arg("kill-server");
    process::run(stop, &[], 256).is_ok() && remove_stopped_socket(socket, id).is_ok()
}

fn remove_stopped_socket(socket: &Path, expected: Identity) -> Result<()> {
    let deadline = Instant::now() + process::COMMAND_LIMIT;
    loop {
        match socket_identity(socket) {
            Ok(id) if id != expected => return Err(Error::IdentityMismatch),
            Ok(_) => {}
            Err(Error::MissingSocket) => return Ok(()),
            Err(error) => return Err(error),
        }
        match UnixStream::connect(socket) {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                if socket_identity(socket)? != expected {
                    return Err(Error::IdentityMismatch);
                }
                fs::remove_file(socket)?;
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Ok(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => return Err(Error::Ambiguous),
        }
    }
}
