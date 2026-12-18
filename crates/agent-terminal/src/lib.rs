//! Bounded terminal sessions with independently authenticated lifecycle state.
//!
//! The terminal screen is observational only. Use `inspect` for process exit
//! status. Commands are trusted local executables and startup arguments must
//! contain no secrets. Pass terminal input through `deliver`.

mod direct;
mod process;
mod screen;
mod tmux;

use std::{
    ffi::OsString,
    fmt, io,
    path::{Path, PathBuf},
};

pub enum Backend {
    Tmux { executable: PathBuf },
    Direct,
}

pub struct CommandSpec {
    pub executable: PathBuf,
    pub args: Vec<OsString>,
    pub directory: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Geometry {
    pub columns: u16,
    pub rows: u16,
}

impl Geometry {
    fn checked(self) -> Result<Self> {
        if !(1..=500).contains(&self.columns) || !(1..=500).contains(&self.rows) {
            return Err(Error::InvalidInput("invalid terminal geometry"));
        }
        Ok(self)
    }

    fn winsize(self) -> libc::winsize {
        libc::winsize {
            ws_row: self.rows,
            ws_col: self.columns,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Running,
    Exited(Exit),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    pub state: State,
    pub geometry: Geometry,
}

pub struct Observation {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

impl fmt::Debug for Observation {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Observation")
            .field("length", &self.bytes.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// A resume capability. Persist this only in private storage.
#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub struct Checkpoint(tmux::Saved);

impl fmt::Debug for Checkpoint {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Checkpoint").finish_non_exhaustive()
    }
}

pub struct Session {
    inner: Inner,
}

enum Inner {
    Tmux(tmux::Mux),
    Direct(direct::Pty),
}

pub struct Observer<'a> {
    session: &'a mut Session,
}

impl Observer<'_> {
    /// Read a bounded screen snapshot or direct PTY output history.
    pub fn read(&mut self) -> Result<Observation> {
        match &mut self.session.inner {
            Inner::Tmux(session) => session.observe(),
            Inner::Direct(session) => session.observe(),
        }
    }

    pub fn detach(self) {}
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("terminal operation is unsupported")]
    Unsupported,
    #[error("{0}")]
    InvalidInput(&'static str),
    #[error("terminal process could not start")]
    Startup,
    #[error("could not confirm cleanup after terminal startup in {0}")]
    StartupUncertain(PathBuf),
    #[error("terminal operation exceeded its time limit")]
    Timeout,
    #[error("terminal socket is absent")]
    MissingSocket,
    #[error("terminal socket or state path failed its private ownership check")]
    UnsafePath,
    #[error("terminal identity no longer matches its checkpoint")]
    IdentityMismatch,
    #[error("terminal backend state or operation outcome could not be confirmed")]
    Ambiguous,
    #[error("terminal pane exited: {0:?}")]
    DeadPane(Exit),
    #[error("terminal output limit exceeded")]
    OutputLimit,
    #[error("terminal I/O failed")]
    Io(#[from] io::Error),
}

pub(crate) const MAX_INPUT: usize = 64 * 1024;
pub(crate) const MAX_OUTPUT: usize = 64 * 1024;
pub const MAX_SCREEN_LINES: u32 = 128;

impl Session {
    /// Start a private tmux session or an owned direct PTY.
    ///
    /// The tmux backend creates a private subdirectory under `root`.
    pub fn start(
        backend: Backend,
        root: &Path,
        command: &CommandSpec,
        geometry: Geometry,
    ) -> Result<Self> {
        let geometry = geometry.checked()?;
        process::check_command(command)?;
        let inner = match backend {
            Backend::Tmux { executable } => {
                Inner::Tmux(tmux::Mux::start(&executable, root, command, geometry)?)
            }
            Backend::Direct => Inner::Direct(direct::Pty::start(command, geometry)?),
        };
        Ok(Self { inner })
    }

    /// Reconnect to the authenticated tmux session. Direct PTYs have no resume capability.
    pub fn resume(checkpoint: &Checkpoint) -> Result<Self> {
        Ok(Self {
            inner: Inner::Tmux(tmux::Mux::resume(checkpoint.0.clone())?),
        })
    }

    pub fn inspect(&mut self) -> Result<Status> {
        match &mut self.inner {
            Inner::Tmux(session) => session.inspect(),
            Inner::Direct(session) => session.inspect(),
        }
    }

    /// Paste bounded UTF-8 input without adding a keystroke or newline.
    ///
    /// A timeout or ambiguous error can follow a partial delivery.
    pub fn deliver(&mut self, text: &str) -> Result<()> {
        if text.is_empty()
            || text.len() > MAX_INPUT
            || text.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(Error::InvalidInput("invalid terminal paste"));
        }
        match &mut self.inner {
            Inner::Tmux(session) => session.deliver(text.as_bytes()),
            Inner::Direct(session) => session.deliver(text.as_bytes()),
        }
    }

    pub fn interrupt(&mut self) -> Result<()> {
        match &mut self.inner {
            Inner::Tmux(session) => session.interrupt(),
            Inner::Direct(session) => session.deliver(&[3]),
        }
    }

    pub fn resize(&mut self, geometry: Geometry) -> Result<()> {
        let geometry = geometry.checked()?;
        match &mut self.inner {
            Inner::Tmux(session) => session.resize(geometry),
            Inner::Direct(session) => session.resize(geometry),
        }
    }

    /// Read the latest rendered rows, including scrollback. This raw screen
    /// is sensitive. A remote host must authorize, audit and redact it first.
    pub fn screen(&mut self, lines: u32) -> Result<Observation> {
        if !(1..=MAX_SCREEN_LINES).contains(&lines) {
            return Err(Error::InvalidInput("invalid terminal screen line count"));
        }
        match &mut self.inner {
            Inner::Tmux(session) => session.screen(lines),
            Inner::Direct(session) => session.screen(lines),
        }
    }

    /// Return the private resume capability for a tmux session.
    pub fn checkpoint(&mut self) -> Result<Checkpoint> {
        match &mut self.inner {
            Inner::Tmux(session) => Ok(Checkpoint(session.checkpoint()?)),
            Inner::Direct(_) => Err(Error::Unsupported),
        }
    }

    /// Open a read-only observer. Detaching leaves the terminal running.
    pub fn attach(&mut self) -> Result<Observer<'_>> {
        self.inspect()?;
        Ok(Observer { session: self })
    }

    pub fn stop(&mut self) -> Result<()> {
        match &mut self.inner {
            Inner::Tmux(session) => session.stop(),
            Inner::Direct(session) => session.stop(),
        }
    }
}

pub(crate) fn running(status: Status) -> Result<()> {
    match status.state {
        State::Running => Ok(()),
        State::Exited(exit) => Err(Error::DeadPane(exit)),
    }
}
