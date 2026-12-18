use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Write},
    num::NonZeroU16,
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::FromRawFd;

use crate::{
    CommandSpec, Error, Exit, Geometry, MAX_OUTPUT, Observation, Result, State, Status, process,
    running, screen::RecentRows,
};

pub(crate) struct Pty {
    master: Option<File>,
    child: Option<Child>,
    geometry: Geometry,
    exit: Option<Exit>,
    output: Arc<Mutex<History>>,
    reader: Option<JoinHandle<()>>,
    stop_reader: Arc<AtomicBool>,
}

struct History {
    bytes: VecDeque<u8>,
    truncated: bool,
    display: vt100::Parser<DiscardedHistory>,
}

impl History {
    fn new(geometry: Geometry) -> Self {
        let (rows, columns) = dimensions(geometry);
        Self {
            bytes: VecDeque::new(),
            truncated: false,
            display: vt100::Parser::new_with_callbacks(
                rows,
                columns,
                crate::MAX_SCREEN_LINES as usize,
                DiscardedHistory::default(),
            ),
        }
    }
}

#[derive(Default)]
struct DiscardedHistory(bool);

impl vt100::Callbacks for DiscardedHistory {
    fn on_scroll(&mut self, _: vt100::capture::RowContents<'_>, _: bool) {
        self.0 = true;
    }
}

fn dimensions(geometry: Geometry) -> (NonZeroU16, NonZeroU16) {
    (
        NonZeroU16::new(geometry.rows).expect("validated terminal rows"),
        NonZeroU16::new(geometry.columns).expect("validated terminal columns"),
    )
}

impl Pty {
    pub(crate) fn start(spec: &CommandSpec, geometry: Geometry) -> Result<Self> {
        let (master, slave) = open(geometry)?;
        let reader_fd = master.try_clone()?;
        process::nonblocking(&master)?;
        let mut command = Command::new(&spec.executable);
        process::environment(&mut command);
        command
            .args(&spec.args)
            .current_dir(&spec.directory)
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        // SAFETY: Only async-signal-safe calls run between fork and exec.
        unsafe {
            command.pre_exec(|| {
                let request = libc::TIOCSCTTY;
                #[cfg(target_os = "macos")]
                let request = libc::c_ulong::from(request);
                if libc::setsid() < 0 || libc::ioctl(libc::STDIN_FILENO, request, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().map_err(|_| Error::Startup)?;
        drop(command);
        let output = Arc::new(Mutex::new(History::new(geometry)));
        let stop_reader = Arc::new(AtomicBool::new(false));
        let reader = {
            let output = Arc::clone(&output);
            let stop = Arc::clone(&stop_reader);
            match thread::Builder::new()
                .name("terminal-reader".into())
                .spawn(move || read_output(reader_fd, &output, &stop))
            {
                Ok(reader) => reader,
                Err(error) => {
                    process::signal_group(&child, libc::SIGKILL);
                    let _ = process::reap(child);
                    return Err(error.into());
                }
            }
        };
        Ok(Self {
            master: Some(master),
            child: Some(child),
            geometry,
            exit: None,
            output,
            reader: Some(reader),
            stop_reader,
        })
    }

    pub(crate) fn inspect(&mut self) -> Result<Status> {
        if self.exit.is_none()
            && let Some(child) = &self.child
        {
            self.exit = peek_exit(child)?;
        }
        if self.child.is_none() && self.exit.is_none() {
            return Err(Error::Ambiguous);
        }
        Ok(Status {
            state: self.exit.map_or(State::Running, State::Exited),
            geometry: self.geometry,
        })
    }

    pub(crate) fn deliver(&mut self, mut input: &[u8]) -> Result<()> {
        running(self.inspect()?)?;
        let file = self.master.as_mut().ok_or(Error::Ambiguous)?;
        let until = Instant::now() + process::COMMAND_LIMIT;
        while !input.is_empty() && Instant::now() < until {
            match file.write(input) {
                Ok(0) => return Err(Error::Ambiguous),
                Ok(written) => input = &input[written..],
                Err(error) if process::would_block(&error) => {
                    thread::sleep(Duration::from_millis(2))
                }
                Err(_) => return Err(Error::Ambiguous),
            }
        }
        if input.is_empty() {
            Ok(())
        } else {
            Err(Error::Timeout)
        }
    }

    pub(crate) fn resize(&mut self, geometry: Geometry) -> Result<()> {
        running(self.inspect()?)?;
        let file = self.master.as_ref().ok_or(Error::Ambiguous)?;
        let size = geometry.winsize();
        let mut output = self.output.lock().map_err(|_| Error::Ambiguous)?;
        // SAFETY: The master is open and size is initialized for this ioctl.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCSWINSZ, &size) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let (rows, columns) = dimensions(geometry);
        output.display.set_size(rows, columns);
        self.geometry = geometry;
        Ok(())
    }

    pub(crate) fn observe(&self) -> Result<Observation> {
        let output = self.output.lock().map_err(|_| Error::Ambiguous)?;
        Ok(Observation {
            bytes: output.bytes.iter().copied().collect(),
            truncated: output.truncated,
        })
    }

    pub(crate) fn screen(&mut self, lines: u32) -> Result<Observation> {
        running(self.inspect()?)?;
        let mut history = self.output.lock().map_err(|_| Error::Ambiguous)?;
        let mut omit = history.display.callbacks().0;
        let screen = history.display.screen_mut();
        let (height, width) = screen.size();
        let mut offset = screen.scrollback_len();
        let mut recent = RecentRows::new(lines, false);
        while offset > 0 {
            screen.set_scrollback(offset);
            let rows = offset.min(usize::from(height.get()));
            capture_rows(screen, width.get(), rows, &mut omit, &mut recent);
            offset -= rows;
        }
        screen.set_scrollback(0);
        capture_rows(
            screen,
            width.get(),
            usize::from(height.get()),
            &mut omit,
            &mut recent,
        );
        Ok(recent.finish())
    }

    pub(crate) fn stop(&mut self) -> Result<()> {
        if let Some(child) = self.child.take() {
            process::signal_group(&child, libc::SIGTERM);
            self.master.take();
            // Keep the group leader unreaped until its group receives SIGKILL.
            thread::sleep(Duration::from_millis(100));
            process::signal_group(&child, libc::SIGKILL);
            self.exit = process::reap(child).map(exit);
        }
        self.master.take();
        self.stop_reader.store(true, Ordering::Release);
        if let Some(reader) = self.reader.take() {
            reader.join().map_err(|_| Error::Ambiguous)?;
        }
        if self.exit.is_some() {
            Ok(())
        } else {
            Err(Error::Timeout)
        }
    }
}

fn capture_rows(
    screen: &vt100::Screen,
    columns: u16,
    height: usize,
    omit: &mut bool,
    recent: &mut RecentRows,
) {
    for (index, row) in screen.rows(0, columns).take(height).enumerate() {
        let wraps = screen.row_wrapped(index as u16);
        if *omit || wraps {
            // Rendered row strings can trim padding. Do not reconstruct an
            // allowlist candidate from such fragments, even across pages.
            recent.omit_line();
        } else {
            recent.push(row.as_bytes());
        }
        *omit = wraps;
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const PTY_FLAGS: libc::c_int = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;

fn open(geometry: Geometry) -> Result<(File, File)> {
    let (master, slave) = open_pair()?;
    let size = geometry.winsize();
    // SAFETY: The slave descriptor is live and size points to an initialized winsize.
    if unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &size) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok((master, slave))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_pair() -> Result<(File, File)> {
    #[cfg(target_os = "linux")]
    // SAFETY: posix_openpt takes only the open flags.
    let master = unsafe { take_descriptor(libc::posix_openpt(PTY_FLAGS)) }?;
    #[cfg(target_os = "macos")]
    // SAFETY: This static C string names the Darwin PTY allocator.
    let master = unsafe { take_descriptor(libc::open(c"/dev/ptmx".as_ptr(), PTY_FLAGS)) }?;

    let fd = master.as_raw_fd();
    // SAFETY: fd is an owned, live PTY master throughout these calls.
    if unsafe { libc::grantpt(fd) != 0 || libc::unlockpt(fd) != 0 } {
        return Err(io::Error::last_os_error().into());
    }
    let slave = open_peer(fd)?;
    Ok((master, slave))
}

#[cfg(target_os = "linux")]
fn open_peer(master: libc::c_int) -> Result<File> {
    // SAFETY: master is live and TIOCGPTPEER takes open flags. Linux 4.13
    // added this ioctl. Propagate failure rather than opening an inheritable fd.
    unsafe { take_descriptor(libc::ioctl(master, libc::TIOCGPTPEER, PTY_FLAGS)) }
}

#[cfg(target_os = "macos")]
fn open_peer(master: libc::c_int) -> Result<File> {
    // Darwin sys/ttycom.h encodes TIOCPTYGNAME as _IOC(IOC_OUT, 't', 83, 128).
    const TIOCPTYGNAME: libc::c_ulong = 0x4080_7453;
    let mut name = [0_u8; 128];
    // SAFETY: master is live and name is the required writable 128-byte buffer.
    if unsafe { libc::ioctl(master, TIOCPTYGNAME, name.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let name = std::ffi::CStr::from_bytes_until_nul(&name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid PTY peer path"))?;
    // SAFETY: name is the NUL-terminated path returned by the kernel. The
    // master remains open, reserving this slave until after the open.
    unsafe { take_descriptor(libc::open(name.as_ptr(), PTY_FLAGS | libc::O_NOFOLLOW)) }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn open_pair() -> Result<(File, File)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic PTY peer open unavailable",
    )
    .into())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
// A nonnegative fd must be newly owned by this call.
unsafe fn take_descriptor(fd: libc::c_int) -> Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: Each caller passes a fresh descriptor from open or TIOCGPTPEER.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn exit(status: ExitStatus) -> Exit {
    if let Some(code) = status.code() {
        Exit::Code(code)
    } else {
        status.signal().map_or(Exit::Unknown, Exit::Signal)
    }
}

fn peek_exit(child: &Child) -> Result<Option<Exit>> {
    // Observe the exit without freeing the leader PID. That keeps its process
    // group reserved until stop has signalled the remaining group members.
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: The child is ours and info points to writable siginfo storage.
    if unsafe {
        libc::waitid(
            libc::P_PID,
            child.id() as _,
            info.as_mut_ptr(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: Successful waitid initialized the fields for the reported exit.
    let info = unsafe { info.assume_init() };
    if unsafe { info.si_pid() } == 0 {
        return Ok(None);
    }
    Ok(Some(match info.si_code {
        libc::CLD_EXITED => Exit::Code(unsafe { info.si_status() }),
        libc::CLD_KILLED | libc::CLD_DUMPED => Exit::Signal(unsafe { info.si_status() }),
        _ => Exit::Unknown,
    }))
}

fn read_output(mut file: File, output: &Mutex<History>, stop: &AtomicBool) {
    let mut chunk = [0; 8192];
    while !stop.load(Ordering::Acquire) {
        match file.read(&mut chunk) {
            Ok(0) => return,
            Ok(count) => {
                let Ok(mut history) = output.lock() else {
                    return;
                };
                let excess = (history.bytes.len() + count).saturating_sub(MAX_OUTPUT);
                if excess > 0 {
                    history.truncated = true;
                    history.bytes.drain(..excess);
                }
                history.bytes.extend(&chunk[..count]);
                history.display.process(&chunk[..count]);
            }
            Err(error) if process::would_block(&error) => thread::sleep(Duration::from_millis(5)),
            Err(_) => return,
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn pty_pair_is_close_on_exec_as_soon_as_it_is_opened() {
        let (master, slave) = open_pair().unwrap();
        for terminal in [master, slave] {
            // SAFETY: The terminal owns this descriptor throughout the call.
            let flags = unsafe { libc::fcntl(terminal.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0);
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
    }
}
