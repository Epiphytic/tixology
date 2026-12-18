use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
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

use crate::{
    CommandSpec, Error, Exit, Geometry, MAX_OUTPUT, Observation, Result, State, Status, process,
    running,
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

#[derive(Default)]
struct History {
    bytes: VecDeque<u8>,
    truncated: bool,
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
        let output = Arc::new(Mutex::new(History::default()));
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
        // SAFETY: The master is open and size is initialized for this ioctl.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCSWINSZ, &size) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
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

impl Drop for Pty {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn open(geometry: Geometry) -> Result<(File, File)> {
    let mut master = -1;
    let mut slave = -1;
    let mut size = geometry.winsize();
    // SAFETY: openpty receives writable descriptors and a valid window size.
    let result = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut size,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: openpty returned these two independently owned descriptors.
    let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
    process::cloexec(&master)?;
    process::cloexec(&slave)?;
    Ok((master, slave))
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
            }
            Err(error) if process::would_block(&error) => thread::sleep(Duration::from_millis(5)),
            Err(_) => return,
        }
    }
}
