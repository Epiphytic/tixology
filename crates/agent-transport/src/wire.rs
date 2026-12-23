use std::{
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::process::CommandExt},
    process::{ChildStdin, ChildStdout, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

use crate::{
    Engine, Error, MAX_PROMPT, Observation, Observer, ProcessIdentity, Result, observer,
    process::{Group, Scope},
};

// A prompt byte can expand into a six-byte JSON escape. Claude echoes the
// complete prompt in its acknowledgement, so the limit applies in both directions.
const MAX_FRAME: usize = MAX_PROMPT * 6 + 4096;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_FRAMES: usize = 4096;
const MAX_CHATGPT_TURN_FRAMES: usize = 16_384;
const EOF_GRACE: Duration = Duration::from_millis(250);

pub(crate) struct Budget {
    pub(crate) deadline: Instant,
    bytes: usize,
    frames: usize,
}

impl Budget {
    pub(crate) fn new(timeout: Duration) -> Self {
        Self {
            deadline: Instant::now() + timeout,
            bytes: MAX_BYTES,
            frames: MAX_FRAMES,
        }
    }

    pub(crate) fn chatgpt_turn(timeout: Duration) -> Self {
        Self {
            frames: MAX_CHATGPT_TURN_FRAMES,
            ..Self::new(timeout)
        }
    }

    fn check(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(Error::Timeout);
        }
        if self.frames == 0 || self.bytes == 0 {
            return Err(Error::Protocol);
        }
        Ok(())
    }
}

pub(crate) struct Wire {
    group: Group,
    input: Option<ChildStdin>,
    output: ChildStdout,
    buffered: Vec<u8>,
    scan_from: usize,
    engine: Engine,
    observer: Option<Observer>,
    ready: bool,
}

impl Wire {
    pub(crate) fn spawn(
        mut command: Command,
        engine: Engine,
        observer: Option<Observer>,
    ) -> Result<Self> {
        let scope = Scope::current()?;
        let mut child = command
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Io)?;
        let input = child.stdin.take().expect("piped native input");
        let output = child.stdout.take().expect("piped native output");
        let wire = Self {
            group: Group::capture(child, scope)?,
            input: Some(input),
            output,
            buffered: Vec::new(),
            scan_from: 0,
            engine,
            observer,
            ready: false,
        };
        nonblocking(wire.input.as_ref().expect("native input at spawn"))?;
        nonblocking(&wire.output)?;
        wire.emit(Observation::Startup);
        Ok(wire)
    }

    fn emit(&self, event: Observation) {
        if let Some(observer) = &self.observer {
            observer.emit(event);
        }
    }

    pub(crate) fn mark_startup_probe(&self) {
        self.emit(Observation::StartupProbe);
    }

    pub(crate) fn mark_ready(&mut self) {
        self.ready = true;
        self.emit(Observation::Lifecycle);
    }

    pub(crate) fn send(&mut self, value: &Value, budget: &Budget) -> Result<()> {
        let mut line = serde_json::to_vec(value).map_err(|_| Error::Protocol)?;
        if line.len() >= MAX_FRAME {
            return Err(Error::Protocol);
        }
        line.push(b'\n');
        let mut next = line.as_slice();
        let input = self.input.as_mut().ok_or(Error::Io)?;
        while !next.is_empty() {
            budget.check()?;
            match input.write(next) {
                Ok(0) => return Err(Error::Io),
                Ok(count) => next = &next[count..],
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    wait_fd(input, libc::POLLOUT, budget.deadline)?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(Error::Io),
            }
        }
        if self.ready && observer::outgoing_prompt(self.engine, value) {
            self.emit(Observation::User);
        }
        Ok(())
    }

    pub(crate) fn read(&mut self, budget: &mut Budget) -> Result<Value> {
        let frame = self.read_frame(budget);
        if let Some(observer) = &self.observer {
            match &frame {
                Ok(value) => observer::observe(self.engine, value, |event| observer.emit(event)),
                Err(_) => observer.emit(Observation::GapOverflow),
            }
        }
        frame
    }

    fn read_frame(&mut self, budget: &mut Budget) -> Result<Value> {
        let mut chunk = [0u8; 8192];
        loop {
            budget.check()?;
            if let Some(offset) = self.buffered[self.scan_from..]
                .iter()
                .position(|&byte| byte == b'\n')
            {
                let end = self.scan_from + offset;
                let used = end + 1;
                if used > MAX_FRAME || used > budget.bytes {
                    return Err(Error::Protocol);
                }
                let value =
                    serde_json::from_slice(&self.buffered[..end]).map_err(|_| Error::Protocol)?;
                self.buffered.drain(..used);
                self.scan_from = 0;
                budget.bytes -= used;
                budget.frames -= 1;
                return Ok(value);
            }
            if self.buffered.len() >= MAX_FRAME || self.buffered.len() >= budget.bytes {
                return Err(Error::Protocol);
            }
            self.scan_from = self.buffered.len();
            match self.output.read(&mut chunk) {
                Ok(0) => return Err(Error::Protocol),
                Ok(count) => self.buffered.extend_from_slice(&chunk[..count]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    wait_fd(&self.output, libc::POLLIN, budget.deadline)?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(Error::Io),
            }
        }
    }

    pub(crate) fn process_identity(&self) -> &ProcessIdentity {
        self.group.identity()
    }

    pub(crate) fn drain(&mut self) -> Result<()> {
        self.input.take();
        let deadline = Instant::now() + EOF_GRACE;
        let mut discarded = [0; 8192];
        let mut lost = !self.buffered.is_empty();
        while Instant::now() < deadline && !self.group.leader_exited()? {
            match self.output.read(&mut discarded) {
                Ok(0) => thread::sleep(Duration::from_millis(5)),
                Ok(_) => lost = true,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        if lost {
            self.emit(Observation::GapOverflow);
        }
        self.emit(Observation::Lifecycle);
        self.observer.take();
        self.group.stop(true)
    }

    pub(crate) fn stop(&mut self) -> Result<()> {
        self.input.take();
        self.emit(Observation::GapOverflow);
        self.emit(Observation::Lifecycle);
        self.observer.take();
        self.group.stop(false)
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn nonblocking(pipe: &impl AsRawFd) -> Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: The pipe is live and only its status flags are changed.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Error::Io);
    }
    Ok(())
}

fn wait_fd(pipe: &impl AsRawFd, interest: libc::c_short, deadline: Instant) -> Result<()> {
    let mut descriptor = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: interest,
        revents: 0,
    };
    loop {
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return Err(Error::Timeout);
        }
        let millis = budget.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
        // SAFETY: Poll receives one initialized writable descriptor.
        let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if result > 0 {
            return Ok(());
        }
        if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(Error::Io);
        }
    }
}
