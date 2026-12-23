use std::{
    io,
    process::Child,
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

const REAP_LIMIT: Duration = Duration::from_millis(1500);
const TERM_GRACE: Duration = Duration::from_millis(150);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Durable identity of one local native process group. Keep this with the
/// supervisor's private recovery state. Deserialization conveys no ownership
/// and does not authorize signals.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    schema: u8,
    scope: Scope,
    leader: u32,
    birth: Birth,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    boot: String,
    pid_namespace: Option<(u64, u64)>,
    uid: u32,
}

/// Kernel scope saved before launching a process from a single-host state directory.
#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub struct ProcessBootScope(Scope);

impl ProcessBootScope {
    /// Record the current host boot, effective UID, and PID namespace kind.
    pub fn capture() -> Result<Self> {
        Ok(Self(Scope::current()?))
    }

    /// Check whether the recorded single-host context has rebooted.
    pub fn confirms_reboot(&self) -> Result<bool> {
        Ok(self.0.confirms_reboot(&Scope::current()?))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Birth {
    seconds_or_ticks: u64,
    micros: u64,
}

struct Process {
    birth: Birth,
    parent: u32,
    group: u32,
}

impl ProcessIdentity {
    /// Record the kernel identity of an owned child started as its group leader.
    pub fn capture_child(child: &Child) -> Result<Self> {
        let scope = Scope::current()?;
        let leader = child.id();
        let entry = process(group_id(leader)?, scope.uid)?.ok_or(Error::IdentityMismatch)?;
        if entry.parent != std::process::id() || entry.group != leader {
            return Err(Error::IdentityMismatch);
        }
        Ok(Self {
            schema: 1,
            scope,
            leader,
            birth: entry.birth,
        })
    }

    /// The process group leader observed at native launch.
    pub fn leader_pid(&self) -> u32 {
        self.leader
    }

    /// Check a listener-owned identity after restart. A changed host boot
    /// proves that a prior process exited when the PID namespace type and UID match.
    pub fn verify_stopped_after_restart(&self) -> Result<bool> {
        let current = Scope::current()?;
        if self.schema != 1 || self.birth.seconds_or_ticks == 0 || self.scope.uid != current.uid {
            return Err(Error::IdentityMismatch);
        }
        if self.scope.confirms_reboot(&current) {
            return Ok(true);
        }
        self.verify_stopped()
    }

    /// Test whether the recorded group is absent in the same kernel scope.
    /// A surviving orphan group holds recovery even when its leader is gone.
    /// An error is ambiguous and provides no evidence of shutdown.
    pub fn verify_stopped(&self) -> Result<bool> {
        if self.schema != 1 || self.scope != Scope::current()? || self.birth.seconds_or_ticks == 0 {
            return Err(Error::IdentityMismatch);
        }
        let leader = group_id(self.leader)?;
        if group_absent(leader)? {
            return Ok(true);
        }
        if let Some(process) = process(leader, self.scope.uid)?
            && (process.birth != self.birth || process.group != self.leader)
        {
            return Err(Error::IdentityMismatch);
        }
        Ok(false)
    }
}

pub(crate) struct Group {
    child: Child,
    identity: ProcessIdentity,
    reaped: bool,
    stopped: bool,
}

impl Group {
    pub(crate) fn capture(mut child: Child, scope: Scope) -> Result<Self> {
        let leader = child.id();
        let pid = group_id(leader)?;
        let observed = process(pid, scope.uid).and_then(|info| info.ok_or(Error::IdentityMismatch));
        let process = match observed {
            Ok(process) if process.group == leader && process.parent == std::process::id() => {
                process
            }
            _ => {
                // The spawn handle provides a short-lived ownership fence
                // even when the durable fingerprint could not be read.
                if child_exited(pid).is_ok() {
                    // SAFETY: pid is our waitable child. Check its group before signalling.
                    if unsafe { libc::getpgid(pid) } == pid {
                        let _ = signal_group(pid, libc::SIGKILL);
                    }
                    let _ = reap(&mut child, Instant::now() + REAP_LIMIT);
                }
                return Err(observed.err().unwrap_or(Error::IdentityMismatch));
            }
        };
        Ok(Self {
            child,
            identity: ProcessIdentity {
                schema: 1,
                scope,
                leader,
                birth: process.birth,
            },
            reaped: false,
            stopped: false,
        })
    }

    pub(crate) fn identity(&self) -> &ProcessIdentity {
        &self.identity
    }

    pub(crate) fn leader_exited(&self) -> Result<bool> {
        child_exited(group_id(self.identity.leader)?)
    }

    pub(crate) fn stop(&mut self, graceful: bool) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        if !self.reaped {
            if graceful {
                self.signal(libc::SIGTERM)?;
                thread::sleep(TERM_GRACE);
            }
            self.signal(libc::SIGKILL)?;
            reap(&mut self.child, Instant::now() + REAP_LIMIT)?;
            self.reaped = true;
        }
        let deadline = Instant::now() + REAP_LIMIT;
        while !self.identity.verify_stopped()? {
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            thread::sleep(POLL_INTERVAL);
        }
        self.stopped = true;
        Ok(())
    }

    fn signal(&self, signal: libc::c_int) -> Result<()> {
        let pid = group_id(self.identity.leader)?;
        // Inspect without reaping. Keeping the direct child waitable prevents
        // reuse of its PID while the authenticated group receives a signal.
        if !child_exited(pid)? {
            let info = process(pid, self.identity.scope.uid)?;
            match info {
                Some(info)
                    if info.birth == self.identity.birth
                        && info.group == self.identity.leader
                        && info.parent == std::process::id() => {}
                // The direct child may exit after waitid but before the
                // process-information read. The unreaped exit still pins its PID.
                _ if child_exited(pid)? => {}
                _ => return Err(Error::IdentityMismatch),
            }
        }
        match signal_group(pid, signal) {
            Ok(()) => Ok(()),
            // macOS can deny signalling a group containing only the exited
            // leader. Reap and independently require group absence before success.
            Err(error) if error.raw_os_error() == Some(libc::EPERM) && child_exited(pid)? => Ok(()),
            Err(_) => Err(Error::Io),
        }
    }
}

fn reap(child: &mut Child, deadline: Instant) -> Result<()> {
    loop {
        if child.try_wait().map_err(|_| Error::Io)?.is_some() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn child_exited(pid: libc::pid_t) -> Result<bool> {
    loop {
        // SAFETY: waitid initializes siginfo for this owned child and
        // WNOWAIT leaves a completed child unreaped.
        let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut status,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == 0 {
            // SAFETY: The zeroed status is live, and waitid supplies si_pid on exit.
            return Ok(unsafe { status.si_pid() } != 0);
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::ECHILD) => return Err(Error::IdentityMismatch),
            _ => return Err(Error::Io),
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn child_exited(_: libc::pid_t) -> Result<bool> {
    Err(Error::Unsupported)
}

fn signal_group(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: The caller fenced the still waitable group's original leader.
    if unsafe { libc::killpg(pid, signal) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

fn group_absent(pid: libc::pid_t) -> Result<bool> {
    // SAFETY: Signal zero checks for group membership without delivering a signal.
    if unsafe { libc::killpg(pid, 0) } == 0 {
        return Ok(false);
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => Ok(true),
        Some(libc::EPERM) => Ok(false),
        _ => Err(Error::Io),
    }
}

fn group_id(pid: u32) -> Result<libc::pid_t> {
    libc::pid_t::try_from(pid)
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or(Error::IdentityMismatch)
}

impl Scope {
    fn confirms_reboot(&self, current: &Self) -> bool {
        valid_boot_id(&self.boot)
            && valid_boot_id(&current.boot)
            && !self.boot.eq_ignore_ascii_case(&current.boot)
            && self.uid == current.uid
            && self.pid_namespace.is_some() == current.pid_namespace.is_some()
    }

    pub(crate) fn current() -> Result<Self> {
        let (boot, pid_namespace) = kernel_scope()?;
        // SAFETY: geteuid has no arguments or memory preconditions.
        let uid = unsafe { libc::geteuid() };
        Ok(Self {
            boot,
            pid_namespace,
            uid,
        })
    }
}

fn valid_boot_id(boot: &str) -> bool {
    boot.len() == 36
        && boot.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

type KernelScope = (String, Option<(u64, u64)>);

#[cfg(target_os = "linux")]
fn kernel_scope() -> Result<KernelScope> {
    use std::{fs, os::unix::fs::MetadataExt};
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| Error::Io)?;
    let namespace = fs::metadata("/proc/self/ns/pid").map_err(|_| Error::Io)?;
    Ok((
        boot.trim().to_owned(),
        Some((namespace.dev(), namespace.ino())),
    ))
}

#[cfg(target_os = "macos")]
fn kernel_scope() -> Result<KernelScope> {
    let mut bytes = [0u8; 64];
    let mut len = bytes.len();
    // SAFETY: sysctl receives the length and address of writable storage.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 || !(2..=bytes.len()).contains(&len) || bytes[len - 1] != 0 {
        return Err(Error::Io);
    }
    let boot = std::str::from_utf8(&bytes[..len - 1]).map_err(|_| Error::Io)?;
    Ok((boot.to_owned(), None))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn kernel_scope() -> Result<KernelScope> {
    Err(Error::Unsupported)
}

#[cfg(target_os = "linux")]
fn process(pid: libc::pid_t, uid: u32) -> Result<Option<Process>> {
    use std::{fs::File, io::Read, os::unix::fs::MetadataExt};
    let file = match File::open(format!("/proc/{pid}/stat")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Io),
    };
    if file.metadata().map_err(|_| Error::Io)?.uid() != uid {
        return Err(Error::IdentityMismatch);
    }
    let mut record = Vec::new();
    match file.take(4097).read_to_end(&mut record) {
        Ok(0) => return Ok(None),
        Ok(count) if count <= 4096 => {}
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
        _ => return Err(Error::Io),
    }
    // /proc encloses the process name in parentheses and it may contain ')'.
    let end = record
        .iter()
        .rposition(|&byte| byte == b')')
        .ok_or(Error::IdentityMismatch)?;
    let fields = std::str::from_utf8(&record[end + 1..]).map_err(|_| Error::IdentityMismatch)?;
    let mut fields = fields.split_ascii_whitespace().skip(1);
    let mut integer = || {
        fields
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or(Error::IdentityMismatch)
    };
    let parent = integer()?;
    let group = integer()?;
    let ticks = fields
        .nth(16)
        .and_then(|value| value.parse().ok())
        .ok_or(Error::IdentityMismatch)?;
    Ok(Some(Process {
        birth: Birth {
            seconds_or_ticks: ticks,
            micros: 0,
        },
        parent,
        group,
    }))
}

#[cfg(target_os = "macos")]
fn process(pid: libc::pid_t, uid: u32) -> Result<Option<Process>> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: The initialized size describes the writable allocation.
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
            Err(Error::Io)
        };
    }
    // SAFETY: The kernel wrote the full structure.
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != pid as u32 || info.pbi_uid != uid || info.pbi_start_tvsec == 0 {
        return Err(Error::IdentityMismatch);
    }
    Ok(Some(Process {
        birth: Birth {
            seconds_or_ticks: info.pbi_start_tvsec,
            micros: info.pbi_start_tvusec,
        },
        parent: info.pbi_ppid,
        group: info.pbi_pgid,
    }))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process(_: libc::pid_t, _: u32) -> Result<Option<Process>> {
    Err(Error::Unsupported)
}
