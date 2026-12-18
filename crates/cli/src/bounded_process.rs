use std::{
    io::Read,
    os::unix::process::CommandExt,
    process::{Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use crate::Result;

pub(crate) fn process_output(
    command: &mut Command,
    limit: usize,
    deadline: Instant,
) -> Result<(ExitStatus, Vec<u8>)> {
    process_output_input(command, Stdio::null(), limit, deadline)
}

pub(crate) fn process_output_input(
    command: &mut Command,
    stdin: Stdio,
    limit: usize,
    deadline: Instant,
) -> Result<(ExitStatus, Vec<u8>)> {
    if Instant::now() >= deadline {
        return Err("integration verifier deadline exceeded".into());
    }
    let mut child = command
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let result = (|| -> Result<_> {
        let stdout = child
            .stdout
            .take()
            .ok_or("missing integration verifier output pipe")?;
        let (sender, receiver) = mpsc::sync_channel(1);
        thread::Builder::new().spawn(move || {
            let mut bytes = Vec::new();
            let read = stdout.take(limit as u64 + 1).read_to_end(&mut bytes);
            let _ = sender.send(read.map(|_| bytes));
        })?;
        let bytes = receiver
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| "integration verifier deadline exceeded or output unavailable")??;
        if bytes.len() > limit {
            return Err("integration verifier output exceeds its byte limit".into());
        }
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok((status, bytes));
            }
            if Instant::now() >= deadline {
                return Err("integration verifier deadline exceeded".into());
            }
            thread::sleep(Duration::from_millis(2));
        }
    })();
    if result.is_err() {
        if let Ok(group) = i32::try_from(child.id()) {
            // The process group was created above for this child and its helpers.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
