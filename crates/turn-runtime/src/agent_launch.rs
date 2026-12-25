//! Core host launch primitives matching `integrations/agent-turn/scripts/agent-launch.py`.

use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    os::unix::{io::FromRawFd, process::CommandExt},
    path::PathBuf,
    process::Command,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tixology_turn_policy::execution_brief::is_lower_hex_64;

use crate::{
    RuntimeResult, TurnRuntimeError,
    binding::{read_binding, run_command_with_timeout, tix_binary, workspace_directory},
    intake::require_startup,
};

pub const START_GATE_FD_ENV: &str = "TIXOLOGY_HOST_START_GATE_FD";
pub const ATTACHED_FD_ENV: &str = "TIXOLOGY_LEASE_ATTACHED_FD";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchOptions {
    pub command: Vec<String>,
    pub expected_signer: Option<String>,
    pub loop_dir: Option<PathBuf>,
    pub max_tickets: Option<u32>,
    pub managed_pool: bool,
    pub require_compaction: bool,
    pub resume_stop_once: bool,
    pub reconcile_stop: bool,
}

/// Verify the active signing session matches the enrolled 64-char hex public key.
pub fn verify_enrolled_signer(
    binary: &str,
    expected: &str,
    env_map: &HashMap<String, String>,
) -> RuntimeResult<()> {
    if !is_lower_hex_64(expected) {
        return Err(TurnRuntimeError::new(
            "invalid_signer",
            "expected signer must be a 64-character lowercase public key",
        ));
    }
    let cwd = workspace_directory(env_map)?;
    let run_check = |args: &[&str]| -> RuntimeResult<String> {
        let mut cmd = Command::new(binary);
        cmd.args(args).envs(env_map);
        if let Some(ref d) = cwd {
            cmd.current_dir(d);
        }
        let out = run_command_with_timeout(&mut cmd, None, Duration::from_secs(5))?;
        if !out.status.success() {
            return Err(TurnRuntimeError::new(
                "signer_unavailable",
                "the session for the enrolled signer is unavailable",
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    run_check(&["session", "check"])?;
    let actual = run_check(&["pubkey"])?;
    if actual != expected {
        return Err(TurnRuntimeError::new(
            "signer_mismatch",
            "signing session differs from the enrolled signer",
        ));
    }
    if let Some(binding_str) = env_map.get("TIXOLOGY_TURN_BINDING") {
        let binding = read_binding(std::path::Path::new(binding_str), false)?;
        run_check(&["read", &binding.ticket])?;
    } else {
        run_check(&["ready"])?;
    }
    Ok(())
}

/// Wait on an inherited start-gate file descriptor, register this PID with
/// `tix credentials attach`, remove `TIXOLOGY_HOST_START_GATE_FD`, and replace
/// this wrapper process with the host command via `exec` (matching Python's `os.execvpe`).
pub fn run_attached_host(
    command: &[String],
    env_map: &mut HashMap<String, String>,
) -> RuntimeResult<i32> {
    if command.is_empty() {
        return Err(TurnRuntimeError::new(
            "empty_command",
            "provide a host command after --",
        ));
    }
    if let Some(gate_str) = env_map.remove(START_GATE_FD_ENV) {
        let fd: i32 = gate_str
            .parse()
            .map_err(|_| TurnRuntimeError::new("invalid_gate_fd", "invalid start gate fd"))?;
        let mut gate = unsafe { File::from_raw_fd(fd) };
        let mut byte = [0u8; 1];
        if gate.read(&mut byte)? != 1 || byte[0] != b'1' {
            return Ok(1);
        }
    }
    let binary = tix_binary(env_map)?;
    let cwd = workspace_directory(env_map)?;
    let mut attach = Command::new(&binary);
    attach
        .args([
            "credentials",
            "attach",
            "--pid",
            &std::process::id().to_string(),
        ])
        .envs(&*env_map)
        .env_remove(START_GATE_FD_ENV);
    if let Some(ref d) = cwd {
        attach.current_dir(d);
    }
    let attach_out = run_command_with_timeout(&mut attach, None, Duration::from_secs(10))?;
    if !attach_out.status.success() {
        if !attach_out.stderr.is_empty() {
            eprint!("{}", String::from_utf8_lossy(&attach_out.stderr));
        }
        return Ok(attach_out.status.code().unwrap_or(1));
    }

    // exec preserves this PID so signals and termination reach the host directly.
    let err = Command::new(&command[0])
        .args(&command[1..])
        .envs(&*env_map)
        .env_remove(START_GATE_FD_ENV)
        .exec();
    // Only reached if exec failed; propagate the OS error cleanly.
    Err(TurnRuntimeError::new(
        "exec_failed",
        format!("failed to exec host '{}': {err}", command[0]),
    ))
}

/// Validate that the required startup hook ran after a supervised host exits cleanly.
pub fn verify_host_startup(env_map: &HashMap<String, String>) -> RuntimeResult<()> {
    require_startup(env_map)
}
