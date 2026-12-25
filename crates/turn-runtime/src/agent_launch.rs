//! Core host launch primitives matching `integrations/agent-turn/scripts/agent-launch.py`.

use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    os::unix::io::FromRawFd,
    path::PathBuf,
    process::{Command, Stdio},
};

use serde::{Deserialize, Serialize};
use tixology_turn_policy::execution_brief::is_lower_hex_64;

use crate::{
    RuntimeResult, TurnRuntimeError,
    binding::{read_binding, tix_binary, workspace_directory},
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
        cmd.args(args)
            .envs(env_map)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped());
        if let Some(ref d) = cwd {
            cmd.current_dir(d);
        }
        let out = cmd.output()?;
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

/// Wait on an inherited start-gate file descriptor, register the PID with
/// `tix credentials attach`, and execute the host command.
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
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    if let Some(ref d) = cwd {
        attach.current_dir(d);
    }
    let status = attach.status()?;
    if !status.success() {
        return Ok(status.code().unwrap_or(1));
    }

    let mut child = Command::new(&command[0]);
    child.args(&command[1..]).envs(&*env_map);
    let result = child.status()?;
    let code = result.code().unwrap_or(1);
    if code == 0 {
        let _ = require_startup(env_map);
    }
    Ok(code)
}
