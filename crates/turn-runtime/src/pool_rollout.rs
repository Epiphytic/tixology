//! Private claim-boundary rollout coordination matching `pool_rollout.py`.

use std::{
    collections::HashMap,
    fs::{self, File},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_turn_policy::{execution_brief::is_lower_hex_64, python_json_compact_ascii};

use crate::{
    RuntimeResult, TurnRuntimeError,
    binding::{run_command_with_timeout, tix_binary},
    fs_private::{
        ensure_private_dir, flock_exclusive_timeout, open_private_rw, read_private_json,
        sync_directory, write_private_atomic,
    },
};

pub const RESTART_EXIT_CODE: i32 = 75;
pub const ADMISSION_INTERRUPTED_EXIT_CODE: i32 = 76;
pub const GENERATION_ENV: &str = "TIXOLOGY_POOL_GENERATION";
pub const ADMISSION_PROTOCOL: &str = "managed-claim-admission-v1";
pub const MAX_POOL_RECORD_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RestartMode {
    Drain,
    Immediate,
}

impl RestartMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Drain => "drain",
            Self::Immediate => "immediate",
        }
    }

    pub fn parse(raw: &str) -> RuntimeResult<Self> {
        match raw {
            "drain" => Ok(Self::Drain),
            "immediate" => Ok(Self::Immediate),
            _ => Err(TurnRuntimeError::new(
                "invalid_restart_mode",
                "unknown restart policy",
            )),
        }
    }
}

pub fn is_managed_loop(loop_dir: &Path) -> bool {
    let is_loop = loop_dir.file_name().and_then(|n| n.to_str()) == Some("loop");
    let pool_name = loop_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|n| n.to_str());
    is_loop && matches!(pool_name, Some("build-pool" | "native-pool"))
}

pub fn validate_private_loop(loop_dir: &Path) -> RuntimeResult<()> {
    ensure_private_dir(loop_dir)
}

pub struct PoolLock {
    _file: File,
}

impl PoolLock {
    pub fn acquire(loop_dir: &Path, name: &str) -> RuntimeResult<Self> {
        validate_private_loop(loop_dir)?;
        let path = loop_dir.join(format!(".pool-{name}.lock"));
        let file = open_private_rw(&path)?;
        let timeout = if name == "admission" {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(0)
        };
        flock_exclusive_timeout(&file, timeout)
            .map_err(|_| TurnRuntimeError::new("pool_busy", "pool slot is busy"))?;
        Ok(Self { _file: file })
    }
}

pub fn read_record(loop_dir: &Path, name: &str) -> RuntimeResult<Option<Value>> {
    let path = loop_dir.join(name);
    if !path.exists() {
        return Ok(None);
    }
    let val = read_private_json(&path, MAX_POOL_RECORD_BYTES)?;
    if val.is_null() {
        return Err(TurnRuntimeError::new(
            "invalid_pool_record",
            "invalid pool record",
        ));
    }
    Ok(Some(val))
}

pub fn write_record(loop_dir: &Path, name: &str, value: &Value) -> RuntimeResult<()> {
    let bytes = serde_json::to_vec(value)?;
    write_private_atomic(&loop_dir.join(name), &bytes)
}

pub fn read_taint(loop_dir: &Path) -> RuntimeResult<Option<RestartMode>> {
    let Some(val) = read_record(loop_dir, ".pool-taint")? else {
        return Ok(None);
    };
    let s = val
        .as_str()
        .ok_or_else(|| TurnRuntimeError::new("invalid_pool_taint", "invalid pool taint"))?;
    Ok(Some(RestartMode::parse(s)?))
}

pub fn request_taint(loop_dir: &Path, mode: RestartMode) -> RuntimeResult<()> {
    let _lock = PoolLock::acquire(loop_dir, "admission")?;
    if read_taint(loop_dir)? != Some(RestartMode::Immediate) {
        write_record(loop_dir, ".pool-taint", &json!(mode.as_str()))?;
    }
    Ok(())
}

pub fn is_valid_operation_id(op: &str) -> bool {
    let Some((prefix, hex_part)) = op.split_once('-') else {
        return false;
    };
    !prefix.is_empty()
        && prefix.len() <= 19
        && !prefix.starts_with('0')
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && hex_part.len() == 32
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn retained_binding(loop_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(loop_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if s.starts_with("claim-") && entry.path().join("binding.json").exists() {
            return true;
        }
    }
    false
}

pub fn admission_record(loop_dir: &Path) -> RuntimeResult<Value> {
    let fence = read_record(loop_dir, ".pool-claiming")?;
    let marker = read_record(loop_dir, ".pool-admission-operation")?.ok_or_else(|| {
        TurnRuntimeError::new(
            "no_admission_op",
            "no managed admission operation to reconcile. Preserve the existing marker",
        )
    })?;
    let obj = marker
        .as_object()
        .ok_or_else(|| TurnRuntimeError::new("invalid_admission_op", "invalid admission marker"))?;
    let generation = obj.get("generation").cloned().unwrap_or(Value::Null);
    let count = obj.get("count").cloned().unwrap_or(Value::Null);
    let op = obj.get("operation").and_then(Value::as_str).unwrap_or("");
    let digest_ok = obj.get("scope_digest").is_some_and(Value::is_string);
    if !digest_ok || !is_valid_operation_id(op) || fence != Some(json!([generation, count])) {
        return Err(TurnRuntimeError::new(
            "invalid_admission_op",
            "no managed admission operation to reconcile. Preserve the existing marker",
        ));
    }
    Ok(marker)
}

pub fn auto_recovery_blocked(loop_dir: &Path) -> RuntimeResult<bool> {
    Ok(read_taint(loop_dir)?.is_some()
        || retained_binding(loop_dir)
        || read_record(loop_dir, ".pool-admitted")?.is_some()
        || read_record(loop_dir, ".pool-drained")?.is_some())
}

pub fn scope_digest(scope: &Value) -> RuntimeResult<String> {
    let encoded = python_json_compact_ascii(scope)?;
    Ok(hex::encode(Sha256::digest(encoded.as_bytes())))
}

/// Derive the admission scope from the live scoped signing session, matching
/// Python `codex_release_launch.public_scope`.
pub fn public_scope(
    env_map: &HashMap<String, String>,
    expected_signer: Option<&str>,
) -> RuntimeResult<Value> {
    if env_map
        .get("TIXOLOGY_SESSION_SOCKET")
        .is_none_or(String::is_empty)
        || env_map
            .get("TIXOLOGY_SESSION_CAPABILITY")
            .is_none_or(String::is_empty)
    {
        return Err(TurnRuntimeError::new(
            "no_signing_session",
            "no verified scoped signing session",
        ));
    }
    let binary = tix_binary(env_map)?;
    let mut cmd = Command::new(&binary);
    cmd.args(["pubkey"]).envs(env_map);
    let output = run_command_with_timeout(&mut cmd, None, Duration::from_secs(5))?;
    if !output.status.success() {
        return Err(TurnRuntimeError::new(
            "pubkey_failed",
            "failed to read live session signer",
        ));
    }
    let signer = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !is_lower_hex_64(&signer) || expected_signer.is_some_and(|exp| signer != exp) {
        return Err(TurnRuntimeError::new(
            "signer_mismatch",
            "the scoped signer differs from its enrollment",
        ));
    }
    let origin = env_map
        .get("TIXOLOGY_ORIGIN")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TurnRuntimeError::new("missing_origin", "the scoped session target is unavailable")
        })?;
    let project = env_map
        .get("TIXOLOGY_PROJECT")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TurnRuntimeError::new(
                "missing_project",
                "the scoped session target is unavailable",
            )
        })?;
    let origin_norm = if let Some((scheme, rest)) = origin.split_once("://") {
        if let Some(authority) = rest.strip_suffix('/') {
            if !authority.contains('/') {
                format!("{scheme}://{authority}")
            } else {
                origin.clone()
            }
        } else {
            origin.clone()
        }
    } else {
        origin.clone()
    };
    let workspace = fs::canonicalize(std::env::current_dir()?)?
        .to_string_lossy()
        .into_owned();
    Ok(json!({
        "origin": origin_norm,
        "project": project,
        "signer": signer,
        "workspace": workspace,
    }))
}

pub fn recover_admission(
    loop_dir: &Path,
    env_map: &HashMap<String, String>,
    current_scope: &Value,
    expected_run: Option<&str>,
) -> RuntimeResult<Value> {
    let _sup = PoolLock::acquire(loop_dir, "supervisor")?;
    let _adm = PoolLock::acquire(loop_dir, "admission")?;
    let marker = admission_record(loop_dir)?;
    if retained_binding(loop_dir) {
        return Err(TurnRuntimeError::new(
            "binding_retained",
            "reconcile the claim binding before admission recovery",
        ));
    }
    if let Some(run) = expected_run
        && (auto_recovery_blocked(loop_dir)?
            || marker.get("run").and_then(Value::as_str) != Some(run)
            || marker.get("count").and_then(Value::as_u64) != Some(1))
    {
        return Err(TurnRuntimeError::new(
            "auto_recovery_blocked",
            "automatic admission recovery requires its own first attempt and no taint",
        ));
    }
    if scope_digest(current_scope)?
        != marker
            .get("scope_digest")
            .and_then(Value::as_str)
            .unwrap_or("")
    {
        return Err(TurnRuntimeError::new(
            "scope_mismatch",
            "recovery requires the original signer, project and workspace",
        ));
    }
    let op = marker
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("");
    let binary = tix_binary(env_map)?;
    let route = format!("/tasks/claim-admission/{op}/cancel");
    let mut cmd = Command::new(&binary);
    cmd.args(["request", "POST", &route]).envs(env_map);
    let output = run_command_with_timeout(&mut cmd, None, Duration::from_secs(10))?;
    if !output.status.success() {
        return Err(TurnRuntimeError::new(
            "cancel_failed",
            "admission cancellation request failed",
        ));
    }
    let response: Value = serde_json::from_slice(&output.stdout)?;
    if response != json!({ "operation": op, "outcome": "unassigned" }) {
        return Err(TurnRuntimeError::new(
            "admission_assigned",
            "admission may be assigned. Preserve its marker for claim reconciliation",
        ));
    }
    let receipt_name = format!(".pool-unassigned-{op}");
    write_record(
        loop_dir,
        &receipt_name,
        &json!({ "admission": marker, "response": response }),
    )?;
    let _ = fs::remove_file(loop_dir.join(".pool-claiming"));
    let _ = fs::remove_file(loop_dir.join(".pool-admission-operation"));
    sync_directory(loop_dir)?;
    Ok(response)
}

pub fn pool_status(loop_dir: &Path) -> RuntimeResult<Value> {
    validate_private_loop(loop_dir)?;
    let taint = read_taint(loop_dir)?.map(|m| m.as_str().to_string());
    let claiming = read_record(loop_dir, ".pool-claiming")?;
    let admitted = read_record(loop_dir, ".pool-admitted")?;
    let drained = read_record(loop_dir, ".pool-drained")?;
    let op = read_record(loop_dir, ".pool-admission-operation")?;
    Ok(json!({
        "loop_dir": loop_dir,
        "managed": is_managed_loop(loop_dir),
        "taint": taint,
        "retained_binding": retained_binding(loop_dir),
        "claiming": claiming,
        "admitted": admitted,
        "drained": drained,
        "admission_operation": op,
    }))
}

/// Unused path helper exported for callers locating default loop directories.
pub fn default_pool_lock_path(loop_dir: &Path, name: &str) -> PathBuf {
    loop_dir.join(format!(".pool-{name}.lock"))
}
