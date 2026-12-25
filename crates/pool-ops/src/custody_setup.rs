//! Monitor enrollment and phase setup matching
//! `deploy/native-pool/enroll-monitor.py` and `setup-phase.py`.

use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use serde_json::{Value, json};
use tempfile::NamedTempFile;

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{flock_blocking, is_sha256_hex, run_with_deadline},
};

pub const MONITOR_SCOPE: &str = "/task/native-build-pool/";

/// Enroll the coordinator-designated monitor principal in
/// `approved-external-proposers.json` under an exclusive advisory lock.
pub fn enroll_monitor(role_directory: &Path, principal: &str) -> PoolResult<()> {
    if !is_sha256_hex(principal) {
        return Err(PoolOpsError::new(
            "invalid_input",
            "the monitor principal must be a 64-digit lowercase hex public key",
        ));
    }
    let config = role_directory.join("approved-external-proposers.json");
    let entry = json!({
        "coordinator_authorized": true,
        "principal": principal,
        "scope": MONITOR_SCOPE,
    });
    let _lock = flock_blocking(&role_directory.join("approved-external-proposers.lock"))?;
    let mut entries: Vec<Value> = match fs::read_to_string(&config) {
        Ok(raw) => {
            let parsed: Value = serde_json::from_str(&raw).map_err(|_| {
                PoolOpsError::new("invalid_input", "invalid reviewer configuration")
            })?;
            let arr = parsed.as_array().ok_or_else(|| {
                PoolOpsError::new("invalid_input", "invalid reviewer configuration")
            })?;
            if !arr.iter().all(Value::is_object) {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "invalid reviewer configuration",
                ));
            }
            arr.clone()
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => return Err(err.into()),
    };
    if entries.contains(&entry) {
        return Ok(());
    }
    entries.push(entry);
    let mut formatted = serde_json::to_string_pretty(&entries)?;
    formatted.push('\n');
    let mut tmp = NamedTempFile::new_in(role_directory)?;
    tmp.as_file_mut().write_all(formatted.as_bytes())?;
    tmp.as_file_mut().flush()?;
    tmp.persist(&config)
        .map_err(|_| PoolOpsError::new("io_error", "atomic rename failed"))?;
    Ok(())
}

/// Apply the reviewer intake patch bytes on a staged copy of `listener_source`,
/// enroll `monitor_principal`, and atomically install `review_root/listener.py`.
pub fn setup_phase_with_patch_bytes(
    review_root: &Path,
    listener_source: &Path,
    monitor_principal: &str,
    patch_bytes: &[u8],
) -> PoolResult<()> {
    let proposer = review_root.join("repository-proposer");
    let raw_proposer = fs::read_to_string(&proposer).map_err(|_| {
        PoolOpsError::new(
            "invalid_input",
            format!(
                "Cannot read the reviewer configuration at {}",
                proposer.display()
            ),
        )
    })?;
    let principal = raw_proposer.trim();
    if !is_sha256_hex(principal) {
        return Err(PoolOpsError::new(
            "invalid_input",
            format!(
                "Invalid repository proposer public key in {}",
                proposer.display()
            ),
        ));
    }

    let tmp_dir = tempfile::Builder::new().tempdir_in(review_root)?;
    let staged_listener = tmp_dir.path().join("listener.py");
    fs::copy(listener_source, &staged_listener)?;
    fs::set_permissions(&staged_listener, fs::Permissions::from_mode(0o600))?;
    let staged_patch = tmp_dir.path().join("reviewer-intake.patch");
    fs::write(&staged_patch, patch_bytes)?;
    fs::set_permissions(&staged_patch, fs::Permissions::from_mode(0o600))?;

    let patch_str = staged_patch.to_string_lossy().into_owned();
    let base_args = vec![
        "-f".to_owned(),
        "-F".to_owned(),
        "0".to_owned(),
        "-p1".to_owned(),
        "-i".to_owned(),
        patch_str,
    ];
    let mut rev_args = base_args.clone();
    rev_args.push("-R".to_owned());
    rev_args.push("--dry-run".to_owned());
    let reverse_check = run_with_deadline(
        "patch",
        &rev_args,
        Some(tmp_dir.path()),
        Duration::from_secs(30),
    )?;
    if reverse_check.timed_out || reverse_check.status != 0 {
        let applied = run_with_deadline(
            "patch",
            &base_args,
            Some(tmp_dir.path()),
            Duration::from_secs(30),
        )?;
        if applied.timed_out || applied.status != 0 {
            let stderr = String::from_utf8_lossy(&applied.stderr).trim().to_owned();
            let detail = if !stderr.is_empty() {
                stderr
            } else {
                String::from_utf8_lossy(&applied.stdout).trim().to_owned()
            };
            let msg = if detail.is_empty() {
                "failed to apply reviewer intake patch".to_owned()
            } else {
                format!("failed to apply reviewer intake patch: {detail}")
            };
            return Err(PoolOpsError::new("subprocess_failed", msg));
        }
    }

    let role = review_root.join("tix");
    if !role.exists() {
        fs::create_dir(&role)?;
        fs::set_permissions(&role, fs::Permissions::from_mode(0o700))?;
    }
    enroll_monitor(&role, monitor_principal)?;
    fs::rename(&staged_listener, review_root.join("listener.py"))?;
    Ok(())
}

/// Apply the reviewer intake patch on a staged copy of `listener_source`,
/// enroll `monitor_principal`, and atomically install `review_root/listener.py`.
pub fn setup_phase(
    review_root: &Path,
    listener_source: &Path,
    monitor_principal: &str,
    patch_path: &Path,
) -> PoolResult<()> {
    let abs_patch = if patch_path.is_absolute() {
        patch_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(patch_path)
    };
    let patch_bytes = fs::read(&abs_patch).map_err(|e| {
        PoolOpsError::new(
            "invalid_input",
            format!("cannot read patch {}: {e}", abs_patch.display()),
        )
    })?;
    setup_phase_with_patch_bytes(
        review_root,
        listener_source,
        monitor_principal,
        &patch_bytes,
    )
}
