//! Subscription pilot placement composition, isolated runner argv,
//! error classification, and slot lock offset derivation.
//! Mirrors `.devcontainer/tix-worker/subscription.py` and reuses
//! `tixology_config_core::placement::admit_local_placement`.

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_config_core::placement::{
    LocalPlacementClaim, LocalPlacementPolicy, PlacementDecision, admit_local_placement,
};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

use crate::{config::DevcontainerResolvedConfig, launch::validate_image_id};

pub const ALLOWED_PUBLIC_REASONS: &[&str] = &[
    "claim_recheck_failed",
    "turn_failed",
    "native_probe_failed",
    "unexpected_model",
    "unsupported_provider",
    "ssh_unavailable",
    "worker_failed",
    "receipt_invalid",
    "task is in use",
    "login_required",
    "timeout",
    "invalid_key",
    "billing",
    "missing_model",
    "rate_limit",
    "unclassified",
    "unexpected_response",
    "invalid_helper",
    "unsupported_mode",
    "stale",
    "helper_timeout",
    "helper_failed",
    "helper_interrupted",
];

pub fn admit_subscription_placement(
    policy: &LocalPlacementPolicy,
    claim: &LocalPlacementClaim,
    now: i64,
    active: i64,
) -> Result<PlacementDecision, PluginError> {
    admit_local_placement(policy, claim, now, active).map_err(PluginError::from)
}

pub fn build_isolated_runner_argv(
    image_id: &str,
    cfg: &DevcontainerResolvedConfig,
    rust_mode: bool,
) -> Result<Vec<String>, PluginError> {
    validate_image_id(image_id)?;
    let mut flags = vec![
        "podman".to_owned(),
        "run".to_owned(),
        "--rm".to_owned(),
        "--pull=never".to_owned(),
        "--network=none".to_owned(),
        "--read-only".to_owned(),
        "--user=ubuntu".to_owned(),
        "--cap-drop=all".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
    ];
    if let Some(mem) = &cfg.memory {
        flags.push(format!("--memory={mem}"));
    }
    if let Some(cpus) = cfg.cpus {
        let formatted = if cpus.fract() == 0.0 {
            format!("{}", cpus as u64)
        } else {
            format!("{cpus}")
        };
        flags.push(format!("--cpus={formatted}"));
    }
    if let Some(pids) = cfg.pids_limit {
        flags.push(format!("--pids-limit={pids}"));
    }
    flags.push("--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=256m".to_owned());
    flags.push("--workdir=/tmp".to_owned());
    if rust_mode {
        flags.extend([
            "--tmpfs=/work:rw,nosuid,nodev,exec,size=128m,mode=1777".to_owned(),
            "-i".to_owned(),
            "--entrypoint=/bin/sh".to_owned(),
            image_id.to_owned(),
            "-ec".to_owned(),
            "tar -xf - && rustc --test --edition=2024 module.rs -o /work/tests && /work/tests --color never > results && grep -Eq '^test result: ok[.] [1-9][0-9]* passed; 0 failed;' results".to_owned(),
        ]);
    } else {
        flags.extend([
            "-i".to_owned(),
            "--entrypoint=/bin/sh".to_owned(),
            image_id.to_owned(),
            "-ec".to_owned(),
            "mkdir suite && cd suite && tar -xf - && python3 -B -c 'import unittest as u; suite=u.defaultTestLoader.discover(\".\"); raise SystemExit(0 if suite.countTestCases() and u.TextTestRunner().run(suite).wasSuccessful() else 1)'".to_owned(),
        ]);
    }
    Ok(flags)
}

pub fn validate_native_policy(policy: &serde_json::Map<String, Value>) -> Result<(), PluginError> {
    let mode = policy
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("native");
    if mode != "native" || policy.contains_key("dangerously_skip_permissions") {
        return Err(PluginError::new(
            PluginErrorKind::PermissionDenied,
            "unsupported_mode",
            "unsupported execution mode in operator policy",
        ));
    }
    if let Some(perms) = policy.get("permissions") {
        let provider = policy.get("provider").and_then(Value::as_str);
        if provider != Some("antigravity") || perms.as_str() != Some("auto") {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "unsupported_mode",
                "unsupported permission override in operator policy",
            ));
        }
    }
    Ok(())
}

pub fn classify_provider_error(stderr: &str) -> &'static str {
    let lower = stderr.to_ascii_lowercase();
    let table: &[(&str, &[&str])] = &[
        ("invalid_key", &["invalid_api_key"]),
        (
            "billing",
            &[
                "codex_byok_restricted_by_api_credit_promo",
                "insufficient_quota",
            ],
        ),
        (
            "missing_model",
            &["model_not_found", "model is not supported"],
        ),
        (
            "login_required",
            &["token_expired", "not logged in", "refresh_token_expired"],
        ),
        (
            "rate_limit",
            &[
                "rate_limit_exceeded",
                "rate limit",
                "usage_limit_reached",
                "hit your usage limit",
            ],
        ),
    ];
    for (reason, markers) in table {
        if markers.iter().any(|m| lower.contains(m)) {
            return reason;
        }
    }
    "unclassified"
}

pub fn public_reason(raw: &str) -> &str {
    if ALLOWED_PUBLIC_REASONS.contains(&raw) {
        raw
    } else {
        "admission_failed"
    }
}

pub fn compute_task_slot_offset(tenant: &str, task: &str) -> u64 {
    let encoded = serde_json::to_vec(&(tenant, task)).unwrap_or_default();
    let digest = Sha256::digest(&encoded);
    let mut bytes = [0u8; 8];
    bytes[1..8].copy_from_slice(&digest[..7]);
    u64::from_be_bytes(bytes)
}

pub fn validate_rust_module_path(path: &str) -> Result<(), PluginError> {
    let Some(rest) = path.strip_prefix("crates/") else {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_rust_module_path",
            "select a Rust module under crates/",
        ));
    };
    if !rest.ends_with(".rs") {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_rust_module_path",
            "Rust module path must end with .rs",
        ));
    }
    let valid = rest.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    });
    if !valid {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_rust_module_path",
            "Rust module path contains invalid segments",
        ));
    }
    Ok(())
}
