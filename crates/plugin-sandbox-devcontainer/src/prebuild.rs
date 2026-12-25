//! Local Podman CI prebuild identity verification and profile rendering.
//! Mirrors `.devcontainer/tix-ci/prebuild.py` with zero hardcoded defaults.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

use crate::{config::DevcontainerResolvedConfig, launch::validate_image_id};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrebuildPin {
    pub arch: String,
    pub digest: String,
    pub binary_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageIdentity {
    pub id: String,
    pub digest: String,
    pub architecture: String,
    pub os: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrebuildReceipt {
    pub version: String,
    pub commit: String,
    pub platform: String,
    pub image: String,
    pub image_id: String,
}

pub fn verify_image_identity(
    image: &ImageIdentity,
    expected_digest: &str,
    expected_arch: &str,
) -> Result<String, PluginError> {
    let valid_digest = expected_digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| validate_image_id(hex).is_ok());
    if !valid_digest
        || image.digest != expected_digest
        || image.architecture != expected_arch
        || image.os != "linux"
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "image_identity_mismatch",
            "container image identity does not match pinned digest, architecture, or OS",
        ));
    }
    validate_image_id(&image.id)?;
    Ok(image.id.clone())
}

pub fn render_devcontainer_profile(
    image_id: &str,
    arch: &str,
    cfg: &DevcontainerResolvedConfig,
    timeout_seconds: u32,
) -> Result<Value, PluginError> {
    validate_image_id(image_id)?;
    let mut run_args = vec![
        format!("--platform=linux/{arch}"),
        "--pull=never".to_owned(),
        format!("--network={}", cfg.network.as_deref().unwrap_or("none")),
        "--read-only".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
    ];
    if let Some(pids) = cfg.pids_limit {
        run_args.push(format!("--pids-limit={pids}"));
    }
    run_args.push(format!("--timeout={timeout_seconds}"));
    if let Some(mem) = &cfg.memory {
        run_args.push(format!("--memory={mem}"));
    }
    if let Some(cpus) = cfg.cpus {
        let formatted = if cpus.fract() == 0.0 {
            format!("{}", cpus as u64)
        } else {
            format!("{cpus}")
        };
        run_args.push(format!("--cpus={formatted}"));
    }
    Ok(json!({
        "name": "Tix CI",
        "image": format!("sha256:{image_id}"),
        "remoteUser": "ci",
        "containerUser": "ci",
        "workspaceMount": "type=volume,target=/workspace",
        "workspaceFolder": "/workspace",
        "updateRemoteUserUID": false,
        "runArgs": run_args
    }))
}

pub fn build_ci_run_argv(
    image_id: &str,
    cfg: &DevcontainerResolvedConfig,
    timeout_seconds: u32,
) -> Result<Vec<String>, PluginError> {
    validate_image_id(image_id)?;
    let mut argv = vec![
        "podman".to_owned(),
        "run".to_owned(),
        "--rm".to_owned(),
        "-i".to_owned(),
        "--pull=never".to_owned(),
        "--network=none".to_owned(),
        "--read-only".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
        "--user=1001:1001".to_owned(),
        "--volume=/workspace".to_owned(),
    ];
    if let Some(pids) = cfg.pids_limit {
        argv.push(format!("--pids-limit={pids}"));
    }
    argv.push(format!("--timeout={timeout_seconds}"));
    if let Some(mem) = &cfg.memory {
        argv.push(format!("--memory={mem}"));
    }
    if let Some(cpus) = cfg.cpus {
        let formatted = if cpus.fract() == 0.0 {
            format!("{}", cpus as u64)
        } else {
            format!("{cpus}")
        };
        argv.push(format!("--cpus={formatted}"));
    }
    argv.extend([
        image_id.to_owned(),
        "sh".to_owned(),
        "-ec".to_owned(),
        "tar -xf - && CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo build --frozen -j1 --profile dev --manifest-path crates/cli/Cargo.toml --bin tix".to_owned(),
    ]);
    Ok(argv)
}

pub fn verify_approved_receipt(
    receipt: &PrebuildReceipt,
    expected_version: &str,
    expected_arch: &str,
    expected_commit: &str,
    inspected: &ImageIdentity,
) -> Result<String, PluginError> {
    if receipt.version != expected_version
        || receipt.platform != expected_arch
        || receipt.commit != expected_commit
    {
        return Err(PluginError::new(
            PluginErrorKind::StaleRevision,
            "prebuild_receipt_mismatch",
            "prebuild receipt does not match checkout commit, platform, or version",
        ));
    }
    verify_image_identity(inspected, &receipt.image, expected_arch)
}
