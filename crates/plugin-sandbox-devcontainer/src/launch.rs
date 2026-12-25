//! Podman worker launch validation and argv construction.
//! Mirrors `.devcontainer/tix-worker/launch.py` without hardcoded resource defaults.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

use crate::config::DevcontainerResolvedConfig;

pub const ENGINE_ENV_KEYS: &[&str] = &[
    "HOME",
    "PATH",
    "CONTAINER_CONNECTION",
    "XDG_RUNTIME_DIR",
    "TMPDIR",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerMode {
    Build,
    Codex,
    Canary,
}

pub fn validate_image_id(image: &str) -> Result<&str, PluginError> {
    if image.len() == 64
        && image
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(image)
    } else {
        Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_image_id",
            "expected a 64-character lowercase hexadecimal image ID",
        ))
    }
}

pub fn validate_delivery_policy(
    references: &[String],
    status: &str,
    mode: WorkerMode,
) -> Result<Option<String>, PluginError> {
    match mode {
        WorkerMode::Codex | WorkerMode::Canary => {
            if references == ["codex-api"] && status == "ready" {
                Ok(Some("codex-api".to_owned()))
            } else {
                Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "codex_api_required",
                    "Codex requires the codex-api reference in ready state",
                ))
            }
        }
        WorkerMode::Build => {
            if references.is_empty() && status == "not_required" {
                Ok(None)
            } else if references == ["worker-build-canary"] && status == "ready" {
                Ok(Some("worker-build-canary".to_owned()))
            } else {
                Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "unsupported_consumer_policy",
                    "unready claim or unsupported consumer policy",
                ))
            }
        }
    }
}

pub fn validate_remote_connection_spec(
    host: &str,
    image: &str,
    cloud: &str,
) -> Result<(), PluginError> {
    let valid_host = host.strip_prefix("tix-").is_some_and(|rest| {
        let bytes = rest.as_bytes();
        (2..=59).contains(&bytes.len())
            && (bytes[bytes.len() - 1].is_ascii_lowercase()
                || bytes[bytes.len() - 1].is_ascii_digit())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    });
    if cloud != "gcp" || !valid_host {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_remote_connection",
            "specify cloud 'gcp' and a valid tix-* Podman SSH connection name",
        ));
    }
    validate_image_id(image)?;
    Ok(())
}

pub fn build_container_run_argv(
    image_id: &str,
    cfg: &DevcontainerResolvedConfig,
    offline: bool,
) -> Result<Vec<String>, PluginError> {
    validate_image_id(image_id)?;
    let mut argv = vec!["podman".to_owned(), "run".to_owned()];
    if offline {
        argv.push("--network=none".to_owned());
    } else if let Some(net) = &cfg.network {
        argv.push(format!("--network={net}"));
    }
    argv.extend([
        "--detach".to_owned(),
        "--pull=never".to_owned(),
        "--cap-drop=all".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
        "--user=ubuntu".to_owned(),
    ]);
    if let Some(pids) = cfg.pids_limit {
        argv.push(format!("--pids-limit={pids}"));
    }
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
        "--entrypoint=/bin/sleep".to_owned(),
        image_id.to_owned(),
        "1800".to_owned(),
    ]);
    Ok(argv)
}

pub fn validate_synthetic_solution(expr: &str) -> Result<&str, PluginError> {
    if expr.len() > 32 {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_synthetic_patch",
            "synthetic patch exceeds 32 bytes",
        ));
    }
    let parts: Vec<&str> = expr.split('+').collect();
    if parts.len() == 2 {
        let left = parts[0].trim();
        let right = parts[1].trim();
        if (left == "a" && right == "b") || (left == "b" && right == "a") {
            return Ok(expr);
        }
    }
    Err(PluginError::new(
        PluginErrorKind::InvalidConfig,
        "invalid_synthetic_patch",
        "invalid synthetic patch expression",
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait PodmanBackend {
    fn start_container(
        &mut self,
        operation_id: &str,
        image_id: &str,
        argv: &[String],
    ) -> Result<String, PluginError>;
    fn exec_in_container(
        &mut self,
        container_id: &str,
        command_id: &str,
        argv: &[String],
    ) -> Result<BackendExecOutput, PluginError>;
    fn remove_container(&mut self, container_id: &str) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct MockPodmanBackend {
    containers: BTreeSet<String>,
    pub removed: Vec<String>,
    pub started_argvs: Vec<Vec<String>>,
}

impl MockPodmanBackend {
    pub fn active_count(&self) -> usize {
        self.containers.len()
    }
}

impl PodmanBackend for MockPodmanBackend {
    fn start_container(
        &mut self,
        operation_id: &str,
        image_id: &str,
        argv: &[String],
    ) -> Result<String, PluginError> {
        let cid = hex::encode(
            Sha256::new()
                .chain_update(operation_id.as_bytes())
                .chain_update(image_id.as_bytes())
                .finalize(),
        );
        self.started_argvs.push(argv.to_vec());
        self.containers.insert(cid.clone());
        Ok(cid)
    }

    fn exec_in_container(
        &mut self,
        container_id: &str,
        command_id: &str,
        argv: &[String],
    ) -> Result<BackendExecOutput, PluginError> {
        if !self.containers.contains(container_id) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "container_not_found",
                "container is not active",
            ));
        }
        Ok(BackendExecOutput {
            exit_code: 0,
            stdout: format!("{command_id}:{}", argv.join(" ")).into_bytes(),
            stderr: Vec::new(),
        })
    }

    fn remove_container(&mut self, container_id: &str) -> Result<(), PluginError> {
        self.containers.remove(container_id);
        self.removed.push(container_id.to_owned());
        Ok(())
    }
}
