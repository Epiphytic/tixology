//! Central configuration resolution for the DevContainer/Podman sandbox plugin.
//! Zero hardcoded resource defaults: memory, cpus, pids_limit, and network come
//! solely from central configuration or profile overrides.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tixology_config_core::{model::CentralConfig, placement::resolve_effective_placement};
use tixology_plugin_sdk::{
    PluginConfig, PluginError, PluginErrorKind, PluginPermissions, manifest::NetworkPermission,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DevcontainerResolvedConfig {
    pub image_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

impl DevcontainerResolvedConfig {
    pub fn to_plugin_config(
        &self,
        revision: u64,
        granted_permissions: PluginPermissions,
    ) -> PluginConfig {
        let mut values = Map::new();
        values.insert(
            "image_digest".to_owned(),
            Value::String(self.image_digest.clone()),
        );
        if let Some(network) = &self.network {
            values.insert("network".to_owned(), Value::String(network.clone()));
        }
        if let Some(memory) = &self.memory {
            values.insert("memory".to_owned(), Value::String(memory.clone()));
        }
        if let Some(cpus) = self.cpus
            && let Some(num) = serde_json::Number::from_f64(cpus)
        {
            values.insert("cpus".to_owned(), Value::Number(num));
        }
        if let Some(pids) = self.pids_limit {
            values.insert("pids_limit".to_owned(), Value::Number(pids.into()));
        }
        values.insert("profiles".to_owned(), Value::Object(Map::new()));

        PluginConfig {
            plugin_id: "devcontainer".to_owned(),
            revision,
            values,
            secret_refs: BTreeMap::new(),
            granted_permissions,
        }
    }
}

pub fn is_valid_image_digest(digest: &str) -> bool {
    let Some(rest) = digest.strip_prefix("sha256:") else {
        return false;
    };
    rest == "placeholder"
        || (rest.len() == 64
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

pub fn is_valid_memory_spec(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    let bytes = s.as_bytes();
    let digits = if matches!(
        bytes[bytes.len() - 1].to_ascii_lowercase(),
        b'b' | b'k' | b'm' | b'g'
    ) {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    };
    !digits.is_empty()
        && matches!(digits[0], b'1'..=b'9')
        && digits.iter().all(|b| b.is_ascii_digit())
}

pub fn is_valid_network_mode(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 || s.starts_with('-') {
        return false;
    }
    if matches!(s, "none" | "slirp4netns" | "pasta" | "bridge") {
        return true;
    }
    if let Some(name) = s.strip_prefix("bridge:") {
        let bytes = name.as_bytes();
        return (1..=55).contains(&bytes.len())
            && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            && bytes.iter().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-')
            });
    }
    false
}

pub fn validate_resource_limits(cfg: &DevcontainerResolvedConfig) -> Result<(), PluginError> {
    let mem = cfg.memory.as_deref().ok_or_else(|| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_resource_limit",
            "sandboxes.devcontainer.memory is required and must be positive",
        )
    })?;
    if !is_valid_memory_spec(mem) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_memory",
            "sandboxes.devcontainer.memory must be a positive integer with optional b/k/m/g suffix",
        ));
    }
    let cpus = cfg.cpus.ok_or_else(|| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_resource_limit",
            "sandboxes.devcontainer.cpus is required and must be in (0, 128]",
        )
    })?;
    if !cpus.is_finite() || cpus <= 0.0 || cpus > 128.0 {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_cpus",
            "sandboxes.devcontainer.cpus must be in (0, 128]",
        ));
    }
    let pids = cfg.pids_limit.ok_or_else(|| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_resource_limit",
            "sandboxes.devcontainer.pids_limit is required and must be between 1 and 65536",
        )
    })?;
    if !(1..=65536).contains(&pids) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_pids_limit",
            "sandboxes.devcontainer.pids_limit must be between 1 and 65536",
        ));
    }
    if let Some(net) = &cfg.network
        && !is_valid_network_mode(net)
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_network",
            "sandboxes.devcontainer.network must be none, slirp4netns, pasta, bridge, or bridge:<name>",
        ));
    }
    Ok(())
}

/// Check whether a Podman network mode is allowed under the effective
/// `NetworkPermission`. Only `Outbound` permits `bridge`, `bridge:<name>`,
/// `pasta`, or `slirp4netns`; `None` and `Loopback` restrict containers to
/// `--network=none` so declared permissions match runtime isolation.
pub fn network_mode_allowed_for_permission(network: &str, permission: NetworkPermission) -> bool {
    match permission {
        NetworkPermission::None | NetworkPermission::Loopback => network == "none",
        NetworkPermission::Outbound => is_valid_network_mode(network),
    }
}

pub fn validate_devcontainer_fields(values: &Map<String, Value>) -> Result<(), PluginError> {
    match values.get("image_digest").and_then(Value::as_str) {
        Some(s) if is_valid_image_digest(s) => {}
        _ => {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_image_digest",
                "sandboxes.devcontainer.image_digest must be sha256:placeholder or a 64-hex digest",
            ));
        }
    }
    if let Some(v) = values.get("network") {
        let s = v.as_str().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_network",
                "sandboxes.devcontainer.network must be a string",
            )
        })?;
        if !is_valid_network_mode(s) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_network",
                "sandboxes.devcontainer.network must be none, slirp4netns, pasta, bridge, or bridge:<name>",
            ));
        }
    }
    if let Some(v) = values.get("memory") {
        let s = v.as_str().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_memory",
                "sandboxes.devcontainer.memory must be a string",
            )
        })?;
        if !is_valid_memory_spec(s) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_memory",
                "sandboxes.devcontainer.memory must be a positive integer with optional b/k/m/g suffix",
            ));
        }
    }
    if let Some(v) = values.get("cpus") {
        let c = v.as_f64().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_cpus",
                "sandboxes.devcontainer.cpus must be a positive number",
            )
        })?;
        if !c.is_finite() || c <= 0.0 || c > 128.0 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_cpus",
                "sandboxes.devcontainer.cpus must be in (0, 128]",
            ));
        }
    }
    if let Some(v) = values.get("pids_limit") {
        let p = v.as_u64().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_pids_limit",
                "sandboxes.devcontainer.pids_limit must be an integer",
            )
        })?;
        if !(1..=65536).contains(&p) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_pids_limit",
                "sandboxes.devcontainer.pids_limit must be between 1 and 65536",
            ));
        }
    }
    Ok(())
}

pub fn resolve_devcontainer_config(
    central: &CentralConfig,
    profile: Option<&str>,
) -> Result<DevcontainerResolvedConfig, PluginError> {
    resolve_effective_placement(&central.placement, Some("devcontainer"))
        .map_err(PluginError::from)?;

    let base = &central.sandboxes.devcontainer;
    let mut image_digest = base.image_digest.clone();
    let mut network = base.network.clone();
    let mut memory = base.memory.clone();
    let mut cpus = base.cpus;
    let mut pids_limit = base.pids_limit;

    if let Some(name) = profile {
        let ov = base.profiles.get(name).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::NotFound,
                "unknown_devcontainer_profile",
                "requested devcontainer profile is not defined in central configuration",
            )
        })?;
        if let Some(v) = &ov.image_digest {
            image_digest = v.clone();
        }
        if let Some(v) = &ov.network {
            network = Some(v.clone());
        }
        if let Some(v) = &ov.memory {
            memory = Some(v.clone());
        }
        if let Some(v) = ov.cpus {
            cpus = Some(v);
        }
        if let Some(v) = ov.pids_limit {
            pids_limit = Some(v);
        }
    }

    let resolved = DevcontainerResolvedConfig {
        image_digest,
        network,
        memory,
        cpus,
        pids_limit,
        profile: profile.map(str::to_owned),
    };
    let tmp = resolved.to_plugin_config(1, crate::manifest().permissions);
    validate_devcontainer_fields(&tmp.values)?;
    Ok(resolved)
}

/// Validate a DevContainer sandbox profile for Isolated Release Agent execution (AAF-04).
///
/// Requires a non-placeholder pinned `sha256:` image digest, explicit positive
/// resource limits, a dedicated egress-fenced network mode (never `host`,
/// `container:*`, `slirp4netns`, `pasta`, or bare `bridge`), and a non-empty
/// validated origin-only egress allowlist.
pub fn validate_release_agent_devcontainer_profile(
    cfg: &DevcontainerResolvedConfig,
    egress_allowlist: &[String],
) -> Result<(), PluginError> {
    if cfg.image_digest == "sha256:placeholder" || !is_valid_image_digest(&cfg.image_digest) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_release_image_digest",
            "release-agent devcontainer requires a pinned non-placeholder sha256 image_digest",
        ));
    }
    validate_resource_limits(cfg)?;
    let net = cfg.network.as_deref().ok_or_else(|| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_release_network",
            "release-agent devcontainer requires explicit network = \"none\" or \"bridge:<fenced-name>\"",
        )
    })?;
    if net != "none" && !net.starts_with("bridge:") {
        return Err(PluginError::new(
            PluginErrorKind::PermissionDenied,
            "unisolated_release_network",
            "release-agent devcontainer must use \"none\" or a dedicated \"bridge:<name>\" egress fence",
        ));
    }
    if egress_allowlist.is_empty()
        || !egress_allowlist
            .iter()
            .all(|o| tixology_config_core::validate::is_valid_release_egress_origin(o))
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_release_egress_allowlist",
            "release-agent devcontainer requires valid origin-only egress_allowlist entries",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod release_agent_tests {
    use super::*;

    #[test]
    fn release_agent_devcontainer_profile_enforces_pin_limits_and_fence() {
        let valid = DevcontainerResolvedConfig {
            image_digest: format!("sha256:{}", "a".repeat(64)),
            network: Some("bridge:tix-release-fence".into()),
            memory: Some("4g".into()),
            cpus: Some(2.0),
            pids_limit: Some(256),
            profile: Some("release".into()),
        };
        let allow = vec!["https://api.github.com".to_owned()];
        assert!(validate_release_agent_devcontainer_profile(&valid, &allow).is_ok());

        let mut none_net = valid.clone();
        none_net.network = Some("none".into());
        assert!(validate_release_agent_devcontainer_profile(&none_net, &allow).is_ok());

        let mut placeholder = valid.clone();
        placeholder.image_digest = "sha256:placeholder".into();
        assert!(validate_release_agent_devcontainer_profile(&placeholder, &allow).is_err());

        for bad_net in ["bridge", "slirp4netns", "pasta", "host"] {
            let mut bad = valid.clone();
            bad.network = Some(bad_net.into());
            assert!(
                validate_release_agent_devcontainer_profile(&bad, &allow).is_err(),
                "expected rejection for network={bad_net}"
            );
        }

        assert!(validate_release_agent_devcontainer_profile(&valid, &[]).is_err());
        assert!(
            validate_release_agent_devcontainer_profile(
                &valid,
                &["https://169.254.169.254".into()]
            )
            .is_err()
        );
    }
}
