//! Central configuration resolution for the LocalVM sandbox plugin.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tixology_config_core::{model::CentralConfig, placement::resolve_effective_placement};
use tixology_plugin_sdk::{PluginConfig, PluginError, PluginErrorKind, PluginPermissions};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalVmResolvedConfig {
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_profile_key: Option<String>,
}

impl LocalVmResolvedConfig {
    pub fn to_plugin_config(
        &self,
        revision: u64,
        granted_permissions: PluginPermissions,
    ) -> PluginConfig {
        let mut values = Map::new();
        values.insert("profile".to_owned(), Value::String(self.profile.clone()));
        values.insert("profiles".to_owned(), Value::Object(Map::new()));
        PluginConfig {
            plugin_id: "localvm".to_owned(),
            revision,
            values,
            secret_refs: BTreeMap::new(),
            granted_permissions,
        }
    }
}

pub fn is_valid_profile_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

pub fn validate_localvm_fields(values: &Map<String, Value>) -> Result<(), PluginError> {
    match values.get("profile").and_then(Value::as_str) {
        Some(s) if is_valid_profile_id(s) => {}
        _ => {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_localvm_profile",
                "sandboxes.localvm.profile must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$",
            ));
        }
    }
    Ok(())
}

pub fn resolve_localvm_config(
    central: &CentralConfig,
    profile: Option<&str>,
) -> Result<LocalVmResolvedConfig, PluginError> {
    resolve_effective_placement(&central.placement, Some("localvm")).map_err(PluginError::from)?;

    let base = &central.sandboxes.localvm;
    let mut resolved_profile = base.profile.clone();

    if let Some(name) = profile {
        let ov = base.profiles.get(name).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::NotFound,
                "unknown_localvm_profile",
                "requested localvm profile is not defined in central configuration",
            )
        })?;
        if let Some(v) = &ov.profile {
            resolved_profile = v.clone();
        }
    }

    let resolved = LocalVmResolvedConfig {
        profile: resolved_profile,
        selected_profile_key: profile.map(str::to_owned),
    };
    let tmp = resolved.to_plugin_config(1, crate::manifest().permissions);
    validate_localvm_fields(&tmp.values)?;
    Ok(resolved)
}
