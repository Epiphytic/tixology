//! Central configuration resolution for the Cloudflare cloud plugin.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tixology_config_core::{model::CentralConfig, validate::validate_secret_ref};
use tixology_plugin_sdk::{PluginConfig, PluginError, PluginErrorKind, PluginPermissions};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareResolvedConfig {
    pub enabled: bool,
    pub account_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

impl CloudflareResolvedConfig {
    pub fn to_plugin_config(
        &self,
        revision: u64,
        granted_permissions: PluginPermissions,
    ) -> PluginConfig {
        let mut values = Map::new();
        values.insert("enabled".to_owned(), Value::Bool(self.enabled));
        values.insert(
            "account_ref".to_owned(),
            Value::String(self.account_ref.clone()),
        );
        if let Some(worker) = &self.worker_name {
            values.insert("worker_name".to_owned(), Value::String(worker.clone()));
        }
        values.insert("profiles".to_owned(), Value::Object(Map::new()));

        let mut secret_refs = BTreeMap::new();
        secret_refs.insert("account_ref".to_owned(), self.account_ref.clone());

        PluginConfig {
            plugin_id: "cloudflare".to_owned(),
            revision,
            values,
            secret_refs,
            granted_permissions,
        }
    }
}

pub fn is_valid_worker_name(worker: &str) -> bool {
    let bytes = worker.as_bytes();
    let is_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=63).contains(&bytes.len())
        && is_edge(bytes[0])
        && is_edge(bytes[bytes.len() - 1])
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn validate_cloudflare_fields(values: &Map<String, Value>) -> Result<(), PluginError> {
    if values.get("enabled").and_then(Value::as_bool).is_none() {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_cloudflare_enabled",
            "clouds.cloudflare.enabled must be a boolean",
        ));
    }
    match values.get("account_ref").and_then(Value::as_str) {
        Some(s) if validate_secret_ref(s) => {}
        _ => {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_secret_ref",
                "clouds.cloudflare.account_ref must be a valid secret:// reference",
            ));
        }
    }
    if let Some(worker_val) = values.get("worker_name") {
        let worker = worker_val.as_str().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_cloudflare_worker_name",
                "clouds.cloudflare.worker_name must be a string",
            )
        })?;
        if !is_valid_worker_name(worker) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_cloudflare_worker_name",
                "clouds.cloudflare.worker_name must match ^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
            ));
        }
    }
    Ok(())
}

pub fn resolve_cloudflare_config(
    central: &CentralConfig,
    profile: Option<&str>,
) -> Result<CloudflareResolvedConfig, PluginError> {
    let base = &central.clouds.cloudflare;
    let mut account_ref = base.account_ref.clone();
    let mut worker_name = base.worker_name.clone();

    if let Some(name) = profile {
        let ov = base.profiles.get(name).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::NotFound,
                "unknown_cloudflare_profile",
                "requested Cloudflare profile is not defined in central configuration",
            )
        })?;
        if let Some(v) = &ov.account_ref {
            account_ref = v.clone();
        }
        if let Some(v) = &ov.worker_name {
            worker_name = Some(v.clone());
        }
    }

    let resolved = CloudflareResolvedConfig {
        enabled: base.enabled,
        account_ref,
        worker_name,
        profile: profile.map(str::to_owned),
    };
    let tmp = resolved.to_plugin_config(1, crate::manifest().permissions);
    validate_cloudflare_fields(&tmp.values)?;
    Ok(resolved)
}
