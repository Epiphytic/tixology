//! Central configuration resolution for the GCP cloud plugin.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tixology_config_core::{
    model::CentralConfig, placement::resolve_effective_placement, validate::validate_secret_ref,
};
use tixology_plugin_sdk::{PluginConfig, PluginError, PluginErrorKind, PluginPermissions};

pub const PLACEHOLDER_PROJECT_ID: &str = "placeholder-project";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcpResolvedConfig {
    pub enabled: bool,
    pub project_id: String,
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    pub secret_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

impl GcpResolvedConfig {
    pub fn to_plugin_config(
        &self,
        revision: u64,
        granted_permissions: PluginPermissions,
    ) -> PluginConfig {
        let mut values = Map::new();
        values.insert("enabled".to_owned(), Value::Bool(self.enabled));
        values.insert(
            "project_id".to_owned(),
            Value::String(self.project_id.clone()),
        );
        values.insert("region".to_owned(), Value::String(self.region.clone()));
        if let Some(zone) = &self.zone {
            values.insert("zone".to_owned(), Value::String(zone.clone()));
        }
        if let Some(conn) = &self.connection {
            values.insert("connection".to_owned(), Value::String(conn.clone()));
        }
        values.insert(
            "secret_ref".to_owned(),
            Value::String(self.secret_ref.clone()),
        );
        values.insert("profiles".to_owned(), Value::Object(Map::new()));

        let mut secret_refs = BTreeMap::new();
        secret_refs.insert("secret_ref".to_owned(), self.secret_ref.clone());

        PluginConfig {
            plugin_id: "gcp".to_owned(),
            revision,
            values,
            secret_refs,
            granted_permissions,
        }
    }
}

pub fn is_valid_gcp_connection(conn: &str) -> bool {
    check_gcp_connection(conn)
}

fn check_gcp_connection(conn: &str) -> bool {
    let Some(rest) = conn.strip_prefix("tix-") else {
        return false;
    };
    let bytes = rest.as_bytes();
    if !(2..=59).contains(&bytes.len()) {
        return false;
    }
    let last = bytes[bytes.len() - 1];
    (last.is_ascii_lowercase() || last.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn validate_gcp_fields(values: &Map<String, Value>) -> Result<(), PluginError> {
    let enabled = match values.get("enabled").and_then(Value::as_bool) {
        Some(v) => v,
        None => {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_gcp_enabled",
                "clouds.gcp.enabled must be a boolean",
            ));
        }
    };
    let project_id = match values.get("project_id").and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() && s.len() <= 64 => s,
        _ => {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_gcp_project_id",
                "clouds.gcp.project_id must be a non-empty string up to 64 characters",
            ));
        }
    };
    if enabled && project_id == PLACEHOLDER_PROJECT_ID {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "placeholder_gcp_project_id",
            "clouds.gcp.project_id must not be the placeholder value when GCP is enabled",
        ));
    }
    let region = match values.get("region").and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() && s.len() <= 64 => s,
        _ => {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_gcp_region",
                "clouds.gcp.region must be a non-empty string up to 64 characters",
            ));
        }
    };
    if let Some(zone_val) = values.get("zone") {
        let zone = zone_val.as_str().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_gcp_zone",
                "clouds.gcp.zone must be a string",
            )
        })?;
        let expected_prefix = format!("{region}-");
        if zone.is_empty() || zone.len() > 64 || !zone.starts_with(&expected_prefix) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_gcp_zone",
                "clouds.gcp.zone must belong to the configured region",
            ));
        }
    }
    if let Some(conn_val) = values.get("connection") {
        let conn = conn_val.as_str().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_gcp_connection",
                "clouds.gcp.connection must be a string",
            )
        })?;
        if !check_gcp_connection(conn) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_gcp_connection",
                "clouds.gcp.connection must match ^tix-[a-z0-9-]{1,58}[a-z0-9]$",
            ));
        }
    }
    match values.get("secret_ref").and_then(Value::as_str) {
        Some(s) if validate_secret_ref(s) => {}
        _ => {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_secret_ref",
                "clouds.gcp.secret_ref must be a valid secret:// reference",
            ));
        }
    }
    Ok(())
}

pub fn resolve_gcp_config(
    central: &CentralConfig,
    profile: Option<&str>,
) -> Result<GcpResolvedConfig, PluginError> {
    resolve_effective_placement(&central.placement, Some("gcp")).map_err(PluginError::from)?;

    let base = &central.clouds.gcp;
    let mut project_id = base.project_id.clone();
    let mut region = base.region.clone();
    let mut zone = base.zone.clone();
    let mut connection = base.connection.clone();
    let mut secret_ref = base.secret_ref.clone();

    if let Some(name) = profile {
        let ov = base.profiles.get(name).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::NotFound,
                "unknown_gcp_profile",
                "requested GCP profile is not defined in central configuration",
            )
        })?;
        if let Some(v) = &ov.project_id {
            project_id = v.clone();
        }
        if let Some(v) = &ov.region {
            region = v.clone();
        }
        if let Some(v) = &ov.zone {
            zone = Some(v.clone());
        }
        if let Some(v) = &ov.connection {
            connection = Some(v.clone());
        }
        if let Some(v) = &ov.secret_ref {
            secret_ref = v.clone();
        }
    }

    let resolved = GcpResolvedConfig {
        enabled: base.enabled,
        project_id,
        region,
        zone,
        connection,
        secret_ref,
        profile: profile.map(str::to_owned),
    };

    let tmp_cfg = resolved.to_plugin_config(1, crate::manifest().permissions);
    validate_gcp_fields(&tmp_cfg.values)?;
    Ok(resolved)
}
