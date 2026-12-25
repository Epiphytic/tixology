//! Central configuration resolution for the Kubernetes sandbox plugin.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tixology_config_core::{model::CentralConfig, placement::resolve_effective_placement};
use tixology_plugin_sdk::{PluginConfig, PluginError, PluginErrorKind, PluginPermissions};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubernetesResolvedConfig {
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

impl KubernetesResolvedConfig {
    pub fn to_plugin_config(
        &self,
        revision: u64,
        granted_permissions: PluginPermissions,
    ) -> PluginConfig {
        let mut values = Map::new();
        values.insert(
            "namespace".to_owned(),
            Value::String(self.namespace.clone()),
        );
        if let Some(ctx) = &self.context {
            values.insert("context".to_owned(), Value::String(ctx.clone()));
        }
        values.insert("profiles".to_owned(), Value::Object(Map::new()));
        PluginConfig {
            plugin_id: "kubernetes".to_owned(),
            revision,
            values,
            secret_refs: BTreeMap::new(),
            granted_permissions,
        }
    }
}

pub fn is_valid_rfc1123_namespace(ns: &str) -> bool {
    let bytes = ns.as_bytes();
    let is_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=63).contains(&bytes.len())
        && is_edge(bytes[0])
        && is_edge(bytes[bytes.len() - 1])
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn validate_kubernetes_fields(values: &Map<String, Value>) -> Result<(), PluginError> {
    match values.get("namespace").and_then(Value::as_str) {
        Some(s) if is_valid_rfc1123_namespace(s) => {}
        _ => {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_kubernetes_namespace",
                "sandboxes.kubernetes.namespace must be a valid RFC 1123 DNS label",
            ));
        }
    }
    if let Some(v) = values.get("context") {
        let s = v.as_str().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_kubernetes_context",
                "sandboxes.kubernetes.context must be a string",
            )
        })?;
        if s.trim().is_empty() || s.len() > 128 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_kubernetes_context",
                "sandboxes.kubernetes.context must be 1..=128 characters",
            ));
        }
    }
    Ok(())
}

pub fn resolve_kubernetes_config(
    central: &CentralConfig,
    profile: Option<&str>,
) -> Result<KubernetesResolvedConfig, PluginError> {
    resolve_effective_placement(&central.placement, Some("kubernetes"))
        .map_err(PluginError::from)?;

    let base = &central.sandboxes.kubernetes;
    let mut namespace = base.namespace.clone();
    let mut context = base.context.clone();

    if let Some(name) = profile {
        let ov = base.profiles.get(name).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::NotFound,
                "unknown_kubernetes_profile",
                "requested kubernetes profile is not defined in central configuration",
            )
        })?;
        if let Some(v) = &ov.namespace {
            namespace = v.clone();
        }
        if let Some(v) = &ov.context {
            context = Some(v.clone());
        }
    }

    let resolved = KubernetesResolvedConfig {
        namespace,
        context,
        profile: profile.map(str::to_owned),
    };
    let tmp = resolved.to_plugin_config(1, crate::manifest().permissions);
    validate_kubernetes_fields(&tmp.values)?;
    Ok(resolved)
}
