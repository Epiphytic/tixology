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

pub use tixology_agent_cloud::gcp::metering::is_prod_project_id;

use sha2::{Digest, Sha256};
use tixology_agent_cloud::gcp::{format_utc_timestamp_ms, metering::validate_bq_table_id};

use crate::{GcpWorkloadParams, build_cloud_definition};

#[derive(Clone, Debug, Default)]
pub struct GcpCanaryInputs {
    pub subnetwork: Option<String>,
    pub image_digest: Option<String>,
    pub image_id: Option<String>,
    pub image_name: Option<String>,
    pub public_debian_image: bool,
    pub machine_type: Option<String>,
    pub provisioning_sa: Option<String>,
    pub spending_cap_micros: Option<u64>,
    pub max_instance_cost_micros: Option<u64>,
    pub max_total_cost_micros: Option<u64>,
    pub max_concurrency: Option<u32>,
    pub lifetime_seconds: Option<u64>,
    pub now_ms: Option<u64>,
    pub billing_export_table: Option<String>,
    pub billing_account_id: Option<String>,
    pub max_bq_lag_seconds: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ValidatedGcpCanary {
    pub project_id: String,
    pub region: String,
    pub zone: String,
    pub subnetwork: String,
    pub image_digest: String,
    pub image_id: Option<String>,
    pub image_name: Option<String>,
    pub public_debian_image: bool,
    pub machine_type: String,
    pub provisioning_sa: String,
    pub spending_cap_micros: u64,
    pub max_instance_cost_micros: u64,
    pub max_total_cost_micros: u64,
    pub max_concurrency: u32,
    pub lifetime_seconds: u64,
    pub billing_export_table: Option<String>,
    pub billing_account_id: Option<String>,
    pub max_bq_lag_seconds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GcpCanaryPlan {
    #[serde(flatten)]
    pub validated: ValidatedGcpCanary,
    pub definition_digest: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub plan_digest: String,
    pub image_pin_required: bool,
    pub instance_termination_action: &'static str,
    pub boot_disk_auto_delete: bool,
    pub no_public_ip: bool,
    pub no_service_accounts: bool,
    pub stack_type: &'static str,
    pub service_accounts: [String; 0],
    pub non_executing: bool,
    pub provision_until_ms: u64,
    pub termination_time: String,
}

fn invalid(code: &'static str, message: &'static str) -> PluginError {
    PluginError::new(PluginErrorKind::InvalidConfig, code, message)
}

fn resource_name(value: &str) -> bool {
    value.len() <= 63
        && value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub fn validate_gcp_project_id(project: &str) -> Result<(), PluginError> {
    if is_prod_project_id(project) {
        return Err(invalid(
            "prod_project_refused",
            "production GCP project refused",
        ));
    }
    if project.to_ascii_lowercase().contains("placeholder") {
        return Err(invalid(
            "placeholder_gcp_project_id",
            "a dev GCP project is required",
        ));
    }
    if !(6..=30).contains(&project.len()) || !resource_name(project) {
        return Err(invalid("invalid_gcp_project_id", "invalid GCP project ID"));
    }
    Ok(())
}

pub fn validate_gcp_dev_target(resolved: &GcpResolvedConfig) -> Result<(), PluginError> {
    if !resolved.enabled {
        return Err(invalid("gcp_disabled", "GCP operations are disabled"));
    }
    validate_gcp_project_id(&resolved.project_id)?;
    if resolved.zone.as_deref().is_some_and(|zone| {
        !resource_name(zone)
            || zone.rsplit_once('-').is_none_or(|(region, suffix)| {
                region != resolved.region
                    || suffix.len() != 1
                    || !suffix.as_bytes()[0].is_ascii_lowercase()
                    || !region.as_bytes().last().is_some_and(u8::is_ascii_digit)
            })
    }) {
        return Err(invalid(
            "invalid_gcp_zone",
            "zone must belong to the configured region",
        ));
    }
    Ok(())
}

pub fn validate_subnetwork_name(subnetwork: &str) -> Result<(), PluginError> {
    if !resource_name(subnetwork) {
        return Err(invalid(
            "invalid_gcp_subnetwork",
            "invalid GCP subnetwork name",
        ));
    }
    Ok(())
}

pub fn validate_image_digest(digest: &str) -> Result<(), PluginError> {
    if digest.to_ascii_lowercase().contains("placeholder") {
        return Err(invalid(
            "placeholder_image_digest",
            "a reviewed image digest is required",
        ));
    }
    if !digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }) {
        return Err(invalid(
            "invalid_image_digest",
            "image digest must contain 64 lowercase SHA-256 hex digits",
        ));
    }
    Ok(())
}

pub fn is_default_compute_sa(email: &str) -> bool {
    email
        .to_ascii_lowercase()
        .split_once('@')
        .is_some_and(|(_, domain)| {
            matches!(
                domain,
                "developer.gserviceaccount.com"
                    | "appspot.gserviceaccount.com"
                    | "cloudservices.gserviceaccount.com"
            )
        })
}

pub fn validate_provisioning_sa(email: &str) -> Result<(), PluginError> {
    if is_default_compute_sa(email) {
        return Err(invalid(
            "default_provisioning_sa_refused",
            "default provisioning service account refused",
        ));
    }
    let (account, project) = email
        .split_once('@')
        .and_then(|(account, domain)| {
            Some((account, domain.strip_suffix(".iam.gserviceaccount.com")?))
        })
        .ok_or_else(|| {
            invalid(
                "invalid_provisioning_sa",
                "a dedicated GCP service account is required",
            )
        })?;
    if is_prod_project_id(account) || is_prod_project_id(project) {
        return Err(invalid(
            "prod_provisioning_sa_refused",
            "production provisioning service account refused",
        ));
    }
    if !(6..=30).contains(&account.len())
        || !resource_name(account)
        || validate_gcp_project_id(project).is_err()
    {
        return Err(invalid(
            "invalid_provisioning_sa",
            "invalid provisioning service account",
        ));
    }
    Ok(())
}

pub fn validate_gcp_canary_config(
    resolved: &GcpResolvedConfig,
    inputs: &GcpCanaryInputs,
) -> Result<ValidatedGcpCanary, PluginError> {
    validate_gcp_dev_target(resolved)?;
    let zone = resolved
        .zone
        .as_ref()
        .ok_or_else(|| invalid("missing_gcp_zone", "a GCP zone is required"))?;
    let subnetwork = inputs
        .subnetwork
        .as_ref()
        .ok_or_else(|| invalid("missing_gcp_subnetwork", "a GCP subnetwork is required"))?;
    validate_subnetwork_name(subnetwork)?;
    let image_digest = inputs.image_digest.as_ref().ok_or_else(|| {
        invalid(
            "missing_image_digest",
            "a reviewed image digest is required",
        )
    })?;
    validate_image_digest(image_digest)?;
    let provisioning_sa = inputs.provisioning_sa.as_ref().ok_or_else(|| {
        invalid(
            "missing_provisioning_sa",
            "a provisioning service account is required",
        )
    })?;
    validate_provisioning_sa(provisioning_sa)?;
    let spending_cap_micros = inputs
        .spending_cap_micros
        .filter(|cap| *cap > 0)
        .ok_or_else(|| {
            invalid(
                "missing_spending_cap",
                "a positive spending cap is required",
            )
        })?;
    let max_total_cost_micros = inputs.max_total_cost_micros.unwrap_or(spending_cap_micros);
    if max_total_cost_micros > spending_cap_micros {
        return Err(invalid(
            "spending_cap_exceeded",
            "total cost limit exceeds the spending cap",
        ));
    }
    let max_instance_cost_micros = inputs
        .max_instance_cost_micros
        .unwrap_or(max_total_cost_micros);
    if max_instance_cost_micros == 0 || max_instance_cost_micros > max_total_cost_micros {
        return Err(invalid(
            "invalid_instance_cost",
            "instance cost limit must be positive and within the total cost limit",
        ));
    }
    if let Some(table) = &inputs.billing_export_table {
        validate_bq_table_id(table).map_err(|code| {
            invalid(
                code,
                "billing export table must identify a valid dev project and table",
            )
        })?;
    }
    if inputs.image_id.as_deref().is_some_and(|id| {
        !id.parse::<u64>()
            .is_ok_and(|value| value > 0 && value.to_string() == id)
    }) {
        return Err(invalid(
            "invalid_gcp_image_id",
            "image ID must be a positive immutable numeric ID",
        ));
    }
    if inputs.image_name.as_deref().is_some_and(|name| {
        !resource_name(name) || (inputs.public_debian_image && !name.starts_with("debian-"))
    }) {
        return Err(invalid(
            "invalid_gcp_image_name",
            "invalid reviewed image name",
        ));
    }
    let machine_type = inputs.machine_type.as_deref().unwrap_or("e2-micro");
    if !resource_name(machine_type) {
        return Err(invalid(
            "invalid_gcp_machine_type",
            "invalid GCP machine type",
        ));
    }
    let lifetime_seconds = inputs.lifetime_seconds.unwrap_or(300);
    if !(60..=86400).contains(&lifetime_seconds) {
        return Err(invalid(
            "invalid_gcp_lifetime",
            "canary lifetime must be between 60 and 86400 seconds",
        ));
    }
    let max_concurrency = inputs.max_concurrency.unwrap_or(1);
    if !(1..=1024).contains(&max_concurrency) {
        return Err(invalid(
            "invalid_gcp_concurrency",
            "canary concurrency must be between 1 and 1024",
        ));
    }
    if inputs.billing_account_id.as_deref().is_some_and(|account| {
        !(1..=64).contains(&account.len())
            || !account
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return Err(invalid(
            "invalid_billing_account_id",
            "invalid billing account ID",
        ));
    }
    Ok(ValidatedGcpCanary {
        project_id: resolved.project_id.clone(),
        region: resolved.region.clone(),
        zone: zone.clone(),
        subnetwork: subnetwork.clone(),
        image_digest: image_digest.clone(),
        image_id: inputs.image_id.clone(),
        image_name: inputs.image_name.clone(),
        public_debian_image: inputs.public_debian_image,
        machine_type: machine_type.into(),
        provisioning_sa: provisioning_sa.clone(),
        spending_cap_micros,
        max_instance_cost_micros,
        max_total_cost_micros,
        max_concurrency,
        lifetime_seconds,
        billing_export_table: inputs.billing_export_table.clone(),
        billing_account_id: inputs.billing_account_id.clone(),
        max_bq_lag_seconds: inputs.max_bq_lag_seconds.unwrap_or(6 * 3600),
    })
}

impl ValidatedGcpCanary {
    pub fn build_definition(
        &self,
        resolved: &GcpResolvedConfig,
        provision_until_ms: u64,
        instance_expiry_ms: u64,
    ) -> Result<Option<tixology_agent_cloud::Definition>, PluginError> {
        let (Some(id), Some(name)) = (&self.image_id, &self.image_name) else {
            return Ok(None);
        };
        build_cloud_definition(
            resolved,
            &GcpWorkloadParams {
                image_id: id.clone(),
                image_name: name.clone(),
                subnetwork: self.subnetwork.clone(),
                public_debian_image: self.public_debian_image,
                machines: [(1, self.machine_type.clone())].into(),
                extra_capabilities: Default::default(),
                unit_cost: self.max_instance_cost_micros,
                max_instance_cost: self.max_instance_cost_micros,
                max_total_cost: self.max_total_cost_micros,
                max_concurrency: self.max_concurrency,
                provision_until_ms,
                instance_expiry_ms,
            },
        )
        .map(Some)
    }
}

pub fn build_gcp_canary_plan(
    resolved: &GcpResolvedConfig,
    inputs: &GcpCanaryInputs,
) -> Result<GcpCanaryPlan, PluginError> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let validated = validate_gcp_canary_config(resolved, inputs)?;
    let now = inputs
        .now_ms
        .or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_millis()
                .try_into()
                .ok()
        })
        .ok_or_else(|| invalid("invalid_canary_time", "invalid canary start time"))?;
    let expiry = now
        .checked_add(validated.lifetime_seconds * 1000)
        .ok_or_else(|| invalid("invalid_canary_time", "invalid canary expiry time"))?;
    let termination_time = format_utc_timestamp_ms(expiry)
        .ok_or_else(|| invalid("invalid_canary_time", "invalid canary expiry time"))?;
    // Keep the provisioning window short relative to the fixed expiry.
    let provision_until_ms = now + 30_000;
    let definition_digest = validated
        .build_definition(resolved, provision_until_ms, expiry)?
        .map(|definition| {
            definition
                .digest()
                .map(hex::encode)
                .map_err(|_| invalid("invalid_gcp_definition", "invalid reviewed GCP definition"))
        })
        .transpose()?;
    let mut plan = GcpCanaryPlan {
        validated,
        image_pin_required: definition_digest.is_none(),
        definition_digest,
        plan_digest: String::new(),
        instance_termination_action: "DELETE",
        boot_disk_auto_delete: true,
        no_public_ip: true,
        no_service_accounts: true,
        stack_type: "IPV4_ONLY",
        service_accounts: [],
        non_executing: true,
        provision_until_ms,
        termination_time,
    };
    let mut digest = Sha256::new();
    digest.update(b"tixology/gcp/canary-plan/v1\0");
    digest.update(
        serde_json::to_vec(&plan)
            .map_err(|_| invalid("invalid_gcp_plan", "invalid reviewed GCP plan"))?,
    );
    plan.plan_digest = hex::encode(digest.finalize());
    Ok(plan)
}
