//! Pure local subscription placement admission and effective placement resolver.
//!
//! `admit_local_placement` is the native replacement for the retired
//! `.devcontainer/tix-worker/placement.py` with identical fail-closed semantics.

use serde::{Deserialize, Serialize};

use crate::{error::ConfigError, model::PlacementConfig, validate::VALID_LOCAL_PROVIDERS};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPlacementPolicy {
    pub user: String,
    pub tenant: String,
    pub task: String,
    pub generation: String,
    pub provider: String,
    pub model: String,
    pub host: String,
    pub expires: i64,
    pub capacity: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPlacementClaim {
    pub user: String,
    pub tenant: String,
    pub task: String,
    pub generation: String,
    pub provider: String,
    pub model: String,
    pub host: String,
    pub expires: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPlacementRequest {
    pub policy: LocalPlacementPolicy,
    pub claim: LocalPlacementClaim,
    pub now: i64,
    pub active: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementDecision {
    pub placement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePlacement {
    pub target: String,
    pub allowed: Vec<String>,
    pub local_allowed_providers: Vec<String>,
}

fn check_matching_field(name: &str, expected: &str, actual: &str) -> Result<(), ConfigError> {
    if expected.trim().is_empty() || actual != expected {
        return Err(ConfigError::new(
            "placement_mismatch",
            format!("Invalid or mismatched {name}"),
        ));
    }
    Ok(())
}

/// Subscription policy JSON schema emitted by `tix devcontainer prepare-policy`.
/// Accepts the documented operator policy metadata fields while still
/// rejecting unknown fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscriptionPlacementPolicy {
    pub user: String,
    pub tenant: String,
    pub task: String,
    pub generation: String,
    pub provider: String,
    pub model: String,
    pub host: String,
    pub expires: i64,
    pub capacity: i64,
    #[serde(default)]
    pub revision: Option<i64>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub permissions: Option<String>,
    #[serde(default)]
    pub receipt_key: Option<String>,
    #[serde(default)]
    pub provisioner: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Parse a local placement policy JSON document, accepting both the minimal
/// `LocalPlacementPolicy` shape and the metadata fields written by
/// `tix devcontainer prepare-policy`. Unknown fields are rejected.
pub fn parse_subscription_placement_policy(
    raw: &str,
) -> Result<LocalPlacementPolicy, serde_json::Error> {
    let parsed: SubscriptionPlacementPolicy = serde_json::from_str(raw)?;
    Ok(LocalPlacementPolicy {
        user: parsed.user,
        tenant: parsed.tenant,
        task: parsed.task,
        generation: parsed.generation,
        provider: parsed.provider,
        model: parsed.model,
        host: parsed.host,
        expires: parsed.expires,
        capacity: parsed.capacity,
    })
}

pub fn admit_local_placement(
    policy: &LocalPlacementPolicy,
    claim: &LocalPlacementClaim,
    now: i64,
    active: i64,
) -> Result<PlacementDecision, ConfigError> {
    check_matching_field("user", &policy.user, &claim.user)?;
    check_matching_field("tenant", &policy.tenant, &claim.tenant)?;
    check_matching_field("task", &policy.task, &claim.task)?;
    check_matching_field("generation", &policy.generation, &claim.generation)?;
    check_matching_field("provider", &policy.provider, &claim.provider)?;
    check_matching_field("model", &policy.model, &claim.model)?;
    check_matching_field("host", &policy.host, &claim.host)?;

    if !VALID_LOCAL_PROVIDERS.contains(&claim.provider.as_str()) || claim.host != "local" {
        return Err(ConfigError::new(
            "placement_denied",
            "Only local native sessions are permitted",
        ));
    }

    if claim.expires != policy.expires || now >= claim.expires {
        return Err(ConfigError::new(
            "placement_expired",
            "Invalid or expired claim",
        ));
    }

    if active < 0 || active >= policy.capacity {
        return Err(ConfigError::new(
            "placement_capacity_exceeded",
            "Invalid concurrency or capacity exceeded",
        ));
    }

    Ok(PlacementDecision {
        placement: "local".into(),
    })
}

pub fn resolve_effective_placement(
    config: &PlacementConfig,
    override_target: Option<&str>,
) -> Result<EffectivePlacement, ConfigError> {
    let target = override_target.unwrap_or(&config.default);
    if !config.allowed.iter().any(|t| t == target) {
        return Err(ConfigError::new(
            "disallowed_placement",
            format!("placement target '{target}' is not in placement.allowed"),
        ));
    }
    Ok(EffectivePlacement {
        target: target.to_owned(),
        allowed: config.allowed.clone(),
        local_allowed_providers: config.local_allowed_providers.clone(),
    })
}
