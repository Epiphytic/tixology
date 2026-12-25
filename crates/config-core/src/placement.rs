//! Pure local subscription placement admission and effective placement resolver.
//!
//! `admit_local_placement` mirrors `.devcontainer/tix-worker/placement.py` with
//! identical fail-closed semantics.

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
