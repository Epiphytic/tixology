//! Canonical projection and SHA-256 digest of a resolved configuration.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    error::ConfigDiagnostic,
    merge::{ConfigSource, ResolvedConfig},
    model::CentralConfig,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementSummary {
    pub default_target: String,
    pub allowed_targets: Vec<String>,
    pub ci_placement: String,
    pub review_placement: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigProjection {
    pub schema_version: u32,
    pub config_digest: String,
    pub effective: CentralConfig,
    pub sources: BTreeMap<String, ConfigSource>,
    pub secret_refs: Vec<String>,
    pub placement_summary: PlacementSummary,
    pub diagnostics: Vec<ConfigDiagnostic>,
}

pub fn project_resolved_config(resolved: &ResolvedConfig) -> ConfigProjection {
    let cfg = &resolved.config;
    let canonical = serde_json::to_vec(cfg).unwrap_or_default();
    let digest = hex::encode(Sha256::digest(canonical));

    let mut refs = BTreeSet::new();
    refs.insert(cfg.clouds.gcp.secret_ref.clone());
    for p in cfg.clouds.gcp.profiles.values() {
        if let Some(ref sr) = p.secret_ref {
            refs.insert(sr.clone());
        }
    }
    refs.insert(cfg.clouds.cloudflare.account_ref.clone());
    for p in cfg.clouds.cloudflare.profiles.values() {
        if let Some(ref ar) = p.account_ref {
            refs.insert(ar.clone());
        }
    }
    if let Some(ref sr) = cfg.listeners.ci.signer_ref {
        refs.insert(sr.clone());
    }
    refs.insert(cfg.listeners.review.signer_ref.clone());

    ConfigProjection {
        schema_version: cfg.schema_version,
        config_digest: digest,
        effective: cfg.clone(),
        sources: resolved.sources.clone(),
        secret_refs: refs.into_iter().collect(),
        placement_summary: PlacementSummary {
            default_target: cfg.placement.default.clone(),
            allowed_targets: cfg.placement.allowed.clone(),
            ci_placement: cfg.listeners.ci.placement.clone(),
            review_placement: cfg.listeners.review.placement.clone(),
        },
        diagnostics: resolved.diagnostics.clone(),
    }
}
