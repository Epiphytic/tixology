//! Embedded loaders for externalized `schemas/ci-migration/v1/*.json` contracts.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CiResult;

pub const SOURCE_CONTRACT_JSON: &str =
    include_str!("../../../schemas/ci-migration/v1/source-contract.json");
pub const IMAGE_POLICY_JSON: &str =
    include_str!("../../../schemas/ci-migration/v1/image-policy.json");
pub const PREPARE_PROFILE_JSON: &str =
    include_str!("../../../schemas/ci-migration/v1/prepare-profile.json");
pub const PUBLISH_PROFILE_JSON: &str =
    include_str!("../../../schemas/ci-migration/v1/publish-profile.json");
pub const CHECKS_CATALOG_JSON: &str =
    include_str!("../../../schemas/ci-migration/v1/checks-catalog.json");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceContract {
    pub schema_version: u32,
    pub base_commit: String,
    pub targets: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosQualificationPolicy {
    pub platform: String,
    pub require_clean_head: bool,
    pub timeout_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImagePolicy {
    pub schema_version: u32,
    pub default_shadow_repo: String,
    pub image_amd64: String,
    pub image_ubuntu_2204: String,
    pub supported_architectures: Vec<String>,
    pub cancel_grace_seconds: u64,
    pub buildx_download_timeout_seconds: u64,
    pub command_timeout_seconds: u64,
    pub allowed_registry_hosts: Vec<String>,
    pub macos_qualification: MacosQualificationPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckProfileEntry {
    pub check_id: String,
    pub version: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub timeout: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareProfile {
    pub schema_version: u32,
    pub workflow_paths: BTreeMap<String, String>,
    pub image: String,
    pub platform: String,
    pub tools: BTreeMap<String, String>,
    pub inputs: Vec<String>,
    pub fixtures: Vec<String>,
    pub checks: BTreeMap<String, CheckProfileEntry>,
    pub obligations: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTargetSpec {
    pub target: String,
    pub labels: Vec<String>,
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glibc_baseline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mach_o_check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rosetta_optional: Option<bool>,
    pub max_checkpoint_seconds: u64,
    pub blocking_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishProfile {
    pub schema_version: u32,
    pub workflow_path: String,
    pub expected_release_digest: String,
    pub image_amd64: String,
    pub image_ubuntu_2204: String,
    pub platform_amd64: String,
    pub tools: BTreeMap<String, String>,
    pub select_inputs: Vec<String>,
    pub publish_inputs: Vec<String>,
    pub fixtures: Vec<String>,
    pub build_targets: Vec<BuildTargetSpec>,
    pub release_admission: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecksCatalog {
    pub schema_version: u32,
    pub max_checkpoint_seconds: u64,
    pub gate_families: BTreeMap<String, String>,
    pub workflows: Vec<String>,
    pub default_image: String,
    pub pr_smoke_paths: Vec<String>,
    pub rust_cache_mounts: Vec<String>,
}

pub fn load_source_contract() -> CiResult<SourceContract> {
    Ok(serde_json::from_str(SOURCE_CONTRACT_JSON)?)
}

pub fn load_image_policy() -> CiResult<ImagePolicy> {
    Ok(serde_json::from_str(IMAGE_POLICY_JSON)?)
}

pub fn load_prepare_profile() -> CiResult<PrepareProfile> {
    Ok(serde_json::from_str(PREPARE_PROFILE_JSON)?)
}

pub fn load_publish_profile() -> CiResult<PublishProfile> {
    Ok(serde_json::from_str(PUBLISH_PROFILE_JSON)?)
}

pub fn load_checks_catalog() -> CiResult<ChecksCatalog> {
    Ok(serde_json::from_str(CHECKS_CATALOG_JSON)?)
}
