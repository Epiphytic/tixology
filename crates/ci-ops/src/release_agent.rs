//! Layer 2 Isolated Release Agent engine (`AAF-04`).
//!
//! Enforces the ratified `autonomous-agent-fleet-v2` Section 3.5 boundaries:
//! - Separate cryptographic identity disjoint from builder, reviewer,
//!   review-fixer, and detached-integrator roles, plus a separate tag-signing key.
//! - Narrowed permissions: `READ` on `/task/`, `/spec/repository/`, and
//!   `/history/repository/`; `WRITE` only on designated release-tracking
//!   branches (never `CLAIM`, `APPROVE`, `SECRETS_MANAGE`, `APPEND`, or `SUGGEST`).
//! - Isolated network/host placement (`dedicated-host`, `devcontainer-egress-fence`,
//!   `localvm-isolated`, or `kubernetes-network-policy`), explicit origin-only
//!   egress allowlist, and `allow_production_deploy == false`.
//! - Positive official-repository allowlist in `"production"` mode and shadow
//!   isolation in `"shadow"` mode.
//! - Two governed flows:
//!   1. Phase-boundary `PrepareReleaseNotesPr`: prepares `releases/vX.Y.Z.md` PR
//!      and submits a `Check::PrReview` request without `CLAIM`, self-review, or
//!      self-merge.
//!   2. Merged `ReadyToPublishAndVerify` (and retries): verifies release workflow
//!      on exact merge SHA, publishes/resumes preserving original tag and asset
//!      bytes, independently verifies `vMAJOR.MINOR.PATCH` tag, all four attested
//!      binaries, `tix-agent-turn.zip`, signed `statement.json`, and Tix
//!      provenance, enforces immutable tag/asset/statement commitments across
//!      retries, runs & verifies post-release local CLI installation (`tix --version`
//!      and `tixology --version` matching the latest stable tag), records signed
//!      evidence on the designated release-tracking ticket, and closes out.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::{
    model::CentralConfig,
    validate::{
        has_errors, is_allowed_release_tag_key_ref, is_forbidden_release_agent_signer_ref,
        is_valid_git_ref, is_valid_release_egress_origin, placement_matches_release_isolation,
        validate_central_config, validate_secret_ref,
    },
};
use tixology_identity::{
    evidence::checks::assert_release_agent_signer_separation_canonical,
    is_release_tracking_task_branch, validate_release_agent_grants_canonical,
};
use url::Url;

use crate::{
    error::{CiOpsError, CiResult},
    process::{ProcessOptions, canonical_json_sha256, is_sha1_hex, run_with_deadline},
    release::parse_release_tag,
    release_publish::{ALL_PUBLISHED_ASSETS, BUILD_ASSETS, TARGETS, assert_publication_target},
};

pub const DEFAULT_RELEASE_AGENT_SIGNER_REF: &str = "secret://roles/release-agent";
pub const DEFAULT_RELEASE_TAG_KEY_REF: &str = "secret://roles/release-agent/tag-signing";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAgentConfigOverrides {
    pub placement: Option<String>,
    pub network_isolation_mode: Option<String>,
    pub release_mode: Option<String>,
    pub repository: Option<String>,
    pub repository_id: Option<i64>,
    pub max_slots: Option<u32>,
    pub max_retries: Option<u32>,
    pub base_branch: Option<String>,
    pub verify_local_cli_install: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedReleaseAgentConfig {
    pub placement: String,
    pub network_isolation_mode: String,
    pub signer_ref: String,
    pub tag_key_ref: String,
    pub release_mode: String,
    pub repository: String,
    pub repository_id: i64,
    pub max_slots: u32,
    pub max_retries: u32,
    pub base_branch: String,
    pub egress_allowlist: Vec<String>,
    pub verify_local_cli_install: bool,
    pub allow_production_deploy: bool,
    pub config_digest: String,
}

/// Resolve `[listeners.release_agent]` strictly from `CentralConfig` plus
/// optional CLI overrides while enforcing isolation, signer, and allowlist rules.
pub fn resolve_release_agent_config(
    central: &CentralConfig,
    overrides: &ReleaseAgentConfigOverrides,
) -> CiResult<ResolvedReleaseAgentConfig> {
    let diags = validate_central_config(central);
    if has_errors(&diags) {
        if diags
            .iter()
            .any(|d| d.code == "forbidden_listener_signer_ref")
        {
            return Err(CiOpsError::new(
                "forbidden_listener_signer_ref",
                "listeners.release_agent.signer_ref must not reuse another role signer",
            ));
        }
        if diags
            .iter()
            .any(|d| d.code == "duplicate_listener_signer_ref")
        {
            return Err(CiOpsError::new(
                "duplicate_listener_signer_ref",
                "listeners.release_agent signer/tag keys must be disjoint from all listeners",
            ));
        }
        if diags
            .iter()
            .any(|d| d.code == "production_deploy_forbidden")
        {
            return Err(CiOpsError::new(
                "production_deploy_forbidden",
                "production deployment outside GitHub Releases requires explicit operator authorization",
            ));
        }
        return Err(CiOpsError::new(
            "invalid_config",
            "central configuration failed validation",
        ));
    }

    let ra = central.listeners.release_agent.clone().unwrap_or_default();
    if !ra.enabled {
        return Err(CiOpsError::new(
            "release_agent_disabled",
            "listeners.release_agent.enabled is false",
        ));
    }

    let placement = overrides
        .placement
        .clone()
        .unwrap_or_else(|| ra.placement.clone());
    let network_isolation_mode = overrides
        .network_isolation_mode
        .clone()
        .unwrap_or_else(|| ra.network_isolation_mode.clone());
    let release_mode = overrides
        .release_mode
        .clone()
        .unwrap_or_else(|| ra.release_mode.clone());
    let repository = overrides
        .repository
        .clone()
        .unwrap_or_else(|| ra.repository.clone());
    let repository_id = overrides.repository_id.unwrap_or(ra.repository_id);
    let max_slots = overrides.max_slots.or(ra.max_slots).unwrap_or(1);
    let max_retries = overrides.max_retries.unwrap_or(ra.max_retries);
    let base_branch = overrides
        .base_branch
        .clone()
        .unwrap_or_else(|| ra.base_branch.clone());
    let verify_local_cli_install = overrides
        .verify_local_cli_install
        .unwrap_or(ra.verify_local_cli_install);

    if ra.allow_production_deploy {
        return Err(CiOpsError::new(
            "production_deploy_forbidden",
            "production deployment outside GitHub Releases requires explicit operator authorization",
        ));
    }
    if !central.placement.allowed.iter().any(|p| p == &placement) {
        return Err(CiOpsError::new(
            "disallowed_placement",
            format!("placement target '{placement}' is not in placement.allowed"),
        ));
    }
    if !placement_matches_release_isolation(&placement, &network_isolation_mode) {
        return Err(CiOpsError::new(
            "incompatible_release_isolation",
            format!(
                "network_isolation_mode '{network_isolation_mode}' does not match placement '{placement}'"
            ),
        ));
    }
    if !validate_secret_ref(&ra.signer_ref) || is_forbidden_release_agent_signer_ref(&ra.signer_ref)
    {
        return Err(CiOpsError::new(
            "forbidden_listener_signer_ref",
            "listeners.release_agent.signer_ref must be a dedicated release-agent secret ref",
        ));
    }
    if !is_allowed_release_tag_key_ref(&ra.tag_key_ref, &ra.signer_ref) {
        return Err(CiOpsError::new(
            "forbidden_release_tag_key_ref",
            "listeners.release_agent.tag_key_ref must be distinct from signer_ref and release-scoped",
        ));
    }
    assert_publication_target(&repository, repository_id, &release_mode)?;
    if max_slots == 0 || max_slots > 64 {
        return Err(CiOpsError::new(
            "invalid_config",
            "release_agent max_slots must be within 1..=64",
        ));
    }
    if max_retries == 0 || max_retries > 16 {
        return Err(CiOpsError::new(
            "invalid_config",
            "release_agent max_retries must be within 1..=16",
        ));
    }
    if !is_valid_git_ref(&base_branch) {
        return Err(CiOpsError::new(
            "invalid_config",
            "release_agent base_branch must be a safe git ref",
        ));
    }
    if ra.egress_allowlist.is_empty()
        || !ra
            .egress_allowlist
            .iter()
            .all(|o| is_valid_release_egress_origin(o))
    {
        return Err(CiOpsError::new(
            "invalid_release_egress_origin",
            "release_agent egress_allowlist must contain valid origin-only URLs",
        ));
    }

    let config_digest = canonical_json_sha256(&json!({
        "placement": placement,
        "network_isolation_mode": network_isolation_mode,
        "signer_ref": ra.signer_ref,
        "tag_key_ref": ra.tag_key_ref,
        "release_mode": release_mode,
        "repository": repository,
        "repository_id": repository_id,
        "max_slots": max_slots,
        "max_retries": max_retries,
        "base_branch": base_branch,
        "egress_allowlist": ra.egress_allowlist,
        "verify_local_cli_install": verify_local_cli_install,
        "allow_production_deploy": false,
    }))?;

    Ok(ResolvedReleaseAgentConfig {
        placement,
        network_isolation_mode,
        signer_ref: ra.signer_ref,
        tag_key_ref: ra.tag_key_ref,
        release_mode,
        repository,
        repository_id,
        max_slots,
        max_retries,
        base_branch,
        egress_allowlist: ra.egress_allowlist,
        verify_local_cli_install,
        allow_production_deploy: false,
        config_digest,
    })
}

/// Validate `(tree, branch, actions)` tuples against AAF-01 Section 3.5.
pub fn validate_release_agent_grant_boundary(
    grants: &[(String, String, Vec<String>)],
) -> CiResult<()> {
    let action_slices: Vec<Vec<&str>> = grants
        .iter()
        .map(|(_, _, actions)| actions.iter().map(String::as_str).collect())
        .collect();
    let tuples: Vec<(&str, &str, &[&str])> = grants
        .iter()
        .zip(action_slices.iter())
        .map(|((tree, branch, _), actions)| (tree.as_str(), branch.as_str(), actions.as_slice()))
        .collect();
    validate_release_agent_grants_canonical(&tuples)
        .map_err(|(code, msg)| CiOpsError::new(code, msg))
}

/// Enforce canonical BIP-340 signer separation between the Isolated Release
/// Agent and every peer autonomous fleet role.
pub fn verify_release_agent_signer_separation(
    release_agent_pubkey: &str,
    other_role_pubkeys: &[(&str, &str)],
) -> CiResult<[u8; 32]> {
    assert_release_agent_signer_separation_canonical(release_agent_pubkey, other_role_pubkeys)
        .map_err(|(code, msg)| CiOpsError::new(code, msg))
}

fn canonical_origin(raw: &str) -> CiResult<String> {
    let parsed = Url::parse(raw).map_err(|_| CiOpsError::new("egress_denied", "invalid URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CiOpsError::new(
            "egress_denied",
            "URL userinfo is forbidden for release-agent egress",
        ));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(CiOpsError::new(
            "egress_denied",
            "only https:// or loopback http:// egress schemes are allowed",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CiOpsError::new("egress_denied", "URL missing host"))?
        .to_ascii_lowercase();
    if scheme == "http" && !matches!(host.as_str(), "127.0.0.1" | "[::1]" | "localhost") {
        return Err(CiOpsError::new(
            "egress_denied",
            "plain http:// egress is restricted to loopback",
        ));
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let origin = match parsed.port() {
        Some(port) if port != default_port => format!("{scheme}://{host}:{port}"),
        _ => format!("{scheme}://{host}"),
    };
    if !is_valid_release_egress_origin(&origin) {
        return Err(CiOpsError::new(
            "egress_denied",
            "destination origin is forbidden by release-agent egress policy",
        ));
    }
    Ok(origin)
}

/// Enforce that `url`'s canonical origin is explicitly present in `allowlist`.
pub fn enforce_egress_allowlist(url: &str, allowlist: &[String]) -> CiResult<String> {
    if allowlist.is_empty() {
        return Err(CiOpsError::new(
            "egress_denied",
            "release-agent egress_allowlist must not be empty",
        ));
    }
    let target_origin = canonical_origin(url)?;
    let mut allowed = BTreeSet::new();
    for entry in allowlist {
        if !is_valid_release_egress_origin(entry) {
            return Err(CiOpsError::new(
                "egress_denied",
                format!("invalid egress allowlist origin: {entry}"),
            ));
        }
        allowed.insert(canonical_origin(entry)?);
    }
    if !allowed.contains(&target_origin) {
        return Err(CiOpsError::new(
            "egress_denied",
            format!("egress origin '{target_origin}' is not in release-agent allowlist"),
        ));
    }
    Ok(target_origin)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCliInstallEvidence {
    pub tag: String,
    pub expected_version: String,
    pub tix_bin: PathBuf,
    pub tixology_bin: PathBuf,
    pub tix_version_output: String,
    pub tixology_version_output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_tix_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_tixology_sha256: Option<String>,
}

/// Resolve the published release asset name for the current host platform.
pub fn host_cli_asset_name() -> CiResult<&'static str> {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("aarch64", "macos") => Ok("tix-aarch64-apple-darwin"),
        ("x86_64", "macos") => Ok("tix-x86_64-apple-darwin"),
        ("aarch64", "linux") => Ok("tix-aarch64-unknown-linux-gnu"),
        ("x86_64", "linux") => Ok("tix-x86_64-unknown-linux-gnu"),
        (arch, os) => Err(CiOpsError::new(
            "unsupported_host_target",
            format!("no published CLI binary target for {arch}/{os}"),
        )),
    }
}

/// Validate a release-tracking ticket ID (must start with ASCII alphanumeric
/// and contain only `[A-Za-z0-9._:-]`, preventing CLI flag injection).
pub fn is_valid_release_ticket_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && !id.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b':' | b'-'))
}

fn sha256_file_hex(path: &Path) -> CiResult<String> {
    let mut file = File::open(path).map_err(|e| {
        CiOpsError::new(
            "cli_install_verify_failed",
            format!("cannot open installed binary {}: {e}", path.display()),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            CiOpsError::new(
                "cli_install_verify_failed",
                format!("cannot read installed binary {}: {e}", path.display()),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn normalize_sha256_hex(raw: &str) -> &str {
    raw.strip_prefix("sha256:").unwrap_or(raw)
}

/// Verify that installed `tix` and `tixology` executables both report the exact
/// semantic version matching `expected_tag` (`vMAJOR.MINOR.PATCH`).
pub fn verify_local_cli_installation(
    tix_bin: &Path,
    tixology_bin: &Path,
    expected_tag: &str,
) -> CiResult<LocalCliInstallEvidence> {
    let parsed = parse_release_tag(expected_tag)
        .ok_or_else(|| CiOpsError::new("invalid_tag", "expected strict vMAJOR.MINOR.PATCH tag"))?;
    let expected_version = parsed.to_string();
    let expected_tix = format!("tix {expected_version}");
    let expected_tixology = format!("tixology {expected_version}");

    let mut clean_env = BTreeMap::new();
    clean_env.insert(
        "PATH".to_owned(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
    );
    if let Ok(home) = std::env::var("HOME") {
        clean_env.insert("HOME".to_owned(), home);
    }
    let opts = ProcessOptions {
        env: Some(&clean_env),
        clear_env: true,
        timeout: Duration::from_secs(15),
        ..Default::default()
    };

    let tix_res = run_with_deadline(
        &tix_bin.to_string_lossy(),
        &["--version".to_owned()],
        &opts,
        None,
    )?;
    if tix_res.timed_out || tix_res.status != 0 {
        return Err(CiOpsError::new(
            "cli_install_verify_failed",
            "tix --version failed or timed out",
        ));
    }
    let tix_out = String::from_utf8_lossy(&tix_res.stdout).trim().to_owned();
    if tix_out != expected_tix {
        return Err(CiOpsError::new(
            "cli_version_mismatch",
            format!("tix --version reported '{tix_out}', expected '{expected_tix}'"),
        ));
    }

    let tixology_res = run_with_deadline(
        &tixology_bin.to_string_lossy(),
        &["--version".to_owned()],
        &opts,
        None,
    )?;
    if tixology_res.timed_out || tixology_res.status != 0 {
        return Err(CiOpsError::new(
            "cli_install_verify_failed",
            "tixology --version failed or timed out",
        ));
    }
    let tixology_out = String::from_utf8_lossy(&tixology_res.stdout)
        .trim()
        .to_owned();
    if tixology_out != expected_tixology {
        return Err(CiOpsError::new(
            "cli_version_mismatch",
            format!("tixology --version reported '{tixology_out}', expected '{expected_tixology}'"),
        ));
    }

    Ok(LocalCliInstallEvidence {
        tag: expected_tag.to_owned(),
        expected_version,
        tix_bin: tix_bin.to_path_buf(),
        tixology_bin: tixology_bin.to_path_buf(),
        tix_version_output: tix_out,
        tixology_version_output: tixology_out,
        installed_tix_sha256: sha256_file_hex(tix_bin).ok(),
        installed_tixology_sha256: sha256_file_hex(tixology_bin).ok(),
    })
}

/// Verify both installed CLI binaries' `--version` outputs AND assert their
/// SHA-256 matches the verified host asset digest from `PublishedReleaseEvidence`.
pub fn verify_local_cli_installation_with_digest(
    tix_bin: &Path,
    tixology_bin: &Path,
    expected_tag: &str,
    expected_asset_sha256: &str,
) -> CiResult<LocalCliInstallEvidence> {
    let expected_hex = normalize_sha256_hex(expected_asset_sha256).to_ascii_lowercase();
    if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CiOpsError::new(
            "invalid_expected_digest",
            "expected host CLI asset SHA-256 must be 64 hex characters",
        ));
    }
    let mut ev = verify_local_cli_installation(tix_bin, tixology_bin, expected_tag)?;
    let tix_sha = sha256_file_hex(tix_bin)?;
    let tixology_sha = sha256_file_hex(tixology_bin)?;
    if tix_sha != expected_hex {
        return Err(CiOpsError::new(
            "cli_digest_mismatch",
            format!(
                "installed tix SHA-256 {tix_sha} does not match verified release asset {expected_hex}"
            ),
        ));
    }
    if tixology_sha != expected_hex {
        return Err(CiOpsError::new(
            "cli_digest_mismatch",
            format!(
                "installed tixology SHA-256 {tixology_sha} does not match verified release asset {expected_hex}"
            ),
        ));
    }
    ev.installed_tix_sha256 = Some(tix_sha);
    ev.installed_tixology_sha256 = Some(tixology_sha);
    Ok(ev)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStepState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_kind: Option<String>,
    pub release_notes_pr_number: Option<u64>,
    pub release_notes_branch: Option<String>,
    pub pr_review_request_id: Option<String>,
    pub merge_commit: Option<String>,
    pub workflow_verified: bool,
    pub tag_sha: Option<String>,
    pub release_id: Option<i64>,
    pub statement_sha256: Option<String>,
    pub asset_digests: BTreeMap<String, String>,
    pub published: bool,
    pub provenance_verified: bool,
    pub local_cli_installed: bool,
    pub local_cli_tix_version: Option<String>,
    pub local_cli_tixology_version: Option<String>,
    pub evidence_recorded: bool,
    pub closed_out: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseKey {
    pub tag: String,
    pub commit: String,
    pub release_ticket_id: String,
    pub revision: i64,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseStoreReservation {
    Reserved {
        attempt: u32,
        checkpoints: ReleaseStepState,
    },
    AlreadyCompleted {
        attempt: u32,
        summary: String,
    },
    InFlight {
        attempt: u32,
    },
    RetryCapExceeded {
        tag: String,
        attempts_used: u32,
        max_retries: u32,
    },
}

pub trait ReleaseStateStore {
    fn reserve(&mut self, key: &ReleaseKey, now_secs: u64) -> CiResult<ReleaseStoreReservation>;
    fn release_waiting_pr_review(
        &mut self,
        key: &ReleaseKey,
        state: &ReleaseStepState,
        now_secs: u64,
    ) -> CiResult<()>;
    /// Release an `InFlight` reservation without consuming a retry attempt
    /// (e.g. while waiting for CI workflow completion).
    fn release_waiting(
        &mut self,
        key: &ReleaseKey,
        state: &ReleaseStepState,
        _reason_code: &str,
        now_secs: u64,
    ) -> CiResult<()> {
        self.release_waiting_pr_review(key, state, now_secs)
    }
    fn update_checkpoints(
        &mut self,
        key: &ReleaseKey,
        state: &ReleaseStepState,
        now_secs: u64,
    ) -> CiResult<()>;
    fn complete(
        &mut self,
        key: &ReleaseKey,
        tag_sha: Option<String>,
        release_id: Option<i64>,
        statement_sha256: Option<String>,
        summary: &str,
        now_secs: u64,
    ) -> CiResult<()>;
    fn record_failure(
        &mut self,
        key: &ReleaseKey,
        failure_code: &str,
        now_secs: u64,
    ) -> CiResult<()>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseWorkKind {
    PrepareReleaseNotesPr,
    VerifyWorkflowRelease,
    PublishAndVerify,
}

impl ReleaseWorkKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PrepareReleaseNotesPr => "prepare_release_notes_pr",
            Self::VerifyWorkflowRelease => "verify_workflow_release",
            Self::PublishAndVerify => "publish_and_verify",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseWorkItem {
    pub tag: String,
    pub commit: String,
    pub release_ticket_id: String,
    pub release_ticket_branch: String,
    pub revision: i64,
    pub kind: ReleaseWorkKind,
    pub notes_pr_number: Option<u64>,
    pub notes_branch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseWorkflowStatus {
    pub passed: bool,
    pub commit: String,
    pub run_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedReleaseEvidence {
    pub tag: String,
    pub tag_sha: String,
    pub commit: String,
    pub release_id: i64,
    pub statement_sha256: Option<String>,
    pub asset_digests: BTreeMap<String, String>,
    pub attested_targets: Vec<String>,
    pub provenance_verified: bool,
    pub already_published: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedPrHandoff {
    pub pr_number: u64,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_review_request_id: Option<String>,
}

pub trait ReleaseWatchClient {
    fn check_release_workflow(
        &mut self,
        tag: &str,
        commit: &str,
    ) -> CiResult<ReleaseWorkflowStatus>;
    /// Verify `commit` is reachable on the configured base branch without
    /// requiring a prior `release.yml` publication (used for `PublishAndVerify`).
    fn check_commit_on_base_branch(&mut self, commit: &str) -> CiResult<ReleaseWorkflowStatus> {
        self.check_release_workflow("", commit)
    }
}

pub trait ReleasePrHandoffClient {
    /// Prepare the `releases/vX.Y.Z.md` PR (and optional real `Check::PrReview`
    /// request receipt) without `CLAIM`, self-review, or self-merge.
    fn prepare_and_request_pr_review(
        &mut self,
        item: &ReleaseWorkItem,
    ) -> CiResult<PreparedPrHandoff>;
}

pub trait ReleaseExecutionBackend {
    /// Execute or resume immutable release publication and independent
    /// verification of tag, all 4 attested targets, plugin zip, statement,
    /// and Tix provenance.
    fn publish_and_verify(
        &mut self,
        item: &ReleaseWorkItem,
        prior: &ReleaseStepState,
    ) -> CiResult<PublishedReleaseEvidence>;
    /// Independently verify a release already published by `release.yml`
    /// (lightweight or annotated tag resolving to `commit`, 4 binaries +
    /// `tix-agent-turn.zip`, no `statement.json` required).
    fn verify_workflow_release(
        &mut self,
        _item: &ReleaseWorkItem,
        _prior: &ReleaseStepState,
    ) -> CiResult<PublishedReleaseEvidence> {
        Err(CiOpsError::new(
            "verify_workflow_release_not_configured",
            "VerifyWorkflowRelease requires a workflow verification backend",
        ))
    }
}

pub trait LocalCliInstaller {
    fn install_and_verify(
        &mut self,
        tag: &str,
        commit: &str,
        expected_asset_sha256: &str,
    ) -> CiResult<LocalCliInstallEvidence>;
}

/// Real `LocalCliInstaller` invoking `setup.sh` in a scrubbed environment
/// pinned to `TIX_EXPECTED_RELEASE_TAG` and `TIX_EXPECTED_RELEASE_COMMIT`,
/// then verifying both `tix --version`, `tixology --version`, and SHA-256
/// equality against the verified host asset digest in `PublishedReleaseEvidence`.
pub struct SetupShLocalCliInstaller {
    pub setup_script: PathBuf,
    pub install_dir: PathBuf,
}

impl LocalCliInstaller for SetupShLocalCliInstaller {
    fn install_and_verify(
        &mut self,
        tag: &str,
        commit: &str,
        expected_asset_sha256: &str,
    ) -> CiResult<LocalCliInstallEvidence> {
        let mut env = BTreeMap::new();
        for key in ["PATH", "HOME", "TMPDIR", "USER", "LANG"] {
            if let Ok(val) = std::env::var(key) {
                env.insert(key.to_owned(), val);
            }
        }
        env.entry("PATH".to_owned())
            .or_insert_with(|| "/usr/bin:/bin".to_owned());
        env.insert("TIX_EXPECTED_RELEASE_TAG".to_owned(), tag.to_owned());
        env.insert("TIX_EXPECTED_RELEASE_COMMIT".to_owned(), commit.to_owned());
        env.insert(
            "TIX_INSTALL_DIR".to_owned(),
            self.install_dir.to_string_lossy().into_owned(),
        );
        let res = run_with_deadline(
            "bash",
            &[self.setup_script.to_string_lossy().into_owned()],
            &ProcessOptions {
                env: Some(&env),
                clear_env: true,
                timeout: Duration::from_secs(300),
                ..Default::default()
            },
            None,
        )?;
        if res.timed_out || res.status != 0 {
            return Err(CiOpsError::new(
                "cli_install_failed",
                "setup.sh post-release CLI installation failed",
            ));
        }
        verify_local_cli_installation_with_digest(
            &self.install_dir.join("tix"),
            &self.install_dir.join("tixology"),
            tag,
            expected_asset_sha256,
        )
    }
}

pub trait ReleaseTrackingClient {
    fn record_release_evidence(
        &mut self,
        ticket_id: &str,
        ticket_branch: &str,
        evidence_json: &Value,
    ) -> CiResult<()>;
    fn close_release_ticket(
        &mut self,
        ticket_id: &str,
        ticket_branch: &str,
        summary: &str,
    ) -> CiResult<()>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseEligibilityDecision {
    Eligible,
    Refuse { code: String, reason: String },
}

pub fn evaluate_release_eligibility(
    config: &ResolvedReleaseAgentConfig,
    item: &ReleaseWorkItem,
    release_agent_pubkey: &str,
    other_role_pubkeys: &[(&str, &str)],
    grants: &[(String, String, Vec<String>)],
) -> ReleaseEligibilityDecision {
    if parse_release_tag(&item.tag).is_none() {
        return ReleaseEligibilityDecision::Refuse {
            code: "invalid_tag".into(),
            reason: "release tag must be strict vMAJOR.MINOR.PATCH".into(),
        };
    }
    if !is_sha1_hex(&item.commit) {
        return ReleaseEligibilityDecision::Refuse {
            code: "invalid_commit".into(),
            reason: "release commit must be 40-char lowercase hex".into(),
        };
    }
    if !is_valid_release_ticket_id(&item.release_ticket_id) {
        return ReleaseEligibilityDecision::Refuse {
            code: "invalid_ticket_id".into(),
            reason: "release_ticket_id must match ^[A-Za-z0-9][A-Za-z0-9._:-]*$".into(),
        };
    }
    if !is_release_tracking_task_branch(&item.release_ticket_branch) {
        return ReleaseEligibilityDecision::Refuse {
            code: "forbidden_ticket_branch".into(),
            reason: "release-agent may only write to designated release tracking branches".into(),
        };
    }
    if config.allow_production_deploy {
        return ReleaseEligibilityDecision::Refuse {
            code: "production_deploy_forbidden".into(),
            reason: "production deployment outside GitHub Releases requires operator auth".into(),
        };
    }
    if !placement_matches_release_isolation(&config.placement, &config.network_isolation_mode) {
        return ReleaseEligibilityDecision::Refuse {
            code: "incompatible_release_isolation".into(),
            reason: "placement and network_isolation_mode do not match".into(),
        };
    }
    if let Err(err) = assert_publication_target(
        &config.repository,
        config.repository_id,
        &config.release_mode,
    ) {
        return ReleaseEligibilityDecision::Refuse {
            code: err.code,
            reason: err.message,
        };
    }
    if let Err(err) =
        verify_release_agent_signer_separation(release_agent_pubkey, other_role_pubkeys)
    {
        return ReleaseEligibilityDecision::Refuse {
            code: err.code,
            reason: err.message,
        };
    }
    if let Err(err) = validate_release_agent_grant_boundary(grants) {
        return ReleaseEligibilityDecision::Refuse {
            code: err.code,
            reason: err.message,
        };
    }
    ReleaseEligibilityDecision::Eligible
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAgentOutcome {
    pub status: String,
    pub tag: String,
    pub attempt: u32,
    pub tag_sha: Option<String>,
    pub release_id: Option<i64>,
    pub statement_sha256: Option<String>,
    pub cli_install_verified: bool,
    pub summary: String,
}

fn verify_published_evidence_completeness_and_immutability(
    item: &ReleaseWorkItem,
    prior: &ReleaseStepState,
    ev: &PublishedReleaseEvidence,
    require_statement: bool,
) -> CiResult<()> {
    if ev.tag != item.tag || ev.commit != item.commit {
        return Err(CiOpsError::new(
            "release_coordinate_mismatch",
            "verified release tag or commit differs from requested work item",
        ));
    }
    if parse_release_tag(&ev.tag).is_none() || !is_sha1_hex(&ev.tag_sha) || ev.release_id <= 0 {
        return Err(CiOpsError::new(
            "invalid_release_evidence",
            "verified release evidence has invalid tag, tag_sha, or release_id",
        ));
    }
    if !ev.provenance_verified {
        return Err(CiOpsError::new(
            "provenance_unverified",
            "release provenance/attestations must be verified before closeout",
        ));
    }
    if require_statement && ev.statement_sha256.is_none() {
        return Err(CiOpsError::new(
            "missing_release_statement",
            "PublishAndVerify requires a verified statement.json SHA-256",
        ));
    }
    let req_targets: BTreeSet<&str> = TARGETS.into_iter().collect();
    let obs_targets: BTreeSet<&str> = ev.attested_targets.iter().map(String::as_str).collect();
    if obs_targets != req_targets {
        return Err(CiOpsError::new(
            "missing_attested_targets",
            "all four attested CLI binary targets are required before closeout",
        ));
    }
    let req_assets: BTreeSet<&str> = if require_statement {
        ALL_PUBLISHED_ASSETS.into_iter().collect()
    } else {
        BUILD_ASSETS.into_iter().collect()
    };
    let obs_assets: BTreeSet<&str> = ev.asset_digests.keys().map(String::as_str).collect();
    if obs_assets != req_assets {
        let msg = if require_statement {
            "all six published release assets (4 binaries, plugin zip, statement.json) are required"
        } else {
            "all five workflow release assets (4 binaries and plugin zip) are required"
        };
        return Err(CiOpsError::new("missing_release_assets", msg));
    }
    if let Some(prev_tag_sha) = &prior.tag_sha
        && prev_tag_sha != &ev.tag_sha
    {
        return Err(CiOpsError::new(
            "immutable_release_mismatch",
            "tag_sha changed on retry; refusing to replace original release tag",
        ));
    }
    if let (Some(prev_stmt), Some(new_stmt)) = (&prior.statement_sha256, &ev.statement_sha256)
        && prev_stmt != new_stmt
    {
        return Err(CiOpsError::new(
            "immutable_release_mismatch",
            "statement_sha256 changed on retry; refusing to replace original statement",
        ));
    }
    if prior.statement_sha256.is_some() && ev.statement_sha256.is_none() {
        return Err(CiOpsError::new(
            "immutable_release_mismatch",
            "statement_sha256 disappeared on retry; refusing to downgrade release commitment",
        ));
    }
    for (name, prev_digest) in &prior.asset_digests {
        match ev.asset_digests.get(name) {
            Some(new_digest) if new_digest == prev_digest => {}
            _ => {
                return Err(CiOpsError::new(
                    "immutable_release_mismatch",
                    format!(
                        "asset digest for '{name}' changed on retry; original bytes must be preserved"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Execute one durable, fail-closed tick of the Isolated Release Agent.
#[allow(clippy::too_many_arguments)]
pub fn run_release_agent_tick(
    config: &ResolvedReleaseAgentConfig,
    item: &ReleaseWorkItem,
    release_agent_pubkey: &str,
    other_role_pubkeys: &[(&str, &str)],
    grants: &[(String, String, Vec<String>)],
    watch: &mut dyn ReleaseWatchClient,
    pr_handoff: &mut dyn ReleasePrHandoffClient,
    backend: &mut dyn ReleaseExecutionBackend,
    installer: &mut dyn LocalCliInstaller,
    tracker: &mut dyn ReleaseTrackingClient,
    store: &mut dyn ReleaseStateStore,
    now_secs: u64,
) -> CiResult<ReleaseAgentOutcome> {
    if let ReleaseEligibilityDecision::Refuse { code, reason } = evaluate_release_eligibility(
        config,
        item,
        release_agent_pubkey,
        other_role_pubkeys,
        grants,
    ) {
        return Err(CiOpsError::new(code, reason));
    }

    let key = ReleaseKey {
        tag: item.tag.clone(),
        commit: item.commit.clone(),
        release_ticket_id: item.release_ticket_id.clone(),
        revision: item.revision,
    };

    let (attempt, mut state) = match store.reserve(&key, now_secs)? {
        ReleaseStoreReservation::Reserved {
            attempt,
            checkpoints,
        } => (attempt, checkpoints),
        ReleaseStoreReservation::AlreadyCompleted { attempt, summary } => {
            return Ok(ReleaseAgentOutcome {
                status: "already_completed".into(),
                tag: item.tag.clone(),
                attempt,
                tag_sha: None,
                release_id: None,
                statement_sha256: None,
                cli_install_verified: true,
                summary,
            });
        }
        ReleaseStoreReservation::InFlight { attempt } => {
            return Err(CiOpsError::new(
                "in_flight",
                format!(
                    "release attempt {attempt} is already in flight for {}",
                    item.tag
                ),
            ));
        }
        ReleaseStoreReservation::RetryCapExceeded {
            tag,
            attempts_used,
            max_retries,
        } => {
            return Err(CiOpsError::new(
                "retry_cap_exceeded",
                format!("retry cap exceeded for {tag} ({attempts_used}/{max_retries})"),
            ));
        }
    };

    // V4-1: PrepareReleaseNotesPr must NOT lock TagCommitment.work_kind or commit,
    // so the subsequent VerifyWorkflowRelease or PublishAndVerify tick on the merged
    // commit proceeds cleanly.
    if item.kind == ReleaseWorkKind::PrepareReleaseNotesPr {
        match pr_handoff.prepare_and_request_pr_review(item) {
            Ok(handoff) => {
                state.release_notes_pr_number = Some(handoff.pr_number);
                state.release_notes_branch = Some(handoff.branch.clone());
                state.pr_review_request_id = handoff.pr_review_request_id.clone();
                store.release_waiting_pr_review(&key, &state, now_secs)?;
                let (status, summary) = match &handoff.pr_review_request_id {
                    Some(req_id) => (
                        "awaiting_pr_review".into(),
                        format!(
                            "Release notes PR #{} submitted for Check::PrReview ({req_id})",
                            handoff.pr_number
                        ),
                    ),
                    None => (
                        "pr_opened_awaiting_review_dispatch".into(),
                        format!(
                            "Release notes PR #{} opened on {} awaiting Check::PrReview dispatch",
                            handoff.pr_number, handoff.branch
                        ),
                    ),
                };
                return Ok(ReleaseAgentOutcome {
                    status,
                    tag: item.tag.clone(),
                    attempt,
                    tag_sha: None,
                    release_id: None,
                    statement_sha256: None,
                    cli_install_verified: false,
                    summary,
                });
            }
            Err(err) => {
                let _ = store.record_failure(&key, &err.code, now_secs);
                return Err(err);
            }
        }
    }

    // V3-1: Bind and enforce immutable release work_kind (VerifyWorkflowRelease vs PublishAndVerify)
    // before skipping any step or reusing checkpoints.
    if let Some(prev_kind) = &state.work_kind
        && prev_kind != item.kind.as_str()
    {
        let _ = store.record_failure(&key, "work_kind_mismatch", now_secs);
        return Err(CiOpsError::new(
            "work_kind_mismatch",
            format!(
                "cannot switch work_kind from '{prev_kind}' to '{}' for {}",
                item.kind.as_str(),
                item.tag
            ),
        ));
    }
    if state.work_kind.is_none() {
        state.work_kind = Some(item.kind.as_str().to_owned());
        store.update_checkpoints(&key, &state, now_secs)?;
    }

    let is_workflow_verify = item.kind == ReleaseWorkKind::VerifyWorkflowRelease;

    // Step 1:
    // - VerifyWorkflowRelease confirms release.yml passed on exact merge commit on base_branch.
    // - PublishAndVerify confirms commit is on base_branch (without requiring a conflicting workflow tag).
    if !state.workflow_verified {
        let wf_res = if is_workflow_verify {
            watch.check_release_workflow(&item.tag, &item.commit)
        } else {
            watch.check_commit_on_base_branch(&item.commit)
        };
        let wf = match wf_res {
            Ok(wf) => wf,
            Err(err) => {
                let _ = store.record_failure(&key, &err.code, now_secs);
                return Err(err);
            }
        };
        if !wf.passed || wf.commit != item.commit {
            // NS1: Waiting for CI must release the reservation without burning a retry.
            store.release_waiting(&key, &state, "waiting_for_workflow", now_secs)?;
            return Ok(ReleaseAgentOutcome {
                status: "waiting_for_workflow".into(),
                tag: item.tag.clone(),
                attempt,
                tag_sha: state.tag_sha,
                release_id: state.release_id,
                statement_sha256: state.statement_sha256,
                cli_install_verified: false,
                summary: format!(
                    "Waiting for release readiness for {} at {}: {}",
                    item.tag, item.commit, wf.detail
                ),
            });
        }
        state.workflow_verified = true;
        state.merge_commit = Some(wf.commit);
        store.update_checkpoints(&key, &state, now_secs)?;
    }

    // Step 2:
    // - VerifyWorkflowRelease verifies the release published by release.yml (5 build assets, no statement.json).
    // - PublishAndVerify publishes/resumes and verifies SSH-signed annotated tag + 6 assets + statement.json.
    if !state.provenance_verified || !state.published {
        let ev_res = if is_workflow_verify {
            backend.verify_workflow_release(item, &state)
        } else {
            backend.publish_and_verify(item, &state)
        };
        let ev = match ev_res {
            Ok(ev) => ev,
            Err(err) => {
                let _ = store.record_failure(&key, &err.code, now_secs);
                return Err(err);
            }
        };
        if let Err(err) = verify_published_evidence_completeness_and_immutability(
            item,
            &state,
            &ev,
            !is_workflow_verify,
        ) {
            let _ = store.record_failure(&key, &err.code, now_secs);
            return Err(err);
        }
        state.tag_sha = Some(ev.tag_sha);
        state.release_id = Some(ev.release_id);
        state.statement_sha256 = ev.statement_sha256;
        state.asset_digests = ev.asset_digests;
        state.published = true;
        state.provenance_verified = true;
        store.update_checkpoints(&key, &state, now_secs)?;
    }

    // Step 3: Post-release local CLI installation, version, & SHA-256 digest verification BEFORE closeout.
    if config.verify_local_cli_install && !state.local_cli_installed {
        let host_asset = match host_cli_asset_name() {
            Ok(name) => name,
            Err(err) => {
                let _ = store.record_failure(&key, &err.code, now_secs);
                return Err(err);
            }
        };
        let Some(expected_asset_digest) = state.asset_digests.get(host_asset).cloned() else {
            let _ = store.record_failure(&key, "missing_host_asset_digest", now_secs);
            return Err(CiOpsError::new(
                "missing_host_asset_digest",
                format!(
                    "verified release evidence missing host target asset digest for {host_asset}"
                ),
            ));
        };
        let cli_ev =
            match installer.install_and_verify(&item.tag, &item.commit, &expected_asset_digest) {
                Ok(ev) => ev,
                Err(err) => {
                    let _ = store.record_failure(&key, &err.code, now_secs);
                    return Err(err);
                }
            };
        let expected_semver = item.tag.trim_start_matches('v');
        let expected_hex = normalize_sha256_hex(&expected_asset_digest).to_ascii_lowercase();
        let digest_ok = cli_ev
            .installed_tix_sha256
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(&expected_hex))
            && cli_ev
                .installed_tixology_sha256
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(&expected_hex));
        if cli_ev.expected_version != expected_semver
            || cli_ev.tix_version_output != format!("tix {expected_semver}")
            || cli_ev.tixology_version_output != format!("tixology {expected_semver}")
        {
            let _ = store.record_failure(&key, "cli_version_mismatch", now_secs);
            return Err(CiOpsError::new(
                "cli_version_mismatch",
                "installed CLI versions do not match latest stable release tag",
            ));
        }
        if !digest_ok {
            let _ = store.record_failure(&key, "cli_digest_mismatch", now_secs);
            return Err(CiOpsError::new(
                "cli_digest_mismatch",
                "installed CLI binary SHA-256 does not match verified release asset digest",
            ));
        }
        state.local_cli_installed = true;
        state.local_cli_tix_version = Some(cli_ev.tix_version_output);
        state.local_cli_tixology_version = Some(cli_ev.tixology_version_output);
        store.update_checkpoints(&key, &state, now_secs)?;
    }

    // Step 4: Record signed release evidence on the designated release-tracking ticket.
    if !state.evidence_recorded {
        let evidence = json!({
            "tag": item.tag,
            "commit": item.commit,
            "repository": config.repository,
            "repository_id": config.repository_id,
            "release_mode": config.release_mode,
            "tag_sha": state.tag_sha,
            "release_id": state.release_id,
            "statement_sha256": state.statement_sha256,
            "asset_digests": state.asset_digests,
            "local_cli_installed": state.local_cli_installed,
            "local_cli_tix_version": state.local_cli_tix_version,
            "local_cli_tixology_version": state.local_cli_tixology_version,
        });
        if let Err(err) = tracker.record_release_evidence(
            &item.release_ticket_id,
            &item.release_ticket_branch,
            &evidence,
        ) {
            let _ = store.record_failure(&key, &err.code, now_secs);
            return Err(err);
        }
        state.evidence_recorded = true;
        store.update_checkpoints(&key, &state, now_secs)?;
    }

    let summary = format!(
        "Released and verified {} (tag_sha={}, release_id={}, cli_verified={})",
        item.tag,
        state.tag_sha.as_deref().unwrap_or("none"),
        state.release_id.unwrap_or(0),
        state.local_cli_installed,
    );
    if !state.closed_out {
        if let Err(err) = tracker.close_release_ticket(
            &item.release_ticket_id,
            &item.release_ticket_branch,
            &summary,
        ) {
            let _ = store.record_failure(&key, &err.code, now_secs);
            return Err(err);
        }
        state.closed_out = true;
        store.update_checkpoints(&key, &state, now_secs)?;
    }

    store.complete(
        &key,
        state.tag_sha.clone(),
        state.release_id,
        state.statement_sha256.clone(),
        &summary,
        now_secs,
    )?;

    Ok(ReleaseAgentOutcome {
        status: "published_and_verified".into(),
        tag: item.tag.clone(),
        attempt,
        tag_sha: state.tag_sha,
        release_id: state.release_id,
        statement_sha256: state.statement_sha256,
        cli_install_verified: state.local_cli_installed,
        summary,
    })
}
