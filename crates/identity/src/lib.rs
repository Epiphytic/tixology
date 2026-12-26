use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
#[cfg(not(target_arch = "wasm32"))]
use k256::elliptic_curve::zeroize::Zeroizing;
use k256::schnorr::SigningKey;
use k256::schnorr::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

pub mod client;
pub mod evidence;
pub mod hid_audit;
pub mod human_condition;
mod jwt;
pub mod managed_authority;
pub mod managed_stream;
pub mod memory_session;
mod spiffe;
mod trust;
pub use jwt::{JwtConfig, jwt_principal, verify_http};
#[cfg(not(target_arch = "wasm32"))]
pub use jwt::{sign_dpop, sign_dpop_with_nonce, sign_token_endpoint_dpop};
pub use spiffe::{spiffe_principal, spiffe_trust_domain};
pub use trust::{
    FederatedConfig, MAX_TRUST_DOCUMENT_BYTES, TRUST_CACHE_MAX_AGE_SECONDS,
    TRUST_FETCH_TIMEOUT_SECONDS, TRUST_REFRESH_INTERVAL_SECONDS, TrustCache, TrustKeys,
    TrustProfile, TrustSource, same_https_origin,
};

/// Canonical AAF-01 Section 3.3 Review-Fix grant ceiling validation shared by
/// `tixology-agentd` and `tixology-ci-ops`.
///
/// Enforces:
/// - 1..=64 grants
/// - Safe absolute slash-bounded branch paths (no `..`, `//`, control chars, or whitespace)
/// - `task`: scoped to `/task/<phase>/` (rejects bare `/task/` and `/task//`), `read` + `claim` only
/// - `spec`: scoped to `/spec/repository/`, `read` and optional `suggest` only
/// - `history`: scoped to `/history/repository/`, `read` only (never `suggest` or mutations)
/// - At least one `/task/<phase>/` `read` + `claim` grant
pub fn validate_review_fix_grants_canonical(
    grants: &[(&str, &str, &[&str])],
) -> std::result::Result<(), (&'static str, String)> {
    const SPEC_REPO_PREFIX: &str = "/spec/repository/";
    const HISTORY_REPO_PREFIX: &str = "/history/repository/";

    if grants.is_empty() || grants.len() > 64 {
        return Err((
            "invalid_grants",
            "review-fix grants must contain 1..=64 entries".into(),
        ));
    }
    let mut saw_task_claim = false;
    for (tree, branch, actions) in grants {
        let branch_lower = branch.to_ascii_lowercase();
        if !branch.starts_with('/')
            || !branch.ends_with('/')
            || branch.contains("..")
            || branch.contains("//")
            || branch.contains('*')
            || branch_lower.contains("%2e")
            || branch.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(("invalid_grants", "invalid grant branch path".into()));
        }
        if actions.is_empty() {
            return Err(("invalid_grants", "grant actions must not be empty".into()));
        }
        let mut set = std::collections::BTreeSet::new();
        for action in *actions {
            if action.is_empty() || action.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(("invalid_grants", "invalid grant action".into()));
            }
            set.insert(*action);
        }
        match *tree {
            "task" => {
                let Some(rest) = branch.strip_prefix("/task/") else {
                    return Err((
                        "invalid_grants",
                        "task grant branch must be scoped to /task/<phase>/".into(),
                    ));
                };
                let phase_path = rest.trim_end_matches('/');
                if phase_path.is_empty()
                    || phase_path
                        .split('/')
                        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
                {
                    return Err((
                        "invalid_grants",
                        "task grant branch must be scoped to /task/<phase>/ (not bare /task/)"
                            .into(),
                    ));
                }
                for action in &set {
                    if !matches!(*action, "read" | "claim") {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden task action for review-fix: {action}"),
                        ));
                    }
                }
                if !set.contains("read") || !set.contains("claim") {
                    return Err((
                        "invalid_grants",
                        "task grant for review-fix requires both read and claim".into(),
                    ));
                }
                saw_task_claim = true;
            }
            "spec" => {
                if !branch.starts_with(SPEC_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "spec grant branch must be scoped to /spec/repository/".into(),
                    ));
                }
                for action in &set {
                    if !matches!(*action, "read" | "suggest") {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden spec action for review-fix: {action}"),
                        ));
                    }
                }
            }
            "history" => {
                if !branch.starts_with(HISTORY_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "history grant branch must be scoped to /history/repository/".into(),
                    ));
                }
                for action in &set {
                    if *action != "read" {
                        return Err((
                            "forbidden_history_grant",
                            format!(
                                "forbidden history action for review-fix: {action} (history is read-only; never SUGGEST)"
                            ),
                        ));
                    }
                }
            }
            _ => {
                return Err((
                    "invalid_grants",
                    "unknown grant tree; expected task, spec, or history".into(),
                ));
            }
        }
    }
    if !saw_task_claim {
        return Err((
            "invalid_grants",
            "review-fix requires at least one /task/<phase>/ read+claim grant".into(),
        ));
    }
    Ok(())
}

/// Canonical AAF-01 Section 3.4 Detached-Review Integrator grant ceiling validation
/// shared by `tixology-agentd`, `tixology-ci-ops`, and `tixology-cli`.
///
/// Enforces:
/// - 1..=64 grants
/// - Safe absolute slash-bounded branch paths (no `..`, `//`, `*`, `%2e`, control chars, or whitespace)
/// - `task`: scoped to `/task/` or `/task/<phase>/`, strictly `read` and `write` only
///   (never `claim`, `approve`, `secrets_manage`, `suggest`, or `append`)
/// - `spec`: scoped to `/spec/repository/`, strictly `read` and `write` only
/// - `history`: scoped to `/history/repository/`, strictly `read` and `append` only
/// - At least one `/task/` grant carrying both `read` and `write`
pub fn validate_detached_integrator_grants_canonical(
    grants: &[(&str, &str, &[&str])],
) -> std::result::Result<(), (&'static str, String)> {
    const SPEC_REPO_PREFIX: &str = "/spec/repository/";
    const HISTORY_REPO_PREFIX: &str = "/history/repository/";

    if grants.is_empty() || grants.len() > 64 {
        return Err((
            "invalid_grants",
            "detached-integrator grants must contain 1..=64 entries".into(),
        ));
    }
    let mut saw_task_rw = false;
    for (tree, branch, actions) in grants {
        let branch_lower = branch.to_ascii_lowercase();
        if !branch.starts_with('/')
            || !branch.ends_with('/')
            || branch.contains("..")
            || branch.contains("//")
            || branch.contains('*')
            || branch_lower.contains("%2e")
            || branch.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(("invalid_grants", "invalid grant branch path".into()));
        }
        if actions.is_empty() {
            return Err(("invalid_grants", "grant actions must not be empty".into()));
        }
        let mut set = std::collections::BTreeSet::new();
        for action in *actions {
            if action.is_empty() || action.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(("invalid_grants", "invalid grant action".into()));
            }
            set.insert(*action);
        }
        match *tree {
            "task" => {
                if !branch.starts_with("/task/") {
                    return Err((
                        "invalid_grants",
                        "task grant branch must be scoped under /task/".into(),
                    ));
                }
                for action in &set {
                    if !matches!(*action, "read" | "write") {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden task action for detached-integrator: {action}"),
                        ));
                    }
                }
                if set.contains("read") && set.contains("write") {
                    saw_task_rw = true;
                }
            }
            "spec" => {
                if !branch.starts_with(SPEC_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "spec grant branch must be scoped to /spec/repository/".into(),
                    ));
                }
                for action in &set {
                    if !matches!(*action, "read" | "write") {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden spec action for detached-integrator: {action}"),
                        ));
                    }
                }
            }
            "history" => {
                if !branch.starts_with(HISTORY_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "history grant branch must be scoped to /history/repository/".into(),
                    ));
                }
                for action in &set {
                    if !matches!(*action, "read" | "append") {
                        return Err((
                            "forbidden_history_grant",
                            format!("forbidden history action for detached-integrator: {action}"),
                        ));
                    }
                }
            }
            _ => {
                return Err((
                    "invalid_grants",
                    "unknown grant tree; expected task, spec, or history".into(),
                ));
            }
        }
    }
    if !saw_task_rw {
        return Err((
            "invalid_grants",
            "detached-integrator requires at least one /task/ read+write grant".into(),
        ));
    }
    Ok(())
}

/// Check whether a `/task/...` branch path designates a release-tracking branch
/// eligible for `write` under the AAF-01 Section 3.5 Isolated Release Agent ceiling.
pub fn is_release_tracking_task_branch(branch: &str) -> bool {
    const CANONICAL_ROOTS: [&str; 3] = [
        "/task/release/",
        "/task/releases/",
        "/task/release-tracking/",
    ];
    if branch.contains("..")
        || branch.contains("//")
        || branch.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    CANONICAL_ROOTS.iter().any(|root| branch.starts_with(root))
}

/// Canonical AAF-01 Section 3.5 Isolated Release Agent grant ceiling validation
/// shared by `tixology-agentd`, `tixology-ci-ops`, and `tixology-cli`.
///
/// Enforces:
/// - 1..=64 grants
/// - Safe absolute slash-bounded branch paths (no `..`, `//`, `*`, `%2e`, control chars, or whitespace)
/// - `task`: scoped under `/task/`; allowed actions ONLY `read` and `write`
///   (never `claim`, `approve`, `secrets_manage`, `suggest`, or `append`).
///   `write` is permitted ONLY on designated release-tracking branches.
/// - `spec`: scoped to `/spec/repository/`, strictly `read` only
/// - `history`: scoped to `/history/repository/`, strictly `read` only
/// - At least one designated release-tracking `/task/` grant carrying both `read` and `write`
pub fn validate_release_agent_grants_canonical(
    grants: &[(&str, &str, &[&str])],
) -> std::result::Result<(), (&'static str, String)> {
    const SPEC_REPO_PREFIX: &str = "/spec/repository/";
    const HISTORY_REPO_PREFIX: &str = "/history/repository/";

    if grants.is_empty() || grants.len() > 64 {
        return Err((
            "invalid_grants",
            "release-agent grants must contain 1..=64 entries".into(),
        ));
    }
    let mut saw_release_task_rw = false;
    for (tree, branch, actions) in grants {
        let branch_lower = branch.to_ascii_lowercase();
        if !branch.starts_with('/')
            || !branch.ends_with('/')
            || branch.contains("..")
            || branch.contains("//")
            || branch.contains('*')
            || branch_lower.contains("%2e")
            || branch.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(("invalid_grants", "invalid grant branch path".into()));
        }
        if actions.is_empty() {
            return Err(("invalid_grants", "grant actions must not be empty".into()));
        }
        let mut set = std::collections::BTreeSet::new();
        for action in *actions {
            if action.is_empty() || action.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(("invalid_grants", "invalid grant action".into()));
            }
            set.insert(*action);
        }
        match *tree {
            "task" => {
                if !branch.starts_with("/task/") {
                    return Err((
                        "invalid_grants",
                        "task grant branch must be scoped under /task/".into(),
                    ));
                }
                for action in &set {
                    if !matches!(*action, "read" | "write") {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden task action for release-agent: {action}"),
                        ));
                    }
                }
                if set.contains("write") {
                    if !is_release_tracking_task_branch(branch) {
                        return Err((
                            "forbidden_grant",
                            format!(
                                "release-agent write grant is restricted to release tracking branches, got {branch}"
                            ),
                        ));
                    }
                    if set.contains("read") {
                        saw_release_task_rw = true;
                    }
                }
            }
            "spec" => {
                if !branch.starts_with(SPEC_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "spec grant branch must be scoped to /spec/repository/".into(),
                    ));
                }
                for action in &set {
                    if *action != "read" {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden spec action for release-agent: {action}"),
                        ));
                    }
                }
            }
            "history" => {
                if !branch.starts_with(HISTORY_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "history grant branch must be scoped to /history/repository/".into(),
                    ));
                }
                for action in &set {
                    if *action != "read" {
                        return Err((
                            "forbidden_history_grant",
                            format!("forbidden history action for release-agent: {action}"),
                        ));
                    }
                }
            }
            _ => {
                return Err((
                    "invalid_grants",
                    "unknown grant tree; expected task, spec, or history".into(),
                ));
            }
        }
    }
    if !saw_release_task_rw {
        return Err((
            "invalid_grants",
            "release-agent requires at least one release-tracking /task/ read+write grant".into(),
        ));
    }
    Ok(())
}

fn validate_canonical_grant_branch_and_actions<'a>(
    branch: &str,
    actions: &[&'a str],
) -> std::result::Result<std::collections::BTreeSet<&'a str>, (&'static str, String)> {
    let branch_lower = branch.to_ascii_lowercase();
    if !branch.starts_with('/')
        || !branch.ends_with('/')
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains('*')
        || branch_lower.contains("%2e")
        || branch.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(("invalid_grants", "invalid grant branch path".into()));
    }
    if actions.is_empty() {
        return Err(("invalid_grants", "grant actions must not be empty".into()));
    }
    let mut set = std::collections::BTreeSet::new();
    for action in actions {
        if action.is_empty() || action.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(("invalid_grants", "invalid grant action".into()));
        }
        set.insert(*action);
    }
    Ok(set)
}

/// Canonical AAF-01 Section 3.6 Fleet Orchestrator grant ceiling validation.
///
/// Enforces:
/// - 1..=64 grants with safe absolute slash-bounded branch paths
/// - `task`: scoped under `/task/`, allowed actions ONLY `read`, `write`, `claim`
///   (never `approve`, `secrets_manage`, `append`, or `suggest`).
///   Requires coverage of `read`, `write`, and `claim`, and delegable `read`
///   and `claim` on `/task/` so the orchestrator can issue child enrollment grants.
/// - `spec`: scoped to `/spec/repository/`, strictly `read` only (delegable allowed)
/// - `history`: scoped to `/history/repository/`, strictly `read` only (delegable allowed)
pub fn validate_fleet_orchestrator_grants_canonical(
    grants: &[(&str, &str, &[&str], bool)],
) -> std::result::Result<(), (&'static str, String)> {
    const SPEC_REPO_PREFIX: &str = "/spec/repository/";
    const HISTORY_REPO_PREFIX: &str = "/history/repository/";

    if grants.is_empty() || grants.len() > 64 {
        return Err((
            "invalid_grants",
            "fleet-orchestrator grants must contain 1..=64 entries".into(),
        ));
    }
    let mut saw_task_read = false;
    let mut saw_task_write = false;
    let mut saw_task_claim = false;
    let mut saw_delegable_task_read = false;
    let mut saw_delegable_task_claim = false;

    for (tree, branch, actions, delegable) in grants {
        let set = validate_canonical_grant_branch_and_actions(branch, actions)?;
        match *tree {
            "task" => {
                if !branch.starts_with("/task/") {
                    return Err((
                        "invalid_grants",
                        "task grant branch must be scoped under /task/".into(),
                    ));
                }
                for action in &set {
                    if !matches!(*action, "read" | "write" | "claim") {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden task action for fleet-orchestrator: {action}"),
                        ));
                    }
                }
                if set.contains("read") {
                    saw_task_read = true;
                    if *delegable && *branch == "/task/" {
                        saw_delegable_task_read = true;
                    }
                }
                if set.contains("write") {
                    saw_task_write = true;
                }
                if set.contains("claim") {
                    saw_task_claim = true;
                    if *delegable && *branch == "/task/" {
                        saw_delegable_task_claim = true;
                    }
                }
            }
            "spec" => {
                if !branch.starts_with(SPEC_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "spec grant branch must be scoped to /spec/repository/".into(),
                    ));
                }
                for action in &set {
                    if *action != "read" {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden spec action for fleet-orchestrator: {action}"),
                        ));
                    }
                }
            }
            "history" => {
                if !branch.starts_with(HISTORY_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "history grant branch must be scoped to /history/repository/".into(),
                    ));
                }
                for action in &set {
                    if *action != "read" {
                        return Err((
                            "forbidden_history_grant",
                            format!("forbidden history action for fleet-orchestrator: {action}"),
                        ));
                    }
                }
            }
            _ => {
                return Err((
                    "invalid_grants",
                    "unknown grant tree; expected task, spec, or history".into(),
                ));
            }
        }
    }

    if !saw_task_read || !saw_task_write || !saw_task_claim {
        return Err((
            "invalid_grants",
            "fleet-orchestrator requires task read, write, and claim grants".into(),
        ));
    }
    if !saw_delegable_task_read || !saw_delegable_task_claim {
        return Err((
            "invalid_grants",
            "fleet-orchestrator requires delegable read and claim grants on /task/".into(),
        ));
    }
    Ok(())
}

/// Canonical AAF-01 Section 3.1 Builder slot grant ceiling validation.
///
/// Enforces:
/// - 1..=64 non-delegable (`delegable == false`) grants with safe absolute slash-bounded paths
/// - `task`: scoped to `/task/<phase>/` (rejects bare `/task/`), strictly `read` and `claim` only
/// - `spec`: scoped to `/spec/repository/`, strictly `read` only
/// - `history`: scoped to `/history/repository/`, strictly `read` only
/// - At least one `/task/<phase>/` grant carrying both `read` and `claim`
pub fn validate_builder_slot_grants_canonical(
    grants: &[(&str, &str, &[&str], bool)],
) -> std::result::Result<(), (&'static str, String)> {
    const SPEC_REPO_PREFIX: &str = "/spec/repository/";
    const HISTORY_REPO_PREFIX: &str = "/history/repository/";

    if grants.is_empty() || grants.len() > 64 {
        return Err((
            "invalid_grants",
            "builder-slot grants must contain 1..=64 entries".into(),
        ));
    }
    let mut saw_task_claim = false;
    for (tree, branch, actions, delegable) in grants {
        if *delegable {
            return Err((
                "forbidden_grant",
                "builder-slot grants must be non-delegable".into(),
            ));
        }
        let set = validate_canonical_grant_branch_and_actions(branch, actions)?;
        match *tree {
            "task" => {
                let Some(rest) = branch.strip_prefix("/task/") else {
                    return Err((
                        "invalid_grants",
                        "builder-slot task grant must be scoped to /task/<phase>/".into(),
                    ));
                };
                let phase_path = rest.trim_end_matches('/');
                if phase_path.is_empty()
                    || phase_path
                        .split('/')
                        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
                {
                    return Err((
                        "invalid_grants",
                        "builder-slot task grant must be scoped to /task/<phase>/ (not bare /task/)"
                            .into(),
                    ));
                }
                for action in &set {
                    if !matches!(*action, "read" | "claim") {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden task action for builder-slot: {action}"),
                        ));
                    }
                }
                if set.contains("read") && set.contains("claim") {
                    saw_task_claim = true;
                }
            }
            "spec" => {
                if !branch.starts_with(SPEC_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "spec grant branch must be scoped to /spec/repository/".into(),
                    ));
                }
                for action in &set {
                    if *action != "read" {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden spec action for builder-slot: {action}"),
                        ));
                    }
                }
            }
            "history" => {
                if !branch.starts_with(HISTORY_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "history grant branch must be scoped to /history/repository/".into(),
                    ));
                }
                for action in &set {
                    if *action != "read" {
                        return Err((
                            "forbidden_history_grant",
                            format!("forbidden history action for builder-slot: {action}"),
                        ));
                    }
                }
            }
            _ => {
                return Err((
                    "invalid_grants",
                    "unknown grant tree; expected task, spec, or history".into(),
                ));
            }
        }
    }
    if !saw_task_claim {
        return Err((
            "invalid_grants",
            "builder-slot requires at least one /task/<phase>/ read+claim grant".into(),
        ));
    }
    Ok(())
}

fn validate_canonical_bip340_hex_pubkey(
    label: &str,
    value: &str,
) -> std::result::Result<(), (&'static str, String)> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err((
            "invalid_pubkey",
            format!("{label} must be a canonical 64-char lowercase hex BIP-340 pubkey"),
        ));
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(value, &mut bytes)
        .map_err(|_| ("invalid_pubkey", format!("{label} is not valid hex")))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| {
        (
            "invalid_pubkey",
            format!("{label} is not a valid BIP-340 secp256k1 verifying key"),
        )
    })?;
    Ok(())
}

/// Sign a 32-byte digest with a raw BIP-340 Schnorr signature (128 lowercase hex chars).
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_bip340_prehash(
    secret_hex: &str,
    digest: &[u8; 32],
) -> std::result::Result<String, Error> {
    let sk = signing_key(secret_hex)?;
    let sig = sk
        .sign_raw(digest, &[0u8; 32])
        .map_err(|_| Error::Signature)?;
    Ok(hex::encode(sig.to_bytes()))
}

/// Verify a raw BIP-340 Schnorr signature (128 lowercase hex chars) over a
/// 32-byte digest against a canonical 64-char lowercase hex BIP-340 pubkey.
pub fn verify_bip340_prehash(
    pubkey_hex: &str,
    digest: &[u8; 32],
    sig_hex: &str,
) -> std::result::Result<(), Error> {
    if pubkey_hex.len() != 64
        || !pubkey_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Event);
    }
    let mut pk_bytes = [0u8; 32];
    hex::decode_to_slice(pubkey_hex, &mut pk_bytes).map_err(|_| Error::Event)?;
    if sig_hex.len() != 128
        || !sig_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Signature);
    }
    let mut sig_bytes = [0u8; 64];
    hex::decode_to_slice(sig_hex, &mut sig_bytes).map_err(|_| Error::Signature)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| Error::Event)?;
    let sig = Signature::try_from(sig_bytes.as_slice()).map_err(|_| Error::Signature)?;
    vk.verify_raw(digest, &sig).map_err(|_| Error::Signature)
}

/// Canonical AAF-05 Fleet signer separation check across orchestrator, builder
/// slots, and peer fleet roles.
///
/// Validates that every pubkey is a canonical 64-char lowercase hex BIP-340
/// secp256k1 verifying key, that required peer roles (`reviewer`,
/// `review_fixer`, `detached_integrator`, `release_agent`) are present, and
/// that all keys are pairwise disjoint.
pub fn validate_fleet_signer_separation_canonical(
    orchestrator_pubkey: &str,
    builder_slot_pubkeys: &[(&str, &str)],
    peer_role_pubkeys: &[(&str, &str)],
) -> std::result::Result<(), (&'static str, String)> {
    const REQUIRED_PEERS: [&str; 4] = [
        "reviewer",
        "review_fixer",
        "detached_integrator",
        "release_agent",
    ];
    validate_canonical_bip340_hex_pubkey("fleet_orchestrator", orchestrator_pubkey)?;
    let mut seen_keys = std::collections::BTreeSet::new();
    seen_keys.insert(orchestrator_pubkey);

    let mut seen_slots = std::collections::BTreeSet::new();
    for (slot, pk) in builder_slot_pubkeys {
        if slot.is_empty() || !seen_slots.insert(*slot) {
            return Err((
                "invalid_slot",
                format!("empty or duplicate builder slot name '{slot}'"),
            ));
        }
        validate_canonical_bip340_hex_pubkey(slot, pk)?;
        if !seen_keys.insert(*pk) {
            return Err((
                "signer_collision",
                format!("builder slot '{slot}' reuses a fleet signer key"),
            ));
        }
    }

    let mut seen_roles = std::collections::BTreeSet::new();
    for (role, pk) in peer_role_pubkeys {
        if role.is_empty() || !seen_roles.insert(*role) {
            return Err((
                "invalid_role",
                format!("empty or duplicate peer role name '{role}'"),
            ));
        }
        validate_canonical_bip340_hex_pubkey(role, pk)?;
        if !seen_keys.insert(*pk) {
            return Err((
                "signer_collision",
                format!("peer role '{role}' reuses a fleet signer key"),
            ));
        }
    }
    for required in REQUIRED_PEERS {
        if !seen_roles.contains(required) {
            return Err((
                "missing_peer_role",
                format!("missing required fleet peer role '{required}'"),
            ));
        }
    }
    Ok(())
}

/// Returns `true` when `branch` is a canonical diagnostic/investigation task
/// branch allowed to receive Agent Doctor `SUGGEST` proposals (AAF-01 Section 3.7).
pub fn is_agent_doctor_diagnostic_branch(branch: &str) -> bool {
    const ROOTS: [&str; 5] = [
        "/task/investigations/",
        "/task/diagnostics/",
        "/task/doctor/",
        "/task/agent-doctor/",
        "/task/findings/",
    ];
    if !branch.starts_with('/')
        || !branch.ends_with('/')
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains('*')
        || branch.to_ascii_lowercase().contains("%2e")
        || branch.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    ROOTS.iter().any(|root| branch.starts_with(root))
}

/// Canonical AAF-01 Section 3.7 Agent Doctor grant ceiling validation.
///
/// Enforces:
/// - 1..=64 non-delegable (`delegable == false`) grants with safe absolute slash-bounded paths
/// - `task`: scoped under `/task/`, allowed actions ONLY `read`, `suggest`
///   (never `claim`, `approve`, `write`, `secrets_manage`, or `append`);
///   `suggest` is permitted ONLY on canonical diagnostic/investigation roots
///   (`/task/investigations/`, `/task/diagnostics/`, `/task/doctor/`,
///   `/task/agent-doctor/`, `/task/findings/`).
///   Requires at least one `task` `read` grant and at least one diagnostic-branch `suggest` grant.
/// - `spec`: scoped to `/spec/repository/`, strictly `read` only
/// - `history`: scoped to `/history/repository/`, strictly `read` only
pub fn validate_agent_doctor_grants_canonical(
    grants: &[(&str, &str, &[&str], bool)],
) -> std::result::Result<(), (&'static str, String)> {
    const SPEC_REPO_PREFIX: &str = "/spec/repository/";
    const HISTORY_REPO_PREFIX: &str = "/history/repository/";

    if grants.is_empty() || grants.len() > 64 {
        return Err((
            "invalid_grants",
            "agent-doctor grants must contain 1..=64 entries".into(),
        ));
    }
    let mut saw_task_read = false;
    let mut saw_diagnostic_suggest = false;

    for (tree, branch, actions, delegable) in grants {
        if *delegable {
            return Err((
                "forbidden_grant",
                "agent-doctor grants must be non-delegable".into(),
            ));
        }
        let set = validate_canonical_grant_branch_and_actions(branch, actions)?;
        match *tree {
            "task" => {
                if !branch.starts_with("/task/") {
                    return Err((
                        "invalid_grants",
                        "task grant branch must be scoped under /task/".into(),
                    ));
                }
                for action in &set {
                    if !matches!(*action, "read" | "suggest") {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden task action for agent-doctor: {action}"),
                        ));
                    }
                }
                if set.contains("read") {
                    saw_task_read = true;
                }
                if set.contains("suggest") {
                    if !is_agent_doctor_diagnostic_branch(branch) {
                        return Err((
                            "forbidden_grant",
                            format!(
                                "agent-doctor suggest grant must target a canonical diagnostic/investigation branch, got '{branch}'"
                            ),
                        ));
                    }
                    saw_diagnostic_suggest = true;
                }
            }
            "spec" => {
                if !branch.starts_with(SPEC_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "spec grant branch must be scoped to /spec/repository/".into(),
                    ));
                }
                for action in &set {
                    if *action != "read" {
                        return Err((
                            "forbidden_grant",
                            format!("forbidden spec action for agent-doctor: {action}"),
                        ));
                    }
                }
            }
            "history" => {
                if !branch.starts_with(HISTORY_REPO_PREFIX) {
                    return Err((
                        "forbidden_grant",
                        "history grant branch must be scoped to /history/repository/".into(),
                    ));
                }
                for action in &set {
                    if *action != "read" {
                        return Err((
                            "forbidden_history_grant",
                            format!("forbidden history action for agent-doctor: {action}"),
                        ));
                    }
                }
            }
            _ => {
                return Err((
                    "invalid_grants",
                    "unknown grant tree; expected task, spec, or history".into(),
                ));
            }
        }
    }

    if !saw_task_read {
        return Err((
            "invalid_grants",
            "agent-doctor requires at least one /task/ read grant".into(),
        ));
    }
    if !saw_diagnostic_suggest {
        return Err((
            "invalid_grants",
            "agent-doctor requires at least one diagnostic-branch suggest grant".into(),
        ));
    }
    Ok(())
}

/// Canonical AAF-06 Agent Doctor signer separation check across Agent Doctor
/// and all fleet delivery/orchestration roles (including builder slots).
pub fn validate_agent_doctor_signer_separation_canonical(
    doctor_pubkey: &str,
    fleet_role_pubkeys: &[(&str, &str)],
) -> std::result::Result<(), (&'static str, String)> {
    const REQUIRED_ROLES: [&str; 5] = [
        "fleet_orchestrator",
        "reviewer",
        "review_fixer",
        "detached_integrator",
        "release_agent",
    ];
    validate_canonical_bip340_hex_pubkey("agent_doctor", doctor_pubkey)?;
    let mut seen_keys = std::collections::BTreeSet::new();
    seen_keys.insert(doctor_pubkey);

    let mut seen_roles = std::collections::BTreeSet::new();
    for (role, pk) in fleet_role_pubkeys {
        if role.is_empty() || !seen_roles.insert(*role) {
            return Err((
                "invalid_role",
                format!("empty or duplicate fleet role name '{role}'"),
            ));
        }
        validate_canonical_bip340_hex_pubkey(role, pk)?;
        if !seen_keys.insert(*pk) {
            return Err((
                "signer_collision",
                format!("fleet role '{role}' reuses another signer key"),
            ));
        }
    }
    for required in REQUIRED_ROLES {
        if !seen_roles.contains(required) {
            return Err((
                "missing_fleet_role",
                format!("missing required fleet role '{required}'"),
            ));
        }
    }
    Ok(())
}

const KIND: u32 = 27_235;
const CLOCK_WINDOW: i64 = 60;
const MAX_HEADER_BYTES: usize = 8_192;
const MAX_TAGS: usize = 32;
const MAX_NONCE_BYTES: usize = 128;
const NOSTR_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialMechanism {
    #[default]
    Nostr,
    JwtBearer,
    JwtDpop,
    OidcBearer,
    OidcDpop,
    JwtSvid,
    X509Svid,
}

impl CredentialMechanism {
    pub fn audit_name(self) -> &'static str {
        match self {
            Self::Nostr => "nostr",
            Self::JwtBearer => "jwt_bearer",
            Self::JwtDpop => "jwt_dpop",
            Self::OidcBearer => "oidc_bearer",
            Self::OidcDpop => "oidc_dpop",
            Self::JwtSvid => "jwt_svid",
            Self::X509Svid => "x509_svid",
        }
    }
}

fn framed_hash(prefix: &str, domain: &[u8], fields: &[&str]) -> String {
    let mut hash = Sha256::new();
    hash.update(domain);
    for field in fields {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    format!("{prefix}:{}", hex::encode(hash.finalize()))
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FederatedEvidence {
    Oidc {
        issuer: String,
        audience: String,
        claims: std::collections::BTreeMap<String, Vec<String>>,
    },
    Spiffe {
        id: String,
    },
}

impl fmt::Debug for FederatedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Oidc { .. } => "Oidc(..)",
            Self::Spiffe { .. } => "Spiffe(..)",
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub principal: String,
    pub event_id: String,
    /// The last Unix second at which the event can be accepted.
    pub valid_until: i64,
    pub evidence: Option<FederatedEvidence>,
    pub mechanism: CredentialMechanism,
    /// Exclusive credential expiry for long-lived operations such as watches.
    pub credential_expires_at: Option<i64>,
    /// Exclusive JWT expiry for long-lived operations such as watches.
    pub jwt_expires_at: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Header,
    Event,
    Timestamp,
    Request,
    Signature,
    SecretKey,
    Randomness,
    JwtConfig,
    SpiffeId,
    TrustConfig,
    Svid,
    Jwt,
    Dpop,
    DpopSecretKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Header => "invalid NIP-98 authorization header",
            Self::Event => "invalid NIP-98 event",
            Self::Timestamp => "invalid NIP-98 timestamp",
            Self::Request => "NIP-98 event does not authorize this request",
            Self::Signature => "invalid NIP-98 signature",
            Self::SecretKey => "invalid Nostr secret key",
            Self::Randomness => "could not generate signing randomness",
            Self::TrustConfig => "invalid federated trust configuration",
            Self::Svid => "invalid JWT-SVID authorization",
            Self::SpiffeId => "invalid SPIFFE identity",
            Self::JwtConfig => "invalid JWT configuration",
            Self::Jwt => "invalid JWT authorization",
            Self::Dpop => "invalid DPoP proof",
            Self::DpopSecretKey => "invalid P-256 DPoP secret key",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Serialize, Deserialize)]
struct Event {
    id: String,
    pubkey: String,
    created_at: i64,
    kind: u32,
    tags: Vec<Vec<String>>,
    content: String,
    sig: String,
}

impl Event {
    fn digest(&self) -> Result<[u8; 32], Error> {
        let canonical = serde_json::to_vec(&(
            0,
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        ))
        .map_err(|_| Error::Event)?;
        Ok(Sha256::digest(canonical).into())
    }

    fn tag(&self, name: &str) -> Result<Option<&str>, Error> {
        let mut tags = self
            .tags
            .iter()
            .filter(|tag| tag.first().is_some_and(|key| key == name));
        match tags.next().map(Vec::as_slice) {
            None => Ok(None),
            Some([_, value]) if tags.next().is_none() => Ok(Some(value)),
            _ => Err(Error::Event),
        }
    }
}

fn event_expiry(created_at: i64) -> Result<i64, Error> {
    if created_at < 0 {
        return Err(Error::Timestamp);
    }
    created_at.checked_add(CLOCK_WINDOW).ok_or(Error::Timestamp)
}

fn event_hex<const N: usize>(hex: &str) -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    if !hex
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::Event);
    }
    hex::decode_to_slice(hex, &mut bytes).map_err(|_| Error::Event)?;
    Ok(bytes)
}

/// Verify a NIP-98 header against the exact absolute URL, method, and body.
/// Pass the original path and query with the externally visible scheme and authority
/// from the request or a trusted public-origin configuration.
/// Callers enforce mutation replay protection using the returned ID and expiry.
pub fn verify(
    header: &str,
    url: &str,
    method: &str,
    body: &[u8],
    now: i64,
) -> Result<Verified, Error> {
    if header.len() > MAX_HEADER_BYTES {
        return Err(Error::Header);
    }
    let (scheme, encoded) = header.split_once(' ').ok_or(Error::Header)?;
    if !scheme.eq_ignore_ascii_case("Nostr") {
        return Err(Error::Header);
    }
    let decoded = NOSTR_BASE64
        .decode(encoded.trim_start_matches(' '))
        .map_err(|_| Error::Header)?;
    let event: Event = serde_json::from_slice(&decoded).map_err(|_| Error::Event)?;
    if event.kind != KIND || !event.content.is_empty() || event.tags.len() > MAX_TAGS {
        return Err(Error::Event);
    }
    let valid_until = event_expiry(event.created_at)?;
    if now < 0 || event.created_at.abs_diff(now) > CLOCK_WINDOW as u64 {
        return Err(Error::Timestamp);
    }
    if event.tag("u")? != Some(url) || event.tag("method")? != Some(method) {
        return Err(Error::Request);
    }
    match event.tag("payload")? {
        Some(payload) if payload == hex::encode(Sha256::digest(body)) => {}
        None if body.is_empty() => {}
        _ => return Err(Error::Request),
    }
    if event.tag("nonce")?.is_some_and(|nonce| !valid_nonce(nonce)) {
        return Err(Error::Event);
    }
    verify_event_signature(&event)?;

    Ok(Verified {
        principal: event.pubkey,
        event_id: event.id,
        valid_until,
        evidence: None,
        mechanism: CredentialMechanism::Nostr,
        credential_expires_at: None,
        jwt_expires_at: None,
    })
}

fn verify_event_signature(event: &Event) -> Result<(), Error> {
    let digest = event.digest()?;
    if event_hex::<32>(&event.id)? != digest {
        return Err(Error::Event);
    }
    let key =
        VerifyingKey::from_bytes(&event_hex::<32>(&event.pubkey)?).map_err(|_| Error::Signature)?;
    let signature = Signature::try_from(event_hex::<64>(&event.sig)?.as_slice())
        .map_err(|_| Error::Signature)?;
    // NIP-01 signs the serialized event's SHA-256 digest directly.
    key.verify_raw(&digest, &signature)
        .map_err(|_| Error::Signature)?;

    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn signing_key(secret_hex: &str) -> Result<SigningKey, Error> {
    let mut bytes = Zeroizing::new([0; 32]);
    hex::decode_to_slice(secret_hex, bytes.as_mut()).map_err(|_| Error::SecretKey)?;
    SigningKey::from_bytes(bytes.as_ref()).map_err(|_| Error::SecretKey)
}

/// Derive the lowercase Nostr public key represented by a 32-byte hex secret.
#[cfg(not(target_arch = "wasm32"))]
pub fn public_key(secret_hex: &str) -> Result<String, Error> {
    Ok(NostrSigner(signing_key(secret_hex)?).public_key())
}

fn valid_nonce(nonce: &str) -> bool {
    !nonce.is_empty() && nonce.len() <= MAX_NONCE_BYTES
}

/// Sign a request using its exact absolute public URL, including any query.
/// Supply a fresh nonce for every attempt, including retries.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign(
    secret_hex: &str,
    url: &str,
    method: &str,
    body: &[u8],
    now: i64,
    nonce: &str,
) -> Result<String, Error> {
    let mut auxiliary = Zeroizing::new([0; 32]);
    getrandom::fill(auxiliary.as_mut()).map_err(|_| Error::Randomness)?;
    NostrSigner(signing_key(secret_hex)?).sign(url, method, body, now, nonce, &auxiliary)
}

/// Sign a prehashed artifact chunk within an exact project signing scope.
/// The archive endpoint validates the chunk length and hashes the received bytes.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_artifact_chunk(
    secret_hex: &str,
    project: &url::Url,
    target: &url::Url,
    sha256: [u8; 32],
    now: i64,
    nonce: &str,
) -> Result<String, Error> {
    if !artifact_chunk_target(project, target) {
        return Err(Error::Request);
    }
    let mut auxiliary = Zeroizing::new([0; 32]);
    getrandom::fill(auxiliary.as_mut()).map_err(|_| Error::Randomness)?;
    NostrSigner(signing_key(secret_hex)?).sign_payload(
        target.as_str(),
        "PUT",
        Some(hex::encode(sha256)),
        now,
        nonce,
        &auxiliary,
    )
}

/// Check the canonical route allowed for prehashed signing.
#[cfg(not(target_arch = "wasm32"))]
pub fn artifact_chunk_target(project: &url::Url, target: &url::Url) -> bool {
    let Some(project_id) = project
        .path()
        .strip_prefix("/projects/")
        .and_then(|path| path.strip_suffix('/'))
    else {
        return false;
    };
    if project_id.is_empty()
        || project_id.contains('/')
        || target.origin() != project.origin()
        || target.query().is_some()
        || target.fragment().is_some()
        || !target.username().is_empty()
        || target.password().is_some()
    {
        return false;
    }
    let Some(path) = target
        .path()
        .strip_prefix(project.path())
        .and_then(|path| path.strip_prefix("artifact-uploads/"))
    else {
        return false;
    };
    let Some((id, index)) = path.split_once("/chunks/") else {
        return false;
    };
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9' | b'a'..=b'f'))
        && index
            .parse::<usize>()
            .is_ok_and(|value| value < 256 && value.to_string() == index)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[test]
fn artifact_chunk_digest_proof_matches_only_its_exact_body_and_target() {
    let project = url::Url::parse("https://example.com/projects/artifacts/").unwrap();
    let route = "artifact-uploads/0123456789abcdef0123456789abcdef/chunks/1";
    let target = project.join(route).unwrap();
    let key = format!("{:064x}", 1);
    let body = vec![7; 1024 * 1024];
    let digest = Sha256::digest(&body).into();
    let proof =
        sign_artifact_chunk(&key, &project, &target, digest, 100, "artifact-chunk-proof").unwrap();
    assert!(verify(&proof, target.as_str(), "PUT", &body, 100).is_ok());
    assert!(verify(&proof, target.as_str(), "PUT", b"altered", 100).is_err());
    assert!(verify(&proof, target.as_str(), "POST", &body, 100).is_err());
    let ordinary = project.join("nodes/report").unwrap();
    assert!(
        sign_artifact_chunk(
            &key,
            &project,
            &ordinary,
            digest,
            100,
            "artifact-chunk-proof"
        )
        .is_err()
    );
}

/// A Nostr signing key with no key serialization or raw-signing API.
/// The platform supplies cryptographic auxiliary randomness per request.
pub struct NostrSigner(SigningKey);

impl NostrSigner {
    pub fn new(secret: &[u8; 32]) -> Result<Self, Error> {
        SigningKey::from_bytes(secret)
            .map(Self)
            .map_err(|_| Error::SecretKey)
    }

    pub fn public_key(&self) -> String {
        hex::encode(self.0.verifying_key().to_bytes())
    }

    pub fn sign(
        &self,
        url: &str,
        method: &str,
        body: &[u8],
        now: i64,
        nonce: &str,
        auxiliary: &[u8; 32],
    ) -> Result<String, Error> {
        let payload = (!body.is_empty()).then(|| hex::encode(Sha256::digest(body)));
        self.sign_payload(url, method, payload, now, nonce, auxiliary)
    }

    fn sign_payload(
        &self,
        url: &str,
        method: &str,
        payload: Option<String>,
        now: i64,
        nonce: &str,
        auxiliary: &[u8; 32],
    ) -> Result<String, Error> {
        event_expiry(now)?;
        if url.len() > MAX_HEADER_BYTES || method.len() > MAX_HEADER_BYTES || !valid_nonce(nonce) {
            return Err(Error::Request);
        }
        let mut tags = vec![
            vec!["u".into(), url.into()],
            vec!["method".into(), method.into()],
            vec!["nonce".into(), nonce.into()],
        ];
        if let Some(digest) = payload {
            tags.push(vec!["payload".into(), digest]);
        }
        let event = sign_event_with_auxiliary(&self.0, KIND, tags, String::new(), now, auxiliary)?;
        let encoded = NOSTR_BASE64.encode(serde_json::to_vec(&event).map_err(|_| Error::Event)?);
        let header = format!("Nostr {encoded}");
        if header.len() > MAX_HEADER_BYTES {
            return Err(Error::Header);
        }
        Ok(header)
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn sign_event(
    key: &SigningKey,
    kind: u32,
    tags: Vec<Vec<String>>,
    content: String,
    now: i64,
) -> Result<Event, Error> {
    let mut auxiliary = Zeroizing::new([0; 32]);
    getrandom::fill(auxiliary.as_mut()).map_err(|_| Error::Randomness)?;
    sign_event_with_auxiliary(key, kind, tags, content, now, &auxiliary)
}

fn sign_event_with_auxiliary(
    key: &SigningKey,
    kind: u32,
    tags: Vec<Vec<String>>,
    content: String,
    now: i64,
    auxiliary: &[u8; 32],
) -> Result<Event, Error> {
    let mut event = Event {
        id: String::new(),
        pubkey: hex::encode(key.verifying_key().to_bytes()),
        created_at: now,
        kind,
        tags,
        content,
        sig: String::new(),
    };
    let digest = event.digest()?;
    event.id = hex::encode(digest);
    event.sig = hex::encode(
        key.sign_raw(&digest, auxiliary)
            .map_err(|_| Error::Signature)?
            .to_bytes(),
    );
    Ok(event)
}

/// Signed NIP-01 event carried inside a Tixology secret relay frame.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretEvent(Event);

impl SecretEvent {
    pub fn id(&self) -> &str {
        &self.0.id
    }

    pub fn content(&self) -> &str {
        &self.0.content
    }
}

fn secret_kind(delivery: bool) -> u32 {
    if delivery { 24_501 } else { 24_500 }
}

fn secret_tags(recipient: &str, binding_json: &[u8]) -> Vec<Vec<String>> {
    vec![
        vec!["p".into(), recipient.into()],
        vec!["binding".into(), hex::encode(Sha256::digest(binding_json))],
    ]
}

/// Verify the event's timestamp, binding, recipient and NIP-01 signature.
pub fn verify_secret_event(
    event: &SecretEvent,
    delivery: bool,
    signer: &str,
    recipient: &str,
    binding_json: &[u8],
    now: i64,
    expires_at: i64,
) -> Result<(), Error> {
    let event = &event.0;
    if now < 0
        || now >= expires_at
        || event.created_at < 0
        || event.created_at >= expires_at
        || event.created_at > now.saturating_add(CLOCK_WINDOW)
    {
        return Err(Error::Timestamp);
    }
    if event.pubkey != signer
        || event.kind != secret_kind(delivery)
        || event.tags != secret_tags(recipient, binding_json)
        || event.content.is_empty() == delivery
    {
        return Err(Error::Event);
    }
    verify_event_signature(event)
}

/// Sign an empty secret request or an encrypted secret delivery.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_secret_event(
    secret_hex: &str,
    delivery: bool,
    recipient: &str,
    binding_json: &[u8],
    content: &str,
    now: i64,
) -> Result<SecretEvent, Error> {
    if now < 0 || content.is_empty() == delivery {
        return Err(Error::Event);
    }
    let key = signing_key(secret_hex)?;
    sign_event(
        &key,
        secret_kind(delivery),
        secret_tags(recipient, binding_json),
        content.into(),
        now,
    )
    .map(SecretEvent)
}

/// A separate public recipient pinned to an approved work revision and consumer policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRecipient {
    pub key: String,
    pub revision: i64,
    pub policy_digest: String,
}

impl SecretRecipient {
    pub fn valid_for(&self, worker: &str, manager: &str) -> bool {
        worker != manager
            && self.key != worker
            && self.key != manager
            && (1..=9_007_199_254_740_991).contains(&self.revision)
            && event_hex::<32>(&self.policy_digest).is_ok()
            && event_hex::<32>(&self.key).is_ok_and(|key| VerifyingKey::from_bytes(&key).is_ok())
    }
}

/// Public metadata signed by both sides of an issuance. Field order is canonical.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretBinding {
    pub deployment: String,
    pub ticket: String,
    pub worker: String,
    pub lease_generation: String,
    pub reference: String,
    pub manager: String,
    pub checkout_generation: String,
    pub request_id: String,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<SecretRecipient>,
}

impl SecretBinding {
    pub fn recipient_key(&self) -> &str {
        self.recipient
            .as_ref()
            .map_or(self.worker.as_str(), |recipient| recipient.key.as_str())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretFrame {
    Request {
        binding: SecretBinding,
        event: SecretEvent,
    },
    Delivery {
        binding: SecretBinding,
        event: SecretEvent,
        recipe_version: String,
    },
}

impl SecretFrame {
    pub fn binding(&self) -> &SecretBinding {
        match self {
            Self::Request { binding, .. } | Self::Delivery { binding, .. } => binding,
        }
    }

    pub fn verify(&self, now: i64) -> Result<(), Error> {
        let binding = self.binding();
        if binding
            .recipient
            .as_ref()
            .is_some_and(|recipient| !recipient.valid_for(&binding.worker, &binding.manager))
        {
            return Err(Error::Event);
        }
        let bytes = serde_json::to_vec(binding).map_err(|_| Error::Event)?;
        let (event, delivery, signer, recipient) = match self {
            Self::Request { event, .. } => (
                event,
                false,
                binding.recipient_key(),
                binding.manager.as_str(),
            ),
            Self::Delivery { event, .. } => (
                event,
                true,
                binding.manager.as_str(),
                binding.recipient_key(),
            ),
        };
        if delivery {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(event.content())
                .map_err(|_| Error::Event)?;
            if bytes.len() < 99 || bytes[0] != 2 {
                return Err(Error::Event);
            }
        }
        verify_secret_event(
            event,
            delivery,
            signer,
            recipient,
            &bytes,
            now,
            binding.expires_at,
        )
    }
}

#[cfg(test)]
mod detached_integrator_identity_tests {
    use super::*;

    #[test]
    fn detached_integrator_grant_ceiling_allows_expected_and_denies_excess() {
        let valid = [
            ("task", "/task/", &["read", "write"][..]),
            ("spec", "/spec/repository/", &["read", "write"][..]),
            ("history", "/history/repository/", &["read", "append"][..]),
        ];
        assert!(validate_detached_integrator_grants_canonical(&valid).is_ok());

        for forbidden in [
            vec![("task", "/task/", &["read", "write", "claim"][..])],
            vec![("task", "/task/", &["read", "write", "approve"][..])],
            vec![("task", "/task/", &["read", "write", "suggest"][..])],
            vec![("task", "/task/", &["read", "write", "append"][..])],
            vec![
                ("task", "/task/", &["read", "write"][..]),
                ("spec", "/spec/repository/", &["read", "suggest"][..]),
            ],
            vec![
                ("task", "/task/", &["read", "write"][..]),
                ("history", "/history/repository/", &["read", "write"][..]),
            ],
            vec![
                ("task", "/task/", &["read", "write"][..]),
                ("history", "/history/repository/", &["read", "suggest"][..]),
            ],
            vec![("task", "/task/", &["read"][..])],
            vec![("task", "/task/../spec/", &["read", "write"][..])],
        ] {
            assert!(
                validate_detached_integrator_grants_canonical(&forbidden).is_err(),
                "expected rejection for {forbidden:?}"
            );
        }
    }

    #[cfg(feature = "checks")]
    #[test]
    fn three_party_separation_rejects_hex_and_npub_aliases() {
        let to_npub = |hex_key: &str| {
            let raw = hex::decode(hex_key).unwrap();
            let hrp = bech32::Hrp::parse("npub").unwrap();
            bech32::encode::<bech32::Bech32>(hrp, &raw).unwrap()
        };
        let b = public_key(&format!("{:064x}", 1u8)).unwrap();
        let r = public_key(&format!("{:064x}", 2u8)).unwrap();
        let i = public_key(&format!("{:064x}", 3u8)).unwrap();
        assert!(evidence::checks::assert_three_party_separation_canonical(&b, &r, &i).is_ok());
        assert!(
            evidence::checks::assert_three_party_separation_canonical(&to_npub(&b), &r, &i).is_ok()
        );
        assert!(
            evidence::checks::assert_three_party_separation_canonical(&b, &r, &to_npub(&b))
                .is_err()
        );
        assert!(
            evidence::checks::assert_three_party_separation_canonical(&b, &r, &to_npub(&r))
                .is_err()
        );
        assert!(
            evidence::checks::assert_three_party_separation_canonical(&b, &to_npub(&b), &i)
                .is_err()
        );
        assert!(
            evidence::checks::assert_three_party_separation_canonical(
                &b.to_ascii_uppercase(),
                &r,
                &i
            )
            .is_err()
        );
    }

    #[test]
    fn release_agent_grant_ceiling_allows_expected_and_denies_excess() {
        let valid = [
            ("task", "/task/", &["read"][..]),
            ("task", "/task/release/", &["read", "write"][..]),
            ("spec", "/spec/repository/", &["read"][..]),
            ("history", "/history/repository/", &["read"][..]),
        ];
        assert!(validate_release_agent_grants_canonical(&valid).is_ok());

        for alt_branch in [
            "/task/releases/",
            "/task/release-tracking/",
            "/task/release/v1-52-0/",
        ] {
            assert!(
                validate_release_agent_grants_canonical(&[(
                    "task",
                    alt_branch,
                    &["read", "write"][..]
                )])
                .is_ok(),
                "expected valid release tracking branch {alt_branch}"
            );
        }

        for non_release_branch in [
            "/task/delivery/release-notes-fix/",
            "/task/release-v1-52-0/",
            "/task/phase-release/",
            "/task/autonomous-agent-fleet-v2/aaf-04-release/",
        ] {
            assert!(
                !is_release_tracking_task_branch(non_release_branch),
                "expected non-release branch rejection for {non_release_branch}"
            );
            assert!(
                validate_release_agent_grants_canonical(&[(
                    "task",
                    non_release_branch,
                    &["read", "write"][..]
                )])
                .is_err(),
                "expected grant rejection for non-release branch {non_release_branch}"
            );
        }

        for forbidden in [
            vec![("task", "/task/", &["read", "write"][..])],
            vec![("task", "/task/delivery/", &["read", "write"][..])],
            vec![("task", "/task/release/", &["read", "write", "claim"][..])],
            vec![("task", "/task/release/", &["read", "write", "approve"][..])],
            vec![("task", "/task/release/", &["read", "write", "suggest"][..])],
            vec![("task", "/task/release/", &["read", "write", "append"][..])],
            vec![(
                "task",
                "/task/release/",
                &["read", "write", "secrets_manage"][..],
            )],
            vec![
                ("task", "/task/release/", &["read", "write"][..]),
                ("spec", "/spec/repository/", &["read", "write"][..]),
            ],
            vec![
                ("task", "/task/release/", &["read", "write"][..]),
                ("spec", "/spec/repository/", &["read", "suggest"][..]),
            ],
            vec![
                ("task", "/task/release/", &["read", "write"][..]),
                ("history", "/history/repository/", &["read", "append"][..]),
            ],
            vec![
                ("task", "/task/release/", &["read", "write"][..]),
                ("history", "/history/repository/", &["read", "write"][..]),
            ],
            vec![("task", "/task/release/", &["read"][..])],
            vec![("task", "/task/release/../delivery/", &["read", "write"][..])],
            vec![("unknown", "/task/release/", &["read", "write"][..])],
        ] {
            assert!(
                validate_release_agent_grants_canonical(&forbidden).is_err(),
                "expected rejection for {forbidden:?}"
            );
        }
    }

    #[cfg(feature = "checks")]
    #[test]
    fn release_agent_signer_separation_rejects_hex_and_npub_aliases() {
        let to_npub = |hex_key: &str| {
            let raw = hex::decode(hex_key).unwrap();
            let hrp = bech32::Hrp::parse("npub").unwrap();
            bech32::encode::<bech32::Bech32>(hrp, &raw).unwrap()
        };
        let rel = public_key(&format!("{:064x}", 1u8)).unwrap();
        let builder = public_key(&format!("{:064x}", 2u8)).unwrap();
        let reviewer = public_key(&format!("{:064x}", 3u8)).unwrap();
        let fixer = public_key(&format!("{:064x}", 4u8)).unwrap();
        let integrator = public_key(&format!("{:064x}", 5u8)).unwrap();
        let peers = [
            ("builder", builder.as_str()),
            ("reviewer", reviewer.as_str()),
            ("review_fixer", fixer.as_str()),
            ("detached_integrator", integrator.as_str()),
        ];
        assert!(
            evidence::checks::assert_release_agent_signer_separation_canonical(&rel, &peers)
                .is_ok()
        );
        assert!(
            evidence::checks::assert_release_agent_signer_separation_canonical(
                &to_npub(&rel),
                &peers
            )
            .is_ok()
        );
        // Empty peer list rejected.
        assert!(
            evidence::checks::assert_release_agent_signer_separation_canonical(&rel, &[]).is_err()
        );
        // Alias collision rejected.
        assert!(
            evidence::checks::assert_release_agent_signer_separation_canonical(
                &to_npub(&integrator),
                &peers
            )
            .is_err()
        );
        // Uppercase hex rejected.
        assert!(
            evidence::checks::assert_release_agent_signer_separation_canonical(
                &rel.to_ascii_uppercase(),
                &peers
            )
            .is_err()
        );
    }

    #[test]
    fn fleet_orchestrator_and_builder_slot_grant_ceilings_and_signer_separation() {
        let valid_orch = [
            ("task", "/task/", &["read", "claim"][..], true),
            ("task", "/task/", &["write"][..], false),
            ("spec", "/spec/repository/", &["read"][..], true),
            ("history", "/history/repository/", &["read"][..], true),
        ];
        assert!(validate_fleet_orchestrator_grants_canonical(&valid_orch).is_ok());

        for forbidden in [
            vec![("task", "/task/", &["read", "claim", "write"][..], false)],
            vec![("task", "/task/", &["read", "write"][..], true)],
            vec![("task", "/task/", &["read", "claim"][..], true)],
            vec![(
                "task",
                "/task/",
                &["read", "claim", "write", "approve"][..],
                true,
            )],
            vec![(
                "task",
                "/task/",
                &["read", "claim", "write", "secrets_manage"][..],
                true,
            )],
            vec![(
                "task",
                "/task/",
                &["read", "claim", "write", "append"][..],
                true,
            )],
            vec![(
                "task",
                "/task/",
                &["read", "claim", "write", "suggest"][..],
                true,
            )],
            vec![
                ("task", "/task/", &["read", "claim", "write"][..], true),
                ("spec", "/spec/repository/", &["read", "write"][..], false),
            ],
            vec![
                ("task", "/task/", &["read", "claim", "write"][..], true),
                (
                    "history",
                    "/history/repository/",
                    &["read", "append"][..],
                    false,
                ),
            ],
            vec![(
                "task",
                "/task/../spec/",
                &["read", "claim", "write"][..],
                true,
            )],
            vec![("unknown", "/task/", &["read", "claim", "write"][..], true)],
        ] {
            assert!(
                validate_fleet_orchestrator_grants_canonical(&forbidden).is_err(),
                "expected orchestrator rejection for {forbidden:?}"
            );
        }

        let valid_builder = [
            ("task", "/task/delivery/", &["read", "claim"][..], false),
            ("spec", "/spec/repository/", &["read"][..], false),
            ("history", "/history/repository/", &["read"][..], false),
        ];
        assert!(validate_builder_slot_grants_canonical(&valid_builder).is_ok());

        for forbidden in [
            vec![("task", "/task/", &["read", "claim"][..], false)],
            vec![("task", "/task/delivery/", &["read", "claim"][..], true)],
            vec![(
                "task",
                "/task/delivery/",
                &["read", "claim", "write"][..],
                false,
            )],
            vec![(
                "task",
                "/task/delivery/",
                &["read", "claim", "approve"][..],
                false,
            )],
            vec![(
                "task",
                "/task/delivery/",
                &["read", "claim", "suggest"][..],
                false,
            )],
            vec![(
                "task",
                "/task/delivery/",
                &["read", "claim", "append"][..],
                false,
            )],
            vec![(
                "task",
                "/task/delivery/",
                &["read", "claim", "secrets_manage"][..],
                false,
            )],
            vec![("task", "/task/delivery/", &["read"][..], false)],
            vec![
                ("task", "/task/delivery/", &["read", "claim"][..], false),
                ("spec", "/spec/repository/", &["read"][..], true),
            ],
            vec![
                ("task", "/task/delivery/", &["read", "claim"][..], false),
                ("spec", "/spec/repository/", &["read", "suggest"][..], false),
            ],
            vec![
                ("task", "/task/delivery/", &["read", "claim"][..], false),
                (
                    "history",
                    "/history/repository/",
                    &["read", "append"][..],
                    false,
                ),
            ],
        ] {
            assert!(
                validate_builder_slot_grants_canonical(&forbidden).is_err(),
                "expected builder rejection for {forbidden:?}"
            );
        }

        let orch = public_key(&format!("{:064x}", 10u8)).unwrap();
        let s1 = public_key(&format!("{:064x}", 11u8)).unwrap();
        let s2 = public_key(&format!("{:064x}", 12u8)).unwrap();
        let rev = public_key(&format!("{:064x}", 13u8)).unwrap();
        let fix = public_key(&format!("{:064x}", 14u8)).unwrap();
        let int = public_key(&format!("{:064x}", 15u8)).unwrap();
        let rel = public_key(&format!("{:064x}", 16u8)).unwrap();
        let doc = public_key(&format!("{:064x}", 17u8)).unwrap();
        let slots = [("slot-1", s1.as_str()), ("slot-2", s2.as_str())];
        let peers = [
            ("reviewer", rev.as_str()),
            ("review_fixer", fix.as_str()),
            ("detached_integrator", int.as_str()),
            ("release_agent", rel.as_str()),
            ("agent_doctor", doc.as_str()),
        ];
        assert!(validate_fleet_signer_separation_canonical(&orch, &slots, &peers).is_ok());
        assert!(validate_fleet_signer_separation_canonical(&orch, &slots, &peers[..4]).is_ok());
        // Missing required peer role.
        assert!(validate_fleet_signer_separation_canonical(&orch, &slots, &peers[..3]).is_err());
        // Orchestrator collides with slot.
        assert!(validate_fleet_signer_separation_canonical(&s1, &slots, &peers).is_err());
        // Duplicate between slots.
        assert!(
            validate_fleet_signer_separation_canonical(
                &orch,
                &[("slot-1", s1.as_str()), ("slot-2", s1.as_str())],
                &peers
            )
            .is_err()
        );
        // Uppercase key rejected.
        assert!(
            validate_fleet_signer_separation_canonical(&orch.to_ascii_uppercase(), &slots, &peers)
                .is_err()
        );
        // Peer collides with slot.
        let bad_peers = [
            ("reviewer", s2.as_str()),
            ("review_fixer", fix.as_str()),
            ("detached_integrator", int.as_str()),
            ("release_agent", rel.as_str()),
        ];
        assert!(validate_fleet_signer_separation_canonical(&orch, &slots, &bad_peers).is_err());
    }

    #[test]
    fn agent_doctor_grant_ceiling_allows_expected_and_denies_excess() {
        let valid = [
            ("task", "/task/", &["read"][..], false),
            ("task", "/task/investigations/", &["suggest"][..], false),
            ("spec", "/spec/repository/", &["read"][..], false),
            ("history", "/history/repository/", &["read"][..], false),
        ];
        assert!(validate_agent_doctor_grants_canonical(&valid).is_ok());

        for root in [
            "/task/investigations/aaf/",
            "/task/diagnostics/",
            "/task/doctor/",
            "/task/agent-doctor/",
            "/task/findings/",
        ] {
            assert!(is_agent_doctor_diagnostic_branch(root));
            assert!(
                validate_agent_doctor_grants_canonical(&[
                    ("task", "/task/", &["read"][..], false),
                    ("task", root, &["read", "suggest"][..], false),
                ])
                .is_ok(),
                "expected valid diagnostic branch {root}"
            );
        }

        for bad_branch in [
            "/task/",
            "/task/delivery/",
            "/task/investigations-other/",
            "/task/investigations/../delivery/",
            "/task/diagnostics",
            "/task/findings//sub/",
            "/task/doctor/%2e%2e/delivery/",
        ] {
            assert!(
                !is_agent_doctor_diagnostic_branch(bad_branch),
                "expected rejection for non-diagnostic branch {bad_branch}"
            );
        }

        for forbidden in [
            // Delegable grant forbidden.
            vec![
                ("task", "/task/", &["read"][..], true),
                ("task", "/task/investigations/", &["suggest"][..], false),
            ],
            // Forbidden actions on /task/.
            vec![
                ("task", "/task/", &["read", "claim"][..], false),
                ("task", "/task/investigations/", &["suggest"][..], false),
            ],
            vec![
                ("task", "/task/", &["read", "write"][..], false),
                ("task", "/task/investigations/", &["suggest"][..], false),
            ],
            vec![
                ("task", "/task/", &["read", "approve"][..], false),
                ("task", "/task/investigations/", &["suggest"][..], false),
            ],
            vec![
                ("task", "/task/", &["read", "append"][..], false),
                ("task", "/task/investigations/", &["suggest"][..], false),
            ],
            vec![
                ("task", "/task/", &["read", "secrets_manage"][..], false),
                ("task", "/task/investigations/", &["suggest"][..], false),
            ],
            // Suggest on delivery or bare /task/ forbidden.
            vec![("task", "/task/", &["read", "suggest"][..], false)],
            vec![
                ("task", "/task/", &["read"][..], false),
                ("task", "/task/delivery/", &["suggest"][..], false),
            ],
            // Spec and history write/suggest/append forbidden.
            vec![
                ("task", "/task/", &["read"][..], false),
                ("task", "/task/investigations/", &["suggest"][..], false),
                ("spec", "/spec/repository/", &["read", "suggest"][..], false),
            ],
            vec![
                ("task", "/task/", &["read"][..], false),
                ("task", "/task/investigations/", &["suggest"][..], false),
                (
                    "history",
                    "/history/repository/",
                    &["read", "append"][..],
                    false,
                ),
            ],
            // Missing required suggest or read.
            vec![("task", "/task/", &["read"][..], false)],
            vec![("task", "/task/investigations/", &["suggest"][..], false)],
            // Unknown tree.
            vec![
                ("task", "/task/", &["read"][..], false),
                ("task", "/task/investigations/", &["suggest"][..], false),
                ("other", "/other/", &["read"][..], false),
            ],
        ] {
            assert!(
                validate_agent_doctor_grants_canonical(&forbidden).is_err(),
                "expected rejection for {forbidden:?}"
            );
        }
    }

    #[test]
    fn agent_doctor_signer_separation_enforces_disjoint_fleet_keys() {
        let doc = public_key(&format!("{:064x}", 21u8)).unwrap();
        let orch = public_key(&format!("{:064x}", 22u8)).unwrap();
        let rev = public_key(&format!("{:064x}", 23u8)).unwrap();
        let fix = public_key(&format!("{:064x}", 24u8)).unwrap();
        let int = public_key(&format!("{:064x}", 25u8)).unwrap();
        let rel = public_key(&format!("{:064x}", 26u8)).unwrap();
        let s1 = public_key(&format!("{:064x}", 27u8)).unwrap();
        let roles = [
            ("fleet_orchestrator", orch.as_str()),
            ("reviewer", rev.as_str()),
            ("review_fixer", fix.as_str()),
            ("detached_integrator", int.as_str()),
            ("release_agent", rel.as_str()),
            ("slot-1", s1.as_str()),
        ];
        assert!(validate_agent_doctor_signer_separation_canonical(&doc, &roles).is_ok());
        // Missing required role.
        assert!(validate_agent_doctor_signer_separation_canonical(&doc, &roles[..4]).is_err());
        // Doctor collides with orchestrator.
        assert!(validate_agent_doctor_signer_separation_canonical(&orch, &roles).is_err());
        // Doctor collides with builder slot.
        assert!(validate_agent_doctor_signer_separation_canonical(&s1, &roles).is_err());
        // Uppercase rejected.
        assert!(
            validate_agent_doctor_signer_separation_canonical(&doc.to_ascii_uppercase(), &roles)
                .is_err()
        );
    }
}
